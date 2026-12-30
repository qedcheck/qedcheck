"""Paired regression cases for equation and table precision."""
import os
from pathlib import Path
import re

import pytest

from qedcheck import api, ingest
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.equation_ast import EquationAST, parse_latex_equation, scan_latex_equations
from qedcheck.probes.arxiv_tex_math import scan_table_arithmetic
from qedcheck.probes.bio_ooxml_jats_pdb import scan_jats_xml_equations


MISMATCH = "EQUATION_CONSISTENCY_MISMATCH"
MARGINAL = "TABLE_MARGINAL_SUM_DISCREPANCY"
SWEEP = r"$\gamma = -2$ then $\gamma = 17/20$. $20\gamma = 17$."
CALL = r"$\beta = 2$. $t = 1$. $\beta(t)^2 = 9$."
RANGE = r"$t \in [0, 1)$. $t = 1$. $u = 1$. $u = \sqrt{1-t^2}$."
DEFINITION = r"$d \;:=\; \frac{1-|\rho|}{2}$. $d = 0$. $\rho = 0$. $d = (1-\rho)/2$."
TABLE = r"""\begin{tabular}{lrrr}
Stage & Amount & Wall (s) & Work Units \\
First & $<0.01$ & 1 & 2 \\
Second & 2 & 2 & 3 \\
Third & 3 & 3 & 5 \\
Total & 7 & 8 & 10 \\
\end{tabular}"""
STAGES = r"""\begin{tabular}{llrrl}
Stage & Scope & Work Units & Wall (s) & Certified Result \\
\texttt{[AST]} & Source hygiene & $2{,}074$ lines & $<0.01$ & ok \\
Build & Inputs & 2 & 3 & ok \\
Check & Outputs & 3 & 4 & ok \\
Total & & 5 & 9 & ok \\
\end{tabular}"""


def _scan(text):
    return scan_latex_equations("paper.tex", text.encode())


def _findings(text):
    result = api.probe(ingest({"paper.tex": text.encode()}), probe_packs=("arxiv_tex_math",))
    return [a for a in result.atoms if a.atom_kind in (MISMATCH, MARGINAL)]


@pytest.mark.parametrize("text", [
    SWEEP, r"$\rho=0$. $\rho=1/4$. $\rho=13/25$. $25\rho=13$.",
    r"$x=1$. $1/4=x$. $4x=1$.", r"$x=1$. $x=\sqrt{2}$. $x+1=8$.",
    r"$x=1$. $x=0.25$. $x+1=8$.", r"$x=1$. $x=1/4$ kg. $x+1=8$.",
])
def test_non_unique_or_uncertain_assignment(text):
    assert _scan(text).equations_lowered >= 2
    assert not _findings(text)


@pytest.mark.parametrize("assignment", [r"x=\frac{1}{4}", "1/4=x", "x=10^{-3}", "x=-2", "x=1/0.25"])
def test_ground_assignment_enables_later_checks(assignment):
    atom, = _findings("$" + assignment + "$. $x+1=8$.")
    assert atom.atom_kind == MISMATCH and atom.locators[0].raw_token == "$x+1=8$"


def test_decimal_bindings_in_math_mode():
    atom, = _findings(r"Let $\alpha = 0.25$, $x = 12.5$. Then $\alpha x + 1 = 9$.")
    assert atom.atom_kind == MISMATCH and atom.locators[0].raw_token == r"$\alpha x + 1 = 9$"
    assert not _findings("$0.33 = x$. $3x = 1$.")
    atom, = _findings("$0.33 = x$. $3x = 2$.")
    assert atom.metrics["lhs_interval"] == ["39/40", "201/200"]


def test_scaled_decimal_keeps_outward_bounds():
    definition = r"$x = 3.3 \times 10^{-4}$. "
    assert not _findings(definition + "$3000 x = 1$.")
    atom, = _findings(definition * 2 + "$3000 x = 2$.")
    assert atom.atom_kind == MISMATCH
    assert atom.metrics["lhs_interval"] == ["39/40", "201/200"]
    assert not _findings(definition + "$x=2$. $3000 x = 2$.")


def test_reciprocal_and_root_keep_intervals():
    atom, = _findings("$1/0.25=x$. $x+1=8$.")
    assert atom.metrics["lhs_interval"] == ["251/51", "249/49"]
    atom, = _findings(r"$x=\sqrt{2}$. $x+1=8$.")
    assert atom.atom_kind == MISMATCH


def test_jats_decimal_binding_preserves_precision():
    raw = (b"<article><inline-formula><tex-math>x = 0.25</tex-math></inline-formula>"
           b"<disp-formula><tex-math>x + 1 = 8</tex-math></disp-formula></article>")
    atom, = scan_jats_xml_equations("paper.nxml", raw).atoms
    assert atom.atom_kind == MISMATCH
    assert atom.metrics["lhs_interval"] == ["249/200", "251/200"]


def test_sum_remains_a_checkable_identity():
    atom, = _findings(r"$x=1$. $x=\sum_{i=1}^{3} 2$.")
    assert atom.atom_kind == MISMATCH


@pytest.mark.parametrize("call", [
    r"\beta(t)^2", "g(x)", r"D(\rho)", r"\psi(t)", r"-\beta(t)", r"2\beta(t)",
    r"t\beta(t)", r"1/\beta(t)", r"T_\rho(t)", "f_1(t)", "f^{(2)}(t)", r"\sin^2(x)",
])
def test_ambiguous_function_call(call):
    assert parse_latex_equation(call + "=9").reason == "ambiguous_function_call"


@pytest.mark.parametrize("call", [r"\mathbf{f}(t)", r"\mathrm{Re}(z)", r"\operatorname{Var}(X)"])
def test_wrapped_symbol_call(call):
    assert parse_latex_equation(call + " = 5").reason == "ambiguous_function_call"
    assert isinstance(parse_latex_equation(call.replace("(", "*(") + " = 5"), EquationAST)


@pytest.mark.parametrize("product", ["(a/b)c", "(a/b)(c+1)", "(a)(b)", "3(z+1)", "(2+3)[2-1]", r"\beta*(t)"])
def test_unambiguous_product(product):
    assert isinstance(parse_latex_equation(product + "=9"), EquationAST)


@pytest.mark.parametrize("text", [RANGE, DEFINITION])
def test_subcase_without_declaration_would_contaminate_identity(text):
    assert not _findings(text)
    atom, = _findings(text.split(". ", 1)[1])
    assert atom.atom_kind == MISMATCH


@pytest.mark.parametrize("symbol,declaration", [
    (r"\alpha", r"Let \alpha \in [0,1]."),
    (r"\rho", r"\[\rho \in [1/4, 27/50]\]"),
    ("x_1", r"$x_{1} \coloneqq y$"),
    ("d", r"$d := \frac{1-|\rho|}{2}$"),
    ("d", r"\begin{align}d &\defeq t^2\end{align}"),
    (r"\beta", r"$\beta(t) := t^2$"),
    ("u", r"$u \colon \{-1,1\}^n \to \R$"),
])
def test_declarations_stay_in_their_section(symbol, declaration):
    body = "$%s=1$. $%s+1=8$." % (symbol, symbol)
    scan = _scan(r"\section{First}" + body + " " + declaration + r"\section{Second}" + body)
    atom, = scan.atoms
    assert atom.atom_kind == MISMATCH and atom.locators[0].series_key == f"equation-{scan.equations_detected}"


@pytest.mark.parametrize("extra", [
    r"$t \int x$", r"$t \infty$", r"$t \colonial$", r"\section{References} $t \in A$",
    r"\begin{thebibliography}{1} t := 2 \end{thebibliography}", r"% $t \in A$",
])
def test_unrelated_commands_and_exclusions_preserve_bindings(extra):
    atom, = _findings(r"$t=1$. $t+1=8$. " + extra)
    assert atom.atom_kind == MISMATCH


@pytest.mark.parametrize("header", ["Wall (s)", "Wall-clock", "Runtime", "Elapsed"])
def test_independent_table_columns(header):
    clean = TABLE.replace("Wall (s)", header)
    assert not _findings(clean)
    atom, = _findings(clean.replace("& 10", "& 11"))
    assert atom.atom_kind == MARGINAL and atom.metrics["column_header"] == "Work Units"
    exact = clean.replace("$<0.01$", "1").replace(header, "Cost")
    assert {a.metrics["column_header"] for a in _findings(exact)} == {"Amount", "Cost"}


@pytest.mark.parametrize("marker", ["<", ">", "≤", "≥", r"\le", r"\ge", r"\leq", r"\geqslant"])
def test_censored_row_with_adjacent_exact_row(marker):
    raw = f"Item,A,B,C,Total\nFirst,2,{marker}0.01,3,7\nSecond,2,1,3,7\n".encode()
    atoms, _ = scan_table_arithmetic("counts.csv", raw)
    atom, = atoms
    assert atom.atom_kind == MARGINAL and atom.metrics["row_label"] == "Second"


def test_initial_censored_value_is_data():
    text = r"\begin{tabular}{lr}Item & Amount \\ A & $<0.01$ \\ B & 2 \\ C & 3 \\ Total & 7 \\\end{tabular}"
    assert not _findings(text)
    atom, = _findings(text.replace("$<0.01$", "1"))
    assert atom.atom_kind == MARGINAL


def test_leading_censored_stage_does_not_replace_headers():
    assert not _findings(STAGES)
    atom, = _findings(STAGES.replace("& 5 & 9", "& 6 & 9"))
    assert atom.atom_kind == MARGINAL and atom.metrics["column_header"] == "Work Units"
    amount = STAGES.replace("Wall (s)", "Amount")
    assert not _findings(amount)
    atom, = _findings(amount.replace("$<0.01$", "1"))
    assert atom.metrics["column_header"] == "Amount"


def test_multiple_leading_bounds_do_not_hide_the_first_observation():
    text = r"""\begin{tabular}{lrr}
    Stage & Amount & Count \\
    A & $<0.01$ & pending \\
    B & pending & $\ge 1$ \\
    C & 2 & 3 \\ D & 4 & 5 \\ Total & 9 & 10 \\
    \end{tabular}"""
    assert not _findings(text)
    atom, = _findings(text.replace("$<0.01$", "1"))
    assert atom.metrics["column_header"] == "Amount"


def test_parent_timing_header_applies_to_both_children():
    text = r"""\begin{tabular}{lrrr}
    Stage & \multicolumn{2}{c}{Wall (s)} & Counts \\
    Name & Cold & Warm & Work Units \\
    A & 1 & 2 & 3 \\ B & 4 & 5 & 6 \\ Total & 8 & 9 & 10 \\
    \end{tabular}"""
    atom, = _findings(text)
    assert atom.atom_kind == MARGINAL and atom.metrics["column_header"] == "Work Units"
    assert len(_findings(text.replace("Wall (s)", "Counts"))) == 3


def test_inequality_headers_keep_row_total():
    text = r"""\begin{tabular}{lrrr}
    & \multicolumn{3}{c}{Age groups} \\
    Outcome & $<65$ & $\ge 65$ & Total \\
    Events & 2 & 3 & 7 \\
    \end{tabular}"""
    atom, = _findings(text)
    assert atom.atom_kind == MARGINAL and atom.metrics["row_label"] == "Events"
    assert not _findings(text.replace("& 7", "& 5"))


def test_spanning_title_above_single_age_column():
    text = r"""\begin{tabular}{lr}
    \multicolumn{2}{c}{Age groups} \\
    Outcome & $<65$ \\
    A & 2 \\ B & 3 \\ Total & 7 \\
    \end{tabular}"""
    atom, = _findings(text)
    assert atom.atom_kind == MARGINAL and atom.metrics["column_header"] == "<65"
    assert not _findings(text.replace("& 7", "& 5"))


@pytest.mark.parametrize("kind,table", [
    ("TABLE_PERCENTAGE_SUM_DISCREPANCY", r"Group & Share \\ A & 40 \\ B & 50 \\ C & $<0.1$"),
    ("TABLE_PERCENTAGE_SUM_DISCREPANCY", r"Group & A & B & C \\ Share & 40 & 50 & $<0.1$"),
    ("TABLE_AVERAGE_DISCREPANCY", r"Group & Value \\ A & 4 \\ B & $\le -.1$ \\ C & 6 \\ Mean & 8"),
    ("TABLE_AVERAGE_DISCREPANCY", r"Group & A & B & C & Mean \\ Values & 4 & $\le -.1$ & 6 & 8"),
])
def test_censoring_blocks_only_numeric_bounds(kind, table):
    def kinds(body):
        raw = (r"\begin{tabular}{lrrrr}" + body + r"\end{tabular}").encode()
        return [a.atom_kind for a in scan_table_arithmetic("paper.tex", raw)[0]]

    assert kinds(table) == []
    assert kinds(table.replace("$<0.1$", "1").replace(r"$\le -.1$", "1")) == [kind]
    assert kinds(table.replace("$<0.1$", "$<x$").replace(r"$\le -.1$", r"$\le x$")) == [kind]


@pytest.mark.parametrize("bindings,equation", [
    (r"Let \alpha = 0.25, x = 12.5.", r"\alpha x + 1 = 9"),
    ("$x=2$. $y=3$. $z=10$.", "x + y = z"),
    ("$k=15$. $n=50$.", "100 k/n = 35"),
    ("", "1/3 = 0.32"),
    ("", "1 + 1 = 3"),
])
def test_detects_disjoint_intervals(bindings, equation):
    target = "$" + equation + "$"
    atom, = _findings(bindings + " " + target)
    assert atom.atom_kind == MISMATCH and atom.locators[0].raw_token == target


def test_rounded_third_overlaps():
    scan = _scan("$1/3 = 0.33$")
    assert scan.equations_lowered == 1 and not scan.atoms


def test_source_constraints():
    root = Path(__file__).resolve().parents[1]
    src = root / "src"
    assert re.search(r"(?m)^dependencies = \[\]$", (root / "pyproject.toml").read_text(encoding="utf8"))
    assert len(list((src / "qedcheck/probes/arxiv_tex_math").glob("*.py"))) == 9
    for path in src.rglob("*.py"):
        raw = path.read_bytes()
        assert b"\r" not in raw and len(raw.splitlines()) <= 350, path
        assert b"PSC_ABLATION_CONTROL" not in raw, path
    raw = Path(__file__).read_bytes()
    assert b"\r" not in raw and not check_lexical_neutrality(raw.decode())


def test_v016_precision_ablation():
    # Replay the former implicit multiplication interpretation in the control.
    call = CALL.replace(r"\beta(t)", r"\beta*(t)") if os.environ.get("PSC_ABLATION_CONTROL") == "1" else CALL
    cases = [SWEEP, call, RANGE, DEFINITION, TABLE]
    assert [a.atom_kind for text in cases for a in _findings(text)] == []
    atom, = _findings(TABLE.replace("& 10", "& 11"))
    assert atom.atom_kind == MARGINAL and atom.metrics["column_header"] == "Work Units"
