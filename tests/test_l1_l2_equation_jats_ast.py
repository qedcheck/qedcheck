"""Public equation extraction, evidence replay and coverage regression cases."""
import ast
from fractions import Fraction as F
from hashlib import sha256
import importlib
import importlib.util
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from qedcheck import ForensicTier, SourceLocator, api
from qedcheck.check_cmd import run_check_command
from qedcheck.check_support import build_check_coverage
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.equation_ast import (
    EquationAST, EquationAbstention, EquationObligation, EquationScanResult, Sum, Sym,
    check_symbolic_equivalence, eval_expr_exact, eval_expr_interval, parse_latex_equation,
    parse_mathml_equation, scan_latex_equations,
)
from qedcheck.probes import arxiv_tex_math as arxiv, bio_ooxml_jats_pdb as bio

RULE = "EQUATION_CONSISTENCY_MISMATCH"
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
BAD = {
    "paper.tex": (r"""Let \alpha = 0.25.
\begin{tabular}{lr}
x & 12.5 \\
\end{tabular}
\begin{equation*}
  \alpha x + 1 = 9 \label{eq:test}
\end{equation*}""", 1),
    "article.nxml": ("""<article xmlns:mml="http://www.w3.org/1998/Math/MathML"><body>
<p>Conservation of mass, z = 10.</p>
<table-wrap><table><tr><th>x</th><th>y</th></tr>
<tr><td>2</td><td>3</td></tr></table></table-wrap>
<disp-formula><alternatives><tex-math>x+y=z</tex-math>
<mml:math><mml:semantics><mml:mrow><mml:mi>x</mml:mi><mml:mo>+</mml:mo><mml:mi>y</mml:mi>
<mml:mo>=</mml:mo><mml:mi>z</mml:mi></mml:mrow><mml:annotation>ignored</mml:annotation>
</mml:semantics></mml:math></alternatives></disp-formula>
<inline-formula><math><apply><eq/><apply><divide/><ci>x</ci><ci>y</ci></apply>
<cn type="rational">1<sep/>2</cn></apply></math></inline-formula></body></article>""", 2),
    "report.tei.xml": ("""<TEI xmlns="http://www.tei-c.org/ns/1.0"><text><body><div>
<p>Sample size n = 50.</p><table><row><cell>k</cell><cell>15</cell></row></table>
<formula>100 k/n = 35</formula></div></body></text></TEI>""", 1),
    "preprint.html": ("""<!doctype html><html><head><meta charset=utf-8><link href=x></head>
<body><br><img src=x><p>Δ with y = 4.</p><table><tr><th>x</th><td>3</td></tr></table>
<math><msup><mi>x</mi><mn>2</mn></msup><mo>+</mo><mi>y</mi><mo>=</mo><mn>12</mn></math>
<math alttext="x+y=8"></math></body></html>""", 2),
}


def _check(path):
    args = SimpleNamespace(target=path, bundle=None, docker=False, exit_zero=False, packs="auto")
    payload, rc = run_check_command(args, "test")
    assert payload["status"] != "TOOL_ERROR", payload
    return payload, rc


def _counts(cov, expected):
    assert cov["equations_detected"] == cov["equations_lowered"] + cov["equations_abstained"] == expected


def _audit(name, tmp_path):
    text, count = BAD[name]
    raw = text.replace("\n", "\r\n").encode()
    scan = bio.scan_document_equations(name, raw)
    assert scan.equations_detected == scan.equations_lowered == len(scan.atoms) == count
    assert not scan.abstentions
    for entry in scan.obligations:
        assert isinstance(entry, EquationObligation) and isinstance(entry.ast, EquationAST)
        assert entry.source_sha256 == sha256(raw).hexdigest()
        assert entry.verbatim_anchor == extract_token(raw, entry.locator)
        assert entry.line_no > 0
    corpus = api.ingest({name: raw})
    result = api.probe(corpus, probe_packs="auto")
    assert tuple(a for a in result.atoms if a.atom_kind == RULE) == scan.atoms
    for atom in result.atoms:
        assert atom.locators and atom.basis == "fact"
        assert atom.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
        for loc in atom.locators:
            assert isinstance(loc, SourceLocator) and loc.extractor_id == "tex_line_v1"
            assert extract_token(raw, loc) == loc.raw_token
    assert api.certify_and_verify(corpus, result, out_dir=tmp_path / "bundle").integrity_passed
    cov = build_check_coverage(corpus.artifacts, result, dois_detected=0, online=False,
                               online_stats={}, has_sealed_meta_input=False)
    _counts(cov, count)
    path = tmp_path / name
    path.write_bytes(raw)
    payload, rc = _check(path)
    assert rc == 1 and payload["status"] == "DISCREPANCY"
    assert [f["rule"] for f in payload["findings"]] == [RULE] * count
    assert payload["coverage"] == cov
    return payload["coverage"]


@pytest.mark.parametrize("name", BAD)
def test_real_sources_to_check_and_standalone_bundle(name, tmp_path):
    coverage = _audit(name, tmp_path)
    assert coverage["equations_lowered"] == BAD[name][1]


def test_pack_effect_on_all_sources():
    packs = (arxiv, bio)
    if os.environ.get("PSC_ABLATION_CONTROL") == "1":
        packs = (arxiv.policy, bio.policy)
    tex, xml = packs[0].ArxivTexMathProbePack(), packs[1].BioOoxmlJatsPdbProbePack()
    observed = {}
    for name, (text, _) in BAD.items():
        pack = tex if name.endswith((".tex", ".html")) else xml
        res = pack.probe(api.ingest({name: text.encode()}))
        observed[name] = (any(a.atom_kind == RULE for a in res.atoms), res.metadata.get("equations_detected", 0) > 0)
    assert observed == dict.fromkeys(BAD, (True, True))


def test_combined_pack_coverage_and_selection():
    artifacts = {n: text.encode() for n, (text, _) in BAD.items()}
    artifacts["bad.tex"] = rb"$\int x = 3$"
    result = api.probe(api.ingest(artifacts), probe_packs="auto")
    cov = build_check_coverage(artifacts, result, dois_detected=0, online=False,
                               online_stats={}, has_sealed_meta_input=False)
    _counts(cov, 7)
    assert cov["equations_lowered"] == 6 and cov["equations_abstained"] == 1
    pack = arxiv.ArxivTexMathProbePack()
    for name in ("p.xml", "p.nxml", "p.pdf_pages.txt", "p.htm"):
        assert not pack.supports_corpus(api.ingest({name: b"<article/>"}))
    assert pack.supports_corpus(api.ingest({"p.htm": b"<math/>"}))
    for name in ("p.tex", "p.jats"):
        raw = b"<wwPDB-validation-information><inline-formula>1=2</inline-formula></wwPDB-validation-information>"
        meta = bio.BioOoxmlJatsPdbProbePack().probe(api.ingest({name: raw})).metadata
        assert meta["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value and meta["equations_detected"] == 0


def _clean_documents():
    prose = "x = 0.33, n = 40, n = 100, P_total = 10, P_total = 20, P_total = 30, u = 12 dBm, f = 2 GHz."
    exprs = ["3x = 1", "1/3=0.33", "1+2=3", "n+1=2", "P_total+1=1", "u+2=0", "f+1=9",
             r"3\approx 9", r"2\pm 9", r"\int_0^1 x=7", r"\custom{x}=7"]
    for name in BAD:
        if name.endswith(".tex"):
            yield name, prose + "\n" + "\n".join("$" + s + "$" for s in exprs) + ".\nAbsurd: $1+1=3$."
            continue
        if name.endswith(".html"):
            root, template = "html", '<math alttext="{}"></math>'
        elif name.endswith(".nxml"):
            root, template = "article", "<disp-formula><tex-math>{}</tex-math></disp-formula>"
        else:
            root, template = "TEI", "<formula>{}</formula>"
        body = "".join(template.format(s) for s in exprs)
        yield name, f"<{root}><p>{prose}</p>{body}<p>Impossible: {template.format('1+1=3')}</p></{root}>"


@pytest.mark.parametrize("name,text", _clean_documents(), ids=list(BAD))
def test_safe_contexts_and_accounting(name, text, tmp_path):
    scan = bio.scan_document_equations(name, text.encode())
    assert scan.equations_detected == 12 and scan.equations_abstained == 5
    assert not scan.atoms
    assert all(isinstance(s, EquationAbstention) and s.reason for s in scan.abstentions)
    path = tmp_path / name
    path.write_bytes(text.encode())
    payload, rc = _check(path)
    assert rc == 0 and not any(f["rule"] == RULE for f in payload["findings"])
    _counts(payload["coverage"], 12)


def test_comments_sweeps_displays_and_subscripts():
    raw = r"""% $1=2$
\begin{comment}\[2=5\]\end{comment}
\begin{verbatim}$$1=9$$\end{verbatim}
\begin{lstlisting}$5=6$\end{lstlisting}
$P_{\mathrm{tot}}=3$.
\begin{align*} P_tot+1 &= 4 \\ P_tot+2 &= 4 \end{align*}
\begin{gather} 2+2=4 \\ 5+6=11 \end{gather}
$$n+1=30$$ $n=1$ $n=2$.
\[1+1=3\] dBm. Contradiction follows from $0=1$.
""".encode()
    result = scan_latex_equations("a.tex", raw)
    assert result.equations_detected == 10 and result.equations_abstained == 2
    assert len(result.atoms) == 1
    assert "P_tot+2" in result.atoms[0].locators[0].raw_token
    with pytest.raises(ValueError):
        EquationScanResult((), (), (), 1, 0, 0)


def test_section_binding_and_table_ambiguity():
    text = """<article><p>y=2.</p>
    <sec><table-wrap><table><tr><td>x</td><td>3</td></tr></table></table-wrap>
    <disp-formula><tex-math>x+y=6</tex-math></disp-formula></sec>
    <sec><p>x=4.</p><inline-formula><tex-math>x+y=6</tex-math></inline-formula></sec>
    <sec><table><tr><th>x</th></tr><tr><td>6</td></tr><tr><td>8</td></tr></table>
    <inline-formula><tex-math>x+y=6</tex-math></inline-formula></sec></article>"""
    scan = bio.scan_jats_xml_equations("a.jats", text.encode())
    assert scan.equations_lowered == 3 and len(scan.atoms) == 1
    assert scan.atoms[0].locators[0].coord.startswith("L3@")


@pytest.mark.parametrize("root,formula,alerts", [
    ("TEI", '<formula xml:id="formula_1">a + b = 5<label>(2)</label></formula>', 0),
    ("article", '<disp-formula id="e2"><label>(2)</label>a + b = 5</disp-formula>', 0),
    ("TEI", "<formula>a + b = 9<label>(2)</label></formula>", 1),
    ("article", "<disp-formula>a+b=5<caption><math><mn>0</mn><mo>=</mo><mn>1</mn>"
                "</math></caption></disp-formula>", 0),
    ("article", "<disp-formula>a<caption><title>9</title></caption> + <italic>b</italic>"
                "<attrib>3</attrib> = <object-id>9</object-id>5<alt-text>7</alt-text></disp-formula>", 0),
])
def test_formula_metadata_is_not_arithmetic(root, formula, alerts):
    raw = f"<{root}><p>a = 2, b = 3.</p>{formula}</{root}>".encode()
    scan = bio.scan_document_equations("article.xml", raw)
    assert scan.equations_detected == scan.equations_lowered == 1
    assert len(scan.atoms) == alerts
    assert scan.obligations[0].verbatim_anchor == formula
    assert eval_expr_exact(scan.obligations[0].ast.rhs, {}) == (9 if alerts else 5, "")


@pytest.mark.parametrize("bindings", [
    "<p>We fix x = &minus;2 and y = 1.</p>",
    "<p>x = 2, y = 1. Now x = &minus;2.</p>",
    "<p>x = 23, y = 1. Now x = 2&times;3.</p>",
    "<p>x = 2, y = 1.</p><table><tr><td>x</td><td>&minus;2</td></tr></table>",
    "<p>x = 23, y = 1.</p><table><tr><th>x</th></tr><tr><td>2&times;3</td></tr></table>",
])
def test_unresolved_xml_binding_invalidates_even_an_earlier_value(bindings):
    raw = ('<!DOCTYPE article SYSTEM "article.dtd"><article>' + bindings +
           '<disp-formula>x + y = -1</disp-formula><disp-formula>y + 2 = 9</disp-formula></article>').encode()
    scan = bio.scan_jats_xml_equations("article.nxml", raw)
    assert scan.equations_detected == scan.equations_lowered == 2
    assert [a.locators[0].raw_token for a in scan.atoms] == ["<disp-formula>y + 2 = 9</disp-formula>"]


def test_unresolved_xml_operator_abstains_only_in_its_own_formula():
    raw = b"""<!DOCTYPE article SYSTEM "article.dtd"><article><p>a = 3, b = 2.</p>
    <disp-formula>a &minus; b = 1</disp-formula>
    <inline-formula><tex-math>a &minus; b = 1</tex-math></inline-formula>
    <disp-formula>a - b = 1</disp-formula></article>"""
    scan = bio.scan_jats_xml_equations("article.nxml", raw)
    assert scan.equations_detected == 3 and scan.equations_lowered == 1
    assert [s.reason for s in scan.abstentions] == ["unresolved_xml_entity"] * 2
    assert not scan.atoms
    assert all(extract_token(raw, s.locator) == s.verbatim_anchor for s in scan.abstentions)


def test_skipped_inline_value_invalidates_prose_binding():
    raw = b"""<!DOCTYPE article SYSTEM "article.dtd"><article>
    <p>x=2. Next x = <inline-formula>&minus;2</inline-formula>.</p>
    <disp-formula>x+1=-1</disp-formula></article>"""
    scan = bio.scan_jats_xml_equations("article.nxml", raw)
    assert scan.equations_detected == 2 and scan.equations_lowered == scan.equations_abstained == 1
    assert scan.abstentions[0].reason == "unresolved_xml_entity" and not scan.atoms


@pytest.mark.parametrize("env", [
    "displaymath", "math", "multline", "multline*", "eqnarray", "eqnarray*",
    "flalign", "flalign*", "alignat", "alignat*", "align", "gather*",
])
def test_standard_tex_displays_count_equations_and_replay_rows(env):
    name = env.rstrip("*")
    cols = "{2}" if name == "alignat" else ""
    row = {"eqnarray": "1+1&=&3", "flalign": "1+1&=3", "alignat": "1+1&=3"}.get(name, "1+1=3")
    wrapper = rf"\begin{{{env}}}{cols}" + row + rf"\end{{{env}}}"
    scan = scan_latex_equations("paper.tex", wrapper.encode())
    assert scan.equations_detected == scan.equations_lowered == len(scan.atoms) == 1
    if name in ("displaymath", "math"):
        assert isinstance(parse_latex_equation(wrapper), EquationAST)
        return
    body = r"1+\\[1ex]1&=3" if name == "multline" else row + r"\\[1ex] \\ \int x = 2 \\"
    raw = wrapper.replace(row, body).encode()
    scan = scan_latex_equations("paper.tex", raw)
    assert scan.equations_detected == (1 if name == "multline" else 2)
    assert scan.equations_lowered == len(scan.atoms) == 1
    assert scan.equations_abstained == scan.equations_detected - 1
    for entry in (*scan.obligations, *scan.abstentions):
        assert entry.verbatim_anchor == extract_token(raw, entry.locator)


def test_inline_parentheses_keep_keys_but_not_partial_assignments():
    raw = rb"Text \(1+1=3\) more. \(x=3(z+1)\). $x+1=9$. \(y\) = \(2\). \(y+1=9\). \\(1=2\\)"
    scan = scan_latex_equations("paper.tex", raw)
    assert scan.equations_detected == 6 and scan.equations_lowered == 4
    assert [a.locators[0].raw_token for a in scan.atoms] == [r"\(1+1=3\)", r"\(y+1=9\)"]


@pytest.mark.parametrize("body", ["x1 + x2 = 5", "x 1 + x 2 = 5", "y = beta 1", "(x+1)2 = 6"])
def test_flattened_indices_abstain(body):
    parsed = parse_latex_equation(body)
    assert isinstance(parsed, EquationAbstention) and parsed.reason == "ambiguous_symbol_digit_adjacency"
    raw = f"<TEI><p>x=3, y=6, beta=2.</p><formula>{body}</formula></TEI>".encode()
    scan = bio.scan_tei_xml_equations("paper.xml", raw)
    assert scan.equations_detected == scan.equations_abstained == 1 and not scan.atoms


@pytest.mark.parametrize("body", [
    r"\frac{dy}{dt}", r"\frac{\mathrm{d}y}{\mathrm{d}t}", r"\frac{d^2 y}{dt^2}",
    r"\frac{d}{(dt)^2}", r"1+\sqrt{\frac{dy}{dt}}", r"\textrm{d}y", r"\operatorname{d}^2 y",
    "dy/dt", "a/bc",
])
def test_calculus_and_ambiguous_slashes_never_alert(body):
    raw = ("Here d = 2, y = 6 and t = 1. Also a=1, b=2, c=3.\n$" + body + " = 4$.").encode()
    scan = scan_latex_equations("p.tex", raw)
    assert scan.equations_detected == scan.equations_abstained == 1 and not scan.atoms
    reason = "ambiguous_slash_implicit_mul" if "/" in body else "unsupported_calculus_differential"
    assert scan.abstentions[0].reason == reason


def test_algebra_with_d_coefficients_and_explicit_products_still_lowers():
    for body in ("d=2", "a+d=5", "x/d=3", "2x=6", "x*2=6", "100 k/n=35", "1/3=0.33",
                 "(2+3)[2-1]=5", "a/b*c=4", "(a/b)c=4", r"\frac{a}{b}c=4", r"\frac{d}{2x}=4"):
        assert isinstance(parse_latex_equation(body), EquationAST), body
    assert parse_latex_equation("1 2=3").reason == "adjacent_numbers"


def test_mathml_differentials_and_fenced_tuples_do_not_use_simpler_alternatives():
    derivative = ("<mfrac><mrow><mi>d</mi><mi>y</mi></mrow>"
                  "<mrow><mi>d</mi><mi>t</mi></mrow></mfrac>")
    fenced = "<mfenced><mn>2</mn><mi>y</mi></mfenced>"
    for expr, reason in [(derivative, "unsupported_calculus_differential"),
                         (fenced, "unsupported_mfenced_tuple"),
                         (fenced.replace("<mfenced>", '<mfenced separators=";">'), "unsupported_mfenced_tuple")]:
        math = f'<math alttext="1+1=3">{expr}<mo>=</mo><mn>4</mn></math>'
        raw = f"<article><p>d=2, y=6, t=1.</p><disp-formula>{math}</disp-formula></article>".encode()
        scan = bio.scan_jats_xml_equations("paper.xml", raw)
        assert scan.equations_detected == scan.equations_abstained == 1 and not scan.atoms
        assert scan.abstentions[0].reason == reason
    product = fenced.replace("<mfenced>", '<mfenced separators="">')
    eq = parse_mathml_equation(f"<math>{product}<mo>=</mo><mn>12</mn></math>")
    assert eval_expr_exact(eq.lhs, {"y": F(6)}) == (12, "")


def test_unit_assignments_cannot_leave_a_stale_binding():
    text = r"""n=40, n=100MHz. $n+1=1$.
$x=3$ then $x=9$ dBm. $x+1=0$.
q=7, q=50\%. $q+1=1$.
y=2. $8=y$."""
    scan = scan_latex_equations("paper.tex", text.encode())
    assert scan.equations_detected == 6 and not scan.atoms


def test_repeated_rows_and_invalid_markup():
    raw = rb"\begin{align}1+2&=4\\1+2&=4\end{align}"
    result = scan_latex_equations("paper.tex", raw)
    assert len({a.locators[0].coord for a in result.atoms}) == 2
    assert len({a.atom_id for a in result.atoms}) == 2
    broken = b"<article><disp-formula>1=2</disp-formula><inline-formula>"
    scan = bio.scan_jats_xml_equations("broken.xml", broken)
    assert scan.equations_detected == scan.equations_abstained == 2
    assert not scan.atoms and all(s.reason == "invalid_markup" for s in scan.abstentions)


def test_math_delimited_table_cells_and_prose():
    raw = rb"""$\alpha$ = 0.25.
    $x$ & $12.5$ \\
    \begin{equation} \alpha x = 9 \end{equation}"""
    result = scan_latex_equations("p.tex", raw)
    assert len(result.atoms) == result.equations_lowered == 1
    assert result.equations_detected == 4 and result.equations_abstained == 3


def test_mathml_and_tex_with_alternatives():
    raw = """<TEI><div>α=3. <formula><math><mi>α</mi><mo>+</mo><mn>1</mn>
    <mo>=</mo><mn>5</mn></math></formula></div></TEI>""".encode()
    scan = bio.scan_tei_xml_equations("paper.xml", raw)
    assert len(scan.atoms) == 1
    assert extract_token(raw, scan.atoms[0].locators[0]) == scan.obligations[0].verbatim_anchor
    html = b'<math alttext="1+1=3"><mrow/></math><math alttext="1+1=3"><mo>sin</mo></math>'
    result = bio.scan_ar5iv_html_equations("paper.htm", html)
    assert result.equations_detected == 2 and len(result.atoms) == result.equations_abstained == 1


def test_tex_grammar_and_exact_bounds():
    for rel in ("=", "<=", ">=", "<", ">", r"\le", r"\leqslant", r"\geq", r"\approx", r"\pm"):
        eq = parse_latex_equation(r"\displaystyle P_{\mathrm{tot}}" + rel + r" \alpha_1\tag{t}")
        assert eq.lhs == Sym("P_tot") and eq.rhs == Sym("alpha_1")
    assert parse_latex_equation("α=1").lhs == Sym("alpha")
    for expression, value in [
        (r"\sum_{i=1}^{3} i^2", 14), (r"\sqrt{\frac{9}{4}}", F(3, 2)),
        (r"\left(2+3\right)[2-1]", 5), (r"\dfrac{2}{3}+\tfrac{1}{3}", 1),
        ("-2^2", -4), ("2^{-3}", F(1, 8)), ("4^{1/2}", 2),
    ]:
        expr = parse_latex_equation(expression + "=0").lhs
        assert eval_expr_exact(expr, {}) == (value, "")
        assert eval_expr_interval(expr, {}) == ((value, value), "")
    for expression, reason in [("1/0", "zero_denominator"), ("x", "unbound_symbol"),
                               ("2^{65}", "exponent_limit"), (r"\sqrt{2}", "irrational_root"),
                               (r"\sum_{i=0}^{256} i", "sum_limit")]:
        assert eval_expr_exact(parse_latex_equation(expression + "=0").lhs, {}) == (None, reason)


def test_interval_propagation():
    def bounds(s):
        return eval_expr_interval(parse_latex_equation(s + "=0").lhs, {"x": (F(-2), F(3))})
    assert bounds("1.20")[0] == (F(239, 200), F(241, 200))
    assert bounds("x^2")[0] == (0, 9)
    assert bounds("x^{-2}") == bounds("1/x") == (None, "zero_denominator")
    assert bounds(r"\sum_{i=1}^{2} (x-i)")[0] == (-7, 3)
    lo, hi = bounds(r"\sqrt{2.0}")[0]
    assert lo**2 <= F(195, 100) and hi**2 >= F(205, 100)
    assert bounds("(x-1)*2/2")[0] == (-3, 2)


def test_no_partial_tex_parses():
    operators = ("int iint iiint oint partial nabla lim limsup liminf prod infty to rightarrow mapsto dot ddot "
                 "sin cos tan exp ln log lg det tr min max sup inf arg Pr mathbb custom").split()
    cases = ["1+1=3\\" + op for op in operators]
    cases += [r"1+1=3\begin{" + tag + "}" for tag in ("pmatrix", "matrix", "bmatrix", "vmatrix", "cases", "array")]
    cases += ["1+1=3'", "1=2=3", "a <= x <= b", "2+3=4)", "1+1=3+", "1+1=3.4.5"]
    scan = scan_latex_equations("a.tex", "\n".join("$" + s + "$" for s in cases).encode())
    assert scan.equations_detected == scan.equations_abstained == len(cases)
    assert all(s.reason for s in scan.abstentions) and not scan.atoms


def test_mathml_structure_and_content():
    eq = parse_mathml_equation(ET.fromstring("""<math><mstyle><mpadded>
    <munderover><mo>∑</mo><mrow><mi>i</mi><mo>=</mo><mn>1</mn></mrow><mn>3</mn></munderover>
    <msup><mi>i</mi><mn>2</mn></msup><mo>=</mo>
    <mroot><mn>196</mn><mn>2</mn></mroot></mpadded></mstyle></math>"""))
    assert isinstance(eq.lhs, Sum) and eval_expr_exact(eq.lhs, {}) == eval_expr_exact(eq.rhs, {}) == (14, "")
    eq = parse_mathml_equation("""<math><msubsup><mi>α</mi><mn>1</mn><mn>2</mn></msubsup>
    <mo>≥</mo><mfenced><msqrt><mfrac><mn>1</mn><mn>4</mn></mfrac></msqrt></mfenced></math>""")
    assert eq.relation == ">=" and eq.lhs.base == Sym("alpha_1")
    assert eval_expr_exact(eq.rhs, {}) == (F(1, 2), "")
    eq = parse_mathml_equation("""<apply><leq/><apply><sum/><bvar><ci>k</ci></bvar>
    <lowlimit><cn>1</cn></lowlimit><uplimit><cn>3</cn></uplimit>
    <apply><power/><ci>k</ci><cn>2</cn></apply></apply>
    <apply><times/><apply><root/><cn>4</cn></apply><apply><minus/><cn>8</cn>
    <apply><minus/><cn>1</cn></apply></apply></apply></apply>""")
    assert eq.relation == "<=" and eval_expr_exact(eq.lhs, {}) == (14, "")
    assert eval_expr_exact(eq.rhs, {}) == (18, "")


def test_alternatives_never_hide_unsupported_operations():
    bodies = [f"<apply><{op}/><ci>x</ci></apply>" for op in
              "int diff partialdiff limit matrix sin cos log ln exp".split()]
    bodies += [f"<mo>{op}</mo>" for op in "∫∂∇∞"] + ["<mtable/>", "<mi>sin</mi>"]

    def formula(body):
        return ("<disp-formula><alternatives><math>" + body + "</math>"
                "<tex-math>1+1=3</tex-math></alternatives></disp-formula>")
    text = "<article>" + "".join(map(formula, bodies)) + formula("") + "</article>"
    scan = bio.scan_jats_xml_equations("a.xml", text.encode())
    assert scan.equations_detected == len(bodies) + 1 and scan.equations_abstained == len(bodies)
    assert len(scan.atoms) == scan.equations_lowered == 1
    assert all(item.reason for item in scan.abstentions)


def test_symbolic_identity_when_installed():
    if importlib.util.find_spec("sympy") is None:
        pytest.skip("optional algebra package unavailable")
    eq = parse_latex_equation("(a+b)^2 = a^2 + 2ab + b^2")
    assert check_symbolic_equivalence(eq.lhs, eq.rhs)[0] is True


@pytest.mark.parametrize("name", BAD)
def test_stdlib_only_path(monkeypatch, tmp_path, name):
    original = importlib.import_module

    def without_sympy(module, *args, **kwargs):
        if module == "sympy":
            raise ModuleNotFoundError(module)
        return original(module, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", without_sympy)
    eq = parse_latex_equation("1/3=0.33")
    assert check_symbolic_equivalence(eq.lhs, eq.rhs) == (None, "sympy_unavailable")
    assert eval_expr_exact(eq.lhs, {}) == (F(1, 3), "")
    assert eval_expr_interval(eq.rhs, {}) == ((F(325, 1000), F(335, 1000)), "")
    _audit(name, tmp_path)


def test_optional_pdf_corpus():
    directory = os.environ.get("QEDCHECK_BLIND_PDF_DIR")
    if not directory or not Path(directory).is_dir():
        pytest.skip("optional PDF corpus unavailable")
    for path in sorted(Path(directory).rglob("*.pdf")):
        payload, _ = _check(path)
        assert not any(f["rule"] == RULE for f in payload["findings"])
        cov = payload["coverage"]
        _counts(cov, cov["equations_detected"])


def test_source_constraints():
    assert re.search(r"(?m)^dependencies = \[\]$", (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    tex, bio_dir = SRC / "probes/arxiv_tex_math", SRC / "probes/bio_ooxml_jats_pdb"
    assert len(list(tex.glob("*.py"))) == 9
    edited = [SRC / "equation_ast.py", SRC / "check_support.py", tex / "__init__.py",
              bio_dir / "__init__.py", bio_dir / "jats_equations.py", Path(__file__)]
    for path in SRC.rglob("*.py"):
        raw = path.read_bytes()
        assert b"\r" not in raw and len(raw.splitlines()) <= 350, path
        assert b"PSC_ABLATION_CONTROL" not in raw
    for path in edited:
        raw = path.read_bytes()
        text = raw.decode()
        assert b"\r" not in raw and check_lexical_neutrality(text) == []
        assert not re.search(r"(?i)(?:\b[a-z]:[\\/]|[/\\](?:users|home)[/\\]|[\w.-]+@[\w.-]+\.\w+)", text)
        for part in (Path.home().name, ROOT.parent.parent.name):
            if len(part) >= 5:
                assert part.casefold() not in text.casefold()
        for node in ast.walk(ast.parse(text)):
            names = [n.name for n in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and not node.level:
                names.append(node.module)
            allowed = sys.stdlib_module_names | {"qedcheck"} | ({"pytest"} if path == Path(__file__) else set())
            assert all(n.split(".")[0] in allowed for n in names)
