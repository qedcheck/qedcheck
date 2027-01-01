from __future__ import annotations

import ast
from pathlib import Path

import pytest

from qedcheck import api
from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.regression_grimmer_checks import scan_regression_consistency
from qedcheck.probes.arxiv_tex_math.table_stats_checks import _parse_tex_tables, scan_table_arithmetic


B = chr(92)
ROOT = Path(__file__).resolve().parents[1]


def _tex(headers: str, rows: list[str], cols: str = "lr") -> bytes:
    return (
        B + "begin{tabular}{" + cols + "}\n"
        + headers + " " + B + B + "\n"
        + "\n".join(row + " " + B + B for row in rows)
        + "\n" + B + "end{tabular}\n"
    ).encode("utf-8")


def _mean_table(cell: str, other: str, average: str) -> bytes:
    return _tex("Item & Mean", ["A & " + cell, "B & " + other, "Avg. & " + average])


def _roundtrip(raw: bytes, atoms, obligations=()) -> None:
    for atom in atoms:
        assert atom.tier.value == "T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY"
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token
    for obligation in obligations:
        for loc in (*obligation.src_locators, *obligation.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token


def _arithmetic(raw: bytes):
    atoms, obligations = scan_table_arithmetic("table.tex", raw)
    _roundtrip(raw, atoms, obligations)
    return atoms


def _regression(text: str):
    raw = (text + "\n").encode("utf-8")
    atoms, obligations = scan_regression_consistency("paper.tex", raw)
    _roundtrip(raw, atoms, obligations)
    return atoms


def _api_probe(text: str):
    return api.probe(api.ingest({"paper.tex": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))


@pytest.mark.parametrize("cell,other,average,token,value", [
    (B + "phantom{0}8", "99", "53.5", "8", "8"),
    (B + "hphantom{00}7", "9", "8", "7", "7"),
    ("8" + B + "vphantom{0}", "10", "9", "8", "8"),
    (B + "textit{5.4 $" + B + "pm$ 0.2}", "5.6 $" + B + "pm$ 0.2", "5.5", "5.4", "5.4"),
    (B + "uline{0.677}", "0.123", "0.4", "0.677", "0.677"),
    (B + "textbf{2.5}", "3.5", "3", "2.5", "2.5"),
    ("$-12.3$ $" + B + "pm$ 3.6", "-11.7 $" + B + "pm$ 3.6", "-12", "-12.3", "-12.3"),
    ("1$^{*}$", "3", "2", "1", "1"),
    ("1$^*$", "3", "2", "1", "1"),
    ("51.5$^" + B + "dagger$", "52.5", "52", "51.5", "51.5"),
    ("73.54$^{" + B + "ddagger}$", "72.46", "73", "73.54", "73.54"),
    ("1" + B + "textsuperscript{*}", "3", "2", "1", "1"),
    ("1**", "3", "2", "1", "1"),
])
def test_numeric_cell_witnesses_and_corrupted_average_controls(cell, other, average, token, value):
    clean = _mean_table(cell, other, average)
    assert _arithmetic(clean) == []
    parsed = _parse_tex_tables("table.tex", clean)[0].rows[0][1]
    assert parsed.raw_token == token and float(parsed.val) == float(value)
    assert extract_token(clean, parsed.locator) == token

    bad = _mean_table(cell, other, "999")
    atom, = _arithmetic(bad)
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"


@pytest.mark.parametrize("cell", ["$-$12.3 " + B + "pm 3.6", "$" + B + "-$12.3 " + B + "pm 3.6", "−12.3 " + B + "pm 3.6"])
def test_legacy_unary_minus_pm_forms_remain_supported(cell):
    clean = _mean_table(cell, "-11.7 " + B + "pm 3.6", "-12")
    assert _arithmetic(clean) == []
    parsed = _parse_tex_tables("table.tex", clean)[0].rows[0][1]
    assert float(parsed.val) == -12.3
    assert _arithmetic(_mean_table(cell, "-11.7 " + B + "pm 3.6", "999"))


@pytest.mark.parametrize("cell", ["10^{3}", "10^{-4}", "10$^{3}$", "10$^{-4}$"])
def test_numeric_exponents_are_not_footnotes(cell):
    raw = _tex("Item & Value", ["Anchor & 1", "A & " + cell, "B & 20"])
    row = next(r for r in _parse_tex_tables("table.tex", raw)[0].rows if r[0].text == "A")
    assert row[1].val is None
    assert _arithmetic(raw) == []


def test_intermediate_panel_summaries_reset_without_hiding_bad_panel():
    rows = [
        B + "multicolumn{2}{l}{" + B + "textit{(a) Cell $F_1$}}",
        "A & 1", "B & 3", "Avg. & 2",
        B + "multicolumn{2}{l}{" + B + "textit{(b) UJ-H}}",
        "C & 10", "D & 20", "Avg. & 15",
    ]
    clean = _tex("Method & Score", rows)
    assert _arithmetic(clean) == []

    bad = clean.replace(b"Avg. & 15", b"Avg. & 16")
    atom, = _arithmetic(bad)
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "30"

    first_bad = clean.replace(b"Avg. & 2", b"Avg. & 3")
    atom, = _arithmetic(first_bad)
    assert atom.metrics["actual_sum"] == "4"


def test_section_headers_do_not_split_single_grand_total():
    rows = [
        B + "multicolumn{2}{l}{Group A}", "A1 & 1", "A2 & 3",
        B + "multicolumn{2}{l}{Group B}", "B1 & 10", "B2 & 20", "Total & 34",
    ]
    clean = _tex("Item & Count", rows)
    assert _arithmetic(clean) == []
    atom, = _arithmetic(clean.replace(b"Total & 34", b"Total & 35"))
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "34"


def test_single_panel_average_error_remains_flagged():
    raw = _tex("Item & Score", ["A & 1", "B & 3", "C & 8", "Avg. & 5"])
    atom, = _arithmetic(raw)
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "12"


def _hierarchy_total(total: str = "100", first_child: str = "19") -> bytes:
    return _tex("Case & Count", [
        "Parent A & 37", B + "quad A1 & " + first_child, B + "quad A2 & 17", B + "quad A3 & 1",
        "Parent B & 57", B + "qquad B1 & 18", B + "midrule " + B + "quad B2 & 33", B + "hspace{1em}B3 & 6",
        "Other C & 5", "Other D & 1", "Total & " + total,
    ])


def test_verified_indented_children_are_not_double_counted():
    assert _arithmetic(_hierarchy_total()) == []
    atom, = _arithmetic(_hierarchy_total(total="101"))
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "100"


def test_indented_child_mismatch_still_flags():
    atom, = _arithmetic(_hierarchy_total(first_child="18"))
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "193"


def test_paired_counts_explain_rounding_compatible_percentage_sum():
    p = B + "%"
    raw = _tex("Count & Share", ["34 & 58" + p, "24 & 41" + p, "1 & 2" + p, "0 & 0" + p], "rr")
    assert _arithmetic(raw) == []
    bad = raw.replace(("34 & 58" + p).encode(), ("34 & 62" + p).encode())
    atom, = (a for a in _arithmetic(bad) if a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY")
    assert atom.metrics["actual_sum"] == "105"


def test_paired_counts_with_matching_total_suppress_only_rounding_noise():
    p = B + "%"
    rows = ["A & 73 & 20" + p, "B & 73 & 20" + p, "C & 72 & 20" + p, "D & 63 & 18" + p,
            "E & 55 & 15" + p, "F & 16 & 4" + p, "G & 6 & 2" + p, "Total & 358 &"]
    clean = _tex("Class & Count & Share", rows, "lrr")
    assert _arithmetic(clean) == []

    bad = clean.replace(("A & 73 & 20" + p).encode(), ("A & 73 & 26" + p).encode())
    assert any(a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY" for a in _arithmetic(bad))
    bad_total = clean.replace(b"Total & 358 &", b"Total & 359 &")
    assert any(a.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY" for a in _arithmetic(bad_total))
    assert any(a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY" for a in _arithmetic(bad_total))


@pytest.mark.parametrize("identifier", ["GPT-5", "Llama-3", "Qwen-2.5", "Top-1", "R-1", "Claude-3.5", "Pass@1", "Top/1"])
def test_attached_identifier_digits_are_not_prose_estimates(identifier):
    text = "0.044 for " + identifier + " (95" + B + "% CI [0.008,0.082])"
    assert _regression(text) == []


@pytest.mark.parametrize("text", [
    "0.544 (95" + B + "% CI [0.008, 0.082])",
    "-0.544 (95" + B + "% CI [0.008, 0.082])",
    "est = 0.544, 95" + B + "% CI [0.008, 0.082]",
])
def test_direct_prose_ci_violations_remain_flagged(text):
    atom, = _regression(text)
    assert atom.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY"


def test_rejected_identifier_still_allows_interval_inversion_check():
    atoms = _regression("0.044 for GPT-5 (95" + B + "% CI [0.082,0.008])")
    atom, = atoms
    assert atom.atom_kind == "CONFIDENCE_INTERVAL_INVERSION"


@pytest.mark.parametrize("phrase", ["which is false", "this is false", "that is false", ", is false"])
def test_post_equation_reductio_phrasing_suppresses_contradictory_equation(phrase):
    separator = "" if phrase.startswith(",") else ", "
    result = _api_probe("Substituting $x=0$ gives $1=0$" + separator + phrase + ".")
    assert result.atoms == ()


@pytest.mark.parametrize("term", ["false positive rate", "false negative rate", "false alarm", "false discovery rate"])
def test_statistical_false_terms_do_not_suppress_bad_equation(term):
    result = _api_probe("Our " + term + " is $12/40=0.60$.")
    assert [a.atom_kind for a in result.atoms] == ["EQUATION_CONSISTENCY_MISMATCH"]


def test_f1_rejected_identifier_keeps_unbracketed_interval_check():
    valid = "0.044 for GPT-5 (95" + B + "% CI 0.008, 0.082)"
    assert _regression(valid) == []
    atoms = _regression("0.044 for GPT-5 (95" + B + "% CI 0.082, 0.008)")
    atom, = atoms
    assert atom.atom_kind == "CONFIDENCE_INTERVAL_INVERSION"


def test_f2_consecutive_total_and_average_share_one_panel():
    rows = ["A & 10 & 80", "B & 20 & 90", "Total & 30 &", "Avg. & & 85"]
    clean = _tex("Task & Count & Score", rows, "lrr")
    assert _arithmetic(clean) == []
    bad = clean.replace(b"Avg. & & 85", b"Avg. & & 92")
    atom, = _arithmetic(bad)
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "170"


@pytest.mark.parametrize("cell", ["$2^k$", "$10^n$", "2^a"])
def test_f3_letter_math_superscripts_are_not_numeric(cell):
    raw = _tex("Item & Value", ["Anchor & 1", "A & " + cell, "B & 2"])
    row = next(r for r in _parse_tex_tables("table.tex", raw)[0].rows if r[0].text == "A")
    assert row[1].val is None


def test_f3_math_power_does_not_create_false_total():
    raw = _tex("Split & Count", ["Training & $2^k$", "Validation & 256", "Total & 1280"])
    assert _arithmetic(raw) == []


def test_f4_preceding_conditional_false_does_not_suppress_equation_error():
    text = ("For each instance we test whether the constraint holds. "
            "When this is false, the observed rejection rate is $12/40=0.60$.")
    result = _api_probe(text)
    assert [a.atom_kind for a in result.atoms] == ["EQUATION_CONSISTENCY_MISMATCH"]


def test_f5_single_verified_parent_uses_children_for_total_check():
    rows = ["Adults & 40", B + "quad Male & 25", B + "quad Female & 15", "Total & 40"]
    clean = _tex("Group & Count", rows)
    assert _arithmetic(clean) == []
    bad = clean.replace(b"Total & 40", b"Total & 45")
    atom, = _arithmetic(bad)
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "40"
    assert [loc.raw_token for loc in atom.locators] == ["25", "15"]


def test_f6_hierarchy_collapses_before_percentage_and_count_reconciliation():
    p = B + "%"
    rows = ["A & 10 & 10" + p, B + "quad A1 & 7 & 7" + p, B + "quad A2 & 3 & 3" + p,
            "B & 90 & 90" + p, "Total & 100 &"]
    clean = _tex("Class & Count & Share", rows, "lrr")
    assert _arithmetic(clean) == []
    bad = clean.replace(("A & 10 & 10" + p).encode(), ("A & 10 & 11" + p).encode())
    bad = bad.replace((B + "quad A1 & 7 & 7" + p).encode(), (B + "quad A1 & 7 & 8" + p).encode())
    atom, = (a for a in _arithmetic(bad) if a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY")
    assert atom.metrics["actual_sum"] == "101"


def test_r2_f1_math_delimited_letter_footnote_is_not_a_power():
    raw = _mean_table("1024$^{a}$", "1024", "1024")
    assert _arithmetic(raw) == []
    parsed = _parse_tex_tables("table.tex", raw)[0].rows[0][1]
    assert parsed.raw_token == "1024" and parsed.val == 1024
    assert extract_token(raw, parsed.locator) == "1024"
    for power in ("$2^k$", "$2^{k}$"):
        power_raw = _tex("Item & Value", ["Anchor & 1", "A & " + power, "B & 2"])
        row = next(r for r in _parse_tex_tables("table.tex", power_raw)[0].rows if r[0].text == "A")
        assert row[1].val is None


def test_r2_f2_blank_parent_preserves_child_adjacency():
    p = B + "%"
    raw = _tex("Class & Count & Share", [
        "Other & 10 & 10" + p, "Adults & 10 &", B + "quad Male & 7 & 7" + p,
        B + "quad Female & 3 & 3" + p, "Children & 80 & 80" + p, "Total & 100 &",
    ], "lrr")
    assert _arithmetic(raw) == []


def test_r2_f3_rounded_integer_percentages_allow_hierarchy_collapse():
    p = B + "%"
    rows = ["Adults & 16 & 11" + p, B + "quad Male & 8 & 5" + p,
            B + "quad Female & 8 & 5" + p, "Children & 134 & 89" + p, "Total & 150 &"]
    assert _arithmetic(_tex("Class & Count & Share", rows, "lrr")) == []
    assert _arithmetic(_tex("Class & Count & Share", rows[:-1], "lrr")) == []


def test_r2_f4_shared_summary_group_emits_percentage_error_once():
    p = B + "%"
    clean = _tex("Class & Share", ["A & 40" + p, "B & 50" + p, "C & 10" + p, "Total &", "Avg. &"])
    assert _arithmetic(clean) == []
    bad = clean.replace(("C & 10" + p).encode(), ("C & 20" + p).encode())
    atoms = [a for a in _arithmetic(bad) if a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"]
    assert len(atoms) == 1 and atoms[0].metrics["actual_sum"] == "110"


def test_cut2d_source_syntax_line_endings_and_line_caps():
    touched = [
        "src/qedcheck/tex_table_syntax.py",
        "src/qedcheck/probes/arxiv_tex_math/table_stats_checks.py",
        "src/qedcheck/probes/arxiv_tex_math/regression_grimmer_checks.py",
        "src/qedcheck/text_guards.py",
    ]
    for name in touched:
        raw = (ROOT / name).read_bytes()
        text = raw.decode("utf-8")
        ast.parse(text, filename=name, feature_version=(3, 10))
        assert b"\r" not in raw
        assert all(line == line.rstrip() for line in text.splitlines())
    for path in (ROOT / "src/qedcheck").rglob("*.py"):
        assert len(path.read_text(encoding="utf-8").splitlines()) <= 350, path
