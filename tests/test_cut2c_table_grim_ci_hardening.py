from __future__ import annotations

import time

import pytest

from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.rate_grim_checks import scan_rate_grim_inconsistencies
from qedcheck.probes.arxiv_tex_math.regression_grimmer_checks import scan_regression_consistency
from qedcheck.probes.arxiv_tex_math.table_stats_checks import (
    _p_value,
    _parse_csv_tables,
    scan_grim_inconsistencies,
    scan_statcheck_intervals,
    scan_table_and_stats,
    scan_table_arithmetic,
)

B = chr(92)


def _tex(headers: str, rows: list[str], cols: str = "lrrrrrrr") -> bytes:
    return (
        B + "begin{tabular}{" + cols + "}\n"
        + headers + " " + B + B + "\n"
        + "\n".join(row + " " + B + B for row in rows)
        + "\n" + B + "end{tabular}\n"
    ).encode("utf-8")


def _roundtrip(raw: bytes, atoms, obligations=()) -> None:
    for atom in atoms:
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token
    for obligation in obligations:
        for loc in (*obligation.src_locators, *obligation.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token


def _arithmetic(raw: bytes, name: str = "table.tex"):
    atoms, obligations = scan_table_arithmetic(name, raw)
    _roundtrip(raw, atoms, obligations)
    return atoms


def test_csv_locator_roundtrip_and_linear_parse_time():
    raw = (
        'Name,N,Mean,Share,Notes\r\n'
        'A,12,3.45,40%,"quoted, value"\r\n'
        '\r\n'
        'B,10,3.50,50%,plain\r\n'
    ).encode("utf-8")
    tables = _parse_csv_tables("roundtrip.csv", raw)
    locators = [
        loc
        for table in tables
        for row in (table.headers, *table.rows)
        for cell in row
        for loc in (cell.locator, cell.src_loc)
        if loc is not None
    ]
    assert locators
    locators = list({(loc.coord, loc.raw_token): loc for loc in locators}.values())
    assert len({(loc.coord, loc.raw_token) for loc in locators}) == len(locators)
    for loc in locators:
        assert extract_token(raw, loc) == loc.raw_token

    header = ",".join(f"value_{col}" for col in range(12))
    large = (header + "\n" + "\n".join(
        ",".join(str(row * 12 + col) for col in range(12))
        for row in range(1499)
    ) + "\n").encode("utf-8")
    started = time.perf_counter()
    parsed = _parse_csv_tables("large.csv", large)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.5
    assert len(parsed[0].rows) == 1499
    assert all(len(row) == 12 for row in parsed[0].rows)
    sample = parsed[0].rows[-1][-1].locator
    assert sample is not None and extract_token(large, sample) == sample.raw_token
    started = time.perf_counter()
    atoms, obligations = scan_table_and_stats({"large.csv": large})
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert atoms == [] and obligations == []


def test_pm_ci_cell_objects_without_coord_do_not_crash():
    raw = _tex(
        "Variable & 95" + B + "% CI",
        ["x & " + B + "(0.50 " + B + "pm 0.10" + B + ")"],
        "lr",
    )
    atoms, obligations = scan_regression_consistency("crash.tex", raw)
    assert atoms == [] and obligations == []


def test_row_average_skips_only_leading_metadata_and_keeps_bad_score_average():
    headers = "Fraction & Unique samples & Equivalent epochs & MathVista & MathVerse VO & MathVision & WeMath & Avg."
    values = ["25" + B + "%", "5,958", "4.01", "75.00", "63.07", "54.70", "58.57"]
    clean = _tex(headers, [" & ".join([*values, "62.84"])])
    bad = _tex(headers, [" & ".join([*values, "65.10"])])
    assert _arithmetic(clean) == []
    atom, = _arithmetic(bad)
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "12567/50"


def test_subtotal_labels_in_any_leading_text_column_are_excluded():
    raw = _tex(
        "Axis & Subtype & Scenarios & " + B + "%",
        [
            "A & A1 & 45 & 11.2",
            "& " + B + "textit{Subtotal} & 341 & 85.2",
            "A & A2 & 12 & 3.0",
            "B & B1 & 341 & 85.2",
            "& " + B + "textit{Subtotal} & 45 & 11.2",
            "B & B2 & 2 & 0.5",
            "& " + B + "textit{Subtotal} & 12 & 3.0",
            B + "multicolumn{2}{l}{" + B + "textbf{Total}} & 400 & 100.0",
        ],
        "llrr",
    )
    assert _arithmetic(raw) == []
    bad = raw.replace(b"& 400 & 100.0", b"& 401 & 100.0")
    atom, = (a for a in _arithmetic(bad) if a.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY")
    assert atom.metrics["actual_sum"] == "400"


def test_sum_task_acronym_is_not_a_total_but_genuine_sum_still_is():
    acronym = (
        "Type,Name,#QA,Description\n"
        "SH,Single-Hop,315,Answer one question\n"
        "MH,Multi-Hop,200,Answer several questions\n"
        "SUM,Summarization,307,Synthesize information\n"
    ).encode("utf-8")
    assert _arithmetic(acronym, "tasks.csv") == []
    genuine = acronym.replace(b"SUM,Summarization,307,Synthesize information", b"Sum,,307,")
    atom, = _arithmetic(genuine, "tasks.csv")
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "515"


def test_percentage_sum_abstains_for_aggregate_and_independent_slice_rates():
    aggregate = _tex(
        "Group & Human-written share (" + B + "%)",
        ["All models & 22.1", "Qwen-family models & 21.0", "Other models & 22.9", "Human-AI & 33.0"],
        "lr",
    )
    assert _arithmetic(aggregate) == []
    partition = _tex("Group & Share (" + B + "%)", ["A & 40", "B & 50", "C & 20"], "lr")
    atom, = _arithmetic(partition)
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"

    rows = ["SorryBench & 352 & 24 & 6.8" + B + "%", "AdvBench & 498 & 36 & 7.2" + B + "%",
            "HarmBench & 84 & 2 & 2.4" + B + "%", "Other & 100 & 80 & 80.0" + B + "%"]
    explained = _tex("Slice & $N$ & High severity, low cost & Share", rows, "lrrr")
    assert _arithmetic(explained) == []
    bad_partition = _tex("Slice & Count & Share", ["A & 1 & 40" + B + "%", "B & 2 & 50" + B + "%", "C & 3 & 20" + B + "%"], "lrr")
    assert any(a.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY" for a in _arithmetic(bad_partition))


def test_percentage_sum_share_header_and_raw_csv_guards_keep_controls():
    per_slice = _tex("Group & Share of slice", ["A & 40" + B + "%", "B & 50" + B + "%", "C & 20" + B + "%"], "lr")
    assert _arithmetic(per_slice) == []
    raw = b"Group,A,B,Distribution\nShare,40%,50%,20%\n"
    assert _arithmetic(raw, "raw.csv") == []
    explicit = b"Group,A share,B share,Distribution\nShare,40%,50%,20%\n"
    atom, = _arithmetic(explicit, "explicit.csv")
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"


def test_grim_mean_uses_local_n_and_rejects_intervening_counts_and_continuous_floats():
    clean = b"Mean (before),N (before),Mean (after),N (after)\n3.50,10,3.42,12\n"
    atoms, obligations = scan_grim_inconsistencies("local.csv", clean)
    assert atoms == [] and obligations == []
    bad = b"Mean (before),N (before),Mean (after),N (after)\n3.50,10,3.45,12\n"
    atoms, obligations = scan_grim_inconsistencies("local.csv", bad)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 12 and atoms[0].metrics["mean"] == "3.45"
    _roundtrip(bad, atoms, obligations)

    intervening = b"Dataset,N,Mean (A),Mean (B),Mean (C),Count,Mean (D),Diff\nARC-C,549,0.310,0.179,0.421,140,0.012,-0.18\n"
    assert scan_grim_inconsistencies("counts.csv", intervening) == ([], [])
    continuous = b"n,mean\n206423,0.7426645760119572\n"
    assert scan_grim_inconsistencies("summary.csv", continuous) == ([], [])
    likert = b"n,mean\n10,3.45\n"
    atoms, obligations = scan_grim_inconsistencies("likert.csv", likert)
    assert len(atoms) == 1 and atoms[0].metrics["mean"] == "3.45"
    _roundtrip(likert, atoms, obligations)

    precise = b"Integer ratings (N = 12, mean = 3.450000).\n"
    atoms, obligations = scan_grim_inconsistencies("precise.tex", precise)
    assert len(atoms) == 1 and atoms[0].metrics["mean"] == "3.450000"
    _roundtrip(precise, atoms, obligations)
    precise_csv = b"N,Likert mean\n12,3.450000\n"
    atoms, obligations = scan_grim_inconsistencies("precise.csv", precise_csv)
    assert len(atoms) == 1
    _roundtrip(precise_csv, atoms, obligations)

    single_n = b"Study,Group,N,Likert mean\nS,G,12,3.45\n"
    atoms, obligations = scan_grim_inconsistencies("single.csv", single_n)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 12
    _roundtrip(single_n, atoms, obligations)
    tagged = b"Study,N (A),X,Y,Mean (A),N (B),Z,W,Mean (B)\nS,10,x,y,3.50,12,z,w,3.45\n"
    atoms, obligations = scan_grim_inconsistencies("tagged.csv", tagged)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 12 and atoms[0].metrics["mean"] == "3.45"
    _roundtrip(tagged, atoms, obligations)


def test_rate_grim_uses_own_following_n_column():
    raw = _tex("Model & $" + B + "dflip$ & $n$ & $" + B + "dflip$ & $n$ & Diff.",
               ["A & 3.7" + B + "% & 100 & 3.3" + B + "% & 50 & 0.4"], "lrrrrr")
    assert scan_rate_grim_inconsistencies("rates.tex", raw) == []

    clean = b"Model,Responded (A),N (A),Responded (B),N (B)\nA,50.00%,52,51.06%,47\n"
    assert scan_rate_grim_inconsistencies("following.csv", clean) == []
    bad = b"Model,Responded (A),N (A),Responded (B),N (B)\nA,51.06%,47,91.49%,52\n"
    atoms = scan_rate_grim_inconsistencies("following.csv", bad)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 52 and atoms[0].metrics["pct"] == "91.49"
    _roundtrip(bad, atoms)

    flip = b"For N = 52 samples, 91.49% showed a label flip.\n"
    atoms = scan_rate_grim_inconsistencies("flip.txt", flip)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 52
    _roundtrip(flip, atoms)
    leading = b"Training fraction,N (A),Responded (A),N (B),Responded (B)\n50.00%,52,50.00%,47,51.06%\n"
    assert scan_rate_grim_inconsistencies("leading.csv", leading) == []
    leading_bad = b"Training fraction,N (A),Responded (A),N (B),Responded (B)\n50.00%,47,51.06%,52,91.49%\n"
    atoms = scan_rate_grim_inconsistencies("leading.csv", leading_bad)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 52
    _roundtrip(leading_bad, atoms)


@pytest.mark.parametrize("p_expr", [
    r"10^{-4}", r"10^-4", r"2.3 \times 10^{-5}", r"2.3 \cdot 10^{-5}",
    "2.3 × 10^{-5}", "2.3 · 10^{-5}", "2.3 ⋅ 10^{-5}", "1e-4",
])
def test_statcheck_scientific_p_values_are_not_domain_violations(p_expr: str):
    raw = ("$F(2,78)=34.95$, $p<" + p_expr + "$\n").encode("utf-8")
    atoms, obligations = scan_statcheck_intervals("stats.tex", raw)
    assert atoms == [] and obligations == []
    if "2.3" in p_expr:
        assert _p_value(p_expr)[0] == pytest.approx(2.3e-5)


def test_statcheck_scientific_chi_square_and_real_domain_controls():
    raw = b"$\\chi^2(196) = 328.5$, $p<10^{-5}$\n"
    assert scan_statcheck_intervals("stats.tex", raw) == ([], [])
    for expression, expected in (("1.45", 1.45), ("-0.03", -0.03)):
        bad = ("$F(2,78)=34.95$, $p=" + expression + "$\n").encode("utf-8")
        atoms, _ = scan_statcheck_intervals("stats.tex", bad)
        atom, = (a for a in atoms if a.atom_kind == "INVALID_STATISTICAL_DOMAIN")
        assert atom.metrics["reported_p"] == expected
        _roundtrip(bad, atoms)


def test_inline_cell_ci_never_pairs_with_distant_estimate():
    row = ("MI-FGSM & 0.503 {" + B + "scriptsize[0.491," + B + ",0.514]} & "
           "0.474 & [0.470, 0.520] & [0.400, 0.689] & 3.3 {" + B + "scriptsize[2.5," + B + ",4.1]} & 0.834")
    raw = _tex("Method & 95" + B + "% CI & Value & 95" + B + "% CI & 95" + B + "% CI & 95" + B + "% CI & Estimate", [row])
    atoms, obligations = scan_regression_consistency("inline.tex", raw)
    assert atoms == [] and obligations == []


def test_inline_and_adjacent_ci_true_positives_have_exact_locators():
    inline = _tex("Method & 95" + B + "% CI & Value", ["bad & 0.834 {" + B + "scriptsize[0.491," + B + ",0.514]} & 1"], "lrr")
    atoms, obligations = scan_regression_consistency("inline_bad.tex", inline)
    atom, = (a for a in atoms if a.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY")
    assert atom.metrics["estimate"] == "0.834"
    _roundtrip(inline, atoms, obligations)

    adjacent_raw = b"Method,Estimate,95% CI\nbad,0.834,\"[0.491, 0.514]\"\n"
    atoms, obligations = scan_regression_consistency("adjacent_bad.csv", adjacent_raw)
    atom, = (a for a in atoms if a.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY")
    assert atom.metrics["estimate"] == "0.834"
    _roundtrip(adjacent_raw, atoms, obligations)

    se_raw = b"Term,Estimate,SE,95% CI\nX,0.834,0.006,\"[0.491, 0.514]\"\n"
    atoms, obligations = scan_regression_consistency("se_ci.csv", se_raw)
    atom, = (a for a in atoms if a.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY")
    assert atom.metrics["estimate"] == "0.834"
    _roundtrip(se_raw, atoms, obligations)


@pytest.mark.parametrize("estimate", [
    "0.834 " + B + "scriptsize[0.491," + B + ",0.514]",
    "$0.834$ {" + B + "scriptsize[0.491," + B + ",0.514]}",
])
def test_inline_ci_math_and_unbraced_formatting_have_estimate_locators(estimate: str):
    raw = _tex("Method & 95" + B + "% CI & Value", ["bad & " + estimate + " & 1"], "lrr")
    atoms, obligations = scan_regression_consistency("inline_formats.tex", raw)
    atom, = (a for a in atoms if a.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY")
    assert any(loc.raw_token == "0.834" for loc in atom.locators)
    _roundtrip(raw, atoms, obligations)


def test_average_does_not_skip_same_unit_or_same_scale_columns():
    percentages = b"Model,Task A,Task B,Task C,Avg.\nM,60%,80%,90%,85%\n"
    atom, = _arithmetic(percentages, "percent_avg.csv")
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "230"

    exact_large = b"Site,Jan,Feb,Mar,Average\nS,1000,1100,1200,1100\n"
    assert _arithmetic(exact_large, "large_exact.csv") == []
    three_large = b"Site,Jan,Feb,Mar,Average\nS,1000,1100,1200,1150\n"
    atom, = _arithmetic(three_large, "large_three.csv")
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    large = b"Site,Jan,Feb,Mar,Apr,Average\nS,1000,1100,1200,1300,1200\n"
    atom, = _arithmetic(large, "large_bad.csv")
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "4600"


def test_sum_with_total_adjacent_label_is_not_a_task_acronym():
    raw = (
        "Type,Detail,Patients\n"
        "SH,Single-Hop,20\n"
        "MH,Multi-Hop,40\n"
        "SUM,All patients,70\n"
    ).encode("utf-8")
    atom, = _arithmetic(raw, "sum_all.csv")
    assert atom.atom_kind == "TABLE_MARGINAL_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "60"


def test_population_share_and_residual_all_others_still_sum_to_100():
    population = _tex("Group & Share of participants", ["A & 40" + B + "%", "B & 50" + B + "%", "C & 20" + B + "%"], "lr")
    atom, = _arithmetic(population)
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"
    residual = _tex("Group & Share", ["All others & 40" + B + "%", "A & 50" + B + "%", "B & 20" + B + "%"], "lr")
    atom, = _arithmetic(residual)
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"


def test_count_denominator_abstention_requires_varying_n_and_all_rows():
    constant = b"Group,N,Count,Share\nA,100,40,40%\nB,100,50,50%\nC,100,10,20%\n"
    atom, = _arithmetic(constant, "constant_n.csv")
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"
    not_all = b"Group,N,Count,Share\nA,50,20,40%\nB,100,50,50%\nC,200,20,20%\n"
    atom, = _arithmetic(not_all, "not_all.csv")
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"


def test_csv_percentage_guard_ignores_excluded_total_column():
    raw = b"Group,Total,Train (%),Validation (%),Test (%)\nShare,110%,40%,50%,20%\n"
    atom, = _arithmetic(raw, "excluded_total.csv")
    assert atom.atom_kind == "TABLE_PERCENTAGE_SUM_DISCREPANCY"
    assert atom.metrics["actual_sum"] == "110"


def test_r2_repeated_ci_blocks_use_immediately_left_estimate():
    raw = b"Term,Estimate (A),95% CI (A),Estimate (B),95% CI (B)\nX,0.834,\"[0.491, 0.514]\",0.50,\"[0.45, 0.55]\"\n"
    atoms, obligations = scan_regression_consistency("repeated_ci.csv", raw)
    atom, = (a for a in atoms if a.atom_kind == "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY")
    assert atom.metrics["estimate"] == "0.834"
    _roundtrip(raw, atoms, obligations)


def test_r2_single_n_ignores_mean_descriptor_mismatch():
    raw = b"Group,N (participants),Mean (Likert)\nG,12,3.45\n"
    atoms, obligations = scan_grim_inconsistencies("descriptor.csv", raw)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 12
    _roundtrip(raw, atoms, obligations)


def test_r2_rate_pairing_ignores_unit_and_denominator_descriptors():
    single = b"Group,N (participants),Responded (%)\nG,52,91.49%\n"
    atoms = scan_rate_grim_inconsistencies("descriptor_rate.csv", single)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 52
    _roundtrip(single, atoms)
    multiple = b"Group,N (A),Responded (%),N (B),Responded (%)\nG,47,51.06%,52,91.49%\n"
    atoms = scan_rate_grim_inconsistencies("descriptor_rates.csv", multiple)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 52
    _roundtrip(multiple, atoms)


def test_r2_equal_n_independent_slices_reconcile_all_rows():
    independent = b"Clinic,N,Count,Share\nA,100,20,20%\nB,100,40,40%\nC,100,50,50%\n"
    assert _arithmetic(independent, "independent_clinics.csv") == []
