from __future__ import annotations

import ast
from pathlib import Path
import sys

from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.obligations import compile_formal_obligations
from qedcheck.probes.arxiv_tex_math.rate_grim_checks import _FRAC_BEFORE_RE, _RATE_PROSE_RES, _resolve_denominator, scan_rate_grim_inconsistencies
from qedcheck.probes.arxiv_tex_math.regression_grimmer_checks import scan_grimmer_inconsistencies, scan_regression_consistency
from qedcheck.probes.arxiv_tex_math.table_stats_checks import scan_grim_inconsistencies, scan_statcheck_intervals, scan_table_n_pct_cells
from qedcheck.probes.pdf_forensics.policy import _scan_pdf_pages_txt

B = chr(92); ROOT = Path(__file__).resolve().parents[1]

def _rate(txt: str, ext: str = ".tex") -> list:
    return scan_rate_grim_inconsistencies("sample" + ext, txt.encode("utf-8"))

def _t5(txt: str) -> list:
    return scan_statcheck_intervals("stats.tex", txt.encode("utf-8"))[0]

def _kinds(atoms) -> list[str]:
    return [a.atom_kind for a in atoms]

def _npct_tex(caption: str, cells: list[str], *, after: bool = False, label: str = "Female, n") -> bytes:
    cap = B + "caption{" + caption + "}\n"; c1 = f"Variables & Overall (N=100) {B}{B}"
    body = "\n".join(f"{label}{i}, n({B}%) & {c} {B}{B}" for i, c in enumerate(cells)); tab = B + "begin{tabular}{lc}\n" + c1 + "\n" + body + "\n" + B + "end{tabular}\n"
    inner = (tab + cap) if after else (cap + tab)
    return (B + "begin{table}\n" + inner + B + "end{table}\n").encode("utf-8")

def test_st26_subgroup_denominator_span_and_guards():
    raw = ("Among N = 52 patients, 93.91" + B + "% (of 47 cases) responded.\n").encode(); text = raw.decode()
    spans, flags = set(), set()
    for p in _RATE_PROSE_RES:
        for m in p.finditer(text):
            s, e, loc = _resolve_denominator(text, m)
            spans.add((s, e)); flags.add(loc)
    assert len(spans) == 1 and flags == {True}; ds, de = next(iter(spans))
    assert text[ds:de] == "47"; atoms = _rate(text)
    assert len(atoms) == 1 and atoms[0].metrics["n"] == 47; assert atoms[0].locators[0].raw_token == "47"
    assert extract_token(raw, atoms[0].locators[0]) == "47"; assert extract_token(raw, atoms[0].dst_locators[0]) == atoms[0].dst_locators[0].raw_token

    assert _rate(r"Among N = 52 patients, 91.49\% of 47 cases responded.") == []; paren = _rate(r"Among N = 52 patients, 93.91\% (of 47 cases) responded.")
    assert len(paren) == 1 and paren[0].metrics["n"] == 47; assert _rate("Among N = 52 patients, 93.91% (of 47 cases) responded.", ".txt")[0].metrics["n"] == 47

    local_ok = ['N = 52, 5/12 (41.67%) passed.', 'N = 52, 43 of 47 (91.49%) passed.', 'N = 52, 43 of 47 cases (91.49%) passed.', 'N = 52, 43/47 trials (91.49%) passed.', 'N = 52, $43 / 47$ ($91.49%$) passed.']
    for s in local_ok:
        assert _rate(s.replace("%", B + "%")) == [] and _rate(s, ".txt") == [], s
    assert [a.metrics["n"] for a in _rate(r"$43 / 47$ ($90.38\%$) with N = 52.")] == [47]

    # Rejected local fractions (dates, years, ratios, invalid counts) fall back to outer N = 52.
    outer_pass = ['N = 52 responded on 05/12 (90.38%).', 'N = 52 entries in 2023/24 (90.38%) passed.', 'N = 52 sites open 24/7 (90.38%) responded.', 'N = 52, dose ratio 1/2 (90.38%) responded.', 'N = 52, ratio 1/2 (90.38%)', 'N = 52, allocation 1/2 (90.38%)', 'N = 52, odds 1/2 (90.38%)', 'N = 52, scale 1/2 (90.38%)', 'N = 52, dated 5/12 (90.38%)']
    for s in outer_pass:
        assert _rate(s.replace("%", B + "%")) == [] and _rate(s, ".txt") == [], s
    outer_fire = ['N = 52 responded on 05/12 (41.67%).', 'N = 52 entries in 2023/2024 (91.49%) passed.', 'N = 52 entries in 2023/24 (91.49%) passed.', 'N = 52, on 05/12 (91.49%)', 'N = 52, date 5/12 (91.49%)', 'N = 52, by 5/12 (91.49%)', 'N = 52, 47/43 (91.49%)']
    for s in outer_fire:
        b = s.encode("utf-8")
        for ext, body in ((".txt", b), (".tex", s.replace("%", B + "%").encode("utf-8"))):
            out = scan_rate_grim_inconsistencies("s" + ext, body); assert len(out) == 1 and out[0].metrics["n"] == 52, s; assert out[0].locators[0].raw_token == "52" and extract_token(body, out[0].locators[0]) == "52"
    for m in _RATE_PROSE_RES[0].finditer("N = 52, on 05/12 (41.67%) passed."):
        ds, de, loc = _resolve_denominator("N = 52, on 05/12 (41.67%) passed.", m); assert not loc and "N = 52, on 05/12 (41.67%) passed."[ds:de] == "52"

    assert _FRAC_BEFORE_RE.search("1,043/47 (") is None and _rate("1,043/47 (91.49%) passed.") == []

    batch = _rate(r"N = 52 batches, 43/47 (90.38\%) passed purity testing."); assert len(batch) == 1 and batch[0].metrics["n"] == 47
    pur = _rate(r"Among N = 52 samples, 43/47 (90.38\%) passed purity testing."); assert len(pur) == 1 and pur[0].metrics["n"] == 47

def test_st30_scoped_level_phrases_and_headers():
    for noun in ("purity", "wt", "GPU utilization", "CPU utilization", "memory utilization", "km share", "porosity", "inflation"):
        s = f"Among N = 52 samples, {noun} was 41.2" + B + "%."; assert _rate(s) == [], s; assert _rate(f"Among N = 52 samples, {noun} was 41.2%.", ".txt") == []
    for s in ("Kaplan-Meier survival estimate reached 41.2", "kaplan meier 41.2"):
        assert _rate(f"Among N = 52 patients, {s}" + B + "%.") == []

    must_fire = ['Among N = 52 patients, 41.2\\% were positive.', 'Among N = 52 patients, 41.2\\% survived.', 'Among N = 52 samples, 41.2\\% passed the purity test.', 'Among N = 52 runners, 41.2\\% completed 5 km.', 'Among N = 52 firms, 41.2\\% reported inflation.']
    for s in must_fire:
        out = _rate(s); assert len(out) == 1 and out[0].metrics["n"] == 52, s
    pf = _rate(r"N = 52 batches, 43/47 (90.38\%) passed purity testing."); assert len(pf) == 1 and pf[0].metrics["n"] == 47

    hdrs0 = "Group,N,Yield (%),Survival (%),Purity (%),Utilization (%),Porosity (%),Inflation (%),Wt (%)\nA,52," + ",".join(["91.49%"] * 7) + "\n"; assert _rate(hdrs0, ".csv") == []
    hdrs1 = "Group,N,Responded (%),Positive (%),Survivors (%)\nA,52,91.49%,91.49%,91.49%\n"; assert len(_rate(hdrs1, ".csv")) == 3

def test_st29_means_and_units_across_grim_grimmer_pdf():
    for m in ("Geometric", "Harmonic", "Weighted", "Trimmed", "Winsorized"):
        a, o = scan_grim_inconsistencies("g.csv", f"N,{m} mean\n12,3.45\n".encode()); assert (a, o) == ([], []), m
        ga, go = scan_grim_inconsistencies("g.tex", f"{m} mean = 3.45, N = 12.".encode()); assert (ga, go) == ([], []), m
        gr, _ = scan_grimmer_inconsistencies("gr.csv", f"N,{m} mean,SD\n10,3.50,0.62\n".encode()); assert gr == [], m
        gr2, _ = scan_grimmer_inconsistencies("gr.tex", f"{m} mean = 3.50, SD = 0.62, N = 10.".encode()); assert gr2 == [], m
    assert len(scan_grim_inconsistencies("g.csv", b"N,Arithmetic mean\n12,3.45\n")[0]) == 1; assert len(scan_grim_inconsistencies("g.tex", b"Arithmetic mean = 3.45, N = 12.")[0]) == 1
    assert len(scan_grimmer_inconsistencies("gr.csv", b"N,Arithmetic mean,SD\n10,3.50,0.62\n")[0]) == 1

    for u in ("mmHg", "bpm", "kcal", "MMHG", "BPM", "KCAL", "mmol/L", "mmol/l", "pH", "°C"):
        assert scan_grim_inconsistencies("g.csv", f"N,Mean ({u})\n12,3.45\n".encode()) == ([], []), u; assert len(scan_grim_inconsistencies("g.tex", f"N = 12, mean = 3.45 {u}.".encode())[0]) == 0, u
    assert len(scan_grim_inconsistencies("g.tex", f"N = 12, mean = 3.45 {B}textdegree C.".encode())[0]) == 0; assert len(scan_grim_inconsistencies("g.tex", f"N = 12, mean = 3.45 {B}circ C.".encode())[0]) == 0
    # Case sensitivity of pH and V is preserved.
    assert len(scan_grim_inconsistencies("g.tex", b"N = 12, mean = 3.45 ph.")[0]) == 1; assert len(scan_grim_inconsistencies("g.csv", b"N,Mean (v)\n12,3.45\n")[0]) == 1

    assert scan_grim_inconsistencies("g.csv", b"N,Age (years)\n12,3.45\n") == ([], []); assert scan_grim_inconsistencies("g.tex", b"N = 12, mean = 3.45 years.") == ([], [])
    assert len(scan_grim_inconsistencies("g.tex", b"After 5 years, integer ratings (N = 12, mean = 3.45).")[0]) == 1; assert scan_grim_inconsistencies("g.csv", b"N,Mean (V)\n12,3.45\n") == ([], [])
    assert scan_grim_inconsistencies("g.tex", b"N = 12, mean = 3.45 V.") == ([], []); assert len(scan_grim_inconsistencies("g.tex", b"Group V: integer ratings (N = 12, mean = 3.45).")[0]) == 1
    assert len(scan_grim_inconsistencies("g.tex", b"N = 12, mean = 3.45 v.")[0]) == 1

    assert scan_grimmer_inconsistencies("gr.csv", b"N,Mean (mmHg),SD\n10,3.50,0.62\n") == ([], []); assert len(scan_grimmer_inconsistencies("gr.tex", b"Group V: scores (N = 10, mean = 3.50, SD = 0.62).")[0]) == 1
    assert scan_grimmer_inconsistencies("gr.tex", b"N = 10, mean = 3.50, SD = 0.62 V.") == ([], [])

    page_txt = "%% PAGE 1\n" + "\n".join(f"N = 12, mean = 3.45 {u}." for u in ("mmHg", "bpm", "kcal", "mmol/L", "°C", "pH")) + "\n"; pa, po = _scan_pdf_pages_txt("p.pdf_pages.txt", page_txt.encode("utf-8"), {}, {})
    assert [a for a in pa if a.atom_kind == "GRIM_MEAN_INCONSISTENCY"] == [] and po == []; pc, _ = _scan_pdf_pages_txt("p.pdf_pages.txt", b"%% PAGE 1\nN = 12, mean = 3.45.\n", {}, {})
    assert [a.atom_kind for a in pc if a.atom_kind == "GRIM_MEAN_INCONSISTENCY"] == ["GRIM_MEAN_INCONSISTENCY"]

def test_st28_one_tailed_multiplicity_and_footnotes():
    one_ok = ['Right-tailed t(18) = 2.10, p = 0.025.', 'Upper-tailed t(18) = 2.10, p = 0.025.', 'Left-tailed t(18) = -2.10, p = 0.025.', 'Lower-tailed t(18) = -2.10, p = 0.025.', 'Upper-tailed t(18) = -2.10, p = 0.975.', 'Lower-tailed t(18) = 2.10, p = 0.975.', 'One-sided t(18) = 1.73, p = 0.05.', 'One-sided t(18) = -1.73, p = 0.05.', 'One-sided t(18) = 1.73, p = 0.95.', 'Two-sided one-sided t(18) = 1.73, p = 0.10.']
    for s in one_ok:
        assert _t5(s) == [], s
    one_bad = ['One-sided t(18) = 1.73, p = 0.40.', 'One-sided t(18) = 1.73, p = 0.99.', 'Right-tailed t(18) = 2.10, p = 0.05.', 'Left-tailed t(18) = -2.10, p = 0.05.']
    for s in one_bad:
        assert _kinds(_t5(s)) == ["STATCHECK_PVALUE_INCONSISTENCY"], s
    assert _t5("One-sided F(2, 10) = 4.10, p = 0.05.") == []; assert _t5("Right-tailed t(18) = 2.10, p < 0.05.") == []
    assert _kinds(_t5("Right-tailed t(18) = 2.10, p < 0.02.")) == ["STATCHECK_PVALUE_INCONSISTENCY"]; assert _kinds(_t5("Two-sided t(18) = 2.10, p = 0.001.")) == ["STATCHECK_PVALUE_INCONSISTENCY"]
    pa, _ = _scan_pdf_pages_txt("p.pdf_pages.txt", b"%% PAGE 1\nOne-sided t(18) = 1.73, p = 0.40.\nDunn's test: t(18) = 3.62, p = 0.001.\n", {}, {}); assert _kinds(pa) == ["STATCHECK_PVALUE_INCONSISTENCY", "STATCHECK_MULTIPLICITY_ADJUSTED"]

    fwer_terms = ["family-wise error", "FWER", "Hommel", "Simes"]; fdr_terms = ["p.adj", "q-values", "false discovery rate"]
    post_terms = ["Dunn's test", "Nemenyi", "Conover", "Newman-Keuls", "Duncan's test", "Westfall-Young", "permutation-adjusted"]
    for term in fwer_terms:
        d = _t5(f"{term} adjustment: t(18) = 3.62, p = 0.001."); assert _kinds(d) == ["STATCHECK_PVALUE_INCONSISTENCY"] and d[0].metrics["computed_p_min"] > 0.001, term
        u = _t5(f"{term} adjustment: t(18) = 1.73, p = 0.40."); assert _kinds(u) == ["STATCHECK_MULTIPLICITY_ADJUSTED"], term
    for term in fdr_terms:
        out = _t5(f"{term}: t(18) = 3.62, p = 0.001."); assert _kinds(out) == ["STATCHECK_MULTIPLICITY_ADJUSTED"], term
    for term in post_terms:
        for p in ("0.001", "0.40"):
            out = _t5(f"{term}: t(18) = 3.62, p = {p}."); assert _kinds(out) == ["STATCHECK_MULTIPLICITY_ADJUSTED"], (term, p); assert out[0].metrics["adjustment"] == "posthoc_or_resampling"
        # Post-hoc terms must never trigger parametric FWER downward T5, even with a modest p.
        assert _t5(f"{term}: t(18) = 3.62, p = 0.003.")[0].atom_kind == "STATCHECK_MULTIPLICITY_ADJUSTED"
    for term in fwer_terms + fdr_terms + post_terms:
        out = _t5(f"unadjusted {term} analysis: t(18) = 3.62, p = 0.40."); assert _kinds(out) == ["STATCHECK_PVALUE_INCONSISTENCY"], (term, out)

    note = B + "emph{Note: All p-values are Holm-adjusted.}"; inside_stat = f"t(2178.5)=2.90, p=.016 {B}{B}"
    down_stat = f"t(2178.5)=2.90, p=.001 {B}{B}"

    def wrap(row: str, note_txt: str = note, tail: str = "") -> str:
        return (B + "begin{table}\n" + B + "begin{tabular}{l}\n" + row + "\n" + B + "end{tabular}\n"
                + note_txt + "\n" + B + "end{table}\n" + tail)

    assert _kinds(_t5(wrap(inside_stat))) == ["STATCHECK_MULTIPLICITY_ADJUSTED"]; assert _kinds(_t5(wrap(down_stat))) == ["STATCHECK_PVALUE_INCONSISTENCY"]
    outside = _t5(wrap(inside_stat, tail="t(2178.5)=2.90, p=.016.\n")); assert [a.atom_kind for a in outside] == ["STATCHECK_MULTIPLICITY_ADJUSTED", "STATCHECK_PVALUE_INCONSISTENCY"]
    two_tbl = wrap(inside_stat) + wrap(inside_stat, note_txt=r"\emph{Note: Descriptive.}"); assert [a.atom_kind for a in _t5(two_tbl)] == ["STATCHECK_MULTIPLICITY_ADJUSTED", "STATCHECK_PVALUE_INCONSISTENCY"]
    unadj_row = f"t(18)=2.10, p=0.05 (unadjusted) {B}{B}"; assert _t5(wrap(unadj_row)) == []; assert _kinds(_t5(wrap(inside_stat, note_txt=r"\emph{Note: Holm-adjusted.}", tail=""))) == ["STATCHECK_MULTIPLICITY_ADJUSTED"]

def test_st38_ci_calibration_and_null_beta():
    narrow_csv = "Variable,Estimate,SE,95% CI\na,0.50,0.20,0.50 ± 0.10\nb,0.50,0.20,0.50 ± 0.10\n".encode("utf-8"); a, o = scan_regression_consistency("n.csv", narrow_csv)
    assert len(a) == 2 and o == [] and all(x.atom_kind == "REGRESSION_CI_WIDTH_DISCREPANCY" for x in a); assert all("min_expected_margin" in x.metrics for x in a)
    broad_csv = "Variable,Estimate,SE,95% CI\nx,0.50,0.10,0.50 ± 0.26\n".encode("utf-8"); assert scan_regression_consistency("b.csv", broad_csv) == ([], [])

    for hdr in ("95% CI (z-interval)", "95% CI (z score)", "95% CI (1.96 SE)"):
        a, o = scan_regression_consistency("z.csv", f"Variable,Estimate,SE,{hdr}\nx,0.50,0.20,0.50 ± 0.10\n".encode("utf-8")); assert len(a) == 1 and len(o) == 1 and o[0].bounds.get("target_coeff") == "1.96"
    ok_z, oz = scan_regression_consistency("z.csv", b"Variable,Estimate,SE,95% CI (z-based)\nx,0.50,0.20,0.50 \xc2\xb1 0.39\n"); assert ok_z == [] and oz == []
    cap_z = (B + "begin{table}\n" + B + "caption{Normal approx intervals (1.96)}\n"
             + B + "begin{tabular}{lccc}\nVariable & Estimate & SE & 95" + B + "% CI " + B + B + "\n"
             + f"x & 0.50 & 0.20 & 0.50 {B}pm 0.10 {B}{B}" + "\n" + B + "end{tabular}\n" + B + "end{table}\n")
    az, oz2 = scan_regression_consistency("zc.tex", cap_z.encode()); assert len(az) == 1 and len(oz2) == 1

    h0_csv = "Variable,Beta,SE,t\nH0: beta = 1,,,\ncons,1.50,0.10,5.00\nbad,1.60,0.10,5.00\n".encode(); a, o = scan_regression_consistency("h.csv", h0_csv)
    assert len(a) == 1 and a[0].metrics["null_beta0"] == "1" and a[0].metrics["beta"] == "1.60"; assert len(o) == 1 and o[0].bounds["const_target"] == "1"
    assert compile_formal_obligations(o).smt_files

    h0_t = (B + "begin{tabular}{lccc}\n" + f"Variable & Beta & SE & t {B}{B}" + "\n"
            + f"H_0: {B}beta = 1 {B}{B}" + "\n" + f"x & 1.60 & 0.10 & 5.00 {B}{B}" + "\n" + B + "end{tabular}\n")
    a, o = scan_regression_consistency("h.tex", h0_t.encode()); assert len(a) == 1 and a[0].metrics["null_beta0"] == "1" and o[0].bounds["const_target"] == "1"; assert compile_formal_obligations(o).smt_files

    h0_clean = "\n".join(l for l in h0_t.splitlines() if "H_0" not in l).replace("x & 1.60", "x & 2.10") + "\n"; cap_full = B + "begin{table}\n" + B + "caption{Hypothesis H0: beta = 1.5}\n" + h0_clean + B + "end{table}\n"
    a, o = scan_regression_consistency("hc.tex", cap_full.encode()); assert a and all(x.metrics["null_beta0"] == "3/2" for x in a); assert compile_formal_obligations(o).smt_files

    for bad_h0 in ("H0: beta1 = beta2", "H0: beta = beta2"):
        a, o = scan_regression_consistency("bad.csv", f"Variable,Beta,SE,t\n{bad_h0},,,\nx,1.60,0.10,5.00\n".encode()); assert a and all("null_beta0" not in x.metrics for x in a)
    t2 = (B + "begin{tabular}{lccc}\n" + f"Variable & Beta & SE & t {B}{B}" + "\n" + f"b & 0.50 & 0.10 & 5.00 {B}{B}" + "\n" + B + "end{tabular}\n"); a2, _ = scan_regression_consistency("two.tex", (h0_t + "\n" + t2).encode())
    assert all(x.metrics.get("beta") != "0.50" for x in a2)

def test_st39_caption_weighting_and_override():
    for cap in ("Weighted percentages", "Weighted proportion", "Weighted rates", "Weighted shares"):
        assert scan_table_n_pct_cells("t.tex", _npct_tex(cap, [r"20 (25.0\%)"])) == [], cap
    for cap in ("No missing observations", "Multiple outcomes in 100 patients", "Weighted means; unweighted percentages"):
        out = scan_table_n_pct_cells("t.tex", _npct_tex(cap, [r"20 (25.0\%)"])); assert len(out) == 1 and out[0].metrics["n"] == 100, cap

    for phrase in ("use N = 80", "uses N = 80", "using N = 80", "based on N = 80", "out of N = 80", "denominator of N = 80"):
        assert scan_table_n_pct_cells("t.tex", _npct_tex(phrase, [r"20 (25.0\%)"])) == [], phrase; bad = scan_table_n_pct_cells("t.tex", _npct_tex(phrase, [r"20 (30.0\%)"]))
        assert len(bad) == 1 and bad[0].metrics["n"] == 80, phrase
    assert scan_table_n_pct_cells("t.tex", _npct_tex("N = 80 evaluable participants", [r"20 (25.0\%)"])) == []
    # Caption placed after tabular with nested braces in caption text.
    out_after = scan_table_n_pct_cells("t.tex", _npct_tex("Evaluable set {nested} uses N = 80", [r"20 (25.0\%)"], after=True)); assert out_after == []
    bad_after = scan_table_n_pct_cells("t.tex", _npct_tex("Percentages use N = 80", [r"20 (30.0\%)"], after=True)); assert len(bad_after) == 1 and bad_after[0].metrics["n"] == 80

    # Ambiguous multi-row override without all-percentages declaration falls back to column N.
    amb = scan_table_n_pct_cells("t.tex", _npct_tex("Percentages use N = 80", [r"20 (25.0\%)", r"10 (12.5\%)"])); assert {a.metrics["n"] for a in amb} == {100}
    allp = scan_table_n_pct_cells("t.tex", _npct_tex("All percentages use N = 80", [r"20 (25.0\%)", r"10 (12.5\%)"])); assert allp == []
    allp_bad = scan_table_n_pct_cells("t.tex", _npct_tex("All percentages use N = 80", [r"20 (25.0\%)", r"10 (12.5\%)", r"5 (30.0\%)"])); assert allp_bad and all(a.metrics["n"] == 80 for a in allp_bad)

def test_cut1b_ratchets_lf_stdlib_and_inventory():
    src = ROOT / "src" / "qedcheck"; arxiv = src / "probes" / "arxiv_tex_math"
    assert {p.name for p in arxiv.glob("*.py")} == {
        "__init__.py", "tex_checks.py", "policy.py", "citation_checks.py", "table_stats_checks.py",
        "rate_grim_checks.py", "regression_grimmer_checks.py", "bib_arxiv_hygiene.py", "code_ast_checks.py",
    }
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    targets = [
        src / "stats_context.py", arxiv / "rate_grim_checks.py", arxiv / "table_stats_checks.py",
        arxiv / "regression_grimmer_checks.py", Path(__file__),
    ]
    for p in targets:
        raw = p.read_bytes(); assert b"\r" not in raw, p; assert len(raw.splitlines()) <= 350, p
        assert check_lexical_neutrality(raw.decode("utf-8")) == [], p
        if p.suffix == ".py" and "tests" not in p.parts:
            for node in ast.walk(ast.parse(raw.decode("utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                for name in names:
                    assert name.split(".")[0] in allowed, (p, name)
    for p in src.rglob("*.py"):
        assert b"\r" not in p.read_bytes() and len(p.read_bytes().splitlines()) <= 350, p


from fractions import Fraction
from qedcheck.stats_context import scalar_null_beta


def test_rework_f1_f4_intervals_null_and_ci():
    assert _t5("Right-tailed t(18)=1.73, p > 0.05.") == [] and _t5("Right-tailed t(18)=1.73, p < 0.05.") == []; assert _kinds(_t5("Right-tailed t(18)=1.73, p = 0.20.")) == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _kinds(_t5("One-sided t(18)=1.73, p = 0.40.")) == ["STATCHECK_PVALUE_INCONSISTENCY"]; assert _kinds(_t5("Holm-adjusted right-tailed t(18) = 1.90, p = 0.037.")) == ["STATCHECK_MULTIPLICITY_ADJUSTED"]
    assert _kinds(_t5("Holm-adjusted right-tailed t(18) = 1.90, p = 0.001.")) == ["STATCHECK_PVALUE_INCONSISTENCY"]; assert scalar_null_beta("H0: beta = 1/2") == Fraction(1, 2) and scalar_null_beta("H0: beta = 1.") == Fraction(1)
    assert scalar_null_beta("H0: beta = 1 + x") is None and scalar_null_beta("H0: beta1 = beta2") is None and scalar_null_beta("H0: beta = 1/2/3") is None; assert scan_regression_consistency("f.csv", b"Variable,Beta,SE,t\nH0: beta = 1/2,,,\nx,1.50,0.10,10.00\n") == ([], [])
    fa, fo = scan_regression_consistency("f.csv", b"Variable,Beta,SE,t\nH0: beta = 1/2,,,\nx,1.50,0.10,15.00\n"); assert len(fa) == 1 and fa[0].tier.name.startswith("T5") and fo[0].bounds["const_target"] in ("1/2", "0.5"); assert scan_regression_consistency("t.csv", "Variable,Z-score estimate,SE,95% CI (t-based)\nx,0.50,0.10,0.50 ± 0.28\n".encode()) == ([], [])
    za, zo = scan_regression_consistency("z.csv", "Variable,Z-score estimate,SE,95% CI\nx,0.50,0.20,0.50 ± 0.10\n".encode()); assert len(za) == 1 and zo == [] and "min_expected_margin" in za[0].metrics


def test_rework_f5_f12_tables_units_rate_notes():
    def tbl2(cap, row, hdrs=("Group", "Control (N=40)", "Treatment (N=40)")):
        return (B + "begin{table}\n" + B + "caption{" + cap + "}\n" + B + "begin{tabular}{lcc}\n" + " & ".join(hdrs) + " " + B + B + "\n" + row + " " + B + B + "\n" + B + "end{tabular}\n" + B + "end{table}\n").encode()
    assert scan_table_n_pct_cells("t.tex", tbl2("N = 80 evaluable participants across both arms", "Female, n (" + B + "%) & 20 (50.0" + B + "%) & 10 (25.0" + B + "%)")) == []; assert scan_table_n_pct_cells("t.tex", tbl2("Combined total N = 80 evaluable", "Female, n (" + B + "%) & 20 (50.0" + B + "%) & 10 (25.0" + B + "%)")) == []
    assert scan_table_n_pct_cells("t.tex", tbl2("subgroup row uses N=80 evaluable patients", r"Female, n (\%) & 20 (25.0\%)".replace(r"\%", B + "%"), ("Endpoint", "(N=100)"))) == []; b80 = scan_table_n_pct_cells("t.tex", tbl2("subgroup row uses N=80 evaluable patients", r"Female, n (\%) & 20 (30.0\%)".replace(r"\%", B + "%"), ("Endpoint", "(N=100)")))
    assert len(b80) == 1 and b80[0].metrics["n"] == 80; assert scan_grimmer_inconsistencies("g.csv", b"N,Arithmetic mean,SD,Geometric mean,Geometric SD\n10,3.50,0.53,3.46,1.16\n") == ([], [])
    pa, po = _scan_pdf_pages_txt("p.pdf_pages.txt", b"%% PAGE 1\nN = 10, geometric mean = 3.46.\n", {}, {}); assert pa == [] and po == []
    for s in ("N = 52, 47 had a dose ratio of 1/2 (90.38%).", "dose ratio of $1/2$ (90.38%) with N = 52."):
        assert _rate(s, ".txt") == [] and _rate(s.replace("%", B + "%")) == []
    assert [a.metrics["n"] for a in _rate("N = 52, 47 had a dose ratio of 1/2 (41.67%).", ".txt")] == [52]; assert _rate(r"N = 52 patients, $91.49\%$ (of 47 cases) responded.") == []
    f9 = _rate(r"N = 52 patients, $93.91\%$ (of 47 cases) responded."); assert len(f9) == 1 and f9[0].metrics["n"] == 47
    ga, go = scan_grim_inconsistencies("g.tex", b"Integer ratings (N = 12, mean = 3.45). We also measured pH."); assert [a.atom_kind for a in ga] == ["GRIM_MEAN_INCONSISTENCY"] and len(go) == 1; assert _rate(r"For N = 52 runs, GPU utilization was 41.2\%.") == []
    f11 = _rate(r"Among N = 52 runs, 41.2\% showed high GPU utilization."); assert len(f11) == 1 and f11[0].atom_kind == "GRIM_RATE_INCONSISTENCY"
    mc = B + "multicolumn{1}{l}{All p-values are Holm-adjusted.}"; t12 = lambda row: B + "begin{table}\n" + B + "begin{tabular}{l}\n" + row + "\n" + mc + "\n" + B + "end{tabular}\n" + B + "end{table}\n"
    assert _kinds(_t5(t12(f"t(2178.5)=2.90, p=.016 {B}{B}"))) == ["STATCHECK_MULTIPLICITY_ADJUSTED"]; assert _kinds(_t5(t12(f"t(2178.5)=2.90, p=.001 {B}{B}"))) == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _kinds(_t5(t12(f"t(2178.5)=2.90, p=.016 {B}{B}") + "t(2178.5)=2.90, p=.016.\n")) == ["STATCHECK_MULTIPLICITY_ADJUSTED", "STATCHECK_PVALUE_INCONSISTENCY"]


def test_rework_r2_polish_edges():
    r1 = _t5("Holm-adjusted right-tailed t(18) = 1.90, p = 0.001."); assert len(r1) == 1 and round(r1[0].metrics["computed_p_min"], 6) == 0.036442 and round(r1[0].metrics["computed_p_max"], 6) == 0.037135; assert r1[0].metrics["decision_reversal"] is False
    assert scalar_null_beta("$H_0: \\beta = 1 \\times 10^{-2}$") == Fraction(1, 100) and scalar_null_beta("H0: beta = 1 \\cdot 5") is None; assert scalar_null_beta("H0: beta = 1^2") is None and scalar_null_beta("H0: beta = 1.") == Fraction(1)
    from qedcheck.stats_context import ci_normal_z_declared
    assert not ci_normal_z_declared("95% CI", "Student t distribution (z-interval)") and not ci_normal_z_declared("95% CI", "z-score summary"); assert ci_normal_z_declared("95% CI", "z-interval") and ci_normal_z_declared("95% CI", "normal ci") and ci_normal_z_declared("95% CI", "1.96")
    cap_t = B + "begin{table}\n" + B + "caption{Student t distribution z-interval}\n" + B + "begin{tabular}{lccc}\nVariable & Beta & SE & 95" + B + "% CI " + B + B + "\n" + f"x & 0.50 & 0.20 & 0.50 {B}pm 0.10 {B}{B}" + "\n" + B + "end{tabular}\n" + B + "end{table}\n"; ta, tob = scan_regression_consistency("tc.tex", cap_t.encode())
    assert len(ta) == 1 and tob == [] and "min_expected_margin" in ta[0].metrics; assert scan_table_n_pct_cells("t.tex", _npct_tex("Of 100 total participants, all percentages use N = 80 evaluable participants.", [r"20 (25.0\%)"])) == []
    t4bad = scan_table_n_pct_cells("t.tex", _npct_tex("Of 100 total participants, all percentages use N = 80 evaluable participants.", [r"20 (30.0\%)"])); assert len(t4bad) == 1 and t4bad[0].metrics["n"] == 80
    for sd_hdr in ("Geometric standard deviation", "Geometric S.D.", "Weighted StDev", "Harmonic std. dev."):
        assert scan_grimmer_inconsistencies("g.csv", f"N,Arithmetic mean,SD,{sd_hdr}\n10,3.50,0.53,9.99\n".encode()) == ([], [])
    assert _rate(r"N = 52, dilution ratio $1/2$ (90.38\%).") == []; assert [a.metrics["n"] for a in _rate(r"N = 52, dilution ratio $1/2$ (41.67\%).")] == [52]

    def mt(rows: str) -> str:
        return B + "begin{table}\n" + B + "begin{tabular}{l}\n" + rows + "\n" + B + "end{tabular}\n" + B + "end{table}\n"
    mc_note = B + "multicolumn{1}{l}{All p-values are Holm-adjusted.}"; mc_hdr = B + "multicolumn{1}{l}{Holm-adjusted comparisons}"
    assert _kinds(_t5(mt(f"t(2178.5)=2.90, p=.016 {B}{B}" + "\n" + B + "bottomrule\n" + mc_note))) == ["STATCHECK_MULTIPLICITY_ADJUSTED"]; mid = f"t(18)=2.10, p=0.05 {B}{B}\n{mc_hdr}\n" + f"t(18)=2.10, p=0.05 {B}{B}"
    assert _t5(mt(mid)) == []  # Mid-table 'Holm-adjusted comparisons' section header must not adjust following unadjusted rows.; assert _kinds(_t5(mt(f"t(2178.5)=2.90, p=.016 {B}{B}\n" + mc_hdr))) == ["STATCHECK_PVALUE_INCONSISTENCY"]


def test_rework_r3_findings():
    assert scalar_null_beta(r"$H_0: \beta = 1 \times 10^{-2}$") == Fraction(1, 100)
    assert scalar_null_beta(r"$H_0: \beta = 2.5 \cdot 10^{-2}$") == Fraction(1, 40)
    assert scalar_null_beta("H0: beta = 1e-2") == Fraction(1, 100)
    for bad in (r"H0: beta = 1 \cdot 5", "H0: beta = 1^2", "H0: beta = 1 + x", "H0: beta1 = beta2", "H0: beta = beta2", r"$H_0: \beta = 1 \times 10^{-2} + x$"):
        assert scalar_null_beta(bad) is None, bad

    def reg_tex(cap: str, ci_hdr: str, cells: str) -> bytes:
        return (B + "begin{table}\n" + B + "caption{" + cap + "}\n" + B + "begin{tabular}{lccc}\n"
                + "Variable & Beta & SE & " + ci_hdr + " " + B + B + "\n" + cells + " " + B + B + "\n"
                + B + "end{tabular}\n" + B + "end{table}\n").encode("utf-8")

    h0_cap = r"$H_0: \beta = 1 \times 10^{-2}$"
    a_ok, o_ok = scan_regression_consistency("r3a.tex", reg_tex(h0_cap, "t", r"x & 0.060 & 0.010 & 5.00"))
    assert a_ok == [] and o_ok == []
    a_bad, o_bad = scan_regression_consistency("r3b.tex", reg_tex(h0_cap, "t", r"x & 0.060 & 0.010 & 6.00"))
    assert len(a_bad) == 1 and a_bad[0].atom_kind == "REGRESSION_T_STAT_DISCREPANCY" and a_bad[0].tier.name.startswith("T5")
    assert a_bad[0].metrics["null_beta0"] == "1/100" and len(o_bad) == 1 and o_bad[0].bounds["const_target"] == "1/100"
    assert compile_formal_obligations(o_bad).smt_files

    from qedcheck.stats_context import ci_normal_z_declared
    assert ci_normal_z_declared("95% CI (z-interval)", "Effects on student achievement.")
    assert not ci_normal_z_declared("95% CI (z-interval)", "Student's t") and not ci_normal_z_declared("95% CI (z-interval)", "Student t")
    assert not ci_normal_z_declared("95% CI (z-interval)", "t-based") and not ci_normal_z_declared("95% CI (z-interval)", "t-distribution")
    za, zo = scan_regression_consistency("st.tex", reg_tex("Effects on student achievement.", r"95\% CI (z-interval)", r"x & 0.50 & 0.10 & 0.50 \pm 0.28"))
    assert len(za) == 1 and za[0].atom_kind == "REGRESSION_CI_WIDTH_DISCREPANCY" and len(zo) == 1 and zo[0].bounds["target_coeff"] == "1.96"

    mc = B + "multicolumn{1}{l}{All p-values are Holm-adjusted.}"
    base = lambda mid: chr(10).join([B + "begin{table}", B + "begin{tabular}{l}", mid, B + "end{tabular}", B + "end{table}"]) + chr(10)
    for tail_rule in (B + "bottomrule", B + "hline"):
        s_tex = base(f"t(2178.5)=2.90, p=.016 {B}{B} " + mc + f" {B}{B} " + tail_rule)
        out = _t5(s_tex)
        assert _kinds(out) == ["STATCHECK_MULTIPLICITY_ADJUSTED"], (tail_rule, out)
    note_mc = B + "multicolumn{1}{l}{Note: Panel A p-values are Holm-adjusted.}"
    mid_s = f"t(2178.5)=2.90, p=.016 {B}{B}\n" + note_mc + f" {B}{B}\n" + f"Row B & t(2178.5)=2.90, p=.016 {B}{B} " + B + "bottomrule"
    res_mid = _t5(base(mid_s))
    assert res_mid and all(a.atom_kind == "STATCHECK_PVALUE_INCONSISTENCY" for a in res_mid) and all(a.tier.name.startswith("T5") for a in res_mid)
