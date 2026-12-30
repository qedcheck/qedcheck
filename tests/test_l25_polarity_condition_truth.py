"""Public scanner, table witness, and report projection regression cases."""
import ast
from fractions import Fraction
from io import BytesIO
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pytest

from qedcheck import api, assertion_polarity as polarity, check_support as support
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.probes import arxiv_tex_math as tex, bio_ooxml_jats_pdb as bio
from qedcheck.probes.bio_ooxml_jats_pdb import table_ir as tables

REFERENCE = "ABSTAIN_REFERENCE_ROLE"
UNMEASURED = "ABSTAIN_UNMEASURED"
RULE = "EQUATION_CONSISTENCY_MISMATCH"
DRIFT = "ROUNDING_SIGNIFICANCE_DRIFT"
NEUTRAL = "NEUTRAL_ROUNDING_OBSERVATION"
CROSSING = (0.038, 0.056)
REFUSAL = "INCOMPATIBLE_CONDITION_OR_VALUE_ROLE"


@pytest.fixture(autouse=True)
def ablate_guards(monkeypatch):
    if os.environ.get("PSC_ABLATION_CONTROL") != "1":
        return
    # Preserve the real readers, arithmetic, header comparison and verifier.
    monkeypatch.setattr(tex, "_TEX_ROLE", r"\\(chapter|(?:sub)*section)\*?\{([^{}]*)\}()()")
    monkeypatch.setattr(tex, "is_excluded_section_title", lambda title: False)
    monkeypatch.setattr(tex, "detect_discourse_role_in_source", lambda text, offset: "")
    monkeypatch.setattr(bio, "is_excluded_xml_node", lambda node: False)
    for key in ("_UNMEASURED", "_HYPOTHETICAL", "_NULL", "_BOUND"):
        monkeypatch.setattr(polarity, key, r"(?!)")
    monkeypatch.setattr(polarity, "_AFFIRM", r"\w+")
    monkeypatch.setattr(polarity, "extract_disclosed_limitations", lambda text: ())
    monkeypatch.setattr(tables, "_qualifiers", lambda block, col: ("", frozenset()))
    monkeypatch.setattr(tables, "_incompatible", lambda a, b, src, dst: False)
    # The earlier report path never read the delivered prose back.
    verify = polarity.verify_report_projection
    for module in (polarity, support):
        monkeypatch.setattr(module, "verify_report_projection", lambda report, rows, **kw: verify("", rows, **kw))


def assert_scan(path, source, reasons, lowered, mismatch=""):
    raw = source.encode()
    scan = bio.scan_document_equations(path, raw)
    assert scan.equations_detected == scan.equations_lowered + scan.equations_abstained == lowered + len(reasons)
    assert [e.reason for e in scan.abstentions] == reasons
    assert len(scan.atoms) == int(bool(mismatch))
    if mismatch:
        assert mismatch in scan.atoms[0].locators[0].raw_token
    pack = tex.ArxivTexMathProbePack() if path.endswith((".tex", ".html")) else bio.BioOoxmlJatsPdbProbePack()
    result = pack.probe(api.ingest({path: raw}))
    assert tuple(a for a in result.atoms if a.atom_kind == RULE) == scan.atoms
    assert result.metadata["equations_detected"] == scan.equations_detected
    assert result.metadata["equations_abstained"] == len(reasons)


def test_structural_headings_and_depth():
    for title in ("References", "Bibliography", "Works Cited", "Related Work", "Prior Work", "Prior Art",
                  "Literature Review", "Background and Related Work", "Comparative Baseline",
                  "Comparative Baselines", "Comparison with Prior Work"):
        assert polarity.is_excluded_section_title("  2.1. " + title.upper() + ": ")
    assert not polarity.is_excluded_section_title("References to methods in results")
    source = r"\chapter{A. Related Work}\section{A}\subsection*{B}\subsubsection{C}inside\chapter{Results}outside"
    assert polarity.detect_discourse_role_in_source(source, source.index("inside")) == REFERENCE
    assert not polarity.detect_discourse_role_in_source(source, source.index("outside"))
    assert not polarity.is_excluded_xml_node(ET.fromstring("<sec><p><title>References</title></p></sec>"))
    markup = "<sec><label>2</label><title>Prior Work</title></sec><sec>Results</sec>"
    assert polarity.detect_discourse_role_in_source(markup, markup.index("2")) == REFERENCE
    assert not polarity.detect_discourse_role_in_source(markup, markup.index("Results"))


@pytest.mark.parametrize("start,end", [
    (r"\begin{thebibliography}{9}", r"\end{thebibliography}"),
    (r"\begin{references}", r"\end{references}"),
    (r"\section*{References}", r"\section{Results}"),
    (r"\section{Related Work}\subsection{Trials}", r"\section{Experiments}"),
    (r"\chapter*{Prior Art}\section{Setup}", r"\chapter{Results}"),
    (r"\section{Setup}\subsection{Related Work}\subsubsection{Data}", r"\subsection{Results}"),
])
def test_tex_reference_bindings_and_exit(start, end):
    text = start + r" Let x = 3. $y=2$ $1+1=8$ $\int z=2$ " + end + r" $x+1=9$ $y+1=8$."
    assert_scan("paper.tex", text, [REFERENCE] * 3, 2)
    assert_scan("paper.tex", text + " $2+3=9$.", [REFERENCE] * 3, 3, "2+3=9")


def test_bibliography_does_not_extend_its_last_clause_or_heading():
    text = r"\begin{thebibliography}{9}\section*{References} Not measured $1+1=9$ \end{thebibliography} $2+3=9$."
    assert_scan("paper.tex", text, [REFERENCE], 1, "2+3=9")


FORMATS = {
    "paper.nxml": ("article", "<disp-formula>{}</disp-formula>"),
    "paper.tei.xml": ('TEI xmlns:tei="urn:text"', "<formula>{}</formula>"),
    "paper.html": ("html", '<math alttext="{}"></math>'),
}


@pytest.mark.parametrize("path,tag,title", [
    ("paper.nxml", "ref-list", ""), ("paper.nxml", "back", ""), ("paper.nxml", "sec", "<title>Related Work</title>"),
    ("paper.nxml", 'sec sec-type="references"', ""), ("paper.tei.xml", "tei:listBibl", ""),
    ("paper.tei.xml", "tei:biblStruct", ""), ("paper.tei.xml", "tei:bibl", ""),
    ("paper.tei.xml", 'div type="bibliography"', ""), ("paper.tei.xml", "div", "<head>Comparative Baseline</head>"),
    ("paper.html", 'section class="panel related-work"', ""), ("paper.html", 'div id="references"', ""),
    ("paper.html", "section", "<h2>2. Prior <i>Work</i></h2>"),
])
def test_xml_roles_and_body_reentry(path, tag, title):
    root, fmt = FORMATS[path]
    start, stop = f"<{tag}>{title}", f"</{tag.split()[0]}>"
    node = ET.fromstring(f'<root xmlns:tei="urn:text">{start}{stop}</root>')[0]
    assert polarity.is_excluded_xml_node(node)
    before = (f"<{root}><body>{start}<p>x=3.</p><table><tr><td>y</td><td>2</td></tr></table>"
              + fmt.format("z=2") + fmt.format("1+1=9") + stop + "<sec><title>Results</title>")
    text = before + "".join(fmt.format(v + "+1=9") for v in "xyz")
    end = "</sec></body></" + root.split()[0] + ">"
    assert polarity.detect_discourse_role_in_source(text, text.index("1+1=9")) == REFERENCE
    assert not polarity.detect_discourse_role_in_source(text, text.index("x+1=9"))
    assert_scan(path, text + end, [REFERENCE] * 2, 3)
    assert_scan(path, text + fmt.format("2+3=9") + end, [REFERENCE] * 2, 4, "2+3=9")


def test_modality_cues_and_required_tokens():
    for cue in ("not analyzed", "not analysed", "not <i>measured</i>", "never measured", "was not measured",
                "were not measured", "neither A nor B was measured", "neither was analyzed", "neither was analysed",
                "unmeasured", "not directly measured", "not empirically measured", "not experimentally measured",
                "not assayed", "not tested", "without direct measurement", "no experimental measurement"):
        result = polarity.check_measurement_modality_grounding(cue)
        assert result.should_abstain and result.disposition == UNMEASURED and result.matched_cues
    for cue in ("hypothetical", "hypothetically", "simulated only", "simulation only", "in silico only",
                "if measured", "if it were measured", "would yield", "would give", "would produce", "would result in",
                "would equal", "counterfactual", "counterfactually", "had we measured", "had we observed"):
        assert polarity.check_measurement_modality_grounding(cue).disposition == "HYPOTHETICAL"
    for text in ("Let x = 2", "We fix x = 3", "Conservation of mass, z = 10", "Sample size n = 50", "Here d = 2"):
        assert not polarity.check_measurement_modality_grounding(text).should_abstain
    required = ("LC-MS", "UV")
    missing = polarity.check_measurement_modality_grounding("Hypothetical XLC-MS UV", required)
    assert missing.disposition == UNMEASURED and missing.missing_modality_tokens == ("LC-MS",)
    assert missing.matched_cues == ("hypothetical",)
    assert polarity.check_measurement_modality_grounding("Measured by lc ms and UV.", required).disposition == "GROUNDED"


@pytest.mark.parametrize("path", ["paper.tex", *FORMATS])
def test_modality_slots_and_bindings(path):
    if path.endswith(".tex"):
        fmt, wrap, lead = r"\[{}\]", "{}", "Hypothetical:\n\n"
    else:
        root, fmt = FORMATS[path]
        wrap = f"<{root}><body>{{}}</body></{root.split()[0]}>"
        lead = "<p>Hypothetical:</p>\n"
    prose = "Not measured, x=2. If measured, y=4. Let z=3."
    text = (prose + " " if path.endswith(".tex") else f"<p>{prose}</p>") + lead + fmt.format("1+1=9")
    text += ". Not analyzed: " + fmt.format("d=5") + ". " + fmt.format("2+2=7") + " would yield an estimate."
    text += " " + "".join(fmt.format(x + "+1=9") + ". " for x in "xyd")
    reasons = ["HYPOTHETICAL", UNMEASURED, "HYPOTHETICAL"]
    assert_scan(path, wrap.format(text), reasons, 3)
    assert_scan(path, wrap.format(text + "Not measured. " + fmt.format("z+1=9")), reasons, 4, "z+1=9")


def test_modality_suffix_and_invalid_text():
    assert_scan("a.tex", "$1+1=4$ would yield an estimate. $1+1=5$ was not measured.", ["HYPOTHETICAL", UNMEASURED], 0)
    scan = tex.scan_latex_equations("a.tex", b"\xff" + rb"\section{References} $1+1=9$")
    assert scan.abstentions[0].reason == "invalid_encoding"


def test_null_precedes_positive_significance():
    for cue in ("inconclusive", "not significant", "not statistically significant", "no significant difference",
                "no statistically significant effect", "non-significant", "nonsignificant", "insignificant",
                "not significantly higher", "failed to reach significance", "did not reach statistical significance",
                "consistent with null", "consistent with the null", "within noise", "within measurement noise",
                "(ns)", "(n.s.)", ", ns", ", n.s.", "p > 0.05", "p >= 0.05", "not p < 0.05",
                "not (p < 0.05)", "not a significant effect", "no evidence of a statistically significant difference"):
        result = support.classify_statistical_assertion(cue, p_interval=CROSSING)
        assert result.polarity == "NULL_OR_INCONCLUSIVE" and result.crosses_alpha, cue
        assert result.verdict == "CONSISTENT" and result.alert_kind is None


def test_magnitude_bounds_keep_threshold_separate():
    for cue in ("negligible", "orders of magnitude below 10.0", "far smaller than 5.0", "much less than 2",
                "much smaller than 1", "orders of magnitude smaller than 6", "well below 4", "strictly below 8"):
        result = support.classify_statistical_assertion("0.04 ± 0.02 (SE) " + cue)
        assert result.polarity == "MAGNITUDE_BOUND_CLAIM" and result.crosses_alpha
        assert result.verdict == "CONSISTENT" and result.alert_kind is None
    for result in (support.classify_statistical_assertion("0.04 ± 0.02 well below 0.07"),
                   support.classify_statistical_assertion("negligible", value_interval=(0, Fraction(1, 3)),
                                                           reference_threshold="1/3", p_interval=CROSSING)):
        assert result.verdict == NEUTRAL and result.alert_kind is None


def test_alpha_drift_requires_affirmation():
    for cue in ("statistically significant", "significantly higher", "significantly lower", "significantly greater",
                "significantly larger", "significantly smaller", "significantly increased", "significantly decreased",
                "significantly reduced", "significantly improved", "significant difference", "significant effect",
                "significant increase", "significant decrease", "p < 0.05", "p <= 0.05"):
        result = support.classify_statistical_assertion(cue, p_interval=CROSSING)
        assert result.polarity == "AFFIRMED_SIGNIFICANT" and result.verdict == result.alert_kind == DRIFT
    for sign, label in (("±", "SEM"), (r"\pm", "SE"), ("+/-", "standard error"), ("±", "S.E.M.")):
        result = support.classify_statistical_assertion(f"0.40 {sign} 0.20 ({label}) statistically significant")
        assert result.p_interval == pytest.approx((math.erfc(0.405/0.195/math.sqrt(2)), math.erfc(0.395/0.205/math.sqrt(2))))
        assert result.crosses_alpha and result.alert_kind == DRIFT
    for kind in ("se", " SEM ", "standard_error", "Standard Error"):
        result = support.classify_statistical_assertion("0.40 ± 0.20 statistically significant", err_kind=kind)
        assert result.p_interval is not None and result.crosses_alpha and result.alert_kind == DRIFT
    stable = support.classify_statistical_assertion("significant effect", p_interval=CROSSING, alpha=0.01)
    assert not stable.crosses_alpha and stable.alert_kind is None and stable.verdict == "CONSISTENT"
    assert support.classify_statistical_assertion("Hypothetically, a significant increase", p_interval=CROSSING).alert_kind is None


@pytest.mark.parametrize("estimate", [
    "1.0 ± 0.5 (SD), n = 100,", "0.40 ± 0.20 (95% CI half-width),", "0.40 ± 0.20 (IQR),",
    "0.40 ± 0.20", "0.40 ± 0.20 (SEM or S.D.)", "0.40 ± 0.20 (SE or confidence interval)",
])
def test_no_inferred_significance_without_clear_standard_error(estimate):
    result = support.classify_statistical_assertion(estimate + " statistically significant")
    assert result.p_interval is None and not result.crosses_alpha
    assert result.alert_kind is None and result.verdict == "CONSISTENT"


def test_dispersion_preserves_supplied_interval_and_magnitude():
    claim = "0.40 ± 0.20 (SD) statistically significant"
    result = support.classify_statistical_assertion(claim, p_interval=CROSSING)
    assert result.p_interval == CROSSING and result.alert_kind == DRIFT
    for label in ("standard deviation", "C.I.", "IQR", "interquartile", "MAD", "range"):
        result = support.classify_statistical_assertion(f"0.40 ± 0.20 (SE or {label}) statistically significant")
        assert result.p_interval is None and result.alert_kind is None
    for bound, verdict in (("0.61", NEUTRAL), ("0.62", "CONSISTENT")):
        result = support.classify_statistical_assertion("0.40 ± 0.20 (SD) well below " + bound)
        assert result.p_interval is None and result.verdict == verdict and result.alert_kind is None


def test_dispersion_labels_are_local_to_the_estimate():
    classify = support.classify_statistical_assertion
    region = classify("0.40 ± 0.20 statistically significant in the SE region")
    assert region.p_interval is None and region.alert_kind is None
    nearby = classify("0.40 ± 0.20 in the SE region was statistically significant")
    assert nearby.p_interval is None and nearby.alert_kind is None
    spread = classify("0.40 ± 0.20 (SE) statistically significant across a wide range")
    assert spread.p_interval is not None and spread.alert_kind == DRIFT
    for suffix in (" SE", ", SE", " ( SE )", " s.e.", " s.e.m.", " SEM", " standard error"):
        result = classify("0.40 ± 0.20" + suffix + " statistically significant")
        assert result.p_interval is not None and result.alert_kind == DRIFT, suffix


def test_extreme_exponents_do_not_derive_intervals():
    for pair in ("1e999999 ± 1", "1 ± 1e-999999", "1e65 ± 1", "1 ± 1e-65"):
        result = support.classify_statistical_assertion(pair + " (SE) statistically significant")
        assert result.p_interval is None and not result.crosses_alpha and result.alert_kind is None
    assert support.classify_statistical_assertion("1e64 ± 1e-64 (SE)").p_interval is not None


def test_disclosed_caveats_are_not_alerts():
    labels = ("single-run", "unblinded", "unreplicated", "preliminary", "exploratory", "pilot",
              "underpowered", "post-hoc", "unadjusted")
    sentence = ", ".join(labels).upper().replace("-", " ")
    assert support.extract_disclosed_limitations(sentence) == labels
    result = support.classify_statistical_assertion(sentence, p_interval=CROSSING)
    assert result.disclosed_limitations == labels and result.polarity == "UNSPECIFIED_POLARITY"
    assert result.verdict == NEUTRAL and result.alert_kind is None
    assert support.classify_statistical_assertion("single-run preliminary result").verdict == "CONSISTENT"


def block(header="Response", role="", tokens=(), banner="", key="a"):
    col = tables.ColumnView(key, "B", 2, tables.ColumnRole.MEASURE, header, condition_tokens=tokens, value_role=role)
    return tables.TableBlock(key, key, "", "Data", "", "", 1, 10, 1, 2, columns={"B": col},
                             axis_header="Time (mins)", banner=banner)


def compare(a, b):
    return tables.evaluate_comparability(a, b, (("B", "B"),), axis_aligned=True)


def refused(w):
    assert w.status == "REFUSED" and w.axis_aligned and not w.header_compatible
    assert w.reason_code == REFUSAL and w.reason.startswith(REFUSAL + ":")


def test_operating_conditions_and_value_roles():
    for token in ("Time (mins)", "mins", "minutes", "Time (min)"):
        assert tables.extract_value_role(token) == ""
    for label, expected in [("Abs. Max", "ABS_MAX"), ("Absolute Maximum", "ABS_MAX"), ("Max.", "MAX_LIMIT"),
                            ("Minimum", "MIN_LIMIT"), ("Typ", "TYPICAL"), ("Simulated", "SIMULATED"),
                            ("measured", "OBSERVED")]:
        assert tables.extract_value_role(label) == expected
    conditions = tables.extract_operating_conditions("@ 25C @ 85 °C 25 degC 37°C -40C 300K in vitro ex vivo "
                                                     "transmit receive @ 1.8V @ 20MHz pH 7.4", ("High gain",))
    assert conditions == {"temp:25c", "temp:85c", "temp:37c", "temp:-40c", "temp:300k", "domain:in_vitro",
                          "domain:ex_vivo", "mode:tx", "mode:rx", "bias:1.8v", "at:20mhz", "ph:7.4", "cond:high_gain"}
    for a, b in (("@ 25C", "@ 85C"), ("in vitro", "simulated"), ("in vivo", "in silico"), ("Tx", "Rx"),
                 ("Tx forward", "Rx forward"), ("open-loop", "closed-loop"), ("cw", "pulsed"),
                 ("@ 1.8V", "@ 3.3V"), ("pH 7.4", "pH 5.0"), ("@ 20MHz", "@ 10MHz"),
                 ("in vivo", ""), ("Tx", ""), ("@ 25C", ""), ("Typical", "Max"), ("Simulated", "Observed")):
        refused(compare(block(a), block(b, key="b")))
    w = compare(block("Tx Observed @ 25C"), block("Tx Observed @ 25C", key="b"))
    assert w.status == "ESTABLISHED" and w.src_value_roles == w.dst_value_roles == ("OBSERVED",)
    assert w.src_conditions == w.dst_conditions == ("mode:tx", "temp:25c")


def test_explicit_metadata_and_banner_refusals():
    for a, b in (("TYPICAL", "MAX_LIMIT"), ("SIMULATED", "OBSERVED"), ("ABS_MAX", "TYPICAL"),
                 ("MIN_LIMIT", "MAX_LIMIT"), ("TYPICAL", ""), ("MAX_LIMIT", ""), ("ABS_MAX", ""),
                 ("SIMULATED", ""), ("MIN_LIMIT", "")):
        w = compare(block(role=a), block(role=b, key="b"))
        refused(w)
        assert w.src_value_roles == (a,) and w.dst_value_roles == ((b,) if b else ())
    refused(compare(block(tokens=("low",)), block(tokens=("high",), key="b")))
    refused(compare(block(tokens=("low",)), block(key="b")))
    refused(compare(block(tokens=("pH 7.4",)), block(key="b")))
    refused(compare(block(banner="Tx"), block(banner="Rx", key="b")))
    assert compare(block("Current (pA)"), block("Voltage (mV)", key="b")).status == "CONTESTED"


def _make_xlsx(sheets):
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    book = ET.Element("workbook", {"xmlns": main, "xmlns:r": rel})
    names = ET.SubElement(book, "sheets")
    links = ET.Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for i, (name, cells) in enumerate(sheets.items(), 1):
            target = f"worksheets/sheet{i}.xml"
            ET.SubElement(names, "sheet", {"name": name, "sheetId": str(i), "r:id": f"rId{i}"})
            ET.SubElement(links, "Relationship", Id=f"rId{i}", Type=rel + "/worksheet", Target=target)
            sheet = ET.Element("worksheet", xmlns=main)
            rows = ET.SubElement(sheet, "sheetData")
            by_row = {}
            for ref, value, _ in cells:
                row = ref[1:]
                if row not in by_row:
                    by_row[row] = ET.SubElement(rows, "row", r=row)
                cell = ET.SubElement(by_row[row], "c", r=ref)
                if isinstance(value, str):
                    cell.set("t", "inlineStr")
                    ET.SubElement(ET.SubElement(cell, "is"), "t").text = value
                else:
                    ET.SubElement(cell, "v").text = str(value)
            archive.writestr("xl/" + target, ET.tostring(sheet))
        archive.writestr("xl/workbook.xml", ET.tostring(book))
        archive.writestr("xl/_rels/workbook.xml.rels", ET.tostring(links))
    return data.getvalue()


def test_refusal_survives_sparse_diff_and_standalone_verification(tmp_path):
    sheets = {}
    for temp in (25, 85):
        cells = [("A1", "Time (mins)", None), ("B1", f"Response @ {temp}C", None)]
        for r in range(2, 14):
            value = 0.99 if temp == 85 and r == 5 else r / 20
            cells.extend([(f"A{r}", 5 * r, None), (f"B{r}", value, None)])
        sheets[str(temp)] = cells
    raw = _make_xlsx(sheets)
    sparse, _ = bio.scan_aligned_sparse_diffs([bio.parse_xlsx_bytes(raw, "series.xlsx")])
    assert len(sparse) == 1 and sparse[0].diff_count == 1
    refused(sparse[0].comparability)
    corpus = api.ingest({"series.xlsx": raw})
    result = api.probe(corpus, probe_packs="auto")
    bundle = tmp_path / "bundle"
    cert = api.certify_and_verify(corpus, result, out_dir=bundle)
    assert cert.integrity_passed and not cert.formal_verified
    manifest = json.loads((bundle / "MANIFEST.json").read_bytes())
    assert manifest["comparability_witnesses"] == [sparse[0].comparability.to_dict()]
    for claims in (manifest["claim_outcomes"]["claims"], cert.details["claim_outcomes"]):
        assert [(c["comparability_status"], c["formal_status"]) for c in claims] == [("REFUSED", "BLOCKED_COMPARABILITY")]
    replay = subprocess.run([sys.executable, "-I", str(bundle / "verify.py")], capture_output=True, timeout=20)
    assert replay.returncode == 0 and b"INTEGRITY PASS" in replay.stdout, replay.stderr


ROWS = [
    {"id": "F-1", "name": "ethanol", "formula": "C2H6O", "status": "finding", "amount": 67},
    {"claim_id": "F-2", "entity": "acetonitrile", "chemical_formula": "C2H3N", "status": "finding", "amount": 11},
    {"id": "F-10", "compound": "methanol", "formula": "CH4O", "status": "other", "amount": 91},
]
ALIASES = {"EtOH": "C2H6O", "MeCN": "C2H3N"}
FILTER = {"status": "finding"}
CLEAN = "**Total findings:** 2\nF-1 EtOH (C2H6O) 67\nF-2 MeCN (C2H3N) 11\nTotal: 67 + 11 = 78\nDOI 10.1234/sample.456"


def test_exact_projection_and_json():
    assert polarity.verify_report_projection("Selected IDs: F-1, F-2", ROWS, selection_predicate=FILTER).passed
    for predicate in (FILTER, {"status": {"$ne": "other"}}, {"status": {"$in": ["finding"]}},
                      lambda r: r["status"] == "finding"):
        result = polarity.verify_report_projection(CLEAN, ROWS, selection_predicate=predicate, authorized_aliases=ALIASES)
        assert result.passed and not result.violations and result.reported_ids == result.selected_ids == ("F-1", "F-2")
        assert result.checked_aliases == tuple(ALIASES.items())
    summary = support.run_deliverable_truth_gate(CLEAN, ROWS, selection_predicate=FILTER, authorized_aliases=ALIASES)
    assert json.loads(json.dumps(summary)) == {"passed": True, "violation_codes": [], "violations": [],
                                               "selected_ids": ["F-1", "F-2"], "reported_ids": ["F-1", "F-2"],
                                               "ungrounded_numbers": []}
    corpus = api.ingest({"paper.tex": b"$1+1=2$"})
    args = dict(artifacts=corpus.artifacts, probe_res=api.probe(corpus), dois_detected=0,
                online=False, online_stats={}, has_sealed_meta_input=False)
    base = support.build_check_coverage(**args)
    enriched = support.build_check_coverage(**args, report_markdown=CLEAN, canonical_records=ROWS,
                                            selection_predicate=FILTER, authorized_aliases=ALIASES)
    assert "deliverable_truth_gate" not in base and enriched == {**base, "deliverable_truth_gate": summary}


def test_chemistry_report_with_acronyms():
    rows = [dict(ROWS[0], confidence=95), *ROWS[1:]]
    report = (CLEAN + "\nFunded by NIH per WHO guidance on a CPU (HIV, NHS, ICU, SNP, NCBI, PCB, 95% CI, SI, OK)"
              "\nNational Institutes (NIH) and World Health (WHO) at 95% (CI).")
    result = polarity.verify_report_projection(report, rows, selection_predicate=FILTER, authorized_aliases=ALIASES)
    assert result.passed and result.violations == ()
    assert result.checked_aliases == tuple(ALIASES.items())
    assert polarity.verify_report_projection("CO and HF", [{"formula": "CO"}, {"formula": "HF"}]).passed


def test_parenthetical_prose_is_not_a_chemical_pair():
    verify = polarity.verify_report_projection
    rows = [{"id": "R1", "name": "ethanol", "formula": "C2H6O"}]
    for token in ("anhydrous", "Sigma"):
        result = verify(f"R1 ethanol ({token}) was used.", rows)
        assert result.passed and result.checked_aliases == ()
    result = verify("R1 ethanol (absolute) and ethanol (C2H6O)", rows)
    assert result.passed and result.checked_aliases == (("ethanol", "C2H6O"),)
    samples = [{"id": "R1", "name": "Sample A", "value": 3}]
    for token in ("control", "CO", "X2O"):
        result = verify(f"R1 Sample A ({token}): 3", samples)
        assert result.passed and result.checked_aliases == ()


def test_standalone_abbreviations_and_explicit_formulas():
    text = "95% CI, SI, PI, OK, US, NO, IN, IS, OF, ON, UP"
    rows = [dict(ROWS[0], confidence=95)]
    gate = support.run_deliverable_truth_gate
    assert gate(text, rows)["passed"]
    assert gate(text + " NaCl", [{"confidence": 95}])["passed"]
    for token in ("CH4O", "EtOH (CH4O)", "NaCl", "H2O", "Ca(OH)2", "C2H4O2", "EtOH (CI)", "Fe2O3",
                  "KBr", "MgO", "HCl", "NaOH", "GrainSpirit (C2H6O)", "EtOH (CO)", "EtOH (ch4o)", "EtOH(CO)", "EtOH (X2O)",
                  "ethanol (C2H4O2)", "| Name | Formula |\n| --- | --- |\n| EtOH | CO |",
                  "| Name | Formula |\n| --- | --- |\n| ethanol | CI |"):
        result = gate(token, rows, authorized_aliases=ALIASES)
        assert "E_REPORT_ALIAS_MISMATCH" in result["violation_codes"], token
        assert not result["ungrounded_numbers"], token
    assert gate("Ca(OH)2 and Na(Cl)", [{"formula": "CaH2O2"}, {"formula": "NaCl"}])["passed"]
    assert "E_REPORT_ALIAS_MISMATCH" in gate("Na(Cl)", rows)["violation_codes"]


@pytest.mark.parametrize("change,code", [
    ("F-10", "SELECTION_MISMATCH"), ("Total findings: 3", "SELECTION_MISMATCH"),
    ("Selected: 3", "SELECTION_MISMATCH"), ("3 records", "SELECTION_MISMATCH"),
    ("3 findings", "SELECTION_MISMATCH"), ("count = 3", "SELECTION_MISMATCH"),
    ("67 + 11 = 83", "UNGROUNDED_NUMBER"), ("Total: 83", "UNGROUNDED_NUMBER"),
    ("67 + 11 = 67", "UNGROUNDED_NUMBER"), ("66 + 12 = 78", "UNGROUNDED_NUMBER"),
    ("91", "UNGROUNDED_NUMBER"), ("GrainSpirit (C2H6O)", "ALIAS_MISMATCH"),
    ("EtOH (CH4O)", "ALIAS_MISMATCH"), ("ethanol (C2H4O2)", "ALIAS_MISMATCH"),
    ("EtOH (C2H3N)", "ALIAS_MISMATCH"), ("CH4O", "ALIAS_MISMATCH"), ("C2H4O2", "ALIAS_MISMATCH"),
    ("| Entity | Formula |\n|---|---|\n| EtOH | C2H3N |", "ALIAS_MISMATCH"),
    ("| Alias | Formula |\n|---|---|\n| GrainSpirit | C2H6O |", "ALIAS_MISMATCH"),
    ("| EtOH | C2H3N |", "ALIAS_MISMATCH"),
    ("| Name | Formula |\n|---|---|\n| EtOH | ch4o |", "ALIAS_MISMATCH"),
])
def test_negative_mutations(change, code):
    summary = support.run_deliverable_truth_gate(CLEAN + "\n" + change, ROWS, selection_predicate=FILTER,
                                                  authorized_aliases=ALIASES)
    assert not summary["passed"] and "E_REPORT_" + code in summary["violation_codes"]
    assert summary["violation_codes"] == [v["code"] for v in summary["violations"]]
    if code == "UNGROUNDED_NUMBER":
        assert summary["ungrounded_numbers"]


def test_markdown_structure_and_grouped_numbers():
    verify = polarity.verify_report_projection
    rows = [{"id": "F-1", "amount": 1234}]
    report = "## 2. Summary\n1. Item F-1: 1,234"
    assert verify(report, rows).passed
    changed = verify(report.replace("1,234", "1,235"), rows)
    assert not changed.passed and changed.ungrounded_numbers == ("1235",)
    assert [v.code for v in changed.violations] == ["E_REPORT_UNGROUNDED_NUMBER"]
    assert not verify("F-1: 2. Summary", rows).passed
    assert verify("## 2 findings", rows).violations[0].code == "E_REPORT_SELECTION_MISMATCH"
    grouped = "### 8.3. Data\n  7. Mass 1,234,567.25 + 1,234 = 1,235,801.25"
    assert verify(grouped, [{"amount": "1234567.25", "offset": 1234}]).passed
    assert verify("1,234 + 1,234 = 2,469", rows).ungrounded_numbers == ("2469",)


@pytest.mark.parametrize("report,actual,unexpected", [
    ("R1\n## 0.96 accuracy", "0.95", "0.96"),
    ("R1\n## 1.5 increase", 10, "1.5"),
    ("R1\n## 42 units", 10, "42"),
    ("R1 The yield rose to\n42. Then it fell.", 10, "42"),
    ("R1 The yield rose to\n42. Then it fell to\n43. End.", 10, "43"),
])
def test_markdown_keeps_reported_values(report, actual, unexpected):
    result = polarity.verify_report_projection(report, [{"id": "R1", "v": actual}])
    assert not result.passed and unexpected in result.ungrounded_numbers
    assert any(v.code == "E_REPORT_UNGROUNDED_NUMBER" and v.span_text == unexpected for v in result.violations)


def test_markdown_section_and_ordered_list_boundaries():
    for report in ("## 2. Summary\n1. Item R1: 10\n2. Total: 10", "### 2.1.3 Data\n7. R1: 10",
                   "7. R1: 10\n  8. Total: 10", "R1\n\n  7. Value: 10", "R1 results\n1. Value: 10\n9. Total: 10"):
        assert polarity.verify_report_projection(report, [{"id": "R1", "v": 10}]).passed, report


def test_exact_ids_and_group_totals():
    rows = [dict(record_id="R1", group="a", value="0.10"), dict(atom_id="R2", group="a", value=0.2),
            dict(case_id="R3", group="b", value=Fraction(2, 5))]
    verify = polarity.verify_report_projection
    for text in ("R1 R2", "R2 R3"):
        result = verify(text, rows)
        assert not result.passed and result.violations[0].code == "E_REPORT_SELECTION_MISMATCH"
    assert verify("R1 R2 R3. Group sizes 2 and 1. Sums 0.3 and 0.7.", rows).passed
    assert verify("0.1 + 0.2 + 2/5 = 0.7. 0.7 - 0.2 = 0.5. Total: 0.5.", rows).passed
    assert not verify("0.1 + 0.2 = 0.30000000000000004", rows).passed


def test_authorized_names_tables_and_formula_identity():
    norm = polarity.normalize_chemical_formula
    assert norm("CH3CH2OH") == norm("C2H6O") == (("C", 2), ("H", 6), ("O", 1))
    assert norm("Ca(OH)2") == (("Ca", 1), ("H", 2), ("O", 2))
    for invalid in ("", "Total", "Chemical", "Xx2", "Fe(OH", "H0", "H2O)"):
        assert norm(invalid) is None
    aliases = {"EtOH": "ethanol", "MeCN": {"canonical": "acetonitrile", "formula": "C2H3N"}}
    text = CLEAN.replace("C2H6O", "CH3CH2OH") + "\n| Formula | Compound |\n|---|---|\n| C2H3N | MeCN |"
    assert support.verify_report_projection(text, ROWS, selection_predicate=FILTER, authorized_aliases=aliases).passed


def test_clean_room_and_line_limits():
    root = Path(__file__).resolve().parents[1]
    src = root / "src/qedcheck"
    arxiv, markup = src / "probes/arxiv_tex_math", src / "probes/bio_ooxml_jats_pdb"
    helper = src / "assertion_polarity.py"
    assert re.search(r"(?m)^dependencies = \[\]$", (root / "pyproject.toml").read_text(encoding="utf-8"))
    assert len(list(arxiv.glob("*.py"))) == 9
    for path in src.rglob("*.py"):
        raw = path.read_bytes()
        assert b"\r" not in raw and len(raw.splitlines()) <= 350 and b"PSC_ABLATION_CONTROL" not in raw, path
    for path in (helper, src / "check_support.py", arxiv / "__init__.py", markup / "__init__.py",
                 markup / "table_ir.py", Path(__file__)):
        raw = path.read_bytes()
        text = raw.decode()
        assert b"\r" not in raw and check_lexical_neutrality(text) == []
        if path != Path(__file__):
            assert len(raw.splitlines()) <= (330 if path == helper else 345)
        assert not re.search(r"(?i)(?:\b[a-z]:[\\/]|[/\\](?:users|home)[/\\]|[\w.-]+@[\w.-]+\.\w+)", text)
        for part in (Path.home().name, root.parent.parent.name, root.name):
            if len(part) >= 5 and part.casefold() not in {"qedcheck", "runner"}:
                assert part.casefold() not in text.casefold()
    for node in ast.walk(ast.parse(helper.read_bytes())):
        if isinstance(node, ast.Import):
            assert all(item.name.split(".")[0] in sys.stdlib_module_names for item in node.names)
        if isinstance(node, ast.ImportFrom):
            assert not node.level and node.module.split(".")[0] in sys.stdlib_module_names
