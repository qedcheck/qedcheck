from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree as ET

import pytest

from qedcheck import EvidenceAtom, ForensicTier, ProbeResult, certify_and_verify, ingest, probe
from qedcheck.cli import main
from qedcheck.probes.bio_ooxml_jats_pdb import (
    cross_check_jats_vs_tables, eval_bounded_formula, parse_jats_xml,
    parse_wwpdb_validation_xml, parse_xlsx_bytes)
from qedcheck.probes.bio_ooxml_jats_pdb.structural import evaluate_structural_observations
from qedcheck.probes.bio_ooxml_jats_pdb.tabular import check_grim, check_grimmer
from qedcheck.probes.bio_ooxml_jats_pdb import fetch_official
from tests.control_naive import (FROZEN_DIGEST, JsonTeardownPack, build_frozen_fixture,
                                 build_manifest, evaluate_control_arm)

ROOT = Path(__file__).resolve().parents[1]
_fixture = build_frozen_fixture
_manifest = build_manifest
_JsonTeardownPack = JsonTeardownPack
_control_defects = evaluate_control_arm


def test_zero_flag_ablation_control_fails():
    ctrl = subprocess.run([sys.executable, str(ROOT / "tests" / "control_naive.py"), "--arm", "control"],
                          cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    assert ctrl.returncode == 1, ctrl.stdout + ctrl.stderr
    ctrl_data = json.loads(ctrl.stdout.strip().splitlines()[-1])
    assert ctrl_data["held_fixed_digest"] == FROZEN_DIGEST
    assert len(ctrl_data["defects"]) == 6
    assert {line[:2] for line in ctrl_data["defects"]} == {"D1", "D2", "D3", "D4", "D5", "D6"}


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay opt-in")
def test_zero_flag_ablation_treatment_docker_formal_passes():
    treat = subprocess.run([sys.executable, str(ROOT / "tests" / "control_naive.py"), "--arm", "treatment"],
                           cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", timeout=180, check=False)
    assert treat.returncode == 0, treat.stdout + treat.stderr
    treat_data = json.loads(treat.stdout.strip().splitlines()[-1])
    assert treat_data["held_fixed_digest"] == FROZEN_DIGEST
    assert treat_data["status"] == "PASS"
    assert treat_data["defects"] == []
    assert treat_data["formal_replay"] == "PASS"
    assert treat_data["mutation"] == "REJECTED"
    assert treat_data["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value


def test_ablation_treatment_full_passes(tmp_path):
    case = _fixture()
    assert case["held_fixed_digest"] == FROZEN_DIGEST
    corpus = ingest(case["artifacts"], manifest_bytes=_manifest(case["artifacts"]))
    result = probe(corpus, extra_packs=(_JsonTeardownPack(),))
    bio = next(pack for pack in result.metadata["packs"] if pack["pack_id"] == "bio_ooxml_jats_pdb")
    clearances = {item["mechanism"] for item in bio["metadata"]["benign_clearances"]}
    assert {"SHARED_CONSTRUCT_CONTROL", "FORMULA_PLOT_MIRROR", "MONOTONIC_X_AXIS"} <= clearances
    assert any(atom.atom_kind == "aligned_sparse_diff" and atom.metrics["diff_count"] == 2 for atom in result.atoms)
    assert any(atom.atom_kind == "formula_linked_duplicate" for atom in result.atoms)
    assert any(atom.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER" for atom in result.atoms)
    assert not any(atom.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for atom in result.atoms)
    certified = certify_and_verify(corpus, result, out_dir=tmp_path / "bundle")
    assert certified.integrity_passed and certified.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert json.loads((tmp_path / "bundle" / "farkas_certificates.json").read_text())
    changed = dict(case["artifacts"])
    changed["case_json_teardown.json"] = changed["case_json_teardown.json"].replace(b'"x":"2"', b'"x":"3"')
    tampered = ingest(changed, manifest_bytes=_manifest(changed))
    assert not certify_and_verify(tampered, result).integrity_passed


def test_ooxml_formulas_and_exact_summary_checks():
    case = _fixture()
    book = next(book for book in case["workbooks"] if book.filename == "case_formula_dup.xlsx")
    sheet = book.sheets["replicates"]
    assert sheet.cells["E3"].formula == "AVERAGE(B3:D3)"
    assert eval_bounded_formula(sheet, "SUM(B2:D2)") is not None
    assert sheet.cells["B2"].raw_v == ".11"
    from qedcheck.probes.bio_ooxml_jats_pdb.ooxml import locator
    assert locator(book, sheet, sheet.cells["B2"]).series_key == "B"
    assert not check_grim(".34", 3, sheet.cells["B2"]).feasible
    assert check_grimmer(".58", 3, sheet.cells["B2"]).feasible


def test_structural_and_jats_author_deposited_binding():
    case = _fixture()
    archive = case["wwpdb"][0]
    observations = evaluate_structural_observations(archive, rcsb_entry_json={"rcsb_id": "9SYN",
        "pdbx_audit_revision_history": [{"description": "Coordinate replacement"}]})
    assert any(atom.tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM for atom in observations)
    parsed = parse_jats_xml(case["artifacts"]["case_article.nxml"])
    checks = cross_check_jats_vs_tables(parsed, wwpdb_parsed=archive)
    assert len(checks) == 1 and checks[0].tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    unbound = parse_jats_xml(case["artifacts"]["case_article.nxml"].replace(b"<th>9SYN</th>", b"<th>other</th>"))
    assert cross_check_jats_vs_tables(unbound, wwpdb_parsed=archive) == []


def test_fetch_allowlist_redirect_challenge_and_legacy_guard():
    with pytest.raises(ValueError, match="E_OFFICIAL_HTTPS_HOST_REQUIRED"):
        fetch_official.fetch_url("https://example.org/unofficial")

    class Response:
        status, headers = 200, {"Content-Type": "text/html"}
        def __init__(self, url="https://api.crossref.org/challenge"):
            self.url = url
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def geturl(self): return self.url
        def read(self): return b"<html><title>Client Challenge</title></html>"

    result = fetch_official.fetch_url("https://api.crossref.org/challenge", opener=lambda request, timeout: Response())
    assert result["reason"] == "HTML_JS_ANTI_BOT_CHALLENGE"
    with pytest.raises(ValueError, match="REDIRECT_HOST_BLOCKED"):
        fetch_official.fetch_url("https://api.crossref.org/redirect", opener=lambda request, timeout: Response("https://example.org/landed"))
    assert fetch_official._springer_urls("10.1038/nature00001", 2) == []
    assert fetch_official._springer_urls("10.1038/s41586-099-00003-0", 1)[0].endswith("41586_2099_3_MOESM1_ESM.xlsx")


def test_cli_ingest_probe_certify(tmp_path):
    case = _fixture()
    source = tmp_path / "source"
    source.mkdir()
    for name, raw in case["artifacts"].items():
        if name.endswith(".xlsx"):
            (source / name).write_bytes(raw)
    assert main(["ingest", "--input", str(source), "--out", str(tmp_path / "corpus")]) == 0
    assert main(["probe", "--corpus", str(tmp_path / "corpus"), "--out", str(tmp_path / "probe.json")]) == 0
    assert main(["certify", "--corpus", str(tmp_path / "corpus"), "--out", str(tmp_path / "audit")]) == 0
    assert (tmp_path / "audit" / "verify.py").is_file()


def test_empty_corpus_is_honest_t0():
    result = probe(ingest({}))
    assert result.atoms[0].tier == ForensicTier.T0_NO_DATA_OR_EMPTY


def test_tier_honesty_t0_t2_t3_survive_certify_and_verify():
    empty = ingest({})
    assert certify_and_verify(empty, probe(empty)).tier == ForensicTier.T0_NO_DATA_OR_EMPTY
    assert certify_and_verify(empty, ProbeResult("empty")).tier == ForensicTier.T0_NO_DATA_OR_EMPTY
    non_empty = ingest({"a.json": b"{}"})
    t2_atom = EvidenceAtom("rev", "COORDINATE_REVISION", ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM, basis="fact")
    t3_atom = EvidenceAtom("ben", "TABLE_VS_ARCHIVE", ForensicTier.T3_EXPLAINED_BENIGN_PATTERN, basis="fact")
    assert certify_and_verify(non_empty, ProbeResult("p", (t2_atom,))).tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert certify_and_verify(non_empty, ProbeResult("p", (t3_atom,))).tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN
    assert certify_and_verify(non_empty, ProbeResult("p", (t2_atom, t3_atom))).tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert certify_and_verify(non_empty, ProbeResult("p", metadata={"tier": "T2_OFFICIAL_REVISION_OR_ERRATUM"})).tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert certify_and_verify(non_empty, ProbeResult("p", metadata={"tier": "T3_EXPLAINED_BENIGN_PATTERN"})).tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN
    t2_ret = EvidenceAtom("ret", "OFFICIAL_CORRECTION", ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM,
                          metrics={"event_type": "RETRACTION"}, basis="fact")
    t5_dup = EvidenceAtom("dup", "TABLE_VS_ARCHIVE", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, basis="fact")
    res_ret = certify_and_verify(non_empty, ProbeResult("p", (t2_ret, t5_dup)))
    assert res_ret.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert res_ret.details["revision_status"] == "RETRACTED"
    assert len(res_ret.details["official_events"]) == 1


def test_benign_only_corpus_preserves_t3_in_probe_and_certify():
    case = _fixture()
    corpus = ingest({"benign.xlsx": case["artifacts"]["case_benign_shared_control.xlsx"]})
    result = probe(corpus)
    certified = certify_and_verify(corpus, result)
    assert certified.integrity_passed
    assert certified.tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN


def test_digest_map_manifest_does_not_raise_keyerror():
    raw = b'{"x":1}'
    manifest = json.dumps({"artifacts": {"a.json": sha256(raw).hexdigest()}}).encode()
    corpus = ingest({"a.json": raw}, manifest_bytes=manifest)
    result = probe(corpus)
    assert result.atoms == () and result.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value


def _mini_xlsx(sheets: dict[str, dict[str, object]]) -> bytes:
    from io import BytesIO
    from xml.etree import ElementTree as ET
    from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    out, book, rels = BytesIO(), ET.Element("workbook", xmlns=ns), ET.Element("Relationships", xmlns=pkg)
    members = ET.SubElement(book, "sheets")
    with ZipFile(out, "w", ZIP_DEFLATED) as zf:
        def w(name: str, data: bytes) -> None:
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            zf.writestr(info, data)
        for idx, (name, cells) in enumerate(sheets.items(), 1):
            ET.SubElement(members, "sheet", name=name, sheetId=str(idx), attrib={f"{{{rel}}}id": f"rId{idx}"})
            ET.SubElement(rels, "Relationship", Id=f"rId{idx}", Type=rel + "/worksheet", Target=f"/xl/worksheets/sheet{idx}.xml")
            root = ET.Element("worksheet", xmlns=ns)
            data, rows = ET.SubElement(root, "sheetData"), {}
            for ref, payload in cells.items():
                tok, formula, kind = payload if isinstance(payload, tuple) else (str(payload), None, "n")
                r = int("".join(c for c in ref if c.isdigit()))
                rows.setdefault(r, ET.SubElement(data, "row", r=str(r)))
                c = ET.SubElement(rows[r], "c", r=ref, t=kind)
                if formula is not None:
                    ET.SubElement(c, "f").text = formula
                if kind == "inlineStr":
                    ET.SubElement(ET.SubElement(c, "is"), "t").text = tok
                elif tok is not None:
                    ET.SubElement(c, "v").text = tok
            w(f"xl/worksheets/sheet{idx}.xml", ET.tostring(root))
        w("xl/workbook.xml", ET.tostring(book))
        w("xl/_rels/workbook.xml.rels", ET.tostring(rels))
    return out.getvalue()


def test_mixed_precision_0304_vs_03_never_emits_t6():
    def make_wb(tail):
        src = {"A1": ("idx", None, "inlineStr"), "B1": ("Signal", None, "inlineStr")}
        dst = {"A1": ("idx", None, "inlineStr"), "B1": ("Signal", None, "inlineStr")}
        base = ["1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"]
        for i, tok in enumerate(base, 2):
            src[f"A{i}"], dst[f"A{i}"] = str(i - 1), str(i - 1)
            src[f"B{i}"], dst[f"B{i}"] = tok, tok
        for row, (a_tok, b_tok) in enumerate(tail, 10):
            src[f"A{row}"], dst[f"A{row}"] = str(row - 1), str(row - 1)
            src[f"B{row}"], dst[f"B{row}"] = a_tok, b_tok
        return _mini_xlsx({"raw": src, "pasted": dst})

    res_round = probe(ingest({"mixed_precision.xlsx": make_wb([("0.304", "0.3"), ("0.504", "0.5")])}))
    assert res_round.obligations == ()
    cert_round = certify_and_verify(ingest({"mixed_precision.xlsx": make_wb([("0.304", "0.3"), ("0.504", "0.5")])}), res_round)
    assert cert_round.tier != ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert_round.details["claim_outcomes"][0]["formal_status"] == "NOT_REQUIRED"

    res_real = probe(ingest({"genuine_with_integer_anchor.xlsx": make_wb([("0.3000", "0.9000"), ("0.5000", "0.1000")])}))
    eps_by_family = {ob.family: ob.eps_str for ob in res_real.obligations}
    assert eps_by_family.get("monotone_inversion") == "1/1000"
    assert eps_by_family.get("contiguous_upper_clip") == "1/10000"


def test_r2_s3_f3_null_graphql_nonpolymer_payload_does_not_abort_probe():
    case = _fixture()
    artifacts = {
        "9v2x_nonpolymer.json": b'{"data": {"entry": null}}',
        "bad_nonpolymer.json": b"null",
        "case_ooxml_farkas_src.xlsx": case["artifacts"]["case_ooxml_farkas_src.xlsx"],
        "case_ooxml_farkas_dst.xlsx": case["artifacts"]["case_ooxml_farkas_dst.xlsx"],
    }
    res = probe(ingest(artifacts))
    assert any(atom.atom_kind == "aligned_sparse_diff" and atom.metrics["diff_count"] == 2
               for atom in res.atoms)


def test_malformed_xlsx_and_xml_emit_t4_and_continue():
    case = _fixture()
    artifacts = {
        "broken.xlsx": b"not-a-zip",
        "broken_validation.xml": b"<wwPDB-validation-information><unclosed>",
        "broken_article.nxml": b"<article><unclosed>",
        "case_ooxml_farkas_src.xlsx": case["artifacts"]["case_ooxml_farkas_src.xlsx"],
        "case_ooxml_farkas_dst.xlsx": case["artifacts"]["case_ooxml_farkas_dst.xlsx"],
    }
    result = probe(ingest(artifacts))
    obstacles = [atom for atom in result.atoms if atom.atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"]
    assert {atom.metrics["artifact"] for atom in obstacles} == {"broken.xlsx", "broken_validation.xml", "broken_article.nxml"}
    assert all(atom.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE
               and atom.basis == "fact" and "error" in atom.payload for atom in obstacles)
    assert any(atom.atom_kind == "aligned_sparse_diff" and atom.metrics["diff_count"] == 2
               for atom in result.atoms)
