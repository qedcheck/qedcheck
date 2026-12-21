import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

import pytest

from qedcheck import (
    ForensicTier,
    certify_and_verify,
    cli,
    discover_probe_packs,
    ingest,
    probe,
    select_probe_packs,
    verify_probe_pack_compliance,
)
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.schema import canonical_json
from qedcheck.probes.arxiv_tex_math import (
    is_grimmer_possible,
    scan_grimmer_inconsistencies,
    scan_regression_consistency,
)
from qedcheck.probes.pdf_forensics import (
    PdfForensicsProbePack,
    prepare_pdf_artifacts,
    scan_pdf_vectors_json,
)


def _build_vector_pdf(
    text_lines: list[str],
    *,
    same_color: bool = False,
    legend_outlier: bool = False,
) -> bytes:
    cmds = ["BT", "/F1 12 Tf", "50 360 Td"]
    for idx, line in enumerate(text_lines):
        if idx > 0:
            cmds.append("0 -18 Td")
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        cmds.append(f"({escaped}) Tj")
    cmds.append("ET")

    # Blue analytical curve: 11 vertices from (100, 100) to (300, 200)
    cmds.append("0 0 1 RG 1 w")
    pts = [(100 + 20 * i, 100 + 10 * i) for i in range(11)]
    cmds.append(f"{pts[0][0]} {pts[0][1]} m " + " ".join(f"{x} {y} l" for x, y in pts[1:]) + " S")

    # 10 crosshair (+) markers lying directly on the curve segments
    mk_color = "0 0 1 RG" if same_color else "0.5 0 0.5 RG"
    cmds.append(f"{mk_color} 1 w")
    markers = [(110 + 20 * i, 105 + 10 * i) for i in range(10)]
    if legend_outlier:
        markers.append((150, 150))  # ~22.36 pt perpendicular to curve at x=150 (y=125)
    for mx, my in markers:
        cmds.append(f"{mx - 2:.1f} {my:.1f} m {mx + 2:.1f} {my:.1f} l S")
        cmds.append(f"{mx:.1f} {my - 2:.1f} m {mx:.1f} {my + 2:.1f} l S")

    stream = ("\n".join(cmds) + "\n").encode("ascii")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 400] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _assert_all_locators_roundtrip(corpus, atoms, obs) -> None:
    for atom in atoms:
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token
    for ob in obs:
        for loc in (*ob.src_locators, *ob.dst_locators, *ob.axis_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token


def test_grimmer_exact_integer_parity_and_end_to_end(tmp_path):
    assert is_grimmer_possible(10, "3.50", "0.70") is False
    assert is_grimmer_possible(10, "3.50", "0.62") is False  # rejected by odd/even sum-of-squares parity
    assert is_grimmer_possible(10, "3.50", "0.71") is True
    assert is_grimmer_possible(5, "2.40", "1.02") is True   # exact population SD of [1, 2, 2, 3, 4]

    pop_csv = b"Group,N,Mean,SD\nPop,5,2.40,1.02\n"
    unit_csv = b"N,Latency (ms),SD\n10,3.50,0.70\n"
    unit_mean_csv = b"N,Mean (ms),SD (ms)\n10,3.50,0.70\n"
    assert scan_grimmer_inconsistencies("pop.csv", pop_csv) == ([], [])
    assert scan_grimmer_inconsistencies("lat.csv", unit_csv) == ([], [])
    assert scan_grimmer_inconsistencies("lat2.csv", unit_mean_csv) == ([], [])

    tex = b"\\section{Stats}\nSubgroup A had $N = 10$, $M = 3.50$, $\\mathrm{SD} = 0.62$.\n"
    csv_raw = b"Group,N,Mean,SD\nBad,10,3.50,0.70\nOk,10,3.50,0.71\n"
    corpus = ingest({"paper.tex": tex, "grimmer.csv": csv_raw})
    res = probe(corpus, probe_packs="auto")
    grimmer_atoms = [a for a in res.atoms if a.atom_kind == "GRIMMER_SD_INCONSISTENCY"]
    assert len(grimmer_atoms) == 2
    assert {a.payload["rel_path"] for a in grimmer_atoms} == {"paper.tex", "grimmer.csv"}
    _assert_all_locators_roundtrip(corpus, res.atoms, res.obligations)
    assert check_lexical_neutrality(canonical_json(res)) == []

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "grimmer-bundle")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def test_regression_and_ci_consistency_and_controls(tmp_path):
    bad_csv = (
        "Variable,Beta,SE,t,95% CI Lower,95% CI Upper\n"
        "bad_t,0.50,0.10,1.20,0.30,0.70\n"
        "inv_ci,0.50,0.10,5.00,0.80,0.20\n"
        "out_ci,0.90,0.10,9.00,0.10,0.45\n"
        "nar_ci,0.50,0.20,2.50,0.45,0.55\n"
    ).encode("utf-8")
    corpus = ingest({"reg_bad.csv": bad_csv})
    res = probe(corpus, probe_packs="auto")
    kinds = {a.atom_kind for a in res.atoms}
    assert kinds == {
        "REGRESSION_T_STAT_DISCREPANCY",
        "CONFIDENCE_INTERVAL_INVERSION",
        "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY",
        "CONFIDENCE_INTERVAL_WIDTH_DISCREPANCY",
    }
    ob_families = sorted(ob.family for ob in res.obligations)
    assert ob_families == ["bound_gap", "bound_gap", "linear_sum"]
    _assert_all_locators_roundtrip(corpus, res.atoms, res.obligations)
    assert check_lexical_neutrality(canonical_json(res)) == []

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "reg-bundle")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    clean_ols = b"Variable,Beta,SE,t,95% CI Lower,95% CI Upper\nx1,0.50,0.10,5.00,0.30,0.70\n"
    clean_small_df = b"Variable,Beta,SE,t,95% CI\ndf1,1.00,0.10,10.00,[-0.27, 2.27]\n"
    clean_or = b"Exposure,OR,SE,95% CI\nDrug,1.10,0.50,[0.80, 1.51]\n"
    for name, raw in (("ols.csv", clean_ols), ("smalldf.csv", clean_small_df), ("or.csv", clean_or)):
        assert scan_regression_consistency(name, raw) == ([], [])
    clean_res = probe(ingest({"ols.csv": clean_ols, "smalldf.csv": clean_small_df, "or.csv": clean_or}), probe_packs="auto")
    assert clean_res.atoms == ()
    assert clean_res.obligations == ()


def test_pdf_extraction_vector_zero_residual_legend_outlier_compliance_and_cli(tmp_path):
    assert "pdf_forensics" in discover_probe_packs()
    pos_pdf = _build_vector_pdf(["Simulation vs Analytical", "$N = 12$, $M = 3.45$"], same_color=False, legend_outlier=True)
    neg_pdf = _build_vector_pdf(["Measured curve", "$N = 12$, $M = 3.42$"], same_color=True, legend_outlier=False)

    pos_artifacts = prepare_pdf_artifacts({"fig.pdf": pos_pdf})
    assert {"fig.pdf", "fig.pdf_pages.txt", "fig.pdf_vectors.json"} <= set(pos_artifacts)
    pos_corpus = ingest(pos_artifacts)
    assert select_probe_packs(pos_corpus, pack_selector="auto") == ("arxiv_tex_math", "pdf_forensics")

    pos_res = probe(pos_corpus, probe_packs="auto")
    by_kind = {a.atom_kind: a for a in pos_res.atoms}
    assert {"VECTOR_MARKER_CURVE_ZERO_RESIDUAL", "GRIM_MEAN_INCONSISTENCY"} <= set(by_kind)
    vec_atom = by_kind["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]
    assert vec_atom.metrics["inlier_count"] == 10
    assert vec_atom.metrics["inlier_fraction"] == pytest.approx(10 / 11, abs=1e-5)
    assert vec_atom.metrics["max_residual_pt"] >= 20.0
    assert vec_atom.metrics["distinct_color"] is True
    _assert_all_locators_roundtrip(pos_corpus, pos_res.atoms, pos_res.obligations)
    assert check_lexical_neutrality(canonical_json(pos_res)) == []

    bundle_dir = tmp_path / "pdf-bundle"
    cert = certify_and_verify(pos_corpus, pos_res, mode="integrity", out_dir=bundle_dir)
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    verify_tree = ast.parse((bundle_dir / "verify.py").read_text(encoding="utf-8"))
    for node in ast.walk(verify_tree):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        for name in names:
            assert name.split(".")[0] in sys.stdlib_module_names, name

    # Negative vector control: same-color curve + markers without sim-vs-anal labels -> 0 findings
    neg_artifacts = prepare_pdf_artifacts({"neg.pdf": neg_pdf})
    neg_corpus = ingest(neg_artifacts)
    neg_res = probe(neg_corpus, probe_packs="auto")
    assert neg_res.atoms == ()

    # Direct same-color vector check gating
    same_color_no_lbl = json.dumps({
        "schema": "QEDCHECK_PDF_VECTORS_V1",
        "pages": [{"page": 1, "has_sim_vs_anal_labels": False,
                   "curves": [{"color": "0.000,0.000,1.000", "points": [[0, 0], [10, 0], [20, 0], [30, 0], [40, 0]]}],
                   "markers": [{"color": "0.000,0.000,1.000", "x": float(3 * i), "y": 0.0} for i in range(12)]}],
    }).encode("utf-8")
    assert scan_pdf_vectors_json("same.pdf_vectors.json", same_color_no_lbl) == []

    # Tampered source_pdf_sha256 -> fail-closed T4 obstacle
    tampered_vec = pos_artifacts["fig.pdf_vectors.json"].replace(
        sha256(pos_pdf).hexdigest().encode("ascii"), b"0" * 64, 1
    )
    tamper_res = probe(ingest({"fig.pdf": pos_pdf, "fig.pdf_vectors.json": tampered_vec}), probe_packs=("pdf_forensics",))
    assert [a.atom_kind for a in tamper_res.atoms] == ["PROBE_ENVIRONMENT_OBSTACLE"]
    assert tamper_res.atoms[0].tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE

    # L1-L4 compliance check on PdfForensicsProbePack
    comp = verify_probe_pack_compliance(PdfForensicsProbePack(), positive_corpus=pos_corpus, negative_corpus=neg_corpus)
    assert comp.passed is True
    assert all(comp.checks.values()) and len(comp.checks) == 7

    # CLI extract-pdf + probe + ingest/certify --extract-pdf end-to-end
    raw_dir = tmp_path / "raw_pdfs"
    raw_dir.mkdir()
    pdf_file = raw_dir / "fig.pdf"
    pdf_file.write_bytes(pos_pdf)
    sealed_dir, sealed_from_dir, ing_dir, cert_dir = (
        tmp_path / "sealed_pdf", tmp_path / "sealed_pdf_dir", tmp_path / "ing_pdf", tmp_path / "cert_pdf",
    )
    probe_out = tmp_path / "cli_probe.json"
    assert cli.main(["extract-pdf", "--input", str(pdf_file), "--out", str(sealed_dir)]) == 0
    assert (sealed_dir / "corpus_manifest.json").is_file()
    assert (sealed_dir / "raw_files" / "fig.pdf_vectors.json").is_file()
    assert cli.main(["extract-pdf", "--input", str(raw_dir), "--out", str(sealed_from_dir)]) == 0
    assert (sealed_from_dir / "raw_files" / "fig.pdf_pages.txt").is_file()
    assert cli.main(["probe", "--corpus", str(sealed_dir), "--packs", "auto", "--out", str(probe_out)]) == 0
    cli_probed = json.loads(probe_out.read_text(encoding="utf-8"))
    assert "VECTOR_MARKER_CURVE_ZERO_RESIDUAL" in {a["atom_kind"] for a in cli_probed["atoms"]}

    direct_out = tmp_path / "direct_probe.json"
    assert cli.main(["probe", "--corpus", str(raw_dir), "--extract-pdf", "--packs", "auto", "--out", str(direct_out)]) == 0
    assert "VECTOR_MARKER_CURVE_ZERO_RESIDUAL" in {a["atom_kind"] for a in json.loads(direct_out.read_text(encoding="utf-8"))["atoms"]}
    assert cli.main(["ingest", "--input", str(raw_dir), "--extract-pdf", "--out", str(ing_dir)]) == 0
    assert (ing_dir / "raw_files" / "fig.pdf_pages.txt").is_file()
    assert cli.main(["certify", "--corpus", str(raw_dir), "--extract-pdf", "--packs", "auto", "--out", str(cert_dir)]) == 0
    assert (cert_dir / "verify.py").is_file()


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay opt-in")
def test_offline_docker_formal_e2e_v6_regression_ci_and_pdf_grim(tmp_path):
    reg_csv = (
        "Variable,Beta,SE,t,95% CI Lower,95% CI Upper\n"
        "x1,0.50,0.10,1.20,0.30,0.70\n"
        "x2,0.90,0.10,9.00,0.10,0.45\n"
    ).encode("utf-8")
    pdf_pages = (
        "# source_pdf=paper.pdf sha256=" + ("0" * 64) + "\n"
        "%% PAGE 1\n"
        "Group A had N = 12, M = 3.45.\n"
    ).encode("utf-8")
    corpus = ingest({"reg.csv": reg_csv, "paper.pdf_pages.txt": pdf_pages})
    assert select_probe_packs(corpus, pack_selector="auto") == ("arxiv_tex_math", "pdf_forensics")

    probe_res = probe(corpus, probe_packs="auto")
    assert sorted(ob.family for ob in probe_res.obligations) == ["bound_gap", "grim", "linear_sum"]
    assert len(probe_res.obligations) == 3

    cert = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "docker-v6")
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert.integrity_passed is True
    assert cert.formal_verified is True
    assert cert.details["mutation"] == "REJECTED"
    assert cert.details["formal_replay"] == "PASS"
    assert check_lexical_neutrality(cert.details["compliance_summary"]) == []

    by_solver = {}
    for receipt in cert.solver_receipts:
        by_solver.setdefault(receipt.obligation_id, {})[receipt.solver] = receipt.state.value.lower()
    assert len(by_solver) == 3
    for oid, verdicts in by_solver.items():
        assert verdicts == {"z3": "unsat", "cvc5": "unsat"}, (oid, verdicts)
