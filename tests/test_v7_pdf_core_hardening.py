import ast
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pytest

from qedcheck import (
    EvidenceAtom,
    ForensicTier,
    ProbeResult,
    SealedCorpus,
    certify_and_verify,
    cli,
    ingest,
    probe,
    select_probe_packs,
    verify_probe_pack_compliance,
)
from qedcheck.core.bundle import build_zero_trust_bundle, write_bundle
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.obligations import compile_formal_obligations
from qedcheck.core.schema import canonical_json
from qedcheck.probes.bio_ooxml_jats_pdb import BioOoxmlJatsPdbProbePack
from qedcheck.probes.pdf_forensics import (
    PdfForensicsProbePack,
    extract_pdf_artifacts,
    prepare_pdf_artifacts,
    scan_pdf_vectors_json,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"


def _build_pdf(cmds: list[str], *, width: int = 600, height: int = 400) -> bytes:
    stream = ("\n".join(cmds) + "\n").encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".encode("ascii"),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _assert_roundtrip(corpus: SealedCorpus, res: ProbeResult) -> None:
    for atom in res.atoms:
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token
    for ob in res.obligations:
        for loc in (*ob.src_locators, *ob.dst_locators, *ob.axis_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token


def test_v7_ratchets_stdlib_lf_and_line_caps():
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    stdlib_strict = {
        SRC / "api.py",
        SRC / "cli.py",
        SRC / "core" / "bundle.py",
        SRC / "probes" / "pdf_forensics" / "policy.py",
        SRC / "probes" / "pdf_forensics" / "vector_checks.py",
    }
    for path in SRC.rglob("*.py"):
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        lines = raw.decode("utf-8").splitlines()
        limit = 280 if path == SRC / "cli.py" else 350
        assert len(lines) <= limit, (path, len(lines))
        if path in stdlib_strict or path.parent == SRC / "core":
            tree = ast.parse(raw.decode("utf-8"), filename=str(path))
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                for name in names:
                    assert name.split(".")[0] in allowed, (path, name)


def test_bug01_nonempty_manifest_sha256_on_direct_ingest_and_sealed_corpus(tmp_path):
    for label, make_corpus in (
        ("ingest-nonempty", lambda: ingest({"note.txt": b"observation\n"})),
        ("ingest-empty", lambda: ingest({})),
        ("sealed-nonempty", lambda: SealedCorpus({"note.txt": b"observation\n"})),
        ("sealed-empty", lambda: SealedCorpus({})),
    ):
        corpus = make_corpus()
        out_dir = tmp_path / label
        probe_res = probe(corpus, probe_packs="auto")
        cert = certify_and_verify(corpus, probe_res, mode="integrity", out_dir=out_dir)
        assert cert.integrity_passed is True
        m_sha = cert.details["manifest_sha256"]
        assert len(m_sha) == 64 and all(c in "0123456789abcdef" for c in m_sha)
        cm_raw = (out_dir / "corpus_manifest.json").read_bytes()
        assert sha256(cm_raw).hexdigest() == m_sha
        manifest_json = json.loads((out_dir / "MANIFEST.json").read_text(encoding="utf-8"))
        assert manifest_json["manifest_sha256"] == m_sha
        assert manifest_json["corpus"]["manifest"]["manifest_sha256"] == m_sha
        cert_json = json.loads((tmp_path / f"{label}.certification_result.json").read_text(encoding="utf-8"))
        assert cert_json["manifest_sha256"] == m_sha
        snap = json.loads((out_dir / "claim_outcomes.json").read_text(encoding="utf-8"))
        assert snap["stage"] == "pre_formal_snapshot"
        proc = subprocess.run([sys.executable, str(out_dir / "verify.py")], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stdout + proc.stderr

    # Also verify direct build_zero_trust_bundle on SealedCorpus passes verify.py
    sc = SealedCorpus({"a.json": b'{"v":1}'})
    bdir = write_bundle(build_zero_trust_bundle(sc, ProbeResult("s"), compile_formal_obligations(())), tmp_path / "direct")
    assert subprocess.run([sys.executable, str(bdir / "verify.py")], capture_output=True, text=True, check=False).returncode == 0
    (bdir / "corpus_manifest.json").write_bytes(b"{}")
    assert subprocess.run([sys.executable, str(bdir / "verify.py")], capture_output=True, text=True, check=False).returncode != 0


def test_bug03_no_empty_bio_corpus_pollution_and_supports_corpus():
    pack = BioOoxmlJatsPdbProbePack()
    tex_corpus = ingest({"paper.tex": b"\\section{Intro}\nClean text.\n", "fig.pdf": b"%PDF-1.4\n"})
    assert pack.supports_corpus(tex_corpus) is False
    assert pack.supports_corpus(ingest({"sheet.xlsx": b"PK\x03\x04"})) is True
    assert pack.supports_corpus(SealedCorpus({"alias.bin": b"{}"}, manifest={"relations": [{"source_ref": "alias.bin"}]})) is True
    assert select_probe_packs(tex_corpus, pack_selector="auto") == ("arxiv_tex_math", "pdf_forensics")

    bio_res = pack.probe(tex_corpus)
    assert bio_res.atoms == ()
    assert bio_res.metadata["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value

    all_res = probe(tex_corpus, probe_packs="all")
    assert not any(a.atom_kind == "EMPTY_BIO_CORPUS" for a in all_res.atoms)
    assert all_res.atoms == ()

    comp = verify_probe_pack_compliance(pack)
    assert comp.passed is True and all(comp.checks.values()) and len(comp.checks) == 7

    obs_res = pack.probe(ingest({"broken.xlsx": b"not-a-zip"}))
    assert obs_res.atoms[0].atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"
    assert obs_res.metadata["tier"] == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value


def test_cli_companion_metadata_enrichment_and_fail_closed_tamper(tmp_path, capsys):
    src_dir = tmp_path / "src_paper"
    src_dir.mkdir()
    tex = b"Inline ref https://doi.org/10.1000/missing-404\nCheck lo=12, hi=7.\n"
    (src_dir / "paper.tex").write_bytes(tex)
    sealed_dir = tmp_path / "sealed"
    assert cli.main(["ingest", "--input", str(src_dir), "--out", str(sealed_dir)]) == 0
    capsys.readouterr()

    # Add root-level citations_metadata.json & raw_files-level paper_claims.json after ingest
    meta = {"10.1000/missing-404": {"status": "not_found", "authoritative": True, "source": "crossref"}}
    (sealed_dir / "citations_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    tex_sha = sha256(tex).hexdigest()
    claims = {"claims": [{"claim_id": "clm-1", "family": "bound_gap",
                          "lo_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L2@9:11", "raw_token": "12"},
                          "hi_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L2@16:17", "raw_token": "7"},
                          "eps_str": "0"}]}
    (sealed_dir / "raw_files" / "paper_claims.json").write_text(json.dumps(claims), encoding="utf-8")

    assert cli.main(["probe", "--corpus", str(sealed_dir), "--packs", "all"]) == 0
    probed = json.loads(capsys.readouterr().out)
    kinds = {a["atom_kind"] for a in probed["atoms"]}
    assert {"UNRESOLVED_DOI_404", "CLAIM_BOUND_GAP_DISCREPANCY"} <= kinds
    assert "EMPTY_BIO_CORPUS" not in kinds

    cert_dir = tmp_path / "cert"
    assert cli.main(["certify", "--corpus", str(sealed_dir), "--packs", "auto", "--out", str(cert_dir)]) == 0
    cert_out = json.loads(capsys.readouterr().out)
    assert cert_out["integrity_passed"] is True
    assert len(cert_out["details"]["manifest_sha256"]) == 64

    # Tampered original file fails closed with E_CAS_SHA256_MISMATCH
    (sealed_dir / "raw_files" / "paper.tex").write_bytes(tex + b"% tamper\n")
    with pytest.raises(ValueError, match="^E_CAS_SHA256_MISMATCH:paper\\.tex$"):
        cli._read_corpus(sealed_dir)

    # Unexpected non-companion file fails closed
    (sealed_dir / "raw_files" / "paper.tex").write_bytes(tex)
    (sealed_dir / "raw_files" / "rogue.txt").write_bytes(b"rogue")
    with pytest.raises(ValueError, match="^E_CAS_MANIFEST_INVENTORY_MISMATCH$"):
        cli._read_corpus(sealed_dir)
    (sealed_dir / "raw_files" / "rogue.txt").unlink()

    # Missing original file fails closed with E_CAS_MISSING_ARTIFACT
    (sealed_dir / "raw_files" / "paper.tex").unlink()
    with pytest.raises(ValueError, match="^E_CAS_MISSING_ARTIFACT:paper\\.tex$"):
        cli._read_corpus(sealed_dir)


def test_fn07_fp06a_two_column_booktabs_tables_and_chart_grid_rejection():
    # 1. Two-column PDF with tight spacing + full-width title + booktabs table
    cmds = [
        "BT /F1 12 Tf 140 760 Td (Full Width Study Title Across Columns) Tj ET",
        "BT /F1 9 Tf",
    ]
    for idx in range(10):
        y = 720 - 16 * idx
        cmds.append(f"1 0 0 1 50 {y} Tm (Left col line {idx} alpha beta) Tj")
        cmds.append(f"1 0 0 1 330 {y} Tm (Right col line {idx} gamma delta) Tj")
    cmds.append("ET")
    # Booktabs table (3 horizontal rules, zero vertical lines)
    cmds.extend([
        "0 0 0 RG 1 w",
        "80 500 m 520 500 l S",
        "80 480 m 520 480 l S",
        "80 430 m 520 430 l S",
        "BT /F1 10 Tf",
        "1 0 0 1 90 486 Tm (Model) Tj 1 0 0 1 260 486 Tm (Score) Tj 1 0 0 1 400 486 Tm (Loss) Tj",
        "1 0 0 1 90 462 Tm (Baseline) Tj 1 0 0 1 260 462 Tm (81.2) Tj 1 0 0 1 400 462 Tm (0.42) Tj",
        "1 0 0 1 90 442 Tm (Ours) Tj 1 0 0 1 260 442 Tm (89.5) Tj 1 0 0 1 400 442 Tm (0.21) Tj",
        "ET",
    ])
    twocol_pdf = _build_pdf(cmds, width=600, height=800)
    arts = extract_pdf_artifacts("two_col.pdf", twocol_pdf)
    pages_txt = arts["two_col.pdf_pages.txt"].decode("utf-8")
    assert pages_txt.index("Full Width Study Title") < pages_txt.index("Left col line 9") < pages_txt.index("Right col line 0")
    assert "two_col.pdf_table_p1_t1.csv" in arts
    csv_txt = arts["two_col.pdf_table_p1_t1.csv"].decode("utf-8")
    assert "Model,Score,Loss" in csv_txt and "Ours,89.5,0.21" in csv_txt

    # 2. Algorithm block with 3 horizontal rules must NOT be extracted as a table
    algo_pdf = _build_pdf([
        "0 0 0 RG 1 w",
        "80 350 m 520 350 l S",
        "80 330 m 520 330 l S",
        "80 260 m 520 260 l S",
        "BT /F1 10 Tf 90 336 Td (Algorithm 1 Sample Procedure) Tj 0 -22 Td (1: x = a + b) Tj 0 -16 Td (2: return x) Tj ET",
    ])
    assert not [k for k in extract_pdf_artifacts("algo.pdf", algo_pdf) if k.endswith(".csv")]

    # 3. Sparse chart grid (<35% fill) & plot box overlapping curves must be rejected
    grid_cmds = ["0 0 0 RG 0.5 w"]
    for i in range(6):
        grid_cmds.append(f"{100 + 60 * i} 100 m {100 + 60 * i} 300 l S")
        grid_cmds.append(f"100 {100 + 40 * i} m 400 {100 + 40 * i} l S")
    grid_cmds.append("BT /F1 9 Tf 105 275 Td (0.0) Tj 60 0 Td (1.0) Tj ET")
    grid_pdf = _build_pdf(grid_cmds)
    assert not [k for k in extract_pdf_artifacts("grid.pdf", grid_pdf) if k.endswith(".csv")]


def test_fp06b_fill_between_stroked_legend_and_unlabelled_curves():
    # 1. Closed fill=True fill_between polygon + stroked legend box (3 markers) + unlabelled curve -> 0 FPs
    cmds = [
        "BT /F1 11 Tf 50 370 Td (Training Loss Across Epochs) Tj ET",
        # Closed filled polygon (fill_between band) with 12 points (B = fill+stroke)
        "0.2 0.5 0.8 rg 0.2 0.5 0.8 RG 1 w",
        "100 100 m 120 110 l 140 120 l 160 130 l 180 140 l 200 150 l 200 130 l 180 120 l 160 110 l 140 100 l 120 90 l 100 80 l h B",
        # Stroked legend box containing label + 3 red markers
        "0 0 0 RG 1 w 380 300 140 50 re S",
        "BT /F1 10 Tf 420 325 Td (LegendSeries) Tj ET",
        "1 0 0 RG 1 w",
    ]
    for lx in (392, 400, 408):
        cmds.append(f"{lx - 2} 325 m {lx + 2} 325 l S")
        cmds.append(f"{lx} 323 m {lx} 327 l S")
    # 10 purple crosshairs lying on the upper boundary of the fill_between band
    cmds.append("0.6 0 0.6 RG 1 w")
    for i in range(10):
        mx, my = 105 + 10 * i, 102.5 + 5 * i
        cmds.append(f"{mx - 2:.1f} {my:.1f} m {mx + 2:.1f} {my:.1f} l S")
        cmds.append(f"{mx:.1f} {my - 2:.1f} m {mx:.1f} {my + 2:.1f} l S")
    fp_arts = prepare_pdf_artifacts({"fp_plot.pdf": _build_pdf(cmds)})
    vec = json.loads(fp_arts["fp_plot.pdf_vectors.json"].decode("utf-8"))
    page = vec["pages"][0]
    assert page["curves"] == []  # fill_between polygon must NOT be extracted as data curve
    red_markers = [m for m in page["markers"] if m["color"] == "1.000,0.000,0.000"]
    assert red_markers == []  # all 3 markers inside stroked legend box dropped
    assert probe(ingest(fp_arts), probe_packs=("pdf_forensics",)).atoms == ()

    # 2. Unlabelled distinct-color curve + markers (no sim-vs-anal labels) -> 0 FPs
    unlabelled_vec = json.dumps({
        "schema": "QEDCHECK_PDF_VECTORS_V1",
        "pages": [{"page": 1, "has_sim_vs_anal_labels": False,
                   "curves": [{"color": "0.000,0.000,1.000", "points": [[0, 0], [10, 0], [20, 0], [30, 0], [40, 0]]}],
                   "markers": [{"color": "0.500,0.000,0.500", "x": float(4 * i), "y": 0.0} for i in range(10)]}],
    }).encode("utf-8")
    assert scan_pdf_vectors_json("unlbl.pdf_vectors.json", unlabelled_vec) == []

    # 3. Positive control: sim-vs-anal labels + distinct-color curve + markers -> 1 T5 finding
    labelled_vec = unlabelled_vec.replace(b'"has_sim_vs_anal_labels": false', b'"has_sim_vs_anal_labels": true')
    assert [a.atom_kind for a in scan_pdf_vectors_json("lbl.pdf_vectors.json", labelled_vec)] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]


def test_fp05c_fn08b_pdf_wrapped_dois_markers_templates_arxiv_anachronisms(tmp_path):
    pages_txt = (
        "# source_pdf=paper.pdf sha256=" + ("0" * 64) + "\n"
        "%% PAGE 1\n"
        "Valid wrapped DOI 1: doi: 10.1000/\n"
        "demo-999-0001_11.\n"
        "Valid wrapped DOI 2: 10.1000/demo-999-\n"
        "0001_12.\n"
        "Wrapped 404 DOI: doi: 10.1000/\n"
        "missing-404.\n"
        "Valid 2019 arXiv: ArXiv, abs/1910.00001, 2019.\n"
        "Overflow arXiv: ArXiv, abs/2405.99999, 2024.\n"
        "Invalid month arXiv: arXiv:2413.00001.\n"
        "Wrapped 404 arXiv: ArXiv,\n"
        "abs/2501.00099, 2025.\n"
        "Anachronism 1: Optimal brain damage. arXiv, 1989.\n"
        "Anachronism 2: Classical work. arXiv preprint 1990.\n"
        "Wrapped anachronism: Weak supervision. ArXiv,\n"
        "1976.\n"
        "Unresolved cites: CIFAR-10 (?) and [?] and Table ??.\n"
        "Template leaks: try_pack( MASK33 ), PLEASE FILL IN CAPTION HERE, Ambitious AI Researcher.\n"
    ).encode("utf-8")
    meta = json.dumps({
        "10.1000/demo-999-0001_11": {"status": "found", "authoritative": True, "source": "crossref"},
        "10.1000/missing-404": {"status": "not_found", "authoritative": True, "source": "crossref"},
        "10.48550/arxiv.2501.00099": {"status": "not_found", "source": "arxiv"},
    }).encode("utf-8")

    corpus = ingest({"paper.pdf_pages.txt": pages_txt, "citations_metadata.json": meta})
    res = probe(corpus, probe_packs=("pdf_forensics",))
    by_kind: dict[str, list[EvidenceAtom]] = {}
    for atom in res.atoms:
        by_kind.setdefault(atom.atom_kind, []).append(atom)

    assert "INVALID_OR_PLACEHOLDER_DOI" not in by_kind
    assert [a.metrics["doi"] for a in by_kind["UNRESOLVED_DOI_404"]] == ["10.1000/missing-404"]
    assert len(by_kind["UNRESOLVED_COMPILED_CITATION_MARKER"]) == 3
    assert len(by_kind["UNREPLACED_TEMPLATE_PLACEHOLDER"]) == 3
    arxiv_reasons = {a.metrics["arxiv_id"]: a.metrics["reason"] for a in by_kind["INVALID_OR_UNRESOLVED_ARXIV_ID"]}
    assert arxiv_reasons == {
        "2405.99999": "arxiv_sequence_overflow",
        "2413.00001": "arxiv_invalid_month",
        "2501.00099": "arxiv_not_found",
    }
    assert sorted(a.metrics["year"] for a in by_kind["ANACHRONISTIC_PREPRINT_VENUE"]) == ["1976", "1989", "1990"]
    _assert_roundtrip(corpus, res)
    assert check_lexical_neutrality(canonical_json(res)) == []

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "pdf-hygiene")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
