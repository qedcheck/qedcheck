from __future__ import annotations

import json
import math
import time
from typing import Any

import pytest

from qedcheck import ForensicTier, api, ingest
from qedcheck.core.extractors import extract_token
from qedcheck.probes.pdf_forensics import extract_pdf_artifacts, prepare_pdf_artifacts
from qedcheck.probes.pdf_forensics.vector_checks import _dedup_markers, scan_pdf_vectors_json
from qedcheck.probes.pdf_forensics.vector_extract import _chain_lines, _extract_crosshairs


def _build_pdf(cmds: list[str], *, width: int = 612, height: int = 792) -> bytes:
    stream = ("\n".join(cmds) + "\n").encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".encode("ascii"),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream\nendobj\n",
    ]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _probe_tex(text: str) -> list[Any]:
    res = api.probe(ingest({"paper.tex": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a for a in res.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]


def _probe_pdf_txt(text: str) -> list[Any]:
    raw = text.encode("utf-8")
    res = api.probe(ingest({"paper.pdf_pages.txt": raw}), probe_packs=("pdf_forensics",))
    for a in res.atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token
    return [a for a in res.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]


def test_issue13_spatial_hash_exact_parity_and_linear_scaling():
    # Exact parity vs O(M^2) reference on segments crossing 0.125 pt cell boundaries
    segs = [
        ((0.00, 0.00), (0.12, 0.00)),
        ((0.18, 0.00), (0.31, 0.00)),  # crosses 0.125 & 0.25 boundaries (gap 0.06 <= 0.1)
        ((0.39, 0.00), (0.50, 0.00)),
        ((0.55, 0.00), (0.70, 0.00)),
        ((0.75, 0.00), (0.90, 0.00)),
        ((10.0, 10.0), (11.0, 10.0)),  # disjoint short chain (<5 pts, must be dropped)
        ((11.05, 10.0), (12.0, 10.0)),
    ]
    res = _chain_lines({"0.000,0.000,1.000": segs})
    assert len(res) == 1 and len(res[0]["points"]) == 6
    assert res[0]["points"][0] == [0.0, 0.0] and res[0]["points"][-1] == [0.9, 0.0]

    # 12,000 single-color segments must chain in well under 2s (was >60s O(M^2))
    dense_segs = [((float(i) * 0.5, float(i % 7) * 0.01), (float(i + 1) * 0.5, float((i + 1) % 7) * 0.01)) for i in range(12_000)]
    t0 = time.perf_counter()
    dense_curves = _chain_lines({"0.000,0.000,0.000": dense_segs})
    assert time.perf_counter() - t0 < 2.0
    assert len(dense_curves) == 1 and len(dense_curves[0]["points"]) == 2000

    # Crosshair spatial hash matches boundary-crossing pairs (<1.2 pt across 2.0 pt grid line)
    xh_lines = [
        {"stroke": True, "stroking_color": (1.0, 0.0, 0.0), "pts": [(1.9, 5.0), (5.9, 5.0)]},
        {"stroke": True, "stroking_color": (1.0, 0.0, 0.0), "pts": [(4.1, 3.0), (4.1, 7.0)]},
    ]
    markers = _extract_crosshairs(xh_lines)
    assert len(markers) == 1 and markers[0]["kind"] == "cross" and abs(markers[0]["x"] - 4.0) <= 0.1

    # Reverse-scan _dedup_markers preserves exact behavior and scales linearly
    pts = [(float(i) * 0.25, 1.0) for i in range(400)]
    dedup = _dedup_markers(pts, tol=0.5)
    assert len(dedup) == 134 and dedup[0] == (0.0, 1.0)


def test_issue13_dense_pdf_preserves_text_probes_and_guards_crossing_grids():
    pytest.importorskip("pdfplumber")
    # 1. Dense plot page (6,000 tiny rects + 120x120 crossing grid + incompatible t-test)
    cmds = [
        "BT /F1 10 Tf 1 0 0 1 40 740 Tm (Experiment yielded t(6) = 2.015, p = 0.0137.) Tj ET",
        "0 0 0 rg",
    ]
    for i in range(4500):
        x, y = 40 + (i % 150) * 3, 200 + (i // 150) * 3
        cmds.append(f"{x} {y} 2 2 re f")
    cmds.append("0 0 0 RG 0.5 w")
    for k in range(100):
        cmds.append(f"{40 + k * 5} 40 m {40 + k * 5} 180 l S")
        cmds.append(f"40 {40 + k * 1.4:.1f} m 540 {40 + k * 1.4:.1f} l S")
    pdf_bytes = _build_pdf(cmds)

    t0 = time.perf_counter()
    arts = prepare_pdf_artifacts({"dense.pdf": pdf_bytes})
    pr = api.probe(ingest(arts), probe_packs="auto")
    elapsed = time.perf_counter() - t0
    assert elapsed < 15.0, f"Dense PDF took too long: {elapsed:.2f}s"
    t5 = [a for a in pr.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    assert [a.atom_kind for a in t5] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert t5[0].metrics["decision_reversal"] is True
    vec = json.loads(arts["dense.pdf_vectors.json"].decode("utf-8"))
    assert vec["schema"] == "QEDCHECK_PDF_VECTORS_V1" and vec["pages"][0]["curves"] == [] and vec["pages"][0]["markers"] == []

    # 2. Vector checks skips _dedup_markers cleanly when has_sim_vs_anal_labels is False
    huge_no_lbl = json.dumps({
        "schema": "QEDCHECK_PDF_VECTORS_V1",
        "pages": [{"page": 1, "has_sim_vs_anal_labels": False,
                   "curves": [{"color": "0.000,0.000,1.000", "points": [[0, 0], [10, 0], [20, 0], [30, 0], [40, 0]]}],
                   "markers": [{"color": "1.000,0.000,0.000", "x": float(i), "y": 0.0} for i in range(5000)]}],
    }).encode("utf-8")
    assert scan_pdf_vectors_json("huge.pdf_vectors.json", huge_no_lbl) == []


def test_issue14_wrapped_malformed_doi_reports_next_line_token_without_duplicates():
    # Issue #14 repro (bioRxiv 10.1101/2023.12.30.573730v1 p.25)
    t5 = _probe_pdf_txt("%% PAGE 1\nHalchenko et al. (2019). nipy/nibabel. Zenodo. DOI:\nHttps://Doi. Org/10, 5281.\n")
    assert len(t5) == 1 and t5[0].atom_kind == "INVALID_OR_PLACEHOLDER_DOI"
    assert t5[0].metrics["raw_doi"] == "Https://Doi. Org/10, 5281"
    assert t5[0].metrics["line"] == 3
    assert t5[0].locators[0].coord == "L3@0:25"

    # Wrapped across page header + soft hyphen line still points to exact next-line token
    t5_pg = _probe_pdf_txt("%% PAGE 24\nRef entry. DOI:\n%% PAGE 25\n25\n\u2010\n  Https://Doi. Org/10, 5281. Accessed 2024.\n")
    assert len(t5_pg) == 1 and t5_pg[0].metrics["raw_doi"] == "Https://Doi. Org/10, 5281"
    assert t5_pg[0].metrics["line"] == 6 and t5_pg[0].locators[0].coord == "L6@2:27"

    # No duplicate atoms when next line is also matchable by inline DOI patterns
    t5_dup1 = _probe_pdf_txt("%% PAGE 1\nRef entry. DOI:\nhttp://doi.org/foo\n")
    assert len(t5_dup1) == 1 and t5_dup1[0].metrics["raw_doi"] == "http://doi.org/foo"
    t5_dup2 = _probe_pdf_txt("%% PAGE 1\nRef entry. DOI:\nhttps://doi.org/10.5281/TBD\n")
    assert len(t5_dup2) == 1 and t5_dup2[0].atom_kind == "INVALID_OR_PLACEHOLDER_DOI"

    # Fallback to DOI: when next line is ordinary prose or a new reference
    t5_ref = _probe_pdf_txt("%% PAGE 1\nMissing entry. DOI:\n[2] Smith et al. (2020). Ordinary title.\n")
    assert len(t5_ref) == 1 and t5_ref[0].metrics["raw_doi"] == "DOI:" and t5_ref[0].metrics["line"] == 2
    t5_prose = _probe_pdf_txt("%% PAGE 1\nMissing entry. DOI:\n10. Smith, J. (2020). Another paper.\n")
    assert len(t5_prose) == 1 and t5_prose[0].metrics["raw_doi"] == "DOI:" and t5_prose[0].metrics["line"] == 2

    # Valid 2-line and 3-line wrapped DOI URLs remain clean PASS; broken 3-line flags once
    assert _probe_pdf_txt("%% PAGE 1\nHalchenko et al. DOI:\nhttps://doi.org/10.5281/zenodo.123456\n") == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/\n10.5281/zenodo.1234\n") == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.\norg/10.5281/zenodo.1234\n") == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/10.5281/\nzenodo.1234\n") == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/10.\n5281/zenodo.1234\n") == []
    t5_3brk = _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/\nNot a DOI line.\n")
    assert len(t5_3brk) == 1 and t5_3brk[0].metrics["raw_doi"] == "https://doi.org/" and t5_3brk[0].metrics["line"] == 3
    t5_3tbd = _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/10.5281/\nTBD\n")
    assert len(t5_3tbd) == 1 and t5_3tbd[0].metrics["raw_doi"] == "10.5281/TBD" and t5_3tbd[0].metrics["line"] == 3


def test_issue15_and_homologous_grim_grimmer_numeric_right_boundaries():
    # Issue #15: Rate-GRIM decimal N = 52.5, space-thousands, compact \times must PASS; integer N = 52 must still flag
    assert _probe_tex(r"Of N = 52.5, 91.49\% responded.") == []
    assert _probe_pdf_txt("%% PAGE 1\nOf N = 52.5, 91.49% responded.\n") == []
    assert _probe_tex(r"Of $N=52\times10^3$, 91.49\% responded.") == []
    assert _probe_tex(r"Of $N=52\,\times10^3$, 91.49\% responded.") == []
    assert _probe_pdf_txt("%% PAGE 1\nOf N = 52 000, 91.49% responded.\n") == []
    assert _probe_pdf_txt("%% PAGE 1\n91.49% responded with N = 52 000.\n") == []
    assert _probe_tex(r"Of N = 52,000, 91.49\% responded.") == []
    assert _probe_tex(r"Of N = 52, 000, 91.49\% responded.") == []
    assert _probe_tex(r"Of N = 52\,000, 91.49\% responded.") == []
    assert _probe_tex(r"Of N = 52{,}000, 91.49\% responded.") == []
    assert _probe_tex(r"Of N = 52e2, 91.49\% responded.") == []
    assert _probe_tex(r"Of N = 47, 91.49\% responded.") == []
    assert [a.atom_kind for a in _probe_tex(r"Of N = 52, 91.49\% responded.")] == ["GRIM_RATE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(r"91.49\% responded (N = 52).")] == ["GRIM_RATE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\nOf N = 52, 91.49% responded.\n")] == ["GRIM_RATE_INCONSISTENCY"]

    # Statcheck scientific notation (compact & thin-space \times) and percentage p-values remain clean
    assert _probe_tex(r"$t(18)=2.10,p=5.0\times10^{-2}$") == []
    assert _probe_tex(r"$t(18)=2.10,p=5.0\,\times10^{-2}$") == []
    assert _probe_tex(r"$t(18)=2.10,p=5.0\thinspace\times10^{-2}$") == []
    assert _probe_tex(r"$t(18)=3.922,p=0.10\%$") == []
    assert _probe_tex(r"$t(18)=3.922,p=0.10\,\%$") == []
    assert _probe_tex(r"$t(18)=3.922,p=0.10\text{\%}$") == []
    assert _probe_tex(r"$t(18)=3.922,p=0.10$~\%") == []
    assert _probe_pdf_txt("%% PAGE 1\nt(18) = 3.922, p = 0.10%\n") == []

    # Compact comma-separated CIs still trigger inversion and containment checks
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n95% CI [0.70,0.30]\n")] == ["CONFIDENCE_INTERVAL_INVERSION"]
    assert [a.atom_kind for a in _probe_tex(r"estimate = 0.50, 95\% CI [0.15,0.25].")] == ["CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY"]

    # Homologous prose GRIM (table_stats_checks.py) in .tex and .pdf_pages.txt
    for benign in (
        "Integer scores (N = 12.5, Mean = 3.45) were measured.",
        "Integer scores (N = 12,000, Mean = 3.45) were measured.",
        "Integer scores (N = 12 000, Mean = 3.45) were measured.",
        "Integer scores had Mean = 3.45, N = 12 000.",
        r"Integer scores ($N = 12$, $M = 3.45\,\times10^2$).",
        r"Integer scores (N = 12\,000, Mean = 3.45) were measured.",
        "Integer scores (N = 12{,}000, Mean = 3.45) were measured.",
        "Integer scores (N = 12e2, Mean = 3.45) were measured.",
        "Integer scores (N = 12, Mean = 3.45e-2) were measured.",
        r"Integer scores (N = 12, Mean = 3.45 \times 10^{-2}) were measured.",
        r"Integer scores ($N = 12$, $M = 3.45\times10^2$).",
        r"Integer scores ($N = 12$, $M = 3.45$ \times 10^{-2}) were measured.",
        "Integer scores (N = 12, Mean = 3.45×10^2) were measured.",
        "Integer scores (N = 12, Mean = 3.45.1) were measured.",
    ):
        assert _probe_tex(benign) == [], benign
        assert _probe_pdf_txt(f"%% PAGE 1\n{benign}\n") == [], benign
    assert [a.atom_kind for a in _probe_tex("Integer scores (N = 12, Mean = 3.45).")] == ["GRIM_MEAN_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(r"Integer scores (N = 12, Mean = 3.45\footnote{note}).")] == ["GRIM_MEAN_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\nInteger scores (N = 12, Mean = 3.45).\n")] == ["GRIM_MEAN_INCONSISTENCY"]

    # Homologous prose GRIMMER (regression_grimmer_checks.py) in .tex and .pdf_pages.txt
    for benign in (
        "Integer scores (N = 10.5, Mean = 3.50, SD = 0.62) were measured.",
        "Integer scores (N = 10,000, Mean = 3.50, SD = 0.62) were measured.",
        "Integer scores (N = 10 000, Mean = 3.50, SD = 0.62).",
        "Integer scores had Mean = 3.50, SD = 0.62, N = 10 000.",
        r"Integer scores ($N = 10$, $M = 3.50$, $SD = 0.62\,\times10^2$).",
        r"Integer scores (N = 10\,000, Mean = 3.50, SD = 0.62) were measured.",
        "Integer scores (N = 10{,}000, Mean = 3.50, SD = 0.62) were measured.",
        "Integer scores (N = 10, Mean = 3.50, SD = 0.62e-2) were measured.",
        r"Integer scores (N = 10, Mean = 3.50, SD = 0.62 \times 10^{-2}) were measured.",
        r"Integer scores (N = 10, Mean = 3.50, SD = 0.62\times10^2) were measured.",
        "Integer scores (N = 10, Mean = 3.50, SD = 0.62×10^2) were measured.",
    ):
        assert _probe_tex(benign) == [], benign
        assert _probe_pdf_txt(f"%% PAGE 1\n{benign}\n") == [], benign
    assert [a.atom_kind for a in _probe_tex("Integer scores (N = 10, Mean = 3.50, SD = 0.62).")] == ["GRIMMER_SD_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\nInteger scores (N = 10, Mean = 3.50, SD = 0.62).\n")] == ["GRIMMER_SD_INCONSISTENCY"]


def test_vector_fail_closed_table_band_isolation_and_many_curves():
    pytest.importorskip("pdfplumber")
    lbl = lambda x, y, s: f"BT /F1 10 Tf {x} {y} Td ({s}) Tj ET"
    head = [
        lbl(40, 740, "Simulation and theory"),
        "0 0 1 RG 40 100 m 120 108 l 200 116 l 280 124 l 360 132 l S",
        "1 0 0 RG",
    ]
    marks = [
        f"{x - 2} {y} m {x + 2} {y} l S {x} {y - 2} m {x} {y + 2} l S"
        for i in range(1, 17)
        for x, y in [(40 + 20 * i, 100 + 2 * i + 30 * (i > 8))]
    ]
    # 1. Fail-closed on probe exhaustion: drawing order MUST NOT manufacture a false T5
    bars = ["0 G"] + ["448 400 m 452 400 l S"] * 2001 + ["1 0 0 RG"]
    for split_at in (16, 8):
        arts = prepare_pdf_artifacts({"p.pdf": _build_pdf(head + marks[:split_at] + bars + marks[split_at:])})
        t5 = [a for a in api.probe(ingest(arts), probe_packs="auto").atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
        assert t5 == [], f"Unexpected false T5 for split_at={split_at}: {t5}"

    # 2. Separate crossing grid (87x87) must not wipe out a legitimate bordered table (vertical & side-by-side)
    rows = [("Group", "N", "Mean"), ("A", "12", "3.45"), ("B", "10", "3.50"), ("C", "10", "3.40")]
    tbl = [f"{40 + 85 * j} {700 - 20 * i} 85 20 re S " + lbl(50 + 85 * j, 705 - 20 * i, s) for i, row in enumerate(rows) for j, s in enumerate(row)]
    grid_below = [f"{x} 40 m {x} 500 l S 40 {x} m 500 {x} l S" for x in range(40, 40 + 5 * 87, 5)]
    arts_v = prepare_pdf_artifacts({"tbl_v.pdf": _build_pdf(tbl + grid_below)})
    t5_v = [a for a in api.probe(ingest(arts_v), probe_packs="auto").atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    assert [a.atom_kind for a in t5_v] == ["GRIM_MEAN_INCONSISTENCY"]

    # Side-by-side 2-column + full-width footer rule & column divider must not bridge table with crossing grid
    grid_side = [f"{320 + 4 * k} 400 m {320 + 4 * k} 768 l S 320 {400 + 4 * k} m 688 {400 + 4 * k} l S" for k in range(92)]
    arts_s = prepare_pdf_artifacts({"tbl_s.pdf": _build_pdf(tbl + grid_side + ["40 500 m 688 500 l S"], width=800, height=900)})
    t5_s = [a for a in api.probe(ingest(arts_s), probe_packs="auto").atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    assert [a.atom_kind for a in t5_s] == ["GRIM_MEAN_INCONSISTENCY"]
    arts_d = prepare_pdf_artifacts({"tbl_d.pdf": _build_pdf(tbl + grid_below + ["315 40 m 315 720 l S"], width=800, height=900)})
    t5_d = [a for a in api.probe(ingest(arts_d), probe_packs="auto").atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    assert [a.atom_kind for a in t5_d] == ["GRIM_MEAN_INCONSISTENCY"]

    # 3. Legitimate plot with 257 curves still detects VECTOR_MARKER_CURVE_ZERO_RESIDUAL
    curves = [f"40 {y} m 120 {y + 8} l 200 {y + 16} l 280 {y + 24} l 360 {y + 32} l S" for y in range(100, 100 + 2 * 257, 2)]
    arts_c = prepare_pdf_artifacts({"many_curves.pdf": _build_pdf([head[0], "0 0 1 RG"] + curves + [head[2]] + marks[:8])})
    t5_c = [a for a in api.probe(ingest(arts_c), probe_packs="auto").atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    assert [a.atom_kind for a in t5_c] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]
