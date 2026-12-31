import ast
from hashlib import sha256
import json
import re
from pathlib import Path
import sys

import pytest

from qedcheck import ingest, probe
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.schema import ForensicTier, canonical_json
from qedcheck.probes.pdf_forensics import prepare_pdf_artifacts, scan_pdf_vectors_json
from qedcheck.vector_panels import __all__ as panels_all, extract_vector_panels, partition_page_panels

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
PANELS_PATH = SRC / "vector_panels.py"
SCOPE_FILES = (
    PANELS_PATH,
    SRC / "probes" / "pdf_forensics" / "vector_extract.py",
    SRC / "probes" / "pdf_forensics" / "vector_checks.py",
    Path(__file__).resolve(),
)


def _text_cmds(x: float, y: float, s: str, size: int = 11) -> list[str]:
    esc = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return [f"BT /F1 {size} Tf {x} {y} Td ({esc}) Tj ET"]


def _curve_cmds(x0: float, y0: float = 120.0) -> list[str]:
    pts = [(x0 + 18 * i, y0 + 8 * i) for i in range(11)]
    return ["0 0 1 RG 1 w", f"{pts[0][0]:.2f} {pts[0][1]:.2f} m " + " ".join(f"{x:.2f} {y:.2f} l" for x, y in pts[1:]) + " S"]


def _mark_cmds(x0: float, y0: float = 120.0, noisy: bool = False, color: str = "0.5 0 0.5 RG") -> list[str]:
    cmds = [color + " 1 w"]
    for i in range(10):
        mx = x0 + 10 + 18 * i
        my = y0 + (8.0 / 18.0) * (10 + 18 * i) + (30.0 if noisy else 0.0)
        cmds.append(f"{mx - 2:.2f} {my:.2f} m {mx + 2:.2f} {my:.2f} l S")
        cmds.append(f"{mx:.2f} {my - 2:.2f} m {mx:.2f} {my + 2:.2f} l S")
    return cmds


def _build_pdf(cmds: list[str], width: int = 600, height: int = 400) -> bytes:
    stream = ("\n".join(cmds) + "\n").encode("ascii")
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
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _vec_atoms(res) -> list:
    return [a for a in res.atoms if a.atom_kind == "VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]


def _assert_locators_roundtrip(raw: bytes, atoms: list) -> None:
    assert atoms
    for a in atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token


def _assert_corpus_locators_roundtrip(corpus, atoms: list) -> None:
    assert atoms
    for a in atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token


def _pts(x0: float, y0: float) -> list[list[float]]:
    return [[x0 + 18 * i, y0 + 8 * i] for i in range(11)]


def _mpts(x0: float, y0: float, noisy: bool = False) -> list[tuple[float, float]]:
    return [(x0 + 10 + 18 * i, y0 + (8.0 / 18.0) * (10 + 18 * i) + (35.0 if noisy else 0.0)) for i in range(10)]


def _page_curve(x0: float, y0: float, **extra) -> dict:
    return {"color": "0.000,0.000,1.000", "points": _pts(x0, y0), **extra}


def _page_markers(x0: float, y0: float, noisy: bool = False, **extra) -> list[dict]:
    return [{"color": "0.500,0.000,0.500", "x": round(x, 3), "y": round(y, 3), **extra} for x, y in _mpts(x0, y0, noisy)]


def _v1_bytes(pages: list[dict]) -> bytes:
    return json.dumps({"schema": "QEDCHECK_PDF_VECTORS_V1", "source_pdf": "fig.pdf", "pages": pages}).encode("utf-8")


def test_issue41_v1_json_cross_panel_false_positive_suppressed():
    p0_box = [20, 20, 270, 320]
    p1_box = [330, 20, 580, 320]
    curve1 = _page_curve(350, 100)
    marks1 = _page_markers(350, 100)
    page = {
        "page": 1,
        "width": 600,
        "height": 400,
        "has_sim_vs_anal_labels": True,
        "curves": [curve1],
        "markers": marks1,
        "panels": [
            {"panel_id": 0, "bbox": p0_box, "has_sim_vs_anal_labels": True},
            {"panel_id": 1, "bbox": p1_box, "has_sim_vs_anal_labels": False},
        ],
    }
    assert scan_pdf_vectors_json("fig.pdf_vectors.json", _v1_bytes([page])) == []

    unscoped = {k: v for k, v in page.items() if k != "panels"}
    legacy_hits = scan_pdf_vectors_json("fig.pdf_vectors.json", _v1_bytes([unscoped]))
    assert [a.atom_kind for a in legacy_hits] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]

    page_with_explicit = dict(page, curves=[dict(curve1, panel_id=1)], markers=[dict(m, panel_id=1) for m in marks1])
    assert scan_pdf_vectors_json("fig.pdf_vectors.json", _v1_bytes([page_with_explicit])) == []


def test_real_two_panel_axis_framed_pdf_must_pass():
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "330 80 220 220 re S"]
    cmds += _text_cmds(60, 285, "Simulation") + _text_cmds(60, 268, "Analytical")
    cmds += _text_cmds(340, 285, "Exact Calibration")
    cmds += _curve_cmds(70) + _mark_cmds(70, noisy=True, color="0.2 0.6 0 RG")
    cmds += _curve_cmds(350) + _mark_cmds(350, noisy=False)
    arts = prepare_pdf_artifacts({"framed_fp.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["framed_fp.pdf_vectors.json"])["pages"][0]
    assert vpage["has_sim_vs_anal_labels"] is True
    assert len(vpage["panels"]) == 2
    assert vpage["panels"][0]["has_sim_vs_anal_labels"] is True
    assert vpage["panels"][1]["has_sim_vs_anal_labels"] is False
    assert all("panel_id" in c for c in vpage["curves"])
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    assert _vec_atoms(res) == []
    assert res.obligations == ()

    # Unscoped control: stripping panel metadata reproduces the cross-panel false positive
    legacy_vpage = {k: v for k, v in vpage.items() if k != "panels"}
    for c in legacy_vpage["curves"]:
        c.pop("panel_id", None)
    for m in legacy_vpage["markers"]:
        m.pop("panel_id", None)
    legacy_atoms = scan_pdf_vectors_json("framed_fp.pdf_vectors.json", _v1_bytes([legacy_vpage]))
    assert [a.atom_kind for a in legacy_atoms] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]


def test_real_two_panel_axis_framed_pdf_must_fire_panel_a_only():
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "330 80 220 220 re S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical")
    cmds += _text_cmds(340, 285, "Calibration")
    cmds += _curve_cmds(70) + _mark_cmds(70, noisy=False)
    cmds += _curve_cmds(350) + _mark_cmds(350, noisy=False)
    arts = prepare_pdf_artifacts({"framed_tp.pdf": _build_pdf(cmds)})
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1
    atom = atoms[0]
    assert atom.metrics["panel_id"] == 0
    assert atom.metrics["has_sim_vs_anal_labels"] is True
    assert atom.payload["panel_id"] == 0
    assert any(loc.extractor_id == "json_pointer_v1" and loc.coord == "/pages/0/panels/0/panel_id" for loc in atom.locators)
    _assert_corpus_locators_roundtrip(corpus, atoms)
    assert check_lexical_neutrality(canonical_json(res)) == []


def test_real_two_panel_borderless_pdf_must_pass_and_must_fire():
    base = _text_cmds(70, 198, "Simulation vs Analytical")
    base += _curve_cmds(70, 110) + _mark_cmds(70, 110, noisy=True)
    base += _curve_cmds(350, 110) + _mark_cmds(350, 110, noisy=False)

    pass_pdf = _build_pdf(base + _text_cmds(350, 198, "Theory"))
    pass_arts = prepare_pdf_artifacts({"bl_pass.pdf": pass_pdf})
    vpage = json.loads(pass_arts["bl_pass.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert [p["has_sim_vs_anal_labels"] for p in vpage["panels"]] == [True, False]
    assert _vec_atoms(probe(ingest(pass_arts), probe_packs=("pdf_forensics",))) == []

    fire_pdf = _build_pdf(base + _text_cmds(350, 198, "Monte Carlo vs Exact"))
    fire_arts = prepare_pdf_artifacts({"bl_fire.pdf": fire_pdf})
    fpage = json.loads(fire_arts["bl_fire.pdf_vectors.json"])["pages"][0]
    right_id = next(p["panel_id"] for p in fpage["panels"] if p["bbox"][0] > 300)
    assert fpage["panels"][0]["has_sim_vs_anal_labels"] is True
    fcorpus = ingest(fire_arts)
    fres = probe(fcorpus, probe_packs=("pdf_forensics",))
    fatoms = _vec_atoms(fres)
    assert len(fatoms) == 1
    assert fatoms[0].metrics["panel_id"] == right_id == 1
    _assert_corpus_locators_roundtrip(fcorpus, fatoms)


def test_l_frame_panels_detected_and_scoped():
    cmds = ["0 0 0 RG 1 w", "50 80 m 270 80 l S", "50 80 m 50 300 l S", "330 80 m 550 80 l S", "330 80 m 330 300 l S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + _text_cmds(340, 285, "Calibration")
    cmds += _curve_cmds(70) + _mark_cmds(70, noisy=True) + _curve_cmds(350) + _mark_cmds(350, noisy=False)
    arts = prepare_pdf_artifacts({"lframes.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["lframes.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert [p["has_sim_vs_anal_labels"] for p in vpage["panels"]] == [True, False]
    res = probe(ingest(arts), probe_packs=("pdf_forensics",))
    assert _vec_atoms(res) == []


def test_two_failing_panels_on_same_page_produce_two_distinct_findings():
    page = {
        "page": 1,
        "width": 600,
        "height": 400,
        "has_sim_vs_anal_labels": True,
        "curves": [_page_curve(60, 100), _page_curve(360, 100)],
        "markers": _page_markers(60, 100) + _page_markers(360, 100),
        "panels": [
            {"panel_id": 0, "bbox": [20, 20, 280, 320], "has_sim_vs_anal_labels": True},
            {"panel_id": 1, "bbox": [330, 20, 590, 320], "has_sim_vs_anal_labels": True},
        ],
    }
    raw = _v1_bytes([page])
    atoms = scan_pdf_vectors_json("both.pdf_vectors.json", raw)
    assert len(atoms) == 2
    assert {a.metrics["panel_id"] for a in atoms} == {0, 1}
    assert len({a.atom_id for a in atoms}) == 2
    assert len({loc.series_key for a in atoms for loc in a.locators}) == 2
    ptrs = {loc.coord for a in atoms for loc in a.locators}
    assert "/pages/0/panels/0/panel_id" in ptrs and "/pages/0/panels/1/panel_id" in ptrs
    _assert_locators_roundtrip(raw, atoms)


def test_cross_panel_curve_marker_isolation_and_membership_edges():
    curve0 = _page_curve(60, 100, panel_id=0)
    marks1 = _page_markers(60, 100, panel_id=1)
    page = {
        "page": 1,
        "has_sim_vs_anal_labels": True,
        "curves": [curve0],
        "markers": marks1,
        "panels": [
            {"panel_id": 0, "bbox": [20, 20, 280, 320], "has_sim_vs_anal_labels": False},
            {"panel_id": 1, "bbox": [20, 20, 280, 320], "has_sim_vs_anal_labels": True},
        ],
    }
    assert scan_pdf_vectors_json("iso.pdf_vectors.json", _v1_bytes([page])) == []

    pc = [("blue", 60.0, 240.0, [(x, y) for x, y in _pts(60, 100)], {"panel_id": None})]
    pm = [("purple", x, y, {"panel_id": None}) for x, y in _mpts(60, 100)]
    buckets = partition_page_panels(page, pc, pm)
    assert len(buckets) == 2
    assert all(not b[3] and not b[4] for b in buckets)

    pm_unknown = [("purple", x, y, {"panel_id": 99}) for x, y in _mpts(60, 100)]
    buckets_u = partition_page_panels(page, [], pm_unknown)
    assert all(not b[4] for b in buckets_u)

    pm_bool = [("purple", 60.0, 100.0, {"panel_id": True})]
    with pytest.raises(ValueError, match="invalid_vector_page"):
        partition_page_panels(page, [], pm_bool)

    parsed_c = [("blue", 60.0, 240.0, [(x, y) for x, y in _pts(60, 100)], {})]
    parsed_m = [("purple", x, y, {}) for x, y in _mpts(60, 100)]
    for legacy_page in ({"has_sim_vs_anal_labels": True}, {"has_sim_vs_anal_labels": True, "panels": None}, {"has_sim_vs_anal_labels": True, "panels": []}):
        out = partition_page_panels(legacy_page, parsed_c, parsed_m)
        assert len(out) == 1 and out[0][0] is None and out[0][1] is None and out[0][2] is True
        assert len(out[0][3]["blue"]) == 1 and len(out[0][4]["purple"]) == 10

    string_panels = dict(page, panels=[
        {"panel_id": "left", "bbox": [20, 20, 280, 320], "has_sim_vs_anal_labels": True},
        {"panel_id": "right", "bbox": [330, 20, 590, 320], "has_sim_vs_anal_labels": False},
    ])
    sb = partition_page_panels(string_panels, [], [("purple", 50.0, 100.0, {})])
    assert sb[0][1] == "left" and len(sb[0][4]["purple"]) == 1 and not sb[1][4]


def test_legacy_v1_json_and_single_panel_pdf_backward_compatibility():
    curve = _page_curve(100, 100)
    marks = _page_markers(100, 100)
    legacy_page = {"page": 1, "has_sim_vs_anal_labels": True, "curves": [curve], "markers": marks}
    raw = _v1_bytes([legacy_page])
    atoms = scan_pdf_vectors_json("legacy.pdf_vectors.json", raw)
    assert [a.atom_kind for a in atoms] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]
    atom = atoms[0]
    m_color = "0.500,0.000,0.500"
    c_color = "0.000,0.000,1.000"
    expected_aid = "vecres-" + sha256(f"legacy.pdf_vectors.json\0{1}\0{m_color}\0{c_color}".encode("utf-8")).hexdigest()[:20]
    assert atom.atom_id == expected_aid
    assert "panel_id" not in atom.metrics and "panel_id" not in atom.payload
    _assert_locators_roundtrip(raw, atoms)

    single_pdf = _build_pdf(_text_cmds(50, 360, "Simulation vs Analytical") + _curve_cmds(70) + _mark_cmds(70))
    arts = prepare_pdf_artifacts({"single.pdf": single_pdf})
    vpage = json.loads(arts["single.pdf_vectors.json"])["pages"][0]
    assert "panels" not in vpage
    assert all("panel_id" not in c for c in vpage["curves"]) and all("panel_id" not in m for m in vpage["markers"])
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    patoms = _vec_atoms(res)
    assert len(patoms) == 1 and "panel_id" not in patoms[0].metrics and "panel_id" not in patoms[0].payload
    _assert_corpus_locators_roundtrip(corpus, patoms)


@pytest.mark.parametrize("bad_panels", [
    "not-a-list",
    {"panel_id": 0},
    "empty-not-list",
    [1, 2],
    [{"panel_id": 0, "bbox": [10, 10, 5, 50], "has_sim_vs_anal_labels": True}],
    [{"panel_id": 0, "bbox": [10, 50, 110, 20], "has_sim_vs_anal_labels": True}],
    [{"panel_id": 0, "bbox": [10, 10, 110, 50], "has_sim_vs_anal_labels": "yes"}],
    [
        {"panel_id": 0, "bbox": [10, 10, 110, 110], "has_sim_vs_anal_labels": True},
        {"panel_id": 0, "bbox": [120, 10, 220, 110], "has_sim_vs_anal_labels": True},
    ],
    [{"panel_id": True, "bbox": [10, 10, 110, 110], "has_sim_vs_anal_labels": True}],
    [{"panel_id": 0, "bbox": [10, 10, float("nan"), 110], "has_sim_vs_anal_labels": True}],
])
def test_malformed_panels_fail_closed_t4_obstacle(bad_panels):
    page = {"page": 1, "has_sim_vs_anal_labels": True, "curves": [], "markers": [], "panels": bad_panels}
    raw = _v1_bytes([page])
    direct = scan_pdf_vectors_json("bad.pdf_vectors.json", raw)
    assert len(direct) == 1
    assert direct[0].atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"
    assert direct[0].tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE
    assert direct[0].metrics["reason"] == "invalid_vector_page"

    res = probe(ingest({"bad.pdf_vectors.json": raw}), probe_packs=("pdf_forensics",))
    assert len(res.atoms) == 1
    assert res.atoms[0].atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"
    assert res.atoms[0].tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE


def test_single_panel_geometry_and_stubs_do_not_emit_panels():
    class _FakePage:
        width, height = 600.0, 400.0
        rects: list = []
        curves: list = []
        lines: list = []

    curves = [{"points": _pts(100, 100), "color": "blue"}]
    markers = [{"x": x, "y": y} for x, y in _mpts(100, 100)]
    panels, cids, mids = extract_vector_panels(_FakePage(), curves, markers, 600.0, 400.0, re.compile("simul"), re.compile("analyt"))
    assert panels == [] and cids == [None] and mids == [None] * 10


def test_repo_ratchets_issue41_scope_and_exports():
    assert panels_all == ["extract_vector_panels", "partition_page_panels"]
    for p in SCOPE_FILES:
        raw = p.read_bytes()
        assert b"\r" not in raw
        if p != Path(__file__).resolve():
            assert len(raw.decode("utf-8").splitlines()) <= 350
    assert len(PANELS_PATH.read_text(encoding="utf-8").splitlines()) <= 280

    src_text = PANELS_PATH.read_text(encoding="utf-8")
    assert ";" not in src_text
    assert check_lexical_neutrality(src_text) == []
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        for name in names:
            assert name.split(".")[0] in sys.stdlib_module_names, name
    assert any(isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in n.targets) for n in tree.body)

    ex_src = (SRC / "probes" / "pdf_forensics" / "vector_extract.py").read_text(encoding="utf-8")
    ck_src = (SRC / "probes" / "pdf_forensics" / "vector_checks.py").read_text(encoding="utf-8")
    assert "extract_vector_panels(" in ex_src and "partition_page_panels(" in ck_src
    for path in SRC.rglob("*.py"):
        assert len(path.read_text(encoding="utf-8").splitlines()) <= 350, path
    assert len(list((SRC / "probes" / "arxiv_tex_math").glob("*.py"))) == 9


def test_f1_bar_chart_labeled_panel_a_unlabeled_curve_panel_b_zero_fp():
    bars = [f"0.4 0.4 0.7 RG 0.4 0.4 0.7 rg {70 + 24 * i} 80 18 {h} re f" for i, h in enumerate((50, 75, 62, 88))]
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "330 80 220 220 re S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + bars + _text_cmds(340, 285, "Calibration")
    cmds += _curve_cmds(350) + _mark_cmds(350)
    arts = prepare_pdf_artifacts({"bars_fp.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["bars_fp.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert vpage["panels"][0]["has_sim_vs_anal_labels"] is True
    assert vpage["panels"][1]["has_sim_vs_anal_labels"] is False
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    assert _vec_atoms(res) == []
    assert not [o for o in res.obligations if o.family == "PROBE_ENVIRONMENT_OBSTACLE"]
    assert not [a for a in res.atoms if a.atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"]

    # Unscoped legacy control (only Panel B's 10 purple markers share a color) must fire
    curves_b = [c for c in vpage["curves"] if c.get("panel_id") == 1]
    marks_b = [{k: v for k, v in m.items() if k != "panel_id"} for m in vpage["markers"] if m.get("panel_id") == 1]
    legacy_page = {"page": 1, "has_sim_vs_anal_labels": True, "curves": [{k: v for k, v in c.items() if k != "panel_id"} for c in curves_b], "markers": marks_b}
    assert [a.atom_kind for a in scan_pdf_vectors_json("bars_fp.pdf_vectors.json", _v1_bytes([legacy_page]))] == ["VECTOR_MARKER_CURVE_ZERO_RESIDUAL"]


def test_f2_flat_horizontal_borderless_series_no_t4_and_labeled_panel_fires():
    def _hcurve_cmds(x0: float, y0: float) -> list[str]:
        return ["0 0 1 RG 1 w", f"{x0} {y0} m " + " ".join(f"{x0 + 18 * i} {y0} l" for i in range(1, 11)) + " S"]

    def _hmark_cmds(x0: float, y0: float) -> list[str]:
        cmds = ["0.5 0 0.5 RG 1 w"]
        for i in range(10):
            mx = x0 + 10 + 18 * i
            cmds.append(f"{mx - 2:.2f} {y0} m {mx + 2:.2f} {y0} l S")
            cmds.append(f"{mx:.2f} {y0 - 2:.2f} m {mx:.2f} {y0 + 2:.2f} l S")
        return cmds

    cmds = _text_cmds(70, 200, "Baseline") + _hcurve_cmds(70, 150) + _hmark_cmds(70, 150)
    cmds += _text_cmds(350, 200, "Simulation vs Analytical") + _curve_cmds(350, 150) + _mark_cmds(350, 150)
    arts = prepare_pdf_artifacts({"flat_series.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["flat_series.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2 and len(vpage["curves"]) == 2
    flat_p = next(p for p in vpage["panels"] if p["bbox"][0] < 100)
    labeled_p = next(p for p in vpage["panels"] if p["bbox"][0] > 300)
    assert flat_p["bbox"][0] < flat_p["bbox"][2] and flat_p["bbox"][1] < flat_p["bbox"][3]
    assert flat_p["has_sim_vs_anal_labels"] is False and labeled_p["has_sim_vs_anal_labels"] is True
    assert {c.get("panel_id") for c in vpage["curves"]} == {flat_p["panel_id"], labeled_p["panel_id"]}

    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    assert res.obligations == ()
    assert not [a for a in res.atoms if a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE]
    atoms = _vec_atoms(res)
    assert len(atoms) == 1 and atoms[0].metrics["panel_id"] == labeled_p["panel_id"]
    _assert_corpus_locators_roundtrip(corpus, atoms)


def test_f3_inner_highlight_rect_absorbed_fires_single_panel_ten_markers():
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "72 112 65 50 re S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + _curve_cmds(70) + _mark_cmds(70)
    arts = prepare_pdf_artifacts({"highlight.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["highlight.pdf_vectors.json"])["pages"][0]
    assert "panels" not in vpage and len(vpage["markers"]) == 10
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1 and atoms[0].metrics["inlier_count"] == 10 and "panel_id" not in atoms[0].metrics
    _assert_corpus_locators_roundtrip(corpus, atoms)


def test_f4_open_three_point_l_axis_paths_fire_labeled_panel_a_only():
    cmds = ["0 0 0 RG 1 w", "50 300 m 50 80 l 270 80 l S", "330 300 m 330 80 l 550 80 l S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + _text_cmds(340, 285, "Calibration")
    cmds += _curve_cmds(70) + _mark_cmds(70) + _curve_cmds(350) + _mark_cmds(350)
    arts = prepare_pdf_artifacts({"open_l.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["open_l.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert vpage["panels"][0]["bbox"] == [50.0, 100.0, 270.0, 320.0]
    assert vpage["panels"][1]["bbox"] == [330.0, 100.0, 550.0, 320.0]
    assert [p["has_sim_vs_anal_labels"] for p in vpage["panels"]] == [True, False]
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1 and atoms[0].metrics["panel_id"] == 0
    _assert_corpus_locators_roundtrip(corpus, atoms)


def test_r2_f1_highlight_inside_labeled_panel_a_keeps_enclosing_plot_and_fires_20():
    pts = [(55 + 20 * i, 120 + 6 * i) for i in range(11)]
    curve_a = ["0 0 1 RG 1 w", f"{pts[0][0]} {pts[0][1]} m " + " ".join(f"{x} {y:.2f} l" for x, y in pts[1:]) + " S"]
    marks_a = ["0.5 0 0.5 RG 1 w"]
    for i in range(20):
        mx = 65 + 9.5 * i
        my = 120 + 0.3 * (mx - 55)
        marks_a.append(f"{mx - 2:.2f} {my:.2f} m {mx + 2:.2f} {my:.2f} l S")
        marks_a.append(f"{mx:.2f} {my - 2:.2f} m {mx:.2f} {my + 2:.2f} l S")
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "330 80 220 220 re S", "60 112 65 50 re S"]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + curve_a + marks_a
    cmds += _text_cmds(340, 285, "Calibration") + _curve_cmds(350) + _mark_cmds(350)
    arts = prepare_pdf_artifacts({"r2_hl_two.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["r2_hl_two.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert vpage["panels"][0]["bbox"] == [50.0, 100.0, 270.0, 320.0]
    assert vpage["panels"][1]["bbox"] == [330.0, 100.0, 550.0, 320.0]
    assert [p["has_sim_vs_anal_labels"] for p in vpage["panels"]] == [True, False]
    assert sum(1 for m in vpage["markers"] if m.get("panel_id") == 0) == 20
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1
    assert atoms[0].metrics["panel_id"] == 0 and atoms[0].metrics["inlier_count"] == 20 and atoms[0].metrics["inlier_fraction"] == 1.0
    _assert_corpus_locators_roundtrip(corpus, atoms)


def test_r2_f2_legend_swatches_not_bars_single_panel_fires_ten():
    swatches = ["0.2 0.6 0.7 RG 0.2 0.6 0.7 rg 336 286 7 7 re f", "0.2 0.6 0.7 RG 0.2 0.6 0.7 rg 336 266 7 7 re f"]
    cmds = ["0 0 0 RG 1 w", "50 80 220 220 re S", "330 260 110 48 re S"] + swatches
    cmds += _text_cmds(350, 285, "Simulation") + _text_cmds(350, 266, "Analytical")
    cmds += _curve_cmds(70) + _mark_cmds(70)
    arts = prepare_pdf_artifacts({"r2_legend.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["r2_legend.pdf_vectors.json"])["pages"][0]
    assert "panels" not in vpage and vpage["has_sim_vs_anal_labels"] is True
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1 and atoms[0].metrics["inlier_count"] == 10 and "panel_id" not in atoms[0].metrics
    _assert_corpus_locators_roundtrip(corpus, atoms)


def test_r2_f3_multisegment_collinear_horizontal_axis_full_span():
    cmds = [
        "0 0 0 RG 1 w",
        "50 80 m 160 80 l 270 80 l S", "50 80 m 50 300 l S",
        "330 80 m 440 80 l 550 80 l S", "330 80 m 330 300 l S",
    ]
    cmds += _text_cmds(60, 285, "Simulation vs Analytical") + _text_cmds(340, 285, "Calibration")
    cmds += _curve_cmds(70) + _mark_cmds(70) + _curve_cmds(350) + _mark_cmds(350)
    arts = prepare_pdf_artifacts({"r2_collinear.pdf": _build_pdf(cmds)})
    vpage = json.loads(arts["r2_collinear.pdf_vectors.json"])["pages"][0]
    assert len(vpage["panels"]) == 2
    assert vpage["panels"][0]["bbox"] == [50.0, 100.0, 270.0, 320.0]
    assert vpage["panels"][1]["bbox"] == [330.0, 100.0, 550.0, 320.0]
    assert sum(1 for m in vpage["markers"] if m.get("panel_id") == 0) == 10
    assert sum(1 for c in vpage["curves"] if c.get("panel_id") == 0) == 1
    corpus = ingest(arts)
    res = probe(corpus, probe_packs=("pdf_forensics",))
    atoms = _vec_atoms(res)
    assert len(atoms) == 1 and atoms[0].metrics["panel_id"] == 0 and atoms[0].metrics["inlier_count"] == 10
    _assert_corpus_locators_roundtrip(corpus, atoms)
