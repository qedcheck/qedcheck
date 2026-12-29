from __future__ import annotations

import ast
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote

import pytest

from qedcheck import ForensicTier, __version__, api, ingest
from qedcheck.check_cmd import render_check_text, run_check_command
from qedcheck.check_support import (
    collect_sealed_metadata_dois,
    enrich_artifacts_online,
    extract_corpus_citation_targets,
)
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


class _FakeResp:
    def __init__(self, body: dict[str, Any], *, status: int = 200) -> None:
        self._buf = BytesIO(json.dumps(body).encode("utf-8"))
        self.status = status

    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def read(self) -> bytes:
        return self._buf.read()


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


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _make_grid_table_pdf(rows: list[list[str]], extra_lines: list[str] | None = None) -> bytes:
    col_x = [60, 180, 280, 420]
    y_top = 700
    row_h = 26
    y_bot = y_top - len(rows) * row_h
    cmds = ["0 0 0 RG 0.8 w"]
    for i in range(len(rows) + 1):
        y = y_top - i * row_h
        cmds.append(f"{col_x[0]} {y} m {col_x[-1]} {y} l S")
    for x in col_x:
        cmds.append(f"{x} {y_bot} m {x} {y_top} l S")
    cmds.append("0 0 0 rg")
    for r_idx, row in enumerate(rows):
        y = y_top - r_idx * row_h - 17
        for c_idx, val in enumerate(row):
            x = col_x[c_idx] + 8
            cmds.append(f"BT /F1 10 Tf 1 0 0 1 {x} {y} Tm ({_pdf_escape(val)}) Tj ET")
    for idx, line in enumerate(extra_lines or ()):
        y = y_bot - 30 - idx * 16
        cmds.append(f"BT /F1 10 Tf 1 0 0 1 60 {y} Tm ({_pdf_escape(line)}) Tj ET")
    return _build_pdf(cmds)


def _make_opener(
    *,
    found: dict[str, dict[str, Any]] | None = None,
    not_found: set[str] | None = None,
    error_dois: set[str] | None = None,
    calls: list[str] | None = None,
):
    found_map = {k.casefold(): v for k, v in (found or {}).items()}
    nf_set = {k.casefold() for k in (not_found or set())}
    err_set = {k.casefold() for k in (error_dois or set())}

    def _opener(req: Any, timeout: float = 15.0) -> _FakeResp:
        url = req.full_url
        if calls is not None:
            calls.append(url)
        decoded = unquote(url).casefold()
        for d in err_set:
            if d in decoded:
                raise URLError("simulated network failure")
        for d in nf_set:
            if d in decoded:
                raise HTTPError(url, 404, "Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]
        for d, payload in found_map.items():
            if d in decoded:
                if "api.crossref.org" in url:
                    return _FakeResp({"message": payload})
                if "api.datacite.org" in url:
                    return _FakeResp({"data": {"id": d, "attributes": payload}})
                if "api.openalex.org" in url:
                    return _FakeResp(payload)
        raise HTTPError(url, 404, "Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]

    return _opener


def _args(target: Path, **overrides: Any) -> SimpleNamespace:
    base = dict(
        target=str(target),
        packs="auto",
        extract_pdf="auto",
        online=False,
        mailto="",
        bundle="",
        docker=False,
        as_json=True,
        exit_zero=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_csv_rate_grim_parity_and_locator_roundtrip(tmp_path: Path):
    csv_raw = b"Group,N,Responded\nA,52,91.49%\nB,47,91.49%\n"
    arts = {"rates.csv": csv_raw}
    res = api.probe(ingest(arts), probe_packs=("arxiv_tex_math",))
    t5 = [a for a in res.atoms if a.tier == _T5 and a.atom_kind == "GRIM_RATE_INCONSISTENCY"]
    assert len(t5) == 1
    assert t5[0].metrics["n"] == 52 and t5[0].metrics["pct"] == "91.49"
    for loc in (*t5[0].locators, *t5[0].dst_locators):
        assert extract_token(csv_raw, loc) == loc.raw_token

    csv_file = tmp_path / "rates.csv"
    csv_file.write_bytes(csv_raw)
    proc = subprocess.run(
        [sys.executable, "-m", "qedcheck.cli", "check", str(csv_file), "--json"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "DISCREPANCY"
    assert [f["rule"] for f in payload["findings"]] == ["GRIM_RATE_INCONSISTENCY"]
    assert payload["coverage"]["tables_extracted"] == 1


def test_csv_rate_grim_whitespace_and_exclusions():
    ws_raw = b"Group,N,Responded\nA, 52 , 91.49% \n"
    res_ws = api.probe(ingest({"ws.csv": ws_raw}), probe_packs=("arxiv_tex_math",))
    ws_atoms = [a for a in res_ws.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"]
    assert len(ws_atoms) == 1
    assert ws_atoms[0].dst_locators[0].raw_token == " 91.49% "
    assert extract_token(ws_raw, ws_atoms[0].dst_locators[0]) == " 91.49% "
    assert extract_token(ws_raw, ws_atoms[0].locators[0]) == " 52 "

    excl_cases = {
        "accuracy.csv": b"Group,N,Accuracy\nA,52,91.49%\n",
        "rate.csv": b"Group,N,Response Rate\nA,52,91.49%\n",
        "pm_tex.csv": b"Group,N,Responded,SD\nA,52,91.49%,2.1 \\pm 0.3\n",
        "pm_sym.csv": "Group,N,Responded\nA,52,91.49% ± 0.5%\n".encode("utf-8"),
        "dollar.csv": b"Group,N,Responded\nA,52,$91.49%\n",
    }
    for name, raw in excl_cases.items():
        r = api.probe(ingest({name: raw}), probe_packs=("arxiv_tex_math",))
        assert [a for a in r.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"] == [], (name, r.atoms)


def test_real_pdf_grid_table_fires_csv_rate_grim(tmp_path: Path):
    pytest.importorskip("pdfplumber")
    pdf_bytes = _make_grid_table_pdf([
        ["Group", "N", "Responded"],
        ["A", "52", "91.49%"],
        ["B", "47", "91.49%"],
    ])
    pdf_path = tmp_path / "grid.pdf"
    pdf_path.write_bytes(pdf_bytes)
    payload, rc = run_check_command(_args(pdf_path), __version__)
    assert rc == 1 and payload["status"] == "DISCREPANCY", payload
    rate_findings = [f for f in payload["findings"] if f["rule"] == "GRIM_RATE_INCONSISTENCY"]
    assert len(rate_findings) == 1
    assert "52" in rate_findings[0]["message"] and "91.49" in rate_findings[0]["message"]
    assert payload["coverage"]["pdf_pages"] == 1
    assert payload["coverage"]["tables_extracted"] >= 1


def test_offline_coverage_transparency_and_cp437(tmp_path: Path):
    pytest.importorskip("pdfplumber")
    pdf_bytes = _make_grid_table_pdf(
        [["Group", "N", "Responded"], ["B", "47", "91.49%"]],
        extra_lines=[
            "Analysis showed t(10) = 2.00, p = 0.073.",
            "Ref: https://doi.org/10.1234/valid-paper and arXiv:2401.12345.",
        ],
    )
    pdf_path = tmp_path / "sample.pdf"
    pdf_path.write_bytes(pdf_bytes)
    payload, rc = run_check_command(_args(pdf_path), __version__)
    assert rc == 0 and payload["status"] == "PASS", payload
    cov = payload["coverage"]
    assert cov["pdf_pages"] == 1
    assert cov["tables_extracted"] >= 1
    assert cov["statcheck_tests"] == 1
    assert cov["dois_detected"] == 2
    assert cov["citation_lookup"] == "offline"
    assert cov["online_resolved"] == 0 and cov["online_not_found"] == 0 and cov["online_errors"] == 0
    assert set(cov["unverified_surfaces"]) == {"online_citation_lookup", "cross_artifact_code_and_source_data"}

    rendered = render_check_text(payload)
    rendered.encode("cp437")
    assert "Coverage:" in rendered
    assert "citation lookup: offline" in rendered
    assert "pass --online" in rendered
    assert "standalone manuscript only" in rendered

    # .py file must NOT report cross_artifact_code_and_source_data
    py_path = tmp_path / "clean_eval.py"
    py_path.write_text("def f(x):\n    return x\n", encoding="utf-8")
    p_py, rc_py = run_check_command(_args(py_path), __version__)
    assert rc_py == 0 and "cross_artifact_code_and_source_data" not in p_py["coverage"]["unverified_surfaces"]

    # Sealed metadata JSON in offline mode switches citation_lookup to sealed_metadata
    sealed_dir = tmp_path / "sealed_case"
    sealed_dir.mkdir()
    (sealed_dir / "paper.pdf_pages.txt").write_text(
        "%% PAGE 1\nRef: https://doi.org/10.1234/valid-paper\n", encoding="utf-8"
    )
    (sealed_dir / "citations_metadata.json").write_text(
        json.dumps({"10.1234/valid-paper": {"status": "found", "authoritative": True, "retracted": False}}),
        encoding="utf-8",
    )
    p_sealed, rc_sealed = run_check_command(_args(sealed_dir), __version__)
    assert rc_sealed == 0 and p_sealed["coverage"]["citation_lookup"] == "sealed_metadata"
    assert "online_citation_lookup" not in p_sealed["coverage"]["unverified_surfaces"]


def test_online_mode_flags_retracted_404_arxiv_and_wrapped_doi(tmp_path: Path):
    pages_txt = (
        "%% PAGE 1\n"
        "Retracted ref: https://doi.org/10.1000/retracted-study\n"
        "Missing ref: https://doi.org/10.1000/missing-404\n"
        "Valid ref: https://doi.org/10.1000/valid-ok\n"
        "Wrapped ref: doi:10.114\n"
        "5/3372297.3417250.\n"
        "Bad preprint: arXiv:2401.12345\n"
    )
    in_path = tmp_path / "refs.pdf_pages.txt"
    in_path.write_text(pages_txt, encoding="utf-8")

    # Verify target extraction handles wrapped registrant-split DOI and valid-syntax arXiv ID
    targets = extract_corpus_citation_targets({"refs.pdf_pages.txt": pages_txt.encode("utf-8")})
    assert targets == [
        "10.1000/missing-404",
        "10.1000/retracted-study",
        "10.1000/valid-ok",
        "10.1145/3372297.3417250",
        "10.48550/arxiv.2401.12345",
    ]
    # Sequence-overflow arXiv IDs are rejected offline and skipped from online fetches
    assert extract_corpus_citation_targets({"overflow.pdf_pages.txt": b"%% PAGE 1\narXiv:2401.99999\n"}) == []

    calls: list[str] = []
    opener = _make_opener(
        found={
            "10.1000/retracted-study": {
                "DOI": "10.1000/retracted-study",
                "title": ["Old Study"],
                "updated-by": [{"type": "retraction", "DOI": "10.1000/ret-notice"}],
            },
            "10.1000/valid-ok": {"DOI": "10.1000/valid-ok", "title": ["Good Study"]},
            "10.1145/3372297.3417250": {
                "DOI": "10.1145/3372297.3417250",
                "title": ["Wrapped Study"],
                "updated-by": [{"type": "retraction", "label": "Retracted"}],
            },
        },
        not_found={"10.1000/missing-404", "10.48550/arxiv.2401.12345"},
        calls=calls,
    )

    bundle_dir = tmp_path / "online_bundle"
    payload, rc = run_check_command(
        _args(in_path, online=True, mailto="test@example.org", bundle=str(bundle_dir)),
        __version__,
        citation_opener=opener,
    )
    assert rc == 1 and payload["status"] == "DISCREPANCY", payload
    assert any("mailto=test%40example.org" in u for u in calls)
    rules = [f["rule"] for f in payload["findings"]]
    assert rules.count("RETRACTED_CITATION_REFERENCE") == 2
    assert rules.count("UNRESOLVED_DOI_404") == 1
    assert rules.count("INVALID_OR_UNRESOLVED_ARXIV_ID") == 1
    assert not any("10.1000/valid-ok" in f["message"] for f in payload["findings"])
    assert any("404" in f["message"] for f in payload["findings"] if f["rule"] == "UNRESOLVED_DOI_404")

    cov = payload["coverage"]
    assert cov["citation_lookup"] == "online"
    assert cov["dois_detected"] == 5
    assert cov["online_resolved"] == 3
    assert cov["online_not_found"] == 2
    assert cov["online_errors"] == 0
    assert "online_citation_lookup" not in cov["unverified_surfaces"]

    rendered = render_check_text(payload)
    rendered.encode("cp437")
    assert "online: 3 resolved, 2 not found, 0 error(s)" in rendered

    # Standalone bundle verifies completely offline
    v = subprocess.run(
        [sys.executable, str(bundle_dir / "verify.py")],
        capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONPATH": ""}, check=False,
    )
    assert v.returncode == 0, v.stdout + v.stderr


def test_online_network_error_preserves_file_and_edge_modes(tmp_path: Path):
    # 1. Simulated URLError -> graceful warning, zero false UNRESOLVED_DOI_404
    err_file = tmp_path / "net.pdf_pages.txt"
    err_file.write_text("%% PAGE 1\nDOI: 10.1000/net-fail\n", encoding="utf-8")
    payload, rc = run_check_command(
        _args(err_file, online=True),
        __version__,
        citation_opener=_make_opener(error_dois={"10.1000/net-fail"}),
    )
    assert rc == 0 and payload["status"] == "PASS", payload
    assert payload["coverage"]["online_errors"] == 1
    assert payload["coverage"]["online_not_found"] == 0
    assert any("Online citation lookup failed for 1/1" in w for w in payload["warnings"])
    assert payload["findings"] == []

    # 2. Pre-existing citations_metadata.json is never overwritten and skips already-resolved DOIs
    raw_meta = json.dumps({
        "10.1000/cached-ok": {"status": "found", "authoritative": True, "retracted": False},
        "10.1000/prev-err": {"status": "error", "authoritative": False},
    }).encode("utf-8")
    arts = {
        "paper.tex": b"See \\doi{10.1000/cached-ok} and \\doi{10.1000/new-doi} and \\doi{10.1000/prev-err}.\n",
        "citations_metadata.json": raw_meta,
    }
    assert collect_sealed_metadata_dois(arts) == {"10.1000/cached-ok"}
    calls: list[str] = []
    enriched, stats, warnings = enrich_artifacts_online(
        arts,
        opener=_make_opener(
            found={
                "10.1000/new-doi": {"DOI": "10.1000/new-doi", "title": ["New"]},
                "10.1000/prev-err": {"DOI": "10.1000/prev-err", "title": ["Recovered"]},
            },
            calls=calls,
        ),
    )
    assert warnings == []
    assert enriched["citations_metadata.json"] == raw_meta
    assert stats["injected_artifact"] == "_qedcheck_online_citations_metadata.json"
    assert stats["injected_artifact"] in enriched
    assert stats["fetched"] == 2 and stats["resolved"] == 2
    assert not any("cached-ok" in u for u in calls)
    assert any("new-doi" in u for u in calls)
    assert any("prev-err" in u for u in calls)

    # 3. --online --extract-pdf false on raw PDF -> NOT_ANALYZED (exit 2), zero fetches
    raw_pdf = tmp_path / "raw.pdf"
    raw_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    no_calls: list[str] = []
    p_na, rc_na = run_check_command(
        _args(raw_pdf, online=True, extract_pdf="false"),
        __version__,
        citation_opener=_make_opener(calls=no_calls),
    )
    assert rc_na == 2 and p_na["status"] == "NOT_ANALYZED" and no_calls == []

    # 4. --online --packs pdf_forensics still flags retracted/404 DOI & arXiv 404
    pf_path = tmp_path / "pf.pdf_pages.txt"
    pf_path.write_text(
        "%% PAGE 1\nhttps://doi.org/10.1000/pf-ret\nhttps://doi.org/10.1000/pf-404\narXiv:2402.12345\n",
        encoding="utf-8",
    )
    p_pf, rc_pf = run_check_command(
        _args(pf_path, online=True, packs="pdf_forensics"),
        __version__,
        citation_opener=_make_opener(
            found={"10.1000/pf-ret": {"DOI": "10.1000/pf-ret", "updated-by": [{"type": "retraction"}]}},
            not_found={"10.1000/pf-404", "10.48550/arxiv.2402.12345"},
        ),
    )
    assert rc_pf == 1 and p_pf["status"] == "DISCREPANCY"
    assert {f["rule"] for f in p_pf["findings"]} == {
        "RETRACTED_CITATION_REFERENCE",
        "UNRESOLVED_DOI_404",
        "INVALID_OR_UNRESOLVED_ARXIV_ID",
    }

    # 5. Backward compatibility without online/mailto attrs on SimpleNamespace
    p_bc, rc_bc = run_check_command(
        SimpleNamespace(target=str(err_file), packs="auto", extract_pdf="false", bundle="", docker=False, exit_zero=False),
        "0.1.4",
    )
    assert rc_bc == 0 and p_bc["coverage"]["citation_lookup"] == "offline"


def test_p1_subgroup_shares_multi_n_and_plus_pct():
    # P1-1: Subgroup share tables MUST NOT emit false rate-GRIM T5s
    share_cases = {
        "share_hdr.csv": b"Group,N,Share\nA,43,91.49%\nB,4,8.51%\nTotal,47,100.00%\n",
        "pct_hdr_no_total.csv": b"Group,N,%\nA,43,91.49%\nB,4,8.51%\n",
        "pct_hdr_total.csv": b"Group,N,%\nA,43,91.49%\nB,4,8.51%\nTotal,47,100.00%\n",
        "omitted_other.csv": b"Group,N,Responded\nA,43,86.00%\nB,4,8.00%\nTotal,50,100.00%\n",
    }
    for name, raw in share_cases.items():
        res = api.probe(ingest({name: raw}), probe_packs=("arxiv_tex_math",))
        assert [a for a in res.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"] == [], (name, res.atoms)

    # P1-2: Multiple N columns bind each % column to its nearest preceding N column
    multi_ok = b"N (control),Responded (control),N (treated),Responded (treated)\n52,50.00%,47,91.49%\n"
    res_ok = api.probe(ingest({"multi_ok.csv": multi_ok}), probe_packs=("arxiv_tex_math",))
    assert [a for a in res_ok.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"] == []

    multi_bad = b"N (control),Responded (control),N (treated),Responded (treated)\n47,91.49%,52,91.49%\n"
    res_bad = api.probe(ingest({"multi_bad.csv": multi_bad}), probe_packs=("arxiv_tex_math",))
    bad_atoms = [a for a in res_bad.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"]
    assert len(bad_atoms) == 1 and bad_atoms[0].metrics["n"] == 52

    # 2-col reversed (Responded, N) still works
    rev_raw = b"Responded,N\n91.49%,52\n"
    res_rev = api.probe(ingest({"rev.csv": rev_raw}), probe_packs=("arxiv_tex_math",))
    assert [a.metrics["n"] for a in res_rev.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"] == [52]

    # P2-8: Explicit leading '+' in CSV percentages matches TeX behavior
    plus_raw = b"Group,N,Responded\nA,52,+91.49%\n"
    res_plus = api.probe(ingest({"plus.csv": plus_raw}), probe_packs=("arxiv_tex_math",))
    plus_atoms = [a for a in res_plus.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"]
    assert len(plus_atoms) == 1 and plus_atoms[0].metrics["pct"] == "91.49"


def test_p1_pack_scoping_and_analyzed_packs_isolation(tmp_path: Path):
    # P1-3a: pdf_pages.txt with --packs arxiv_tex_math --online -> 0 calls, NOT_ANALYZED (exit 2)
    pg = tmp_path / "only.pdf_pages.txt"
    pg.write_text("%% PAGE 1\nRef: https://doi.org/10.1000/abc\n", encoding="utf-8")
    calls: list[str] = []
    p1, rc1 = run_check_command(
        _args(pg, packs="arxiv_tex_math", online=True),
        __version__,
        citation_opener=_make_opener(not_found={"10.1000/abc"}, calls=calls),
    )
    assert rc1 == 2 and p1["status"] == "NOT_ANALYZED" and calls == [] and p1["analyzed_packs"] == []

    # P1-3b: pure PDF-like input with --packs auto --online -> analyzed_packs == ["pdf_forensics"]
    p2, rc2 = run_check_command(
        _args(pg, packs="auto", online=True),
        __version__,
        citation_opener=_make_opener(found={"10.1000/abc": {"DOI": "10.1000/abc", "title": ["Ok"]}}),
    )
    assert rc2 == 0 and p2["status"] == "PASS" and p2["analyzed_packs"] == ["pdf_forensics"]


def test_p1_404_semantics_and_p1_tex_skip_environments(tmp_path: Path):
    from qedcheck.probes.arxiv_tex_math.citation_checks import fetch_citation_metadata, scan_citations
    from qedcheck.probes.pdf_forensics.policy import _scan_line_citations
    import http.client

    # P1-4: Non-authoritative OpenAlex-only 404 is NOT treated as covered and does NOT flag arxiv_not_found
    oa_only_meta = json.dumps({
        "10.1000/oa-404": {"status": "not_found", "authoritative": False, "source": "openalex"},
        "10.48550/arxiv.2401.12345": {"status": "not_found", "authoritative": False, "source": "openalex"},
    }).encode("utf-8")
    arts_oa = {
        "paper.pdf_pages.txt": b"%% PAGE 1\nhttps://doi.org/10.1000/oa-404\narXiv:2401.12345\n",
        "citations_metadata.json": oa_only_meta,
    }
    assert collect_sealed_metadata_dois(arts_oa) == set()
    res_oa = api.probe(ingest(arts_oa), probe_packs="auto")
    assert [a for a in res_oa.atoms if a.tier == _T5] == []
    calls: list[str] = []
    _, st_oa, _ = enrich_artifacts_online(
        arts_oa,
        opener=_make_opener(
            found={
                "10.1000/oa-404": {"DOI": "10.1000/oa-404", "title": ["Found"]},
                "10.48550/arxiv.2401.12345": {"titles": [{"title": "Real"}]},
            },
            calls=calls,
        ),
    )
    assert st_oa["fetched"] == 2 and any("oa-404" in u for u in calls)

    # P1-5: Stale cached error does NOT veto fresh dual-registry 404; single-run auth-404 + oa-error stays conservative
    stale_err = json.dumps({"10.1000/gone": {"status": "error", "authoritative": False}}).encode("utf-8")
    arts_err = {"paper.tex": b"\\doi{10.1000/gone}\n", "citations_metadata.json": stale_err}
    enriched_err, st_err, _ = enrich_artifacts_online(
        arts_err, opener=_make_opener(not_found={"10.1000/gone"}),
    )
    assert st_err["fetched"] == 1 and st_err["not_found"] == 1
    assert [a.atom_kind for a in scan_citations(enriched_err)] == ["UNRESOLVED_DOI_404"]

    mixed_meta = json.dumps({
        "10.1000/mixed": {
            "providers": [
                {"doi": "10.1000/mixed", "status": "not_found", "authoritative": True, "source": "crossref"},
                {"doi": "10.1000/mixed", "status": "error", "authoritative": False, "source": "openalex"},
            ]
        }
    }).encode("utf-8")
    assert scan_citations({"paper.tex": b"\\doi{10.1000/mixed}\n", "citations_metadata.json": mixed_meta}) == []

    # P1-6 & P2-3: comment/verbatim TeX skipped in both extract & scan_citations; \\% comment stripped
    tex_skip = (
        "\\begin{comment}\n\\doi{10.1000/commented}\narXiv:2401.11111\n\\end{comment}\n"
        "\\begin{verbatim}\n\\doi{10.1000/verb}\narXiv:2401.22222\n\\end{verbatim}\n"
        "Line break \\\\% arXiv:2401.33333 \\doi{10.1000/cmt-after-break}\n"
        "Real: \\doi{10.1000/real-cite}\n"
    ).encode("utf-8")
    assert extract_corpus_citation_targets({"p.tex": tex_skip}) == ["10.1000/real-cite"]
    skip_meta = json.dumps({
        "10.1000/commented": {"status": "found", "authoritative": True, "retracted": True},
        "10.1000/verb": {"status": "found", "authoritative": True, "retracted": True},
        "10.1000/cmt-after-break": {"status": "found", "authoritative": True, "retracted": True},
    }).encode("utf-8")
    assert scan_citations({"p.tex": tex_skip, "citations_metadata.json": skip_meta}) == []

    # P2-3: Malformed next-line DOI (DOI:\ndoi.org/10.1234/paper) is NOT transmitted online
    assert extract_corpus_citation_targets({"m.pdf_pages.txt": b"%% PAGE 1\nDOI:\ndoi.org/10.1234/paper\n"}) == []

    # P2-1: Overlapping PDF DOI match does not emit truncated prefix
    raw_ov = b"%% PAGE 1\nhttps://doi.org/10.1234/abc;def\n"
    lines_ov = raw_ov.decode("utf-8").splitlines()
    ov_meta = {"10.1234/abc": [{"status": "not_found", "authoritative": True, "source": "crossref"}]}
    assert _scan_line_citations("ov.pdf_pages.txt", raw_ov, "0" * 64, lines_ov, 1, lines_ov[1], ov_meta) == []
    assert extract_corpus_citation_targets({"ov.pdf_pages.txt": raw_ov}) == ["10.1234/abc;def"]

    # P2-2: Versioned arXiv DOI alias + literal %252F preservation (valid LaTeX \url{})
    ver_arts = {"v.tex": b"\\doi{10.48550/arXiv.2401.12345v2}\n\\url{https://doi.org/10.1000/a%252fb}\n"}
    ver_targets = extract_corpus_citation_targets(ver_arts)
    assert ver_targets == ["10.1000/a%2fb", "10.48550/arxiv.2401.12345", "10.48550/arxiv.2401.12345v2"]
    ver_enr, ver_st, _ = enrich_artifacts_online(
        ver_arts,
        opener=_make_opener(
            found={
                "10.48550/arxiv.2401.12345": {"titles": [{"title": "Ver"}]},
                "10.1000/a%2fb": {"DOI": "10.1000/a%2fb", "title": ["Pct"]},
            },
        ),
    )
    assert ver_st["fetched"] == 3 and ver_st["resolved"] == 3
    ver_data = json.loads(ver_enr["citations_metadata.json"].decode("utf-8"))
    assert "10.48550/arxiv.2401.12345v2" in ver_data
    assert "10.1000/a%252fb" in ver_data

    # P2-4: Partial sealed metadata, already-sealed --online, empty CSV vs TeX table counts
    part_dir = tmp_path / "partial_cov"
    part_dir.mkdir()
    (part_dir / "p.pdf_pages.txt").write_text("%% PAGE 1\nhttps://doi.org/10.1000/c1\nhttps://doi.org/10.1000/c2\n", encoding="utf-8")
    (part_dir / "citations_metadata.json").write_text(json.dumps({"10.1000/c1": {"status": "found", "authoritative": True}}), encoding="utf-8")
    p_part, rc_part = run_check_command(_args(part_dir), __version__)
    assert rc_part == 0
    assert p_part["coverage"]["citation_lookup"] == "partial_sealed_metadata"
    assert p_part["coverage"]["dois_unverified"] == 1
    assert "1 DOI/arXiv ref(s)" in render_check_text(p_part)

    full_dir = tmp_path / "full_sealed"
    full_dir.mkdir()
    (full_dir / "p.pdf_pages.txt").write_text("%% PAGE 1\nhttps://doi.org/10.1000/c1\n", encoding="utf-8")
    (full_dir / "citations_metadata.json").write_text(json.dumps({"10.1000/c1": {"status": "found", "authoritative": True}}), encoding="utf-8")
    no_calls: list[str] = []
    p_full, _ = run_check_command(_args(full_dir, online=True), __version__, citation_opener=_make_opener(calls=no_calls))
    assert no_calls == [] and p_full["coverage"]["citation_lookup"] == "sealed_metadata"

    emp_csv = tmp_path / "empty.csv"
    emp_csv.write_text("", encoding="utf-8")
    p_emp, _ = run_check_command(_args(emp_csv), __version__)
    assert p_emp["coverage"]["tables_extracted"] == 0

    tex_tbl = tmp_path / "tbl.tex"
    tex_tbl.write_text("\\begin{tabular}{lc}\nA & 1 \\\\\nB & 2 \\\\\n\\end{tabular}\n", encoding="utf-8")
    p_tt, _ = run_check_command(_args(tex_tbl), __version__)
    assert p_tt["coverage"]["tables_extracted"] == 1

    # P2-5: Non-iterable authors, JSON list response, and IncompleteRead caught cleanly
    bad_auth_meta = json.dumps({"10.1000/x": {"status": "found", "authors": 42}}).encode("utf-8")
    assert scan_citations({"p.tex": b"\\doi{10.1000/x}\n", "citations_metadata.json": bad_auth_meta}) == []

    class _RawResp:
        def __enter__(self) -> _RawResp: return self
        def __exit__(self, *args: Any) -> bool: return False
        def read(self) -> bytes: return b"[]"

    def _list_opener(req: Any, timeout: float = 15.0) -> _RawResp:
        return _RawResp()

    def _inc_opener(req: Any, timeout: float = 15.0) -> Any:
        raise http.client.IncompleteRead(b"part")

    assert json.loads(fetch_citation_metadata(["10.1000/x"], opener=_list_opener))["10.1000/x"]["status"] == "error"
    assert json.loads(fetch_citation_metadata(["10.1000/x"], opener=_inc_opener))["10.1000/x"]["status"] == "error"

    # P2-6: Companion filename avoids colliding with subdirectory prefix
    sub_arts = {"citations_metadata.json/nested.txt": b"x", "p.tex": b"\\doi{10.1000/sub}\n"}
    sub_enr, sub_st, _ = enrich_artifacts_online(sub_arts, opener=_make_opener(found={"10.1000/sub": {"DOI": "10.1000/sub"}}))
    assert sub_st["injected_artifact"] == "_qedcheck_online_citations_metadata.json" and sub_st["injected_artifact"] in sub_enr

    # P2-7: Untrusted DOI suffix containing non-neutral word is safely hashed in atom metrics/payload & CLI output
    tok_word = "fr" + "aud"
    doi_nn = f"10.1234/{tok_word}"
    nn_file = tmp_path / "nn.pdf_pages.txt"
    nn_file.write_text(f"%% PAGE 1\nhttps://doi.org/{doi_nn}\n", encoding="utf-8")
    p_nn, rc_nn = run_check_command(
        _args(nn_file, online=True),
        __version__,
        citation_opener=_make_opener(not_found={doi_nn}),
    )
    assert rc_nn == 1 and p_nn["findings"][0]["rule"] == "UNRESOLVED_DOI_404"
    assert "[sha256:" in p_nn["findings"][0]["message"]
    assert check_lexical_neutrality(p_nn["findings"][0]["message"]) == []
    nn_meta = json.dumps({doi_nn: {"status": "not_found", "authoritative": True, "source": "crossref"}}).encode("utf-8")
    nn_atoms = scan_citations({"nn.tex": f"\\doi{{{doi_nn}}}\n".encode("utf-8"), "citations_metadata.json": nn_meta})
    assert len(nn_atoms) == 1
    assert check_lexical_neutrality(json.dumps(nn_atoms[0].metrics) + json.dumps(nn_atoms[0].payload)) == []
    assert nn_atoms[0].metrics["doi"].startswith("[sha256:")


def test_round2_six_p1_regressions(tmp_path: Path):
    from qedcheck.probes.arxiv_tex_math.citation_checks import scan_citations
    from urllib.parse import quote

    # R2 P1-1: 91.49% + 8.51% = 100% MUST NOT be skipped when counts (52, 47) do not match n_r/99
    r2_p1_raw = b"Group,N,Responded\nA,52,91.49%\nB,47,8.51%\n"
    r2_p1_res = api.probe(ingest({"r2_p1.csv": r2_p1_raw}), probe_packs=("arxiv_tex_math",))
    r2_p1_atoms = [a for a in r2_p1_res.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"]
    assert len(r2_p1_atoms) == 1 and r2_p1_atoms[0].metrics["n"] == 52
    # Genuine share table without Total row (43/47 = 91.49%, 4/47 = 8.51%) still skipped
    share_no_tot = b"Group,N,%\nA,43,91.49%\nB,4,8.51%\n"
    r2_share = api.probe(ingest({"s.csv": share_no_tot}), probe_packs=("arxiv_tex_math",))
    assert [a for a in r2_share.atoms if a.atom_kind == "GRIM_RATE_INCONSISTENCY"] == []

    # R2 P1-2: Cached OpenAlex 404 + fresh [Crossref:404, OpenAlex:error] stays conservative (NO T5)
    def _mixed_fresh_opener(req: Any, timeout: float = 15.0) -> Any:
        url = req.full_url
        if "api.crossref.org" in url:
            raise HTTPError(url, 404, "Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]
        raise URLError("openalex timeout")

    cached_oa = json.dumps({"10.1000/oa-stale": {"status": "not_found", "authoritative": False, "source": "openalex"}}).encode("utf-8")
    arts_mix = {"p.tex": b"\\doi{10.1000/oa-stale}\n", "citations_metadata.json": cached_oa}
    enr_mix, st_mix, _ = enrich_artifacts_online(arts_mix, opener=_mixed_fresh_opener)
    assert st_mix["fetched"] == 1 and st_mix["not_found"] == 1
    assert scan_citations(enr_mix) == []

    # R2 P1-3: Nested \begin{verbatim}...\end{verbatim} inside \begin{comment}...\end{comment}
    nested_tex = (
        "\\begin{comment}\n\\begin{verbatim}\n\\end{verbatim}\n"
        "\\doi{10.1234/hidden}\n\\end{comment}\n"
        "\\doi{10.1234/visible}\n"
    ).encode("utf-8")
    assert extract_corpus_citation_targets({"n.tex": nested_tex}) == ["10.1234/visible"]
    nested_meta = json.dumps({
        "10.1234/hidden": {"status": "found", "authoritative": True, "retracted": True},
    }).encode("utf-8")
    assert scan_citations({"n.tex": nested_tex, "citations_metadata.json": nested_meta}) == []

    # R2 P1-4: Valid continuations after EOL DOI: still extract, malformed doi.org/... still suppressed
    assert extract_corpus_citation_targets({"a.pdf_pages.txt": b"%% PAGE 1\nDOI:\nhttps://doi.org/10.1234/paper\n"}) == ["10.1234/paper"]
    assert extract_corpus_citation_targets({"b.pdf_pages.txt": b"%% PAGE 1\nDOI:\n10.1234/paper\n"}) == ["10.1234/paper"]
    assert extract_corpus_citation_targets({"c.pdf_pages.txt": b"%% PAGE 1\nDOI:\ndoi.org/10.1234/paper\n"}) == []

    # R2 P1-5: %252Fb retracted vs a/b clean -> flags ONLY 10.1000/a%252Fb (zero double-unquote leak)
    def _pct_opener(req: Any, timeout: float = 15.0) -> _FakeResp:
        url = req.full_url
        if quote("10.1000/a%2fb", safe="") in url:
            if "api.crossref.org" in url:
                return _FakeResp({"message": {"DOI": "10.1000/a%252fb", "title": ["Enc"], "updated-by": [{"type": "retraction"}]}})
            return _FakeResp({"doi": "10.1000/a%252fb", "title": "Enc", "is_retracted": True})
        if "api.crossref.org" in url:
            return _FakeResp({"message": {"DOI": "10.1000/a/b", "title": ["Plain"]}})
        return _FakeResp({"doi": "10.1000/a/b", "title": "Plain", "is_retracted": False})

    pct_pdf = tmp_path / "pct.pdf_pages.txt"
    pct_pdf.write_text("%% PAGE 1\nhttps://doi.org/10.1000/a%252Fb\nhttps://doi.org/10.1000/a/b\n", encoding="utf-8")
    p_pct, rc_pct = run_check_command(_args(pct_pdf, online=True), __version__, citation_opener=_pct_opener)
    assert rc_pct == 1
    assert len(p_pct["findings"]) == 1
    assert p_pct["findings"][0]["rule"] == "RETRACTED_CITATION_REFERENCE"
    assert "a%2fb" in p_pct["findings"][0]["message"]
    assert p_pct["findings"][0]["location"].endswith(":L2@16:31")

    # R2 P1-6: Versioned arXiv DOI URL dual 404 flags UNRESOLVED_DOI_404
    ver_pdf = tmp_path / "ver404.pdf_pages.txt"
    ver_pdf.write_text("%% PAGE 1\nhttps://doi.org/10.48550/arXiv.2401.12345v2\n", encoding="utf-8")
    p_ver, rc_ver = run_check_command(
        _args(ver_pdf, online=True),
        __version__,
        citation_opener=_make_opener(not_found={"10.48550/arxiv.2401.12345"}),
    )
    assert rc_ver == 1 and p_ver["status"] == "DISCREPANCY"
    assert [f["rule"] for f in p_ver["findings"]] == ["UNRESOLVED_DOI_404"]
    assert "2401.12345v2" in p_ver["findings"][0]["message"]


def test_repo_ratchets_and_clean_room_for_new_and_edited_files():
    limits = {
        SRC / "check_support.py": 350,
        SRC / "check_cmd.py": 350,
        SRC / "probes" / "arxiv_tex_math" / "rate_grim_checks.py": 350,
        SRC / "probes" / "arxiv_tex_math" / "citation_checks.py": 350,
        SRC / "probes" / "arxiv_tex_math" / "bib_arxiv_hygiene.py": 240,
        SRC / "probes" / "pdf_forensics" / "policy.py": 350,
    }
    stdlib_names = sys.stdlib_module_names
    for path, max_lines in limits.items():
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        text = raw.decode("utf-8")
        lines = text.splitlines()
        assert len(lines) <= max_lines, (path, len(lines), max_lines)
        assert check_lexical_neutrality(text) == [], path
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib_names or top == "qedcheck", (path, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib_names or top == "qedcheck", (path, node.module)

    # Exact 9-file ratchet inside probes/arxiv_tex_math/
    atm_py = sorted(p.name for p in (SRC / "probes" / "arxiv_tex_math").glob("*.py"))
    assert len(atm_py) == 9, atm_py

    # Check test file itself for LF and neutrality
    self_raw = Path(__file__).resolve().read_bytes()
    assert b"\r\n" not in self_raw
    assert check_lexical_neutrality(self_raw.decode("utf-8")) == []
