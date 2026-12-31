from __future__ import annotations

import ast
from io import BytesIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote

import pytest

from qedcheck import ForensicTier, __version__, api, ingest
from qedcheck.check_cmd import run_check_command
from qedcheck.check_support import enrich_artifacts_online, extract_corpus_citation_targets
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.probes.arxiv_tex_math.bib_arxiv_hygiene import _scan_bib_files, scan_bib_and_arxiv_hygiene
from qedcheck.probes.arxiv_tex_math.citation_checks import (
    _cr_record, _cr_retracted, _dc_record, doi_syntax_error, fetch_citation_metadata, scan_citations,
)
from qedcheck.probes.arxiv_tex_math.tex_checks import scan_divergent_hyp2f1

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_T4 = ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE


class _FakeResp:
    def __init__(self, body: Any) -> None:
        self._buf = BytesIO(json.dumps(body).encode("utf-8"))

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *_: Any) -> bool:
        return False

    def read(self) -> bytes:
        return self._buf.read()


def _http_err(code: int) -> HTTPError:
    return HTTPError("https://example.test", code, "HTTP error", hdrs=None, fp=None)  # type: ignore[arg-type]


def _pdf_t5(text: str, meta: dict[str, Any] | None = None) -> list[Any]:
    arts: dict[str, bytes] = {"paper.pdf_pages.txt": text.encode("utf-8")}
    if meta is not None:
        arts["citations_metadata.json"] = json.dumps(meta).encode("utf-8")
    res = api.probe(ingest(arts), probe_packs=("pdf_forensics",))
    for a in res.atoms:
        for loc in a.locators:
            assert extract_token(arts[loc.rel_path], loc) == loc.raw_token
    return [a for a in res.atoms if a.tier == _T5]


def _tex_t5(text: str) -> list[Any]:
    res = api.probe(ingest({"paper.tex": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a for a in res.atoms if a.tier == _T5]


def _bib_cite_atoms(bib: dict[str, Any], cite_doi: str = "10.5555/item", title: str = "Exact Title",
                    author: str = "Ada Lovelace", year: int = 2022) -> list[Any]:
    bib_raw = (
        f"@article{{k1, title={{{title}}}, author={{{author}}}, year={{{year}}}, doi={{{cite_doi}}}}}\n"
    ).encode("utf-8")
    meta = {"citations_metadata.json": json.dumps(bib).encode("utf-8")}
    return scan_citations({"refs.bib": bib_raw, **meta})


def _cr_msg(title: str = "Exact Title", family: str = "Lovelace", issued: Any = None,
            **extra: Any) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "DOI": "10.5555/item", "title": [title], "author": [{"given": "Ada", "family": family}],
        "issued": {"date-parts": [[issued if issued is not None else 2022]]},
    }
    msg.update(extra)
    return msg


# ---------------------------------------------------------------------------
# ST-37: exact DLMF 15.2.5 terminating 2F1 predicate (#37)
# ---------------------------------------------------------------------------

def test_st37_hyp2f1_exact_termination_predicate():
    def flags(expr: str) -> int:
        return len(scan_divergent_hyp2f1("p.tex", f"${expr}$\n".encode("utf-8")))

    # Valid terminating polynomials (Must-Pass, including c <= a+b cases)
    for expr in (
        r"_{2}F_{1}(-2, 5; -2; 1)",       # t=-2, c=-2 <= t
        r"_{2}F_{1}(-2, 5; -3; 1)",       # t=-2, c=-3 <= t (c <= a+b holds)
        r"_{2}F_{1}(-2, 3; -1/2; 1)",     # t=-2, c non-integer non-positive
        r"_{2}F_{1}(-5, -2; -2; 1)",      # t=max(-5,-2)=-2, c=-2 <= t
        r"F_{1}(-3, 2; 0.5; 1)",          # c non-integer
    ):
        assert flags(expr) == 0, expr

    # Singular or non-terminating divergent cases (Must-Fire)
    for expr in (
        r"_{2}F_{1}(-2, 5; -1; 1)",       # t=-2 < c=-1 <= 0 singular
        r"_{2}F_{1}(-5, -2; -1; 1)",      # t=-2 < c=-1 <= 0 singular
        r"_{2}F_{1}(-2, 5; 0; 1)",        # c=0 pole before termination
        r"_{2}F_{1}(2, 3; 5; 1)",         # non-terminating Re(c-a-b)=0
        r"_{2}F_{1}(-1/2, 3; 1; 1)",      # negative non-integer upper param not terminating
    ):
        assert flags(expr) == 1, expr


# ---------------------------------------------------------------------------
# ST-43: partial multi-.bib parse failure suppresses unsupported UNDEFINED_CITATION_KEY (#43)
# ---------------------------------------------------------------------------

def test_st43_partial_bib_failure_keeps_t4_obstacle_and_other_hygiene(tmp_path: Path):
    clean_bib = b"@article{ok_ref, title={Valid Study}, author={A. Smith}, year={2023}}\n"
    bad_bib = b"@article{unclosed, title={Broken"
    tex = b"References \\cite{ok_ref, missing_alpha} and \\cite{missing_beta}.\n"

    atoms_hyg = scan_bib_and_arxiv_hygiene({"good.bib": clean_bib, "bad.bib": bad_bib, "main.tex": tex})
    assert [a for a in atoms_hyg if a.atom_kind == "UNDEFINED_CITATION_KEY"] == []
    _, _, parsed_any, bib_failed = _scan_bib_files({"good.bib": clean_bib, "bad.bib": bad_bib}, {})
    assert parsed_any is True and bib_failed is True
    _, _, parsed_one, failed_one = _scan_bib_files({"good.bib": clean_bib}, {})
    assert parsed_one is True and failed_one is False

    # Decode failure path also marks bib_parse_failed
    _, _, _, dec_failed = _scan_bib_files({"good.bib": clean_bib, "latin.bib": b"\xff\xfe@article{x,"}, {})
    assert dec_failed is True

    # Other hygiene checks on valid .bib files stay active alongside the parse failure
    dirty_bib = (
        b"@article{dup_key, title={One}, eprint={2405.99999}, archivePrefix={arXiv}}\n"
        b"@article{dup_key, title={Two}}\n"
    )
    hyg_kinds = {a.atom_kind for a in scan_bib_and_arxiv_hygiene({"good.bib": dirty_bib, "bad.bib": bad_bib, "main.tex": tex})}
    assert "DUPLICATE_BIBTEX_KEY" in hyg_kinds and "INVALID_OR_UNRESOLVED_ARXIV_ID" in hyg_kinds
    assert "UNDEFINED_CITATION_KEY" not in hyg_kinds

    # Single valid .bib still flags undefined citations
    one_bib_atoms = scan_bib_and_arxiv_hygiene({"good.bib": clean_bib, "main.tex": tex})
    assert {a.metrics["cite_key"] for a in one_bib_atoms if a.atom_kind == "UNDEFINED_CITATION_KEY"} == {"missing_alpha", "missing_beta"}

    # T4 obstacle preserved end-to-end through probe and CLI (TOOL_ERROR, exit code 2, NOT PASS)
    arts = {"good.bib": clean_bib, "bad.bib": bad_bib, "main.tex": tex}
    res = api.probe(ingest(arts), probe_packs=("arxiv_tex_math",))
    assert any(a.atom_kind == "PROBE_ENVIRONMENT_OBSTACLE" and a.tier == _T4 for a in res.atoms)
    assert not any(a.atom_kind == "UNDEFINED_CITATION_KEY" for a in res.atoms)

    case_dir = tmp_path / "case"
    case_dir.mkdir()
    for name, raw in arts.items():
        (case_dir / name).write_bytes(raw)
    args = SimpleNamespace(target=str(case_dir), packs="arxiv_tex_math", extract_pdf="false", online=False,
                           mailto="", bundle="", docker=False, exit_zero=False)
    payload, rc = run_check_command(args, __version__)
    assert rc == 2 and payload["status"] == "TOOL_ERROR" and payload["exit_code"] == 2


# ---------------------------------------------------------------------------
# ST-27: non-arXiv DataCite fallback + strict returned DOI + error/429 != 404 (#27)
# ---------------------------------------------------------------------------

def test_st27_dc_record_strict_returned_doi_validation():
    good = {"data": {"id": "10.1234/want", "type": "dois", "attributes": {
        "doi": "10.1234/want", "titles": [{"title": "DataCite Title"}],
        "creators": [{"givenName": "Ada", "familyName": "Lovelace"}], "publicationYear": 2023}}}
    rec = _dc_record(good, "10.1234/want")
    assert rec["status"] == "found" and rec["title"] == "DataCite Title" and rec["doi"] == "10.1234/want"

    # DOI falls back to data.id when attributes.doi absent, and must still match
    no_attr_doi = {"data": {"id": "10.1234/want", "attributes": {"titles": [{"title": "T"}]}}}
    assert _dc_record(no_attr_doi, "10.1234/want")["status"] == "found"

    bad_payloads = [
        {"data": {"id": "10.1234/want", "attributes": {}}},                                   # empty attrs
        {"data": {"id": "10.1234/other", "attributes": {"titles": [{"title": "X"}]}}},       # mismatched id only
        {"data": {"id": "10.1234/other", "attributes": {"doi": "10.1234/other", "titles": [{"title": "X"}]}}},
        {"data": {"attributes": {"titles": [{"title": "X"}]}}},                               # missing returned DOI
        {"data": {}},                                                                           # missing attrs
        {"unexpected": 1},                                                                      # non-DataCite JSON object
    ]
    for payload in bad_payloads:
        rec_bad = _dc_record(payload, "10.1234/want")
        assert rec_bad["status"] == "error", payload
        assert rec_bad["status"] != "found" and rec_bad.get("title", "") != "DataCite Title"


def test_st27_fetch_datacite_fallback_routing_and_429_semantics():
    doi = "10.1234/dc-only"
    # Crossref found -> no DataCite request
    calls: list[str] = []

    def crossref_found_opener(req: Any, timeout: float = 15.0) -> Any:
        url = unquote(req.full_url)
        calls.append(url)
        if "api.crossref.org" in url:
            return _FakeResp({"message": {"DOI": doi, "title": ["Crossref Title"], "issued": {"date-parts": [[2024]]}}})
        if "api.openalex.org" in url:
            return _FakeResp({"doi": doi, "title": "Crossref Title", "publication_year": 2024, "is_retracted": False})
        raise AssertionError(f"unexpected URL {url}")

    out_cr = json.loads(fetch_citation_metadata([doi], opener=crossref_found_opener).decode("utf-8"))
    assert out_cr[doi]["status"] == "found" and out_cr[doi]["source"] == "crossref"
    assert not any("api.datacite.org" in u for u in calls)

    # Crossref 404 + DataCite found -> found via DataCite authoritative
    def dc_found_opener(req: Any, timeout: float = 15.0) -> Any:
        url = unquote(req.full_url)
        if "api.crossref.org" in url or "api.openalex.org" in url:
            raise _http_err(404)
        if "api.datacite.org" in url:
            return _FakeResp({"data": {"id": doi, "attributes": {
                "doi": doi, "titles": [{"title": "DataCite Paper"}],
                "creators": [{"givenName": "Grace", "familyName": "Hopper"}], "publicationYear": 2021}}})
        raise _http_err(404)

    out_dc = json.loads(fetch_citation_metadata([doi], opener=dc_found_opener).decode("utf-8"))
    assert out_dc[doi]["status"] == "found" and out_dc[doi]["source"] == "datacite" and out_dc[doi]["authoritative"] is True

    # Crossref 404 + DataCite mismatched DOI + OpenAlex 404 -> never invent found, no T5 404
    def dc_mismatch_opener(req: Any, timeout: float = 15.0) -> Any:
        url = unquote(req.full_url)
        if "api.datacite.org" in url:
            return _FakeResp({"data": {"id": "10.1234/wrong-doi", "attributes": {
                "doi": "10.1234/wrong-doi", "titles": [{"title": "Wrong Paper"}]}}})
        raise _http_err(404)

    enr_mm, st_mm, _ = enrich_artifacts_online(
        {"p.tex": f"\\doi{{{doi}}}\n".encode("utf-8")}, opener=dc_mismatch_opener,
    )
    assert st_mm["resolved"] == 0
    assert not any(a.atom_kind == "UNRESOLVED_DOI_404" for a in scan_citations(enr_mm))
    assert not _pdf_t5(f"https://doi.org/{doi}\n", json.loads(enr_mm["citations_metadata.json"].decode("utf-8")))

    # Crossref 404 + DataCite 429 -> provider error preserved, NEVER confirmed UNRESOLVED_DOI_404
    def dc_429_opener(req: Any, timeout: float = 15.0) -> Any:
        url = req.full_url
        if "api.crossref.org" in url or "api.openalex.org" in url:
            raise _http_err(404)
        if "api.datacite.org" in url:
            raise _http_err(429)
        raise _http_err(404)

    arts = {"p.tex": f"\\doi{{{doi}}}\n".encode("utf-8")}
    enr_429, _, _ = enrich_artifacts_online(arts, opener=dc_429_opener)
    inj = json.loads(enr_429["citations_metadata.json"].decode("utf-8"))[doi]
    dc_provs = [p for p in inj["providers"] if p["source"] == "datacite"]
    assert dc_provs and dc_provs[0]["status"] == "error"
    assert scan_citations(enr_429) == []
    assert _pdf_t5(f"https://doi.org/{doi}\n", json.loads(enr_429["citations_metadata.json"].decode("utf-8"))) == []

    # Crossref 429 (authoritative error, no authoritative not_found) -> aggregate error, authoritative False
    def cr_429_opener(req: Any, timeout: float = 15.0) -> Any:
        url = req.full_url
        if "api.crossref.org" in url:
            raise _http_err(429)
        if "api.datacite.org" in url:
            raise _http_err(429)
        raise URLError("timeout")

    out_429 = json.loads(fetch_citation_metadata([doi], opener=cr_429_opener).decode("utf-8"))
    assert out_429[doi]["status"] == "error" and out_429[doi]["authoritative"] is False
    enr_c429, st_c429, _ = enrich_artifacts_online(arts, opener=cr_429_opener)
    assert st_c429["not_found"] == 0 and st_c429["errors"] == 1
    assert scan_citations(enr_c429) == []


# ---------------------------------------------------------------------------
# ST-35: Crossref updated-by direction, per-item partial exclusion, relation keys (#35)
# ---------------------------------------------------------------------------

def test_st35_crossref_retraction_direction_partial_and_relation():
    # Notice pointing to original via update-to is NOT itself a retracted article
    assert _cr_retracted({"update-to": [{"type": "retraction", "label": "Retracted", "DOI": "10.1234/orig"}]}) == (False, "")
    # Article updated by a full retraction notice IS flagged
    assert _cr_retracted({"updated-by": [{"type": "retraction", "DOI": "10.1234/notice"}]})[0] is True

    # Per-item partial exclusion
    for item in (
        {"type": "partial_retraction"},
        {"type": "retraction", "label": "Partial withdrawal"},
        {"type": "withdrawal", "label": "Partially withdrawn"},
        {"label": "Partially retracted"},
    ):
        assert _cr_retracted({"updated-by": [item]}) == (False, ""), item

    # Partial first, then full retraction -> full still flags
    mixed = [{"type": "partial_retraction", "label": "Partial withdrawal"}, {"type": "retraction", "DOI": "10.1234/full-notice"}]
    assert _cr_retracted({"updated-by": mixed}) == (True, "10.1234/full-notice")
    mixed_wd = [{"type": "withdrawal", "label": "Partially withdrawn"}, {"type": "withdrawal", "label": "Withdrawn"}]
    assert _cr_retracted({"updated-by": mixed_wd})[0] is True

    # Relation checks inspect keys only, excluding partial
    assert _cr_retracted({"relation": {"is-corrected-by": [{"id": "10.1234/retraction-analysis", "label": "retracted"}]}}) == (False, "")
    assert _cr_retracted({"relation": {"partial-retraction": [{"id": "10.1234/x"}]}}) == (False, "")
    assert _cr_retracted({"relation": {"is-retracted-by": [{"id": "10.1234/n"}]}}) == (True, "is-retracted-by")

    # End-to-end scan_citations with Crossref message envelopes
    def ret_atoms(msg: dict[str, Any]) -> list[str]:
        arts = {"p.tex": b"\\doi{10.5555/item}\n", "citations_metadata.json": json.dumps({"10.5555/item": {"message": msg}}).encode("utf-8")}
        return [a.atom_kind for a in scan_citations(arts)]

    assert "RETRACTED_CITATION_REFERENCE" not in ret_atoms(_cr_msg(**{"update-to": [{"type": "retraction"}]}))
    assert "RETRACTED_CITATION_REFERENCE" not in ret_atoms(_cr_msg(**{"updated-by": [{"type": "partial_retraction"}]}))
    assert "RETRACTED_CITATION_REFERENCE" in ret_atoms(_cr_msg(**{"updated-by": [{"type": "retraction"}]}))
    # OpenAlex is_retracted path unchanged
    oa_meta = {"10.5555/item": {"is_retracted": True, "title": "Exact Title", "doi": "https://doi.org/10.5555/item"}}
    oa_arts = {"p.tex": b"\\doi{10.5555/item}\n", "citations_metadata.json": json.dumps(oa_meta).encode("utf-8")}
    assert "RETRACTED_CITATION_REFERENCE" in [a.atom_kind for a in scan_citations(oa_arts)]


# ---------------------------------------------------------------------------
# ST-36: PDF/TeX DOI: status prose, raw-case embedded XXX, pending kept (#36)
# ---------------------------------------------------------------------------

def test_st36_pdf_and_tex_status_phrases_and_boundaries():
    must_pass_lines = [
        "Funding. DOI: in press",
        "DOI: not assigned.",
        "DOI: not yet assigned",
        "doi: In Press, 2024",
        "DOI:\nin press",
        "DOI:\nnot assigned",
        "DOI:\nnot yet assigned",
        "Note DOI: not assigned; DOI: https://doi.org/10.5555/real-doi",
    ]
    for text in must_pass_lines:
        t5 = _pdf_t5(f"%% PAGE 1\n{text}\n")
        assert [a for a in t5 if a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI"] == [], text
    # Invalid raw_doi 'DOI:' never emitted for status next line
    assert _pdf_t5("%% PAGE 1\nDOI:\nin press\n") == []
    assert _pdf_t5("%% PAGE 1\nDOI:\nnot assigned\n") == []

    # TeX inline & wrapped status phrases
    for text in ("Funding. DOI: in press\n", "DOI: not assigned.\n", "DOI: not yet assigned\n", "DOI:\nin press\n", "DOI:\nnot assigned\n"):
        assert scan_citations({"p.tex": text.encode("utf-8")}) == [], text

    # Status-looking non-phrases and bare prefixes MUST STILL FIRE
    must_fire = ["DOI: not-a-doi", "DOI: in", "DOI: not", "DOI: TBD", "DOI: pending", "DOI:\nTBD", "DOI:\nxxx"]
    for text in must_fire:
        t5 = _pdf_t5(f"%% PAGE 1\n{text}\n")
        assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in t5), text
    for text in ("DOI: not-a-doi", "DOI: in", "DOI: not", "DOI: TBD", "DOI: pending"):
        assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in scan_citations({"p.tex": f"{text}\n".encode("utf-8")})), text

    # Inline DOI: in press must NOT suppress a real placeholder DOI later on the same line
    pdf_mixed = _pdf_t5("%% PAGE 1\nDOI: in press; DOI: 10.0000/xxx\n")
    raw_dois = [a.metrics.get("raw_doi") for a in pdf_mixed if a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI"]
    assert raw_dois == ["10.0000/xxx"], raw_dois
    tex_mixed = scan_citations({"p.tex": b"DOI: in press; DOI: 10.0000/xxx\n"})
    assert [a.metrics.get("raw_doi") for a in tex_mixed if a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI"] == ["10.0000/xxx"]

    # Online fetch target extraction also ignores status phrases
    assert extract_corpus_citation_targets({"p.tex": b"DOI: in press\nDOI: not assigned\n"}) == []
    assert extract_corpus_citation_targets({"p.pdf_pages.txt": b"%% PAGE 1\nDOI:\nin press\nDOI: not assigned\n"}) == []


def test_st36_xxx_case_and_pending_placeholder_rules():
    for good in (
        "10.1016/j.foo.XXX.123",
        "https://doi.org/10.1016/j.foo.XXX.123",
        "DOI: 10.1016/j.foo.XXX.123",
        "{10.1016/j.foo.XXX.123}",
        "10.1016/j.foo.XXX-123",
    ):
        assert doi_syntax_error(good) == "", good

    for bad in (
        "10.1109/XXX",
        "10.1016/j.foo.XXX",
        "10.1109/XXXX",
        "10.1109/xxx",
        "10.1016/j.foo.xxx.123",
        "10.1016/XXX.foo",
        "10.1016/j.foo.XXX.TBD",
        "10.1038/s41586-pending-01",
        "10.1234/pending",
    ):
        assert doi_syntax_error(bad) == "doi_placeholder", bad

    assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in _pdf_t5("%% PAGE 1\nhttps://doi.org/10.1038/s41586-pending-01\n"))
    tex_kinds = [a.metrics["raw_doi"] for a in scan_citations({"p.tex": b"\\doi{10.1016/j.foo.XXX.123}\n\\doi{10.1234/pending}\n"})]
    assert tex_kinds == ["10.1234/pending"]


# ---------------------------------------------------------------------------
# ST-34: multi-date Crossref years, 2-year preprint lag, colon subtitle (#34)
# ---------------------------------------------------------------------------

def test_st34_cr_record_multi_date_years():
    rec = _cr_record(_cr_msg(issued=2025, **{"published-print": {"date-parts": [[2023]]}, "published-online": {"date-parts": [[2024]]}}))
    assert rec["year"] == 2025 and rec["years"] == [2023, 2024, 2025]

    # Multi-date resolution matches cited 2023 even though primary issued year is 2025
    meta = {"10.5555/item": {"message": _cr_msg(issued=2025, **{"published-print": {"date-parts": [[2023]]}})}}
    assert _bib_cite_atoms(meta, year=2023) == []

    # Fetched metadata roundtrip preserves years for multi-date comparison
    def cr_opener(req: Any, timeout: float = 15.0) -> Any:
        if "api.crossref.org" in req.full_url:
            return _FakeResp({"message": _cr_msg(issued=2025, **{"published-print": {"date-parts": [[2023]]}})})
        raise _http_err(404)

    fetched = fetch_citation_metadata(["10.5555/item"], opener=cr_opener)
    assert json.loads(fetched.decode("utf-8"))["10.5555/item"]["years"] == [2023, 2025]
    bib_raw = b"@article{k1, title={Exact Title}, author={Ada Lovelace}, year={2023}, doi={10.5555/item}}\n"
    assert scan_citations({"refs.bib": bib_raw, "citations_metadata.json": fetched}) == []


def test_st34_two_year_preprint_lag_guards():
    meta_2024 = {"10.5555/item": {"message": _cr_msg(issued=2024)}}
    # Exact title + author + lag 2 (2024 - 2022) -> allowed, while year_near alone is False
    assert _bib_cite_atoms(meta_2024, year=2022) == []

    # Lag 3 -> year_mismatch MUST fire even with exact title+author
    meta_2025 = {"10.5555/item": {"message": _cr_msg(issued=2025)}}
    mm_3 = [a for a in _bib_cite_atoms(meta_2025, year=2022) if a.atom_kind == "CITATION_METADATA_MISMATCH"]
    assert len(mm_3) == 1 and mm_3[0].metrics["mismatch_axes"] == ["year_mismatch"]

    # Lag 2 with author mismatch -> preprint_2yr_ok False -> year_mismatch and first_author_mismatch
    axes_auth = [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_2024, year=2022, author="Grace Hopper")]
    assert axes_auth == [["first_author_mismatch", "year_mismatch"]]

    # Lag 2 with fuzzy (non-exact) title -> fuzzy year_ok stays year_near -> title_mismatch + year_mismatch
    bib_title = "Alpha Beta Gamma Delta Epsilon Zeta"          # 6 tokens
    full_title = "Alpha Beta Gamma Delta Epsilon Zeta Eta"      # 7 tokens, 100% subseq of >=85%
    meta_fuzzy = {"10.5555/item": {"message": _cr_msg(title=full_title, issued=2024)}}
    axes_fuzzy = [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_fuzzy, title=bib_title, year=2022)]
    assert axes_fuzzy == [["title_mismatch", "year_mismatch"]]


def test_st34_colon_main_title_subtitle_rules():
    # Must-Pass: >=4-token main title before colon + author_ok + year_near
    for full_t in ("Deep Learning in Medicine: A Survey of Recent Advances", "Deep Learning in Medicine：A Survey"):
        meta = {"10.5555/item": {"message": _cr_msg(title=full_t)}}
        assert _bib_cite_atoms(meta, title="Deep Learning in Medicine", year=2022) == [], full_t

    # Full main-title match on retracted item via stripped prefix
    meta_ret = {"10.5555/item": {"message": _cr_msg(title="Retracted: Deep Learning in Medicine: A Survey", **{"updated-by": [{"type": "retraction"}]})}}
    kinds_ret = [a.atom_kind for a in _bib_cite_atoms(meta_ret, title="Deep Learning in Medicine", year=2022)]
    assert "RETRACTED_CITATION_REFERENCE" in kinds_ret and "CITATION_METADATA_MISMATCH" not in kinds_ret

    # Must-Fire: short generic prefix (<4 tokens)
    meta_short = {"10.5555/item": {"message": _cr_msg(title="Deep Learning: A Survey")}}
    axes_short = [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_short, title="Deep Learning", year=2022)]
    assert axes_short == [["title_mismatch"]]

    # Must-Fire: non-subtitle truncation (no colon, or colon head not equal)
    meta_nocolon = {"10.5555/item": {"message": _cr_msg(title="Deep learning for medical imaging")}}
    assert [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_nocolon, title="Deep learning for medical")] == [["title_mismatch"]]
    meta_colon5 = {"10.5555/item": {"message": _cr_msg(title="Deep learning for medical imaging: A survey")}}
    assert [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_colon5, title="Deep learning for medical")] == [["title_mismatch"]]

    # Must-Fire: subtitle match does NOT bypass wrong author or wrong year
    meta_sub = {"10.5555/item": {"message": _cr_msg(title="Deep Learning in Medicine: A Survey")}}
    axes_wrong_author = [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_sub, title="Deep Learning in Medicine", author="Grace Hopper")]
    assert axes_wrong_author == [["title_mismatch", "first_author_mismatch"]]
    axes_wrong_year = [a.metrics["mismatch_axes"] for a in _bib_cite_atoms(meta_sub, title="Deep Learning in Medicine", year=2019)]
    assert axes_wrong_year == [["title_mismatch", "year_mismatch"]]


# ---------------------------------------------------------------------------
# ST-TESTS: repository ratchets & inventory preserved
# ---------------------------------------------------------------------------

def test_cut1a_scope_ratchets_and_inventory():
    caps = {
        "probes/arxiv_tex_math/tex_checks.py": 350,
        "probes/arxiv_tex_math/bib_arxiv_hygiene.py": 240,
        "probes/arxiv_tex_math/citation_checks.py": 350,
        "probes/pdf_forensics/policy.py": 350,
        "check_support.py": 350,
    }
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    for rel, cap in caps.items():
        raw = (SRC / rel).read_bytes()
        assert b"\r" not in raw, rel
        text = raw.decode("utf-8")
        assert len(text.splitlines()) <= cap, (rel, len(text.splitlines()))
        assert check_lexical_neutrality(text) == [], rel
        for node in ast.walk(ast.parse(text)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (rel, name)

    names = {p.name for p in (SRC / "probes" / "arxiv_tex_math").glob("*.py")}
    assert names == {
        "__init__.py", "tex_checks.py", "policy.py", "citation_checks.py", "table_stats_checks.py",
        "rate_grim_checks.py", "regression_grimmer_checks.py", "bib_arxiv_hygiene.py", "code_ast_checks.py",
    }
    self_raw = Path(__file__).resolve().read_bytes()
    assert b"\r" not in self_raw and check_lexical_neutrality(self_raw.decode("utf-8")) == []


# ---------------------------------------------------------------------------
# Rework F-1: authoritative error aggregation top-level status (#27)
# ---------------------------------------------------------------------------

def test_rework_f1_authoritative_error_top_level_and_warning():
    doi = "10.1234/auth-err"
    arts = {"p.tex": f"\\doi{{{doi}}}\n".encode("utf-8")}

    def make_opener(cr, dc, oa):
        def _op(req: Any, timeout: float = 15.0) -> Any:
            url = req.full_url
            spec = "cr" if "api.crossref.org" in url else "dc" if "api.datacite.org" in url else "oa"
            outcome = {"cr": cr, "dc": dc, "oa": oa}[spec]
            if isinstance(outcome, int):
                raise _http_err(outcome)
            if isinstance(outcome, Exception):
                raise outcome
            return _FakeResp(outcome)
        return _op

    # Crossref 404 + DataCite 429 + OpenAlex 404 -> top-level error, errors=1, warning, NO T5 404
    op1 = make_opener(404, 429, 404)
    raw_fetch = json.loads(fetch_citation_metadata([doi], opener=op1).decode("utf-8"))
    assert raw_fetch[doi]["status"] == "error" and raw_fetch[doi]["authoritative"] is False
    enr1, st1, warn1 = enrich_artifacts_online(arts, opener=op1)
    assert st1["errors"] == 1 and st1["not_found"] == 0 and st1["resolved"] == 0
    assert len(warn1) == 1 and "Online citation lookup failed for 1/1" in warn1[0]
    assert scan_citations(enr1) == []

    # Crossref 404 + DataCite 503 + OpenAlex 503 -> still authoritative HTTP error -> error
    enr2, st2, warn2 = enrich_artifacts_online(arts, opener=make_opener(404, 503, 503))
    assert st2["errors"] == 1 and st2["not_found"] == 0 and len(warn2) == 1
    assert scan_citations(enr2) == []

    # Crossref 404 + DataCite network timeout + OpenAlex 404 -> top-level error too
    enr3, st3, _ = enrich_artifacts_online(arts, opener=make_opener(404, URLError("timeout"), 404))
    assert st3["errors"] == 1 and st3["not_found"] == 0 and scan_citations(enr3) == []

    # All authoritative providers returned not_found (CR 404 + DC 404), only OpenAlex 503 -> top-level not_found, no T5
    enr4, st4, warn4 = enrich_artifacts_online(arts, opener=make_opener(404, 404, 503))
    assert st4["not_found"] == 1 and st4["errors"] == 0 and warn4 == []
    assert scan_citations(enr4) == []

    # CR 404 + DC URLError + OA URLError (exact L656-667 shape) stays top-level not_found with no T5
    def mixed_fresh(req: Any, timeout: float = 15.0) -> Any:
        if "api.crossref.org" in req.full_url:
            raise _http_err(404)
        raise URLError("openalex timeout")

    enr5, st5, _ = enrich_artifacts_online(arts, opener=mixed_fresh)
    assert st5["not_found"] == 1 and scan_citations(enr5) == []


# ---------------------------------------------------------------------------
# Rework F-2: embedded uppercase XXX DOIs are fetched online (#36)
# ---------------------------------------------------------------------------

def test_rework_f2_uppercase_xxx_online_fetch_not_skipped():
    raw_doi = "10.1016/j.foo.XXX.123"
    norm_doi = "10.1016/j.foo.xxx.123"
    assert doi_syntax_error(raw_doi) == ""

    # extract_corpus_citation_targets still returns lowercase normalized DOIs
    assert extract_corpus_citation_targets({"p.tex": f"\\doi{{{raw_doi}}}\n".encode("utf-8")}) == [norm_doi]
    assert extract_corpus_citation_targets({"p.pdf_pages.txt": f"%% PAGE 1\nhttps://doi.org/{raw_doi}\n".encode("utf-8")}) == [norm_doi]

    # Case A: online retraction detection
    calls_a: list[str] = []

    def ret_opener(req: Any, timeout: float = 15.0) -> Any:
        calls_a.append(req.full_url)
        if "api.crossref.org" in req.full_url:
            return _FakeResp({"message": {"DOI": raw_doi, "title": ["Study"], "updated-by": [{"type": "retraction", "DOI": "10.1234/n"}]}})
        raise _http_err(404)

    enr_a, st_a, _ = enrich_artifacts_online({"p.tex": f"\\doi{{{raw_doi}}}\n".encode("utf-8")}, opener=ret_opener)
    assert calls_a and st_a["fetched"] == 1 and st_a["resolved"] == 1
    assert [a.atom_kind for a in scan_citations(enr_a)] == ["RETRACTED_CITATION_REFERENCE"]
    pdf_a = _pdf_t5(f"%% PAGE 1\nhttps://doi.org/{raw_doi}\n", json.loads(enr_a["citations_metadata.json"].decode("utf-8")))
    assert [a.atom_kind for a in pdf_a] == ["RETRACTED_CITATION_REFERENCE"]

    # Case B: online confirmed 404 detection
    calls_b: list[str] = []

    def nf_opener(req: Any, timeout: float = 15.0) -> Any:
        calls_b.append(req.full_url)
        raise _http_err(404)

    enr_b, st_b, _ = enrich_artifacts_online({"p.tex": f"\\doi{{{raw_doi}}}\n".encode("utf-8")}, opener=nf_opener)
    assert calls_b and st_b["fetched"] == 1 and st_b["not_found"] == 1
    assert [a.atom_kind for a in scan_citations(enr_b)] == ["UNRESOLVED_DOI_404"]

    # Case C: online metadata mismatch detection on bib entry
    def mm_opener(req: Any, timeout: float = 15.0) -> Any:
        if "api.crossref.org" in req.full_url:
            return _FakeResp({"message": {"DOI": raw_doi, "title": ["Completely Different Title"], "author": [{"family": "Smith"}], "issued": {"date-parts": [[2019]]}}})
        raise _http_err(404)

    bib_raw = f"@article{{k1, title={{Original Title}}, author={{Ada Lovelace}}, year={{2022}}, doi={{{raw_doi}}}}}\n".encode("utf-8")
    enr_c, st_c, _ = enrich_artifacts_online({"refs.bib": bib_raw}, opener=mm_opener)
    assert st_c["resolved"] == 1
    mm_atoms = [a for a in scan_citations(enr_c) if a.atom_kind == "CITATION_METADATA_MISMATCH"]
    assert mm_atoms and "title_mismatch" in mm_atoms[0].metrics["mismatch_axes"]


# ---------------------------------------------------------------------------
# Rework F-3: exclude Crossref created (registration date) from years (#34)
# ---------------------------------------------------------------------------

def test_rework_f3_created_date_excluded_when_pub_years_exist():
    turing_title = "On Computable Numbers, with an Application to the Entscheidungsproblem"
    base = {
        "DOI": "10.5555/turing", "title": [turing_title],
        "author": [{"given": "Alan", "family": "Turing"}],
        "issued": {"date-parts": [[1950]]},
        "published-print": {"date-parts": [[1950]]},
        "created": {"date-parts": [[2007]]},
    }
    rec = _cr_record(base)
    assert rec["year"] == 1950 and rec["years"] == [1950] and 2007 not in rec["years"]

    # Fallback to created only when publication dates absent
    only_cr = _cr_record({"DOI": "10.5555/turing", "created": {"date-parts": [[2007]]}})
    assert only_cr["year"] == 2007 and only_cr["years"] == [2007]

    # Fetch aggregation also carries only publication years
    def cr_op(req: Any, timeout: float = 15.0) -> Any:
        if "api.crossref.org" in req.full_url:
            return _FakeResp({"message": base})
        raise _http_err(404)

    fetched = fetch_citation_metadata(["10.5555/turing"], opener=cr_op)
    assert json.loads(fetched.decode("utf-8"))["10.5555/turing"]["years"] == [1950]

    # Citing 1950 is clean; citing 2007 or 2008 (registration-date noise) MUST emit year_mismatch
    meta = {"10.5555/turing": {"message": base}}
    for ok_year in (1950,):
        bib = f"@article{{t, title={{{turing_title}}}, author={{Alan Turing}}, year={{{ok_year}}}, doi={{10.5555/turing}}}}\n".encode("utf-8")
        assert scan_citations({"refs.bib": bib, "citations_metadata.json": json.dumps(meta).encode("utf-8")}) == []

    for bad_year in (2007, 2008):
        bib = f"@article{{t, title={{{turing_title}}}, author={{Alan Turing}}, year={{{bad_year}}}, doi={{10.5555/turing}}}}\n".encode("utf-8")
        atoms = scan_citations({"refs.bib": bib, "citations_metadata.json": json.dumps(meta).encode("utf-8")})
        mm = [a for a in atoms if a.atom_kind == "CITATION_METADATA_MISMATCH"]
        assert len(mm) == 1 and mm[0].metrics["mismatch_axes"] == ["year_mismatch"], bad_year


# ---------------------------------------------------------------------------
# Rework F-4: multi-space & line-wrapped PDF status phrases (#36)
# ---------------------------------------------------------------------------

def test_rework_f4_multispace_and_wrapped_status_phrases():
    pass_pdf = [
        "DOI: in   press",
        "DOI: not   assigned.",
        "DOI: not   yet   assigned",
        "DOI:\nin   press",
        "DOI:\nnot   assigned",
        "DOI:\nnot   yet   assigned",
        "DOI: in\npress.",
        "DOI: in\npress",
        "DOI: not\nassigned.",
        "DOI: not yet\nassigned.",
        "DOI: not   yet\nassigned.",
    ]
    for text in pass_pdf:
        assert _pdf_t5(f"%% PAGE 1\n{text}\n") == [], text

    # Wrapped targets are also excluded from online fetch target extraction
    for text in ("DOI: in\npress.", "DOI: not\nassigned.", "DOI: not yet\nassigned."):
        assert extract_corpus_citation_targets({"p.pdf_pages.txt": f"%% PAGE 1\n{text}\n".encode("utf-8")}) == [], text

    # Multi-space inline skipped in TeX too
    for text in ("DOI: in   press", "DOI: not   assigned", "DOI: not   yet   assigned"):
        assert scan_citations({"p.tex": f"{text}\n".encode("utf-8")}) == [], text

    # Bare prefixes and non-status forms STILL FLAGGED
    for text in ("DOI: in", "DOI: not", "DOI: not-a-doi", "DOI: TBD", "DOI: pending"):
        t5 = _pdf_t5(f"%% PAGE 1\n{text}\nReferences\n")
        assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in t5), text
    assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in _pdf_t5("%% PAGE 1\nDOI: in\n"))
    assert any(a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI" for a in _pdf_t5("%% PAGE 1\nDOI: not\n"))

    # Wrapped status on line 1 must NOT suppress the real placeholder DOI later on line 2
    t5_wrap = _pdf_t5("%% PAGE 1\nDOI: in\npress; DOI: 10.0000/xxx\n")
    assert [a.metrics.get("raw_doi") for a in t5_wrap if a.atom_kind == "INVALID_OR_PLACEHOLDER_DOI"] == ["10.0000/xxx"]
