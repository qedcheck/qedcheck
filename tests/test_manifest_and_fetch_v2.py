from email.utils import formatdate
import gzip
from hashlib import sha256
from io import BytesIO
import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlsplit
from zipfile import ZipFile

import pytest

from qedcheck import ingest
from qedcheck.cli import _load_cohort, _read_corpus
from qedcheck.core.manifest import (
    MANIFEST_SCHEMA,
    build_corpus_manifest,
    normalize_manifest_dict,
    parse_and_validate_manifest,
)
from qedcheck.core.obligations import compile_formal_obligations
from qedcheck.core.schema import (
    ClaimOutcome,
    CompiledFormalPackage,
    ForensicTier,
    FormalObligation,
    RevisionStatus,
    SourceLocator,
    canonical_json,
)
from qedcheck.probes.bio_ooxml_jats_pdb import fetch_official, fetch_transport


class _FakeResp:
    def __init__(self, body: bytes = b"{}", *, status: int = 200, url: str = "", headers: dict | None = None):
        self._buf = BytesIO(body)
        self.status = status
        self._url = url
        self.headers = {"Content-Type": "application/json", **(headers or {})}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self._url

    def read(self, amt=None):
        return self._buf.read() if amt is None else self._buf.read(amt)


def _mini_xlsx() -> bytes:
    out = BytesIO()
    with ZipFile(out, "w") as zf:
        zf.writestr("xl/worksheets/sheet1.xml", b'<worksheet><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>')
    return out.getvalue()


def _mini_gz_xml() -> bytes:
    return gzip.compress(b'<wwPDB-validation-information><Entry pdbid="9SYN"/></wwPDB-validation-information>')


def _json_resp(url: str, payload: dict) -> _FakeResp:
    return _FakeResp(json.dumps(payload).encode("utf-8"), url=url)


def test_schema_v2_additions_and_backward_compatibility():
    assert [s.value for s in RevisionStatus] == ["NONE", "CORRECTED", "EOC", "RETRACTED", "OTHER"]
    outcome = ClaimOutcome(
        claim_id="c1", atom_id="a1", atom_kind="aligned_sparse_diff",
        tier="T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY", obligation_ids=("ob-1",), detail="ok",
    )
    assert outcome.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert json.loads(canonical_json(outcome))["comparability_status"] == "ESTABLISHED"
    loc = SourceLocator("f", "f.xlsx", "0" * 64, coord="A1", raw_token="1")
    ob = FormalObligation("ob-1", "monotone", "s", (loc,), (loc,), ("1",), ("1",), "1/1000")
    assert ob.axis_locators == () and ob.claim_id == "" and ob.model_origin == "AUDIT_PREREGISTERED"
    compiled = compile_formal_obligations(())
    assert isinstance(compiled, CompiledFormalPackage)
    assert compiled.obligation_scales == {} and not compiled.formal_budget_exceeded and compiled.deferred_obligation_ids == ()


def test_manifest_canonical_legacy_adapters_and_fail_closed():
    raw_a, raw_b, raw_cr = b"alpha", b"beta", b'{"message":{}}'
    sha_a, sha_b = sha256(raw_a).hexdigest(), sha256(raw_b).hexdigest()
    built = build_corpus_manifest(
        {"a.xlsx": raw_a, "9syn_nonpolymer.json": raw_b, "cr.json": raw_cr},
        corpus_id="c-1",
        papers=[{"doi": "10.1038/test"}],
        file_meta={"a.xlsx": {"paper_doi": "10.1038/test", "pdb_id": "9SYN", "provenance": {"source": "springer"}}},
        relations=[{"subject": "10.1038/test", "predicate": "updated-by", "object": "10.1038/corr", "event_type": "correction", "source_ref": "cr.json"}],
        acquisition=[{"source": "crossref", "status": "OK", "attempts": 1, "artifacts": [], "error": ""}],
    )
    assert built["schema"] == MANIFEST_SCHEMA
    rec_a = next(f for f in built["files"] if f["rel_path"] == "a.xlsx")
    assert rec_a["name"] == "a.xlsx" and rec_a["size"] == len(raw_a) and rec_a["kind"] == "ooxml" and rec_a["pdb_ids"] == ["9SYN"]
    assert next(f for f in built["files"] if f["rel_path"] == "9syn_nonpolymer.json")["kind"] == "rcsb_nonpolymer"
    valid_artifacts = {"a.xlsx": raw_a, "9syn_nonpolymer.json": raw_b, "cr.json": raw_cr}
    norm_bytes = json.dumps(built).encode("utf-8")
    parsed, m_sha = parse_and_validate_manifest(norm_bytes, valid_artifacts)
    assert parsed == built and m_sha == sha256(norm_bytes).hexdigest()

    # Legacy adapters: name-only list, {"artifacts": {k: sha}}, and bare {k: sha}
    leg_list = normalize_manifest_dict({"files": [{"name": "a.xlsx", "sha256": sha_a.upper()}]})
    assert leg_list["files"][0]["rel_path"] == "a.xlsx" and leg_list["files"][0]["sha256"] == sha_a
    leg_art = normalize_manifest_dict({"artifacts": {"a.xlsx": sha_a}})
    leg_bare = normalize_manifest_dict({"a.xlsx": sha_a})
    assert leg_art["files"][0]["rel_path"] == "a.xlsx" and leg_bare["files"][0]["name"] == "a.xlsx"

    with pytest.raises(ValueError, match="E_CAS_MANIFEST_DUPLICATE_PATH"):
        normalize_manifest_dict({"files": [{"name": "a.xlsx", "sha256": sha_a}, {"rel_path": "a.xlsx", "sha256": sha_a}]})
    for bad in ({"files": [{"name": "a.xlsx"}]}, {"files": [{"name": "a.xlsx", "sha256": "bad"}]}, {"schema": "wrong"}):
        with pytest.raises(ValueError, match="E_INVALID_CAS_MANIFEST"):
            normalize_manifest_dict(bad)
    with pytest.raises(ValueError, match="E_UNSAFE_ARTIFACT_PATH"):
        normalize_manifest_dict({"../escape.txt": sha_a})
    with pytest.raises(ValueError, match="E_CAS_MANIFEST_INVENTORY_MISMATCH"):
        parse_and_validate_manifest(norm_bytes, {"a.xlsx": raw_a})
    with pytest.raises(ValueError, match="E_CAS_SHA256_MISMATCH:a.xlsx"):
        parse_and_validate_manifest(norm_bytes, {**valid_artifacts, "a.xlsx": b"tampered"})
    for bad_ref in ("", "missing.json"):
        bad_rel_manifest = {**built, "relations": [{**built["relations"][0], "source_ref": bad_ref}]}
        with pytest.raises(ValueError, match="E_CAS_MANIFEST_INVALID_RELATION_REF"):
            parse_and_validate_manifest(json.dumps(bad_rel_manifest).encode("utf-8"), valid_artifacts)


def test_fetch_b3_g7_nonpolymer_and_direct_ingest(tmp_path):
    doi = "10.1038/s41594-099-00001-0"
    cr_payload = {
        "status": "ok",
        "message": {
            "DOI": doi, "title": ["Synthetic cryo-EM study"], "ISSN": ["1545-9993"],
            "issued": {"date-parts": [[2099, 8, 1]]},
            "author": [{"given": "Jane", "family": "Doe"}],
            "updated-by": [{
                "updated": {"date-parts": [[2099, 9, 1]], "timestamp": 1756684800000},
                "DOI": "10.1038/s41594-099-00002-0",
                "type": "correction", "label": "Author Correction", "source": "publisher",
            }],
        },
    }
    cr_raw = json.dumps(cr_payload, indent=2).encode("utf-8")
    xlsx_raw, gz_raw = _mini_xlsx(), _mini_gz_xml()
    nonpolymer_payload = {"data": {"entry": {"rcsb_id": "9SYN", "nonpolymer_entities": [{
        "nonpolymer_comp": {"chem_comp": {"id": "K", "name": "POTASSIUM ION", "type": "NON-POLYMER", "formula_weight": 39.098}, "rcsb_chem_comp_info": {"atom_count_heavy": 1}},
        "nonpolymer_entity_instances": [{"rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "Y"}]}],
    }]}}}
    seen_gql = []

    def opener(request, timeout):
        url = request.full_url
        if f"/works/{doi.replace('/', '%2F')}" in url:
            return _FakeResp(cr_raw, url=url)
        if "filter=updates" in url:
            return _json_resp(url, {"message": {"items": []}})
        if "pmc.ncbi.nlm.nih.gov/tools/idconv" in url:
            return _json_resp(url, {"records": [{"pmcid": "PMC100001"}]})
        if "eutils.ncbi.nlm.nih.gov" in url:
            return _FakeResp(b"<article><body><p>9SYN</p></body></article>", url=url, headers={"Content-Type": "application/xml"})
        if "search.rcsb.org" in url:
            return _json_resp(url, {"result_set": [{"identifier": "9SYN"}]})
        if "data.rcsb.org/rest/v1/core/entry/9syn" in url:
            return _json_resp(url, {"rcsb_id": "9SYN", "rcsb_entry_container_identifiers": {"emdb_ids": ["EMD-12345"]}})
        if "data.rcsb.org/graphql" in url:
            seen_gql.append(json.loads(request.data.decode("utf-8")))
            return _json_resp(url, nonpolymer_payload)
        if "9syn_validation.xml.gz" in url:
            return _FakeResp(gz_raw, url=url, headers={"Content-Type": "application/gzip"})
        if "ebi.ac.uk/emdb/api/entry/EMD-12345" in url:
            return _json_resp(url, {"emdb_id": "EMD-12345", "structure_determination_list": {"structure_determination": [{"image_processing": [{"final_reconstruction": {"resolution": {"valueOf_": 2.8}}}]}]}})
        if "MOESM1_ESM.xlsx" in url:
            return _FakeResp(xlsx_raw, url=url, headers={"Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})
        raise HTTPError(url, 404, "Not Found", {}, None)

    cas_dir = tmp_path / "cas"
    res = fetch_official.fetch_paper_official(doi, cas_dir, max_moesm=2, opener=opener, sleep_fn=lambda _: None)
    assert res["status"] == "OK"
    assert res["tier"] == "T2_OFFICIAL_REVISION_OR_ERRATUM"
    assert res["revision_status"] == "CORRECTED"
    assert [entry["source"] for entry in res["acquisition"]] == [
        "crossref", "pmc_jats", "rcsb_structures", "rcsb_nonpolymer", "emdb", "publisher_supplements",
    ]
    assert all(entry["status"] == "OK" for entry in res["acquisition"])
    assert "chem_comp { id name type formula_weight }" in seen_gql[0]["query"]
    assert "is_subject_of_investigation" in seen_gql[0]["query"]

    # G7: Raw Crossref JSON sealed byte-for-byte & updated-by parsed into relations
    cr_rec = next(f for f in res["files"] if f["kind"] == "crossref_metadata")
    assert cr_rec["rel_path"] == "10.1038_s41594-099-00001-0_crossref.json"
    assert cr_rec["sha256"] == sha256(cr_raw).hexdigest()
    assert any(r["predicate"] == "updated-by" and r["object"] == "10.1038/s41594-099-00002-0" and r["event_type"] == "correction" for r in res["relations"])
    assert any(f["rel_path"] == "9syn_nonpolymer.json" and f["kind"] == "rcsb_nonpolymer" for f in res["files"])

    # B3: Direct fetch -> ingest with zero harness rel_path patching
    artifacts = {f["rel_path"]: (cas_dir / "blobs" / "sha256" / f["sha256"]).read_bytes() for f in res["files"]}
    corpus = ingest(artifacts, manifest_bytes=json.dumps(res["manifest"]).encode("utf-8"))
    assert set(corpus.artifacts) == {
        "10.1038_s41594-099-00001-0_crossref.json", "10.1038_s41594-099-00001-0_crossref_updates.json",
        "PMC100001.nxml", "9syn_entry.json", "9syn_validation.xml.gz", "9syn_nonpolymer.json",
        "EMD-12345.json", "41594_2099_1_MOESM1_ESM.xlsx",
    }
    assert corpus.artifacts[cr_rec["rel_path"]] == cr_raw


def test_b4_crossref_and_nonpolymer_fault_isolation(tmp_path):
    doi = "10.1038/s41586-099-00003-0"
    xlsx_raw, gz_raw = _mini_xlsx(), _mini_gz_xml()

    def opener(request, timeout):
        url = request.full_url
        if "api.crossref.org" in url:
            raise TimeoutError("crossref timed out")
        if "pmc.ncbi.nlm.nih.gov/tools/idconv" in url:
            return _json_resp(url, {"records": [{"pmcid": "PMC200002"}]})
        if "eutils.ncbi.nlm.nih.gov" in url:
            return _FakeResp(b"<article><body><p>8PW5</p></body></article>", url=url)
        if "search.rcsb.org" in url:
            return _json_resp(url, {"result_set": [{"identifier": "9TST"}]})
        if "data.rcsb.org/rest/v1/core/entry/9tst" in url:
            return _json_resp(url, {"rcsb_id": "9TST", "rcsb_entry_container_identifiers": {"emdb_ids": ["EMD-5555"]}})
        if "data.rcsb.org/graphql" in url:
            raise HTTPError(url, 500, "GraphQL down", {}, None)
        if "9tst_validation.xml.gz" in url:
            return _FakeResp(gz_raw, url=url)
        if "ebi.ac.uk/emdb/api/entry/EMD-5555" in url:
            return _json_resp(url, {"emdb_id": "EMD-5555"})
        if "MOESM1_ESM.xlsx" in url:
            return _FakeResp(xlsx_raw, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    sleeps = []
    res = fetch_official.fetch_paper_official(doi, tmp_path / "cas", max_moesm=2, opener=opener, max_attempts=2, sleep_fn=sleeps.append)
    assert res["status"] == "PARTIAL"
    ledger = {e["source"]: e for e in res["acquisition"]}
    assert ledger["crossref"]["status"] == "WAITING_EXTERNAL_WINDOW" and ledger["crossref"]["attempts"] == 2
    assert ledger["rcsb_nonpolymer"]["status"] == "WAITING_EXTERNAL_WINDOW"
    assert ledger["pmc_jats"]["status"] == "OK" and ledger["rcsb_structures"]["status"] == "OK"
    assert ledger["emdb"]["status"] == "OK" and ledger["publisher_supplements"]["status"] == "OK"
    names = {f["rel_path"] for f in res["files"]}
    assert names == {"PMC200002.nxml", "9tst_entry.json", "9tst_validation.xml.gz", "EMD-5555.json", "41586_2099_3_MOESM1_ESM.xlsx"}

    # All-empty transient failure returns WAITING_EXTERNAL_WINDOW
    def all_503(request, timeout):
        raise HTTPError(request.full_url, 503, "Busy", {}, None)

    empty_res = fetch_official.fetch_paper_official("10.1000/xyz", tmp_path / "cas2", opener=all_503, max_attempts=1, sleep_fn=lambda _: None)
    assert empty_res["status"] == "WAITING_EXTERNAL_WINDOW" and empty_res["files"] == []


def test_transport_retry_backoff_retry_after_and_size_cap():
    url = "https://api.crossref.org/works/test"
    sleeps = []
    calls = 0

    def opener_429(request, timeout):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise HTTPError(url, 429, "Too Many Requests", {"Retry-After": "2"}, None)
        if calls == 2:
            return _FakeResp(b"busy", status=503, url=url, headers={"Retry-After": "99"})
        return _FakeResp(b'{"ok":true}', url=url)

    res = fetch_transport.fetch_url(url, opener=opener_429, max_attempts=3, max_retry_after=5.0, sleep_fn=sleeps.append)
    assert res["status"] == "OK" and res["attempts"] == 3 and sleeps == [2.0, 5.0]

    future_http_date = formatdate(time.time() + 4.0, usegmt=True)
    ra = fetch_transport.parse_retry_after({"retry-after": future_http_date}, now=time.time())
    assert ra is not None and 0.0 <= ra <= 5.0

    # Non-retryable 404 returns immediately in 1 attempt
    sleeps_404 = []
    res_404 = fetch_transport.fetch_url(url, opener=lambda r, timeout: _FakeResp(b"missing", status=404, url=url), max_attempts=3, sleep_fn=sleeps_404.append)
    assert res_404["reason"] == "HTTP_404" and res_404["attempts"] == 1 and sleeps_404 == []

    # Transient URLError retries with exponential backoff
    sleeps_url = []
    res_url = fetch_transport.fetch_url(url, opener=lambda r, timeout: (_ for _ in ()).throw(URLError("dns")), max_attempts=3, backoff_base=0.25, sleep_fn=sleeps_url.append)
    assert res_url["reason"] == "URLError" and res_url["attempts"] == 3 and sleeps_url == [0.25, 0.5]

    # Size cap via Content-Length and streaming read
    res_cl = fetch_transport.fetch_url(url, opener=lambda r, timeout: _FakeResp(b"x" * 10, url=url, headers={"Content-Length": "500"}), max_bytes=100)
    assert res_cl["reason"] == "RESPONSE_SIZE_EXCEEDED"
    res_stream = fetch_transport.fetch_url(url, opener=lambda r, timeout: _FakeResp(b"x" * 200, url=url), max_bytes=64)
    assert res_stream["reason"] == "RESPONSE_SIZE_EXCEEDED"


def test_crossref_updates_eoc_retraction_and_cli_cohort_manifest(tmp_path):
    doi = "10.1000/eoc-case"
    cr_data = {"message": {"DOI": doi, "updates": [{"DOI": "10.1000/notice", "type": "expression_of_concern"}]}}

    def opener(request, timeout):
        url = request.full_url
        if "/works/10.1000" in url:
            return _json_resp(url, cr_data)
        if "filter=updates" in url:
            return _json_resp(url, {"message": {"items": [{"DOI": "10.1000/retract", "type": "retraction", "title": ["Retraction"]}]}})
        raise HTTPError(url, 404, "Not Found", {}, None)

    res = fetch_official.fetch_paper_official(doi, tmp_path / "cas", opener=opener, sleep_fn=lambda _: None)
    assert res["revision_status"] == "RETRACTED"
    assert {r["predicate"] for r in res["relations"]} == {"updates"}
    assert any(r["object"] == "10.1000/notice" for r in res["relations"])

    # CLI _load_cohort and _read_corpus use build_corpus_manifest cleanly
    prereg = {"schema": "qedcheck.cohort_preregistration.v1", "seed": "s", "targets": [{"doi": doi}], "controls": [], "exclusions": []}
    prereg_sha = sha256(json.dumps(prereg, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    cohort_path = tmp_path / "cohort_manifest.json"
    cohort_path.write_text(json.dumps({"preregistration": prereg, "preregistration_sha256": prereg_sha, "papers": [res]}), encoding="utf-8")
    loaded = _load_cohort(cohort_path, tmp_path / "cas")
    assert loaded.manifest["schema"] == MANIFEST_SCHEMA and loaded.manifest["corpus_id"] == prereg_sha
    assert loaded.manifest["files"][0]["rel_path"] == "10.1000_eoc-case_crossref.json"
    raw_dir = tmp_path / "raw_in"
    raw_dir.mkdir()
    (raw_dir / "note.json").write_bytes(b'{"a":1}')
    assert _read_corpus(raw_dir).manifest["schema"] == MANIFEST_SCHEMA


def test_manifest_preserves_structural_context_and_extra_metadata():
    raw_val = _mini_gz_xml()
    digest = sha256(raw_val).hexdigest()
    legacy = {
        "files": [{
            "name": "9syn_validation.xml.gz",
            "sha256": digest.upper(),
            "pdb_id": "9SYN",
            "target_ligands": ["K", "ATP", "K"],
            "paper_table_claims": {"resolution": "2.8", "r_free": "0.22"},
            "assay_family": "cryo_em_channel",
        }]
    }
    norm = normalize_manifest_dict(legacy)
    rec = norm["files"][0]
    assert rec["rel_path"] == "9syn_validation.xml.gz" and rec["pdb_ids"] == ["9SYN"]
    assert rec["target_ligands"] == ["K", "ATP"]
    assert rec["paper_table_claims"] == {"resolution": "2.8", "r_free": "0.22"}
    assert rec["assay_family"] == "cryo_em_channel"

    built = build_corpus_manifest(
        {"9syn_validation.xml.gz": raw_val},
        file_meta={"9syn_validation.xml.gz": {
            "target_ligands": ("K",), "paper_table_claims": {"resolution": "2.8"}, "custom_tag": "retained",
        }},
    )
    parsed, _ = parse_and_validate_manifest(json.dumps(built).encode("utf-8"), {"9syn_validation.xml.gz": raw_val})
    assert parsed["files"][0]["target_ligands"] == ["K"]
    assert parsed["files"][0]["paper_table_claims"] == {"resolution": "2.8"}
    assert parsed["files"][0]["custom_tag"] == "retained"

    with pytest.raises(ValueError, match="E_INVALID_CAS_MANIFEST"):
        normalize_manifest_dict({"files": [{"name": "a.xml", "sha256": digest, "paper_table_claims": ["bad"]}]})


def test_cohort_aggregation_with_not_retrievable(tmp_path):
    def all_404(request, timeout):
        raise HTTPError(request.full_url, 404, "Not Found", {}, None)

    failed_cohort = fetch_official.fetch_cohort_official(
        [{"doi": "10.1000/missing-1"}, {"doi": "10.1000/missing-2"}],
        tmp_path / "cas_fail", max_attempts=1, sleep_fn=lambda _: None, opener=all_404,
    )
    assert failed_cohort["status"] == fetch_official.NOT_RETRIEVABLE

    def mixed_opener(request, timeout):
        url = request.full_url
        parts = urlsplit(url)
        qs = parse_qs(parts.query)
        path = unquote(parts.path)
        if parts.netloc == "api.crossref.org" and path == "/works" and qs.get("filter") == ["updates:10.1000/ok-paper"]:
            return _json_resp(url, {"message": {"items": []}})
        if parts.netloc == "api.crossref.org" and path == "/works/10.1000/ok-paper":
            return _json_resp(url, {"message": {"DOI": "10.1000/ok-paper"}})
        if parts.netloc == "pmc.ncbi.nlm.nih.gov" and qs.get("ids") == ["10.1000/ok-paper"]:
            return _json_resp(url, {"records": [{}]})
        if parts.netloc == "search.rcsb.org" and "10.1000/ok-paper" in qs.get("json", [""])[0]:
            return _json_resp(url, {"result_set": []})
        raise HTTPError(url, 404, "Not Found", {}, None)

    mixed_cohort = fetch_official.fetch_cohort_official(
        [{"doi": "10.1000/ok-paper"}, {"doi": "10.1000/missing-paper"}],
        tmp_path / "cas_mixed", max_attempts=1, sleep_fn=lambda _: None, opener=mixed_opener,
    )
    assert mixed_cohort["papers"][0]["status"] == "OK"
    assert mixed_cohort["papers"][1]["status"] == fetch_official.NOT_RETRIEVABLE
    assert mixed_cohort["status"] == "PARTIAL"

    def empty_ok_mixed(request, timeout):
        url = request.full_url
        parts = urlsplit(url)
        qs = parse_qs(parts.query)
        path = unquote(parts.path)
        if parts.netloc == "api.crossref.org" and path == "/works" and qs.get("filter") == ["updates:10.1000/ok-empty"]:
            return _json_resp(url, {"message": {"items": []}})
        if parts.netloc == "api.crossref.org" and path == "/works/10.1000/ok-empty":
            return _json_resp(url, {"message": {"DOI": "10.1000/ok-empty"}})
        if parts.netloc == "pmc.ncbi.nlm.nih.gov" and qs.get("ids") == ["10.1000/ok-empty"]:
            return _json_resp(url, {"records": [{}]})
        if parts.netloc == "search.rcsb.org" and "10.1000/ok-empty" in qs.get("json", [""])[0]:
            return _json_resp(url, {"result_set": []})
        raise HTTPError(url, 404, "Not Found", {}, None)

    empty_mixed = fetch_official.fetch_cohort_official(
        [{"doi": "10.1000/ok-empty"}, {"doi": "10.1000/ok-paper"}],
        tmp_path / "cas_empty_mixed", max_attempts=1, sleep_fn=lambda _: None, opener=empty_ok_mixed,
    )
    assert empty_mixed["papers"][0]["status"] == "OK"
    assert empty_mixed["papers"][1]["status"] == fetch_official.NOT_RETRIEVABLE
    assert empty_mixed["status"] == "PARTIAL"
    assert fetch_official._overall_status({"OK", fetch_official.NOT_RETRIEVABLE}, False) == "PARTIAL"


def test_crossref_nullable_dates_and_malformed_payload_fault_isolation(tmp_path):
    doi = "10.1038/s41586-099-00004-0"
    xlsx_raw = _mini_xlsx()

    def nullable_opener(request, timeout):
        url = request.full_url
        if "/works/10.1038" in url:
            return _json_resp(url, {
                "message": {
                    "DOI": doi, "title": None, "ISSN": None, "author": [None, {"given": "A", "family": None}],
                    "issued": None, "published": {"date-parts": [[None]]}, "created": {"date-parts": [["bad"]]},
                }
            })
        if "filter=updates" in url:
            return _json_resp(url, {"message": {"items": []}})
        if "pmc.ncbi.nlm.nih.gov/tools/idconv" in url:
            return _json_resp(url, {"records": [{"pmcid": "PMC300003"}]})
        if "eutils.ncbi.nlm.nih.gov" in url:
            return _FakeResp(b"<article><body><p>ok</p></body></article>", url=url)
        if "search.rcsb.org" in url:
            return _json_resp(url, {"result_set": []})
        if "MOESM1_ESM.xlsx" in url:
            return _FakeResp(xlsx_raw, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    res_null = fetch_official.fetch_paper_official(doi, tmp_path / "cas_null", max_moesm=1, opener=nullable_opener, sleep_fn=lambda _: None)
    assert res_null["status"] == "OK" and res_null["manifest"]["papers"][0]["year"] is None

    def corrupt_cr_opener(request, timeout):
        url = request.full_url
        if "/works/10.1038" in url:
            return _json_resp(url, {"message": "corrupt-non-dict"})
        return nullable_opener(request, timeout)

    res_corrupt = fetch_official.fetch_paper_official(doi, tmp_path / "cas_corrupt", max_moesm=1, opener=corrupt_cr_opener, sleep_fn=lambda _: None)
    assert res_corrupt["status"] == "PARTIAL"
    ledger = {e["source"]: e for e in res_corrupt["acquisition"]}
    assert ledger["crossref"]["status"] == "PARTIAL" and "INVALID_CROSSREF_METADATA" in ledger["crossref"]["error"]
    assert ledger["pmc_jats"]["status"] == "OK" and ledger["publisher_supplements"]["status"] == "OK"
    assert {"PMC300003.nxml", "41586_2099_4_MOESM1_ESM.xlsx"} <= {f["rel_path"] for f in res_corrupt["files"]}


def test_crossref_updates_query_seals_raw_bytes_and_binds_source_ref(tmp_path):
    doi = "10.1000/query-only-rev"
    upd_raw = json.dumps({
        "message": {"items": [{"DOI": "10.1000/corr-2026", "type": "correction", "title": ["Author Correction"]}]}
    }, indent=2).encode("utf-8")

    def opener(request, timeout):
        url = request.full_url
        if "/works/10.1000" in url:
            return _json_resp(url, {"message": {"DOI": doi, "title": ["Original"]}})
        if "filter=updates" in url:
            return _FakeResp(upd_raw, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    cas_dir = tmp_path / "cas_upd"
    res = fetch_official.fetch_paper_official(doi, cas_dir, opener=opener, sleep_fn=lambda _: None)
    expected_name = "10.1000_query-only-rev_crossref_updates.json"
    assert res["revision_status"] == "CORRECTED"
    assert res["tier"] == "T2_OFFICIAL_REVISION_OR_ERRATUM"
    cr_ledger = next(e for e in res["acquisition"] if e["source"] == "crossref")
    assert expected_name in cr_ledger["artifacts"]
    upd_file = next(f for f in res["files"] if f["rel_path"] == expected_name)
    assert upd_file["kind"] == "crossref_metadata" and upd_file["sha256"] == sha256(upd_raw).hexdigest()
    rel = next(r for r in res["relations"] if r["predicate"] == "updates" and r["subject"] == "10.1000/corr-2026")
    assert rel["source_ref"] == expected_name
    artifacts = {f["rel_path"]: (cas_dir / "blobs" / "sha256" / f["sha256"]).read_bytes() for f in res["files"]}
    corpus = ingest(artifacts, manifest_bytes=json.dumps(res["manifest"]).encode("utf-8"))
    assert corpus.artifacts[expected_name] == upd_raw


def test_inbound_crossref_update_to_prefers_matching_entry(tmp_path):
    doi = "10.1000/demo-target-01"

    def opener(request, timeout):
        url = request.full_url
        if "/works/10.1000" in url:
            return _json_resp(url, {"message": {"DOI": doi, "title": ["Synthetic Study"]}})
        if "filter=updates" in url:
            return _json_resp(url, {"message": {"items": [{
                "DOI": "10.1000/demo-retraction-01", "type": "journal-article", "title": ["Retraction Note"],
                "update-to": [
                    {"DOI": "10.1000/demo-other-paper", "type": "correction"},
                    {"DOI": "HTTPS://DOI.ORG/10.1000/DEMO-TARGET-01", "type": "retraction", "label": "Retraction"},
                ],
            }]}})
        raise HTTPError(url, 404, "Not Found", {}, None)

    res = fetch_official.fetch_paper_official(doi, tmp_path / "cas_ut", opener=opener, sleep_fn=lambda _: None)
    assert res["revision_status"] == "RETRACTED"
    rel = next(r for r in res["relations"] if r["predicate"] == "updates")
    assert rel["event_type"] == "retraction" and rel["subject"] == "10.1000/demo-retraction-01"


def test_malformed_rcsb_emdb_ids_fault_isolation(tmp_path):
    doi = "10.1038/s41586-099-00005-0"
    xlsx_raw, gz_raw = _mini_xlsx(), _mini_gz_xml()

    def opener(request, timeout):
        url = request.full_url
        if "/works/10.1038" in url:
            return _json_resp(url, {"message": {"DOI": doi, "title": ["Channel"]}})
        if "filter=updates" in url:
            return _json_resp(url, {"message": {"items": []}})
        if "pmc.ncbi.nlm.nih.gov/tools/idconv" in url:
            return _json_resp(url, {"records": [{"pmcid": "PMC400004"}]})
        if "eutils.ncbi.nlm.nih.gov" in url:
            return _FakeResp(b"<article><body><p>9SYN</p></body></article>", url=url)
        if "search.rcsb.org" in url:
            return _json_resp(url, {"result_set": [{"identifier": "9SYN"}]})
        if "data.rcsb.org/rest/v1/core/entry/9syn" in url:
            return _json_resp(url, {"rcsb_id": "9SYN", "rcsb_entry_container_identifiers": {"emdb_ids": 42}})
        if "9syn_validation.xml.gz" in url:
            return _FakeResp(gz_raw, url=url)
        if "data.rcsb.org/graphql" in url:
            return _json_resp(url, {"data": {"entry": {"rcsb_id": "9SYN", "nonpolymer_entities": []}}})
        if "MOESM1_ESM.xlsx" in url:
            return _FakeResp(xlsx_raw, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    res = fetch_official.fetch_paper_official(doi, tmp_path / "cas_emdb_bad", max_moesm=1, opener=opener, sleep_fn=lambda _: None)
    assert res["status"] == "PARTIAL"
    ledger = {e["source"]: e for e in res["acquisition"]}
    assert ledger["rcsb_structures"]["status"] == "PARTIAL"
    assert ledger["pmc_jats"]["status"] == "OK" and ledger["rcsb_nonpolymer"]["status"] == "OK" and ledger["publisher_supplements"]["status"] == "OK"
    assert {"PMC400004.nxml", "9syn_entry.json", "9syn_validation.xml.gz", "9syn_nonpolymer.json", "41586_2099_5_MOESM1_ESM.xlsx"} <= {f["rel_path"] for f in res["files"]}


def test_cohort_collision_remaps_artifact_id_relations_and_acquisition(tmp_path):
    doi_1, doi_2 = "10.1000/a/b", "10.1000/a_b"
    cr_1 = json.dumps({"message": {"DOI": doi_1, "updated-by": [{"DOI": "10.1000/c1", "type": "correction"}]}}).encode()
    cr_2 = json.dumps({"message": {"DOI": doi_2, "updated-by": [{"DOI": "10.1000/c2", "type": "retraction"}]}}).encode()
    upd_1 = json.dumps({"message": {"items": [{"DOI": "10.1000/u1", "update-to": [{"DOI": doi_1, "type": "correction"}]}]}}).encode()
    upd_2 = json.dumps({"message": {"items": [{"DOI": "10.1000/u2", "update-to": [{"DOI": doi_2, "type": "retraction"}]}]}}).encode()

    def opener(request, timeout):
        url = request.full_url
        if "filter=updates" in url:
            return _FakeResp(upd_1 if "10.1000%2Fa%2Fb" in url else upd_2, url=url)
        if "10.1000%2Fa%2Fb" in url:
            return _FakeResp(cr_1, url=url)
        if "10.1000%2Fa_b" in url:
            return _FakeResp(cr_2, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    cas_dir = tmp_path / "cas_col"
    cohort = fetch_official.fetch_cohort_official([{"doi": doi_1}, {"doi": doi_2}], cas_dir, corpus_id="col-1", opener=opener, sleep_fn=lambda _: None)
    p2_cr = f"{sha256(cr_2).hexdigest()[:16]}_10.1000_a_b_crossref.json"
    p2_upd = f"{sha256(upd_2).hexdigest()[:16]}_10.1000_a_b_crossref_updates.json"
    by_path = {f["rel_path"]: f for f in cohort["files"]}
    assert {p2_cr, p2_upd, "10.1000_a_b_crossref.json", "10.1000_a_b_crossref_updates.json"} == set(by_path)
    assert by_path[p2_cr]["artifact_id"] == p2_cr and by_path[p2_cr]["name"] == p2_cr
    assert by_path[p2_upd]["artifact_id"] == p2_upd and by_path[p2_upd]["name"] == p2_upd
    assert any(r["object"] == "10.1000/c2" and r["source_ref"] == p2_cr for r in cohort["relations"])
    assert any(r["subject"] == "10.1000/u2" and r["source_ref"] == p2_upd for r in cohort["relations"])
    p2_acq = next(a for a in cohort["acquisition"] if a.get("paper_doi") == doi_2 and a["source"] == "crossref")
    assert set(p2_acq["artifacts"]) == {p2_cr, p2_upd}

    artifacts = {f["rel_path"]: (cas_dir / "blobs" / "sha256" / f["sha256"]).read_bytes() for f in cohort["files"]}
    corpus = ingest(artifacts, manifest_bytes=json.dumps(cohort["manifest"]).encode("utf-8"))
    assert corpus.artifacts[p2_cr] == cr_2

    prereg = {"schema": "qedcheck.cohort_preregistration.v1", "seed": "s", "targets": [{"doi": doi_1}, {"doi": doi_2}], "controls": [], "exclusions": []}
    prereg_sha = sha256(json.dumps(prereg, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    cohort_path = tmp_path / "cohort_collision.json"
    cohort_path.write_text(json.dumps({"preregistration": prereg, "preregistration_sha256": prereg_sha, "papers": cohort["papers"]}), encoding="utf-8")
    cli_corpus = _load_cohort(cohort_path, cas_dir)
    assert any(r["source_ref"] == p2_cr for r in cli_corpus.manifest["relations"])
    assert any(a["artifacts"] == [p2_cr, p2_upd] for a in cli_corpus.manifest["acquisition"] if a["source"] == "crossref")


def test_transport_content_length_truncation_retries_and_respects_encoding():
    url = "https://api.crossref.org/works/trunc"
    sleeps = []
    res_trunc = fetch_transport.fetch_url(
        url, opener=lambda r, timeout: _FakeResp(b"short", url=url, headers={"Content-Length": "20"}),
        max_attempts=3, backoff_base=0.1, sleep_fn=sleeps.append,
    )
    assert res_trunc["status"] == fetch_transport.NOT_RETRIEVABLE and res_trunc["reason"] == "IncompleteRead"
    assert res_trunc["transient"] is True and res_trunc["attempts"] == 3 and sleeps == [0.1, 0.2]

    calls = 0
    def recover_opener(request, timeout):
        nonlocal calls
        calls += 1
        return _FakeResp(b"abc", url=url, headers={"Content-Length": "10"}) if calls == 1 else _FakeResp(b"0123456789", url=url, headers={"Content-Length": "10"})

    res_ok = fetch_transport.fetch_url(url, opener=recover_opener, max_attempts=3, sleep_fn=lambda _: None)
    assert res_ok["status"] == "OK" and res_ok["attempts"] == 2 and res_ok["bytes"] == b"0123456789"

    full_gz = gzip.compress(b"<article><body>official data</body></article>")
    trunc_gz = full_gz[:-8]
    res_trunc_gz = fetch_transport.fetch_url(
        url,
        opener=lambda r, timeout: _FakeResp(trunc_gz, url=url, headers={"Content-Length": str(len(full_gz)), "Content-Encoding": "gzip"}),
        max_attempts=2, sleep_fn=lambda _: None,
    )
    assert res_trunc_gz["status"] != "OK" and res_trunc_gz["attempts"] == 2 and res_trunc_gz["reason"] == "IncompleteRead"

    res_full_gz = fetch_transport.fetch_url(
        url, opener=lambda r, timeout: _FakeResp(full_gz, url=url, headers={"Content-Length": str(len(full_gz)), "Content-Encoding": "gzip"}),
    )
    assert res_full_gz["status"] == "OK" and res_full_gz["bytes"] == full_gz
