from __future__ import annotations

import calendar, json, re, time
from datetime import date
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode
from zipfile import is_zipfile

from ...core.manifest import build_corpus_manifest
from ...core.schema import RevisionStatus
from .fetch_transport import HOSTS, NOT_RETRIEVABLE, USER_AGENT, fetch_json, fetch_safe, fetch_url, resolve_mailto

_NONPOLYMER_GQL = (
    "query($id: String!) { entry(entry_id: $id) { rcsb_id "
    "nonpolymer_entities { rcsb_nonpolymer_entity_container_identifiers { nonpolymer_comp_id } "
    "nonpolymer_comp { chem_comp { id name type formula_weight } rcsb_chem_comp_info { atom_count_heavy } } "
    "nonpolymer_entity_instances { rcsb_nonpolymer_entity_instance_container_identifiers { auth_asym_id auth_seq_id comp_id } "
    "rcsb_nonpolymer_instance_validation_score { is_subject_of_investigation } } } } }"
)
_WAIT_REASONS = frozenset({"HTTP_429", "HTTP_500", "HTTP_502", "HTTP_503", "HTTP_504", "TimeoutError", "URLError", "IncompleteRead"})
_FAIL_STATUSES = frozenset({"FAILED", "PARTIAL", "WAITING_EXTERNAL_WINDOW", NOT_RETRIEVABLE})
_REV_ORDER = (RevisionStatus.RETRACTED, RevisionStatus.EOC, RevisionStatus.CORRECTED, RevisionStatus.OTHER)
_VAL_BASES = ("https://files.rcsb.org/pub/pdb/validation_reports/", "https://ftp.ebi.ac.uk/pub/databases/pdb/validation_reports/")

def _doi(value: str) -> str: return re.sub(r"^https?://(?:dx\.)?doi\.org/", "", value.strip().casefold()).removeprefix("doi:").strip()
def _doi_slug(doi: str) -> str: return re.sub(r"[^A-Za-z0-9._-]+", "_", doi).strip("_") or "doi"
def _dict(value: Any) -> dict[str, Any]: return value if isinstance(value, dict) else {}

def _year(item: dict[str, Any]) -> int | None:
    for key in ("issued", "published", "published-print", "published-online", "created") if isinstance(item, dict) else ():
        parts = _dict(item.get(key)).get("date-parts")
        if isinstance(parts, list) and parts and isinstance(parts[0], list) and parts[0] and parts[0][0] is not None:
            try: return int(parts[0][0])
            except (TypeError, ValueError): continue
    return None

def _work(item: dict[str, Any], source: str) -> dict[str, Any]:
    t = item.get("title")
    title = str(t[0]) if isinstance(t, list) and t and t[0] is not None else str(t) if isinstance(t, str) else ""
    issn = [str(x) for x in (item.get("ISSN") or ()) if x] if isinstance(item.get("ISSN"), list) else []
    authors = [" ".join(filter(None, (str(a.get("given") or ""), str(a.get("family") or "")))) for a in (item.get("author") or ()) if isinstance(a, dict)]
    return {"doi": _doi(str(item.get("DOI") or "")), "title": title, "issn": issn, "year": _year(item), "source": source, "authors": authors}

def _classify_revision(event_type: str, label: str = "") -> RevisionStatus:
    text = f"{event_type} {label}".casefold()
    if "retract" in text or "withdraw" in text: return RevisionStatus.RETRACTED
    if ("expression" in text and "concern" in text) or "eoc" in text: return RevisionStatus.EOC
    if any(tok in text for tok in ("correct", "errat", "corrigend", "addend", "official_update")): return RevisionStatus.CORRECTED
    return RevisionStatus.OTHER if text.strip() else RevisionStatus.NONE

def _fail_status(result: dict[str, Any]) -> str:
    return "WAITING_EXTERNAL_WINDOW" if (bool(result.get("transient")) or str(result.get("reason", "")) in _WAIT_REASONS) else "FAILED"
def _ledger(source: str, status: str, attempts: int, artifacts: list[str], error: str = "") -> dict[str, Any]:
    return {"source": source, "status": status, "attempts": int(attempts), "artifacts": list(artifacts), "error": error}

def _stage_outcome(source: str, attempts: int, artifacts: list[str], failures: list[dict[str, Any]], *, fallback_err: str) -> dict[str, Any]:
    if not failures: return _ledger(source, "OK", attempts, artifacts)
    err = str(failures[0].get("reason", fallback_err))
    if artifacts: return _ledger(source, "PARTIAL", attempts, artifacts, err)
    status = "WAITING_EXTERNAL_WINDOW" if any(_fail_status(f) == "WAITING_EXTERNAL_WINDOW" for f in failures) else "FAILED"
    return _ledger(source, status, attempts, [], err)

def _overall_status(statuses: set[str], has_artifacts: bool) -> str:
    if not statuses & _FAIL_STATUSES: return "OK"
    if has_artifacts or ("OK" in statuses): return "PARTIAL"
    return "WAITING_EXTERNAL_WINDOW" if statuses & {"WAITING_EXTERNAL_WINDOW", "PARTIAL"} else NOT_RETRIEVABLE

def _springer_urls(doi: str, count: int) -> list[str]:
    if (match := re.fullmatch(r"s(\d+)-(\d{3})-(\d+)-[0-9a-zA-Z]+", doi.split("/", 1)[-1])) is None: return []
    stem = f"{match.group(1)}_{2000 + int(match.group(2))}_{int(match.group(3))}"
    prefix = "https://static-content.springer.com/esm/art%3A" + quote(doi, safe="") + "/MediaObjects/"
    return [f"{prefix}{stem}_MOESM{i}_ESM.xlsx" for i in range(1, count + 1)]

def _guard(source: str, fn: Any, *args: Any, **kwargs: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        return _ledger(source, "FAILED", 1, [], f"STAGE_ERROR:{type(exc).__name__}"), [{"stage": source, "reason": type(exc).__name__, "detail": str(exc)}]

def _q(base: dict[str, Any], key: str, mailto: str | None) -> str:
    return urlencode({**base, **({key: email} if (email := resolve_mailto(mailto)) else {})})

def _normalize_until_date(until_date: str | None) -> str | None:
    if not isinstance(until_date, str) or not (s := until_date.strip()): return None
    if not (m := re.fullmatch(r"(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?", s)): raise ValueError(f"E_INVALID_UNTIL_DATE:{s}")
    y, mo = int(m.group(1)), int(m.group(2) or 12)
    return date(y, mo, int(m.group(3)) if m.group(3) else calendar.monthrange(y, mo)[1]).isoformat()

def _orcid_pub_date(summary: dict[str, Any]) -> str:
    pd = _dict(summary.get("publication-date"))
    y = _dict(pd.get("year")).get("value")
    if not (isinstance(y, (str, int)) and str(y).isdigit()): return ""
    m, d = _dict(pd.get("month")).get("value") or "1", _dict(pd.get("day")).get("value") or "1"
    return f"{int(y):04d}-{int(m) if str(m).isdigit() else 1:02d}-{int(d) if str(d).isdigit() else 1:02d}"

def discover_author_corpus(orcid: str | None, author_query: str | None, *, until_date: str | None = None, opener: Any = None, mailto: str | None = None) -> dict[str, Any]:
    found, exclusions, statuses, until = {}, [], set(), _normalize_until_date(until_date)
    if orcid:
        o_res = fetch_json(f"https://pub.orcid.org/v3.0/{quote(orcid)}/works", opener=opener, mailto=mailto)
        statuses.add("OK" if o_res["status"] == "OK" else _fail_status(o_res))
        if o_res["status"] != "OK": exclusions.append({"source": "ORCID", "stage": "orcid_works", **o_res})
        else:
            for group in (_dict(o_res.get("data")).get("group") or ()):
                summary = _dict((_dict(group).get("work-summary") or [{}])[0])
                ids = _dict(summary.get("external-ids")).get("external-id") or ()
                if (doi := next((_doi(x.get("external-id-value", "")) for x in ids if isinstance(x, dict) and x.get("external-id-type", "").casefold() == "doi"), "")):
                    if until and (pdate := _orcid_pub_date(summary)) and pdate > until:
                        exclusions.append({"source": "ORCID", "reason": "AFTER_UNTIL_DATE", "doi": doi, "pub_date": pdate})
                    else: found[doi] = {"doi": doi, "title": _dict(_dict(summary.get("title")).get("title")).get("value", ""), "source": "ORCID"}
                else: exclusions.append({"source": "ORCID", "reason": "NO_DOI_OR_AMBIGUOUS_WORK"})
    if author_query:
        params = _q({"query.author": author_query, "rows": 100, **({"filter": "until-pub-date:" + until} if until else {})}, "mailto", mailto)
        cr_res = fetch_json("https://api.crossref.org/works?" + params, opener=opener, mailto=mailto)
        statuses.add("OK" if cr_res["status"] == "OK" else _fail_status(cr_res))
        if cr_res["status"] != "OK": exclusions.append({"source": "Crossref", "stage": "crossref_works", **cr_res})
        else:
            for item in (_dict(_dict(cr_res.get("data")).get("message")).get("items") or ()):
                if isinstance(item, dict) and (work := _work(item, "Crossref"))["doi"]:
                    found[work["doi"]] = {**found.get(work["doi"], {}), **work}
        pm_q = {"db": "pubmed", "retmode": "json", "retmax": 100, "term": f"({author_query}[Author]) AND ({author_query}[Affiliation])",
                **({"datetype": "pdat", "mindate": "0001/01/01", "maxdate": until.replace("-", "/")} if until else {})}
        pm_res = fetch_json("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?" + urlencode(pm_q), opener=opener, mailto=mailto)
        if pm_res["status"] != "OK":
            statuses.add(_fail_status(pm_res)); exclusions.append({"source": "PubMed", "stage": "pubmed_esearch", **pm_res})
        elif ids := (_dict(_dict(pm_res.get("data")).get("esearchresult")).get("idlist") or ()):
            conv = fetch_json("https://pmc.ncbi.nlm.nih.gov/tools/idconv/api/v1/articles/?" + _q({"ids": ",".join(ids), "format": "json"}, "email", mailto), opener=opener, mailto=mailto)
            statuses.add("OK" if conv["status"] == "OK" else _fail_status(conv))
            if conv["status"] != "OK": exclusions.append({"source": "PubMed", "stage": "pmc_idconv", **conv})
            for rec in (_dict(conv.get("data")).get("records") or ()):
                if isinstance(rec, dict) and rec.get("doi"):
                    doi = _doi(rec["doi"]); found[doi] = {**found.get(doi, {}), "doi": doi, "source": "PubMed", "pmid": rec.get("pmid")}
                else: exclusions.append({"source": "PubMed", "reason": "NO_DOI_OR_AMBIGUOUS_RECORD", "record": rec})
        else: statuses.add("OK")
    overall = _overall_status(statuses, bool(found)) if statuses else "OK"
    return {"status": overall, "targets": sorted(found.values(), key=lambda x: x["doi"]), "exclusions": exclusions, "until_date": until}

def select_matched_controls(target_dois: list[dict[str, Any]], *, seed: str, per_target: int = 3, exclude_author_tokens: tuple[str, ...] = (), opener: Any = None, mailto: str | None = None) -> list[dict[str, Any]]:
    selected, used = [], set()
    targets, excluded = {_doi(t["doi"]) for t in target_dois}, tuple(t.casefold() for t in exclude_author_tokens if t)
    for target in target_dois:
        doi, year = _doi(target["doi"]), target.get("year")
        if not target.get("issn") or year is None:
            continue
        params = _q({"filter": f"issn:{target['issn'][0]},from-pub-date:{year - 1}-01-01,until-pub-date:{year + 1}-12-31", "rows": 100}, "mailto", mailto)
        target_authors, candidates = {a.casefold() for a in target.get("authors", [])}, []
        for item in (_dict(_dict(fetch_json("https://api.crossref.org/works?" + params, opener=opener, mailto=mailto).get("data")).get("message")).get("items") or ()):
            work = _work(item, "Crossref") if isinstance(item, dict) else {"doi": "", "title": "", "year": None, "authors": []}
            authors = {a.casefold() for a in work["authors"]}
            if work["doi"] and work["title"] and work["year"] is not None and work["doi"] not in targets | used and not target_authors & authors and not any(t in " ".join(authors) for t in excluded):
                candidates.append(work)
        for work in sorted(candidates, key=lambda w: sha256(f"{seed}|{w['doi']}".encode()).hexdigest())[:per_target]:
            used.add(work["doi"]), selected.append({**work, "role": "MATCHED_CONTROL", "target_doi": doi})
    return selected

def _collect_cr_events(entries: Any, doi: str, predicate: str, source_ref: str,
                       relations: list[dict[str, Any]], seen_corr: dict[str, dict[str, Any]], *, inbound: bool = False) -> None:
    items = [entries] if isinstance(entries, dict) else entries if isinstance(entries, list) else ()
    for item in items:
        if not isinstance(item, dict):
            continue
        target = _doi(str(item.get("DOI") or ""))
        ut = {}
        if inbound:
            ut_raw = [item.get("update-to")] if isinstance(item.get("update-to"), dict) else item.get("update-to")
            if isinstance(ut_raw, list):
                ut = next((u for u in ut_raw if isinstance(u, dict) and _doi(str(u.get("DOI") or "")) == doi), {})
        etype = str(ut.get("type") or ut.get("label") or item.get("type") or item.get("label") or ("official_update" if inbound else predicate))
        label = str(ut.get("label") or item.get("label") or "")
        subj, obj = (target, doi) if inbound else (doi, target or str(item.get("label") or ""))
        relations.append({"subject": subj, "predicate": predicate, "object": obj, "event_type": etype, "source_ref": source_ref})
        rev = _classify_revision(etype, label)
        if rev != RevisionStatus.NONE:
            corr = {**item, "DOI": target or item.get("DOI"), "type": etype, "relation": predicate, "revision_status": rev.value}
            seen_corr.setdefault(str(corr.get("DOI") or json.dumps(corr, sort_keys=True)), corr)

def _stage_crossref(doi: str, record_file: Any, tkw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    works_url = "https://api.crossref.org/works/" + quote(doi, safe="") + (f"?{urlencode({'mailto': em})}" if (em := resolve_mailto(tkw.get("mailto"))) else "")
    res = fetch_json(works_url, **tkw)
    attempts = int(res.get("attempts", 1))
    if res["status"] != "OK":
        return _ledger("crossref", _fail_status(res), attempts, [], str(res.get("reason", "CROSSREF_FAILED"))), {"doi": doi}, [], [], [{"stage": "crossref", **res}]
    cr_name = record_file(f"{_doi_slug(doi)}_crossref.json", res["bytes"], "crossref_metadata", paper_doi=doi, provenance={"source": "crossref", "url": works_url})
    cr_artifacts, paper_meta, relations, seen_corr, exclusions = [cr_name], {"doi": doi}, [], {}, []
    try:
        if not isinstance(raw_msg := _dict(res.get("data")).get("message"), dict):
            raise ValueError("INVALID_CROSSREF_MESSAGE")
        paper_meta = {**_work({**raw_msg, "DOI": raw_msg.get("DOI") or doi}, "Crossref"), "doi": doi}
        for rel_field in ("updated-by", "updates"):
            _collect_cr_events(raw_msg.get(rel_field), doi, rel_field, cr_name, relations, seen_corr)
        upd_url = "https://api.crossref.org/works?" + _q({"filter": "updates:" + doi, "rows": 10}, "mailto", tkw.get("mailto"))
        updates = fetch_json(upd_url, **tkw)
        attempts += int(updates.get("attempts", 1))
        if updates["status"] != "OK":
            exclusions.append({"stage": "crossref_updates", **updates})
            stage_status, err = "PARTIAL", str(updates.get("reason", "CROSSREF_UPDATES_FAILED"))
        else:
            upd_name = record_file(f"{_doi_slug(doi)}_crossref_updates.json", updates["bytes"], "crossref_metadata", paper_doi=doi, provenance={"source": "crossref_updates", "url": upd_url})
            cr_artifacts.append(upd_name)
            if not isinstance(items := _dict(_dict(updates.get("data")).get("message")).get("items"), list):
                raise ValueError("INVALID_CROSSREF_UPDATES")
            _collect_cr_events(items, doi, "updates", upd_name, relations, seen_corr, inbound=True)
            stage_status, err = "OK", ""
    except Exception as exc:
        exclusions.append({"stage": "crossref", "reason": "INVALID_CROSSREF_METADATA", "detail": f"{type(exc).__name__}:{exc}"})
        stage_status, err = "PARTIAL", f"INVALID_CROSSREF_METADATA:{type(exc).__name__}"
    dedup_rel = list({json.dumps(r, sort_keys=True): r for r in relations}.values())
    return _ledger("crossref", stage_status, attempts, cr_artifacts, err), paper_meta, dedup_rel, list(seen_corr.values()), exclusions

def _stage_pmc_jats(doi: str, record_file: Any, tkw: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    ids = fetch_json("https://pmc.ncbi.nlm.nih.gov/tools/idconv/api/v1/articles/?" + _q({"ids": doi, "format": "json"}, "email", tkw.get("mailto")), **tkw)
    attempts = int(ids.get("attempts", 1))
    if ids["status"] != "OK":
        return _ledger("pmc_jats", _fail_status(ids), attempts, [], str(ids.get("reason", "PMC_IDCONV_FAILED"))), [{"stage": "pmc_idconv", **ids}]
    record = _dict(recs[0] if isinstance(recs := _dict(ids.get("data")).get("records"), list) and recs else None)
    pmcid = record.get("pmcid")
    if not pmcid or not re.fullmatch(r"PMC\d+", str(pmcid)):
        return _ledger("pmc_jats", "SKIPPED", attempts, [], "PMCID_NOT_FOUND_OR_INVALID"), [{"stage": "pmc_idconv", "reason": "PMCID_NOT_FOUND_OR_INVALID", "record": record}]
    res = fetch_safe("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?" + urlencode({"db": "pmc", "id": pmcid, "retmode": "xml"}), **tkw)
    attempts += int(res.get("attempts", 1))
    if res["status"] == "OK" and res["bytes"].lstrip().startswith(b"<"):
        fname = record_file(f"{pmcid}.nxml", res["bytes"], "jats", paper_doi=doi, provenance={"source": "pmc", "pmcid": str(pmcid)})
        return _ledger("pmc_jats", "OK", attempts, [fname]), []
    return _ledger("pmc_jats", _fail_status(res), attempts, [], str(res.get("reason", "PMC_EFETCH_FAILED"))), [{"stage": "pmc_efetch", **res}]

def _stage_rcsb_structures(doi: str, record_file: Any, tkw: dict[str, Any]) -> tuple[dict[str, Any], list[str], list[tuple[str, str]], list[dict[str, Any]]]:
    pdb_ids, emdb_pairs, artifacts, failures, exclusions, attempts = [], [], [], [], [], 0
    try:
        query = {"query": {"type": "terminal", "service": "text", "parameters": {"attribute": "rcsb_primary_citation.pdbx_database_id_DOI", "operator": "exact_match", "value": doi}}, "return_type": "entry"}
        search = fetch_json("https://search.rcsb.org/rcsbsearch/v2/query?" + urlencode({"json": json.dumps(query, separators=(",", ":"))}), **tkw)
        attempts = int(search.get("attempts", 1))
        if search["status"] != "OK":
            return _ledger("rcsb_structures", _fail_status(search), attempts, [], str(search.get("reason", "RCSB_SEARCH_FAILED"))), [], [], [{"stage": "rcsb_search", **search}]
        if (hits := _dict(search.get("data")).get("result_set")) is not None and not isinstance(hits, list):
            raise ValueError("INVALID_RCSB_SEARCH")
        for hit in (hits or ()):
            if not re.fullmatch(r"[0-9][a-z0-9]{3}", pdb_id := str(_dict(hit).get("identifier", "")).casefold()):
                continue
            pdb_id in pdb_ids or pdb_ids.append(pdb_id)
            entry_res = fetch_json(f"https://data.rcsb.org/rest/v1/core/entry/{pdb_id}", **tkw)
            attempts += int(entry_res.get("attempts", 1))
            entry = _dict(entry_res.get("data")) if entry_res["status"] == "OK" else {}
            raw_emdb = _dict(entry.get("rcsb_entry_container_identifiers")).get("emdb_ids")
            bad_emdb = raw_emdb is not None and (not isinstance(raw_emdb, (list, tuple)) or any(not isinstance(e, str) for e in raw_emdb))
            if bad_emdb:
                failures.append({"status": NOT_RETRIEVABLE, "reason": "INVALID_RCSB_EMDB_IDS"}), exclusions.append({"stage": "rcsb_entry", "reason": "INVALID_RCSB_EMDB_IDS", "pdb_id": pdb_id})
            emdb_ids = [] if bad_emdb else [e.strip().upper() for e in (raw_emdb or ()) if e.strip()]
            emdb_pairs.extend((emdb_id, pdb_id) for emdb_id in emdb_ids)
            if entry_res["status"] == "OK" and entry:
                artifacts.append(record_file(f"{pdb_id}_entry.json", entry_res["bytes"], "rcsb_entry", paper_doi=doi, pdb_ids=[pdb_id.upper()], emdb_ids=emdb_ids, provenance={"source": "rcsb_entry"}))
            else:
                failures.append(entry_res), exclusions.append({"stage": "rcsb_entry", **entry_res} if entry_res["status"] != "OK" else {"stage": "rcsb_entry", "reason": "EMPTY_ENTRY", "pdb_id": pdb_id})
            rel = f"{pdb_id[1:3]}/{pdb_id}/{pdb_id}_validation.xml.gz"
            val = fetch_safe(_VAL_BASES[0] + rel, **tkw); attempts += int(val.get("attempts", 1))
            if val["status"] != "OK":
                val = fetch_safe(_VAL_BASES[1] + rel, **tkw); attempts += int(val.get("attempts", 1))
            if val["status"] == "OK" and val["bytes"].startswith(b"\x1f\x8b"):
                artifacts.append(record_file(f"{pdb_id}_validation.xml.gz", val["bytes"], "wwpdb_validation", paper_doi=doi, pdb_ids=[pdb_id.upper()], emdb_ids=emdb_ids, provenance={"source": "wwpdb_validation"}))
            else:
                failures.append(val), exclusions.append({"stage": "wwpdb_validation", **val})
        return (_ledger("rcsb_structures", "OK", attempts, []) if not pdb_ids else _stage_outcome("rcsb_structures", attempts, artifacts, failures, fallback_err="RCSB_FAILED")), pdb_ids, emdb_pairs, exclusions
    except Exception as exc:
        failures.append({"status": NOT_RETRIEVABLE, "reason": f"INVALID_RCSB_METADATA:{type(exc).__name__}"}), exclusions.append({"stage": "rcsb_structures", "reason": type(exc).__name__, "detail": str(exc)})
        return _stage_outcome("rcsb_structures", max(1, attempts), artifacts, failures, fallback_err="RCSB_FAILED"), pdb_ids, emdb_pairs, exclusions

def _stage_rcsb_nonpolymer(doi: str, pdb_ids: list[str], enabled: bool, record_file: Any, tkw: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not enabled or not pdb_ids: return _ledger("rcsb_nonpolymer", "SKIPPED", 0, [], "" if enabled else "DISABLED"), []
    attempts, artifacts, failures, exclusions = 0, [], [], []
    for pdb_id in pdb_ids:
        body = json.dumps({"query": _NONPOLYMER_GQL, "variables": {"id": pdb_id.upper()}}).encode("utf-8")
        res = fetch_json("https://data.rcsb.org/graphql", method="POST", data=body, headers={"Content-Type": "application/json", "Accept": "application/json"}, **tkw); attempts += int(res.get("attempts", 1))
        if res["status"] == "OK" and isinstance(res.get("data"), dict) and isinstance(res["data"].get("data"), dict) and not res["data"].get("errors"):
            artifacts.append(record_file(f"{pdb_id}_nonpolymer.json", res["bytes"], "rcsb_nonpolymer", paper_doi=doi, pdb_ids=[pdb_id.upper()], provenance={"source": "rcsb_graphql"}))
        else:
            err_res = res if res["status"] != "OK" else {"status": NOT_RETRIEVABLE, "reason": "GRAPHQL_ERROR", "transient": False}
            failures.append(err_res), exclusions.append({"stage": "rcsb_nonpolymer", "pdb_id": pdb_id.upper(), **err_res})
    return _stage_outcome("rcsb_nonpolymer", attempts, artifacts, failures, fallback_err="NONPOLYMER_FAILED"), exclusions

def _stage_emdb(doi: str, emdb_pairs: list[tuple[str, str]], record_file: Any, tkw: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not emdb_pairs: return _ledger("emdb", "SKIPPED", 0, [], "NO_EMDB_IDS"), []
    attempts, artifacts, failures, exclusions = 0, [], [], []
    for emdb_id, pdb_id in dict(reversed(emdb_pairs)).items():
        res = fetch_json(f"https://www.ebi.ac.uk/emdb/api/entry/{quote(emdb_id)}", **tkw); attempts += int(res.get("attempts", 1))
        if res["status"] == "OK": artifacts.append(record_file(f"{emdb_id}.json", res["bytes"], "emdb_entry", paper_doi=doi, pdb_ids=[pdb_id.upper()], emdb_ids=[emdb_id], provenance={"source": "emdb"}))
        else: failures.append(res), exclusions.append({"stage": "emdb_entry", **res})
    return _stage_outcome("emdb", attempts, artifacts, failures, fallback_err="EMDB_FAILED"), exclusions

def _stage_publisher_supplements(doi: str, max_moesm: int, record_file: Any, tkw: dict[str, Any], *, has_opener: bool) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not doi.startswith("10.1038/"): return _ledger("publisher_supplements", "SKIPPED", 0, [], "NON_SPRINGER_DOI"), []
    if not (urls := _springer_urls(doi, max_moesm)): return _ledger("publisher_supplements", "SKIPPED", 0, [], "legacy_non_s_doi_no_esm_pattern"), [{"reason": "legacy_non_s_doi_no_esm_pattern", "doi": doi}]
    attempts, artifacts, failures, exclusions = 0, [], [], []
    for url in urls:
        res = fetch_safe(url, **tkw); attempts += int(res.get("attempts", 1))
        if res["status"] == "OK" and is_zipfile(BytesIO(res["bytes"])):
            artifacts.append(record_file(url.rsplit("/", 1)[-1], res["bytes"], "ooxml", paper_doi=doi, provenance={"source": "springer_esm", "url": url}))
        elif res["status"] != "OK" and res.get("http_status") != 404 and res.get("reason") != "HTTP_404":
            failures.append(res), exclusions.append({"stage": "publisher_supplements", **res})
        has_opener or tkw.get("sleep_fn") is not None or time.sleep(0.05)
    return _stage_outcome("publisher_supplements", attempts, artifacts, failures, fallback_err="SPRINGER_FAILED"), exclusions

def fetch_paper_official(doi: str, cas_dir: str | Path, *, max_moesm: int = 15, opener: Any = None, include_nonpolymer: bool = True,
                         max_attempts: int = 3, sleep_fn: Any = None, backoff_base: float = 0.5, max_retry_after: float = 10.0, corpus_id: str = "", mailto: str | None = None) -> dict[str, Any]:
    doi, cas_root = _doi(doi), Path(cas_dir)
    tkw = {"opener": opener, "max_attempts": max_attempts, "sleep_fn": sleep_fn, "backoff_base": backoff_base, "max_retry_after": max_retry_after, "mailto": mailto}
    artifacts, file_meta = {}, {}
    def record_file(rel_path: str, raw: bytes, kind: str, **meta: Any) -> str:
        blob = cas_root / "blobs" / "sha256" / sha256(raw).hexdigest()
        blob.parent.mkdir(parents=True, exist_ok=True); blob.exists() or blob.write_bytes(raw)
        artifacts[rel_path], file_meta[rel_path] = raw, {"kind": kind, **meta}
        return rel_path
    cr_l, paper_meta, relations, corrections, exclusions = _stage_crossref(doi, record_file, tkw)
    pmc_l, pmc_ex = _guard("pmc_jats", _stage_pmc_jats, doi, record_file, tkw)
    rcsb_l, pdb_ids, emdb_pairs, rcsb_ex = _stage_rcsb_structures(doi, record_file, tkw)
    np_l, np_ex = _guard("rcsb_nonpolymer", _stage_rcsb_nonpolymer, doi, pdb_ids, include_nonpolymer, record_file, tkw)
    emdb_l, emdb_ex = _guard("emdb", _stage_emdb, doi, emdb_pairs, record_file, tkw)
    sup_l, sup_ex = _guard("publisher_supplements", _stage_publisher_supplements, doi, max_moesm, record_file, tkw, has_opener=opener is not None)
    acquisition = [cr_l, pmc_l, rcsb_l, np_l, emdb_l, sup_l]; exclusions.extend([*pmc_ex, *rcsb_ex, *np_ex, *emdb_ex, *sup_ex])
    revs = {RevisionStatus(c["revision_status"]) for c in corrections if c.get("revision_status")}
    rev_status = next((s for s in _REV_ORDER if s in revs), RevisionStatus.NONE)
    overall = _overall_status({e["status"] for e in acquisition}, bool(artifacts))
    manifest = build_corpus_manifest(artifacts, corpus_id=corpus_id or doi, papers=[{**paper_meta, "doi": doi, "revision_status": rev_status.value, "status": overall}],
                                     file_meta=file_meta, relations=relations, acquisition=acquisition)
    return {"status": overall, "doi": doi, "tier": "T2_OFFICIAL_REVISION_OR_ERRATUM" if corrections else None, "revision_status": rev_status.value,
            "corrections": corrections, "relations": manifest["relations"], "files": manifest["files"], "acquisition": manifest["acquisition"], "manifest": manifest, "exclusions": exclusions}

def fetch_cohort_official(papers: list[dict[str, Any]], cas_dir: str | Path, *, corpus_id: str = "", **kwargs: Any) -> dict[str, Any]:
    cas_root, results, artifacts, file_meta, paper_rows, relations, acquisition = Path(cas_dir), [], {}, {}, [], [], []
    for paper in papers:
        res = fetch_paper_official(paper["doi"], cas_root, corpus_id=corpus_id, **kwargs); res["role"] = paper.get("role", "TARGET")
        results.append(res), paper_rows.extend({**p, "role": res["role"]} for p in res["manifest"].get("papers", []))
        rename_map: dict[str, str] = {}
        for rec in res["files"]:
            old_path, digest = rec["rel_path"], rec["sha256"]
            raw = (cas_root / "blobs" / "sha256" / digest).read_bytes()
            new_path = f"{digest[:16]}_{old_path}" if old_path in artifacts and artifacts[old_path] != raw else old_path
            rename_map[old_path], artifacts[new_path] = new_path, raw
            aid = new_path if new_path != old_path or rec.get("artifact_id") in (None, "", old_path) else rec["artifact_id"]
            file_meta[new_path] = {**rec, "artifact_id": aid, "rel_path": new_path, "name": new_path}
        relations.extend({**r, "source_ref": rename_map.get(str(r.get("source_ref") or ""), str(r.get("source_ref") or ""))} for r in res["relations"])
        acquisition.extend({**a, "paper_doi": res["doi"], "artifacts": [rename_map.get(x, x) for x in (a.get("artifacts") or ())]} for a in res["acquisition"])
    manifest = build_corpus_manifest(artifacts, corpus_id=corpus_id, papers=paper_rows, file_meta=file_meta, relations=relations, acquisition=acquisition)
    return {"status": _overall_status({r["status"] for r in results}, bool(artifacts)), "papers": results, "manifest": manifest,
            "files": manifest["files"], "relations": manifest["relations"], "acquisition": manifest["acquisition"]}

fetch_paper_artifacts = fetch_paper_official
__all__ = ["HOSTS", "NOT_RETRIEVABLE", "USER_AGENT", "discover_author_corpus", "fetch_cohort_official",
           "fetch_paper_artifacts", "fetch_paper_official", "fetch_url", "select_matched_controls"]
