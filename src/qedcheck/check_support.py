from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict
import csv
import json
import re
from typing import Any

from .assertion_polarity import (
    ReportProjectionResult, ReportProjectionViolation, check_measurement_modality_grounding,
    classify_statistical_assertion, extract_disclosed_limitations, verify_report_projection,
)
from .probes.arxiv_tex_math.bib_arxiv_hygiene import _ARXIV_ID_RE as _BIB_ARXIV_ID_RE, _BARE_ARXIV_RE
from .probes.arxiv_tex_math.citation_checks import (
    _DOI_STATUS_LINE_RE, _TEX_DOI_PATTERNS, _TEX_ENV_SKIP_RE, _clean_inline_doi, _is_confirmed_404,
    _normalize_fetch_target, _parse_bib_with_lines, _raw_doi_text, _strip_tex_comment_keep_url,
    doi_syntax_error, fetch_citation_metadata, normalize_doi,
)
from .probes.arxiv_tex_math.table_stats_checks import _parse_tables
from .probes.pdf_forensics.policy import (
    _ARXIV_ID_RE as _PDF_ARXIV_ID_RE, _BARE_DOI_RE, _EOL_DOI_INTRO_RE,
    _MALFORMED_NEXT_DOI_RE, _NEXT_REF_RE, _WRAP_ABS_ARXIV_RE,
    _join_reg_split, _load_meta_store, _next_content_entry, _next_content_line,
    _prev_content_line, _rejoin_wrapped_doi,
)

_BIB_ARXIV_FIELDS = ("eprint", "archiveprefix", "journal", "note", "url", "howpublished", "doi")
_ARXIV_PREV_RE = re.compile(r"\barXiv[,:\s]*$", re.IGNORECASE)
_VALID_EOL_CONT_RE = re.compile(r"^(?:10\.\d{4,9}(?:/|%2[Ff])|https?://(?:dx\.)?doi\.org/10\.(?:\d{4,9}(?:/|%2[Ff])|\d{0,9}\s*$))", re.IGNORECASE)


def run_deliverable_truth_gate(report_markdown, canonical_records, *, selection_predicate=None,
                               authorized_aliases=None) -> dict[str, Any]:
    result = verify_report_projection(report_markdown, canonical_records, selection_predicate=selection_predicate,
                                      authorized_aliases=authorized_aliases)
    return {"passed": result.passed, "violation_codes": [v.code for v in result.violations],
            "violations": [asdict(v) for v in result.violations], "selected_ids": list(result.selected_ids),
            "reported_ids": list(result.reported_ids), "ungrounded_numbers": list(result.ungrounded_numbers)}


def _selected_packs(packs: str) -> set[str] | None:
    s = str(packs or "auto").strip().casefold()
    return None if not s or s in {"auto", "all"} else {p.strip() for p in s.split(",") if p.strip()}


def _valid_arxiv_doi(yy_s: str, mm_s: str, seq_s: str) -> str:
    yy, mm, seq = int(yy_s), int(mm_s), int(seq_s)
    return "" if not (1 <= mm <= 12) or (yy <= 25 and seq > 28000) else f"10.48550/arxiv.{yy_s}{mm_s}.{seq_s}"


def _record_doi(targets: set[str], raw_doi: str, raw_map: dict[str, str] | None = None) -> None:
    if raw_doi and not doi_syntax_error(raw_doi):
        targets.add(normalize_doi(raw_doi))
        if raw_map is not None:
            raw_map.setdefault(normalize_doi(raw_doi), _raw_doi_text(raw_doi))


def _scan_bib_targets(raw: bytes, targets: set[str], raw_map: dict[str, str] | None = None) -> None:
    for _, _, fields, _ in _parse_bib_with_lines(raw):
        url_val = str(fields.get("url") or "")
        raw_doi = fields.get("doi") or (url_val if "doi.org/" in url_val.lower() else "")
        if raw_doi and raw_doi.strip():
            _record_doi(targets, raw_doi.strip(), raw_map)
        for fld in _BIB_ARXIV_FIELDS:
            val = fields.get(fld, "")
            if not val:
                continue
            matches = list(_BIB_ARXIV_ID_RE.finditer(val))
            if not matches and fld == "eprint" and "arxiv" in fields.get("archiveprefix", "").casefold():
                if bm := _BARE_ARXIV_RE.match(val.strip()):
                    matches = [bm]
            for am in matches:
                if doi_key := _valid_arxiv_doi(am.group("yy"), am.group("mm"), am.group("seq")):
                    targets.add(doi_key)


def _scan_tex_targets(raw: bytes, targets: set[str], raw_map: dict[str, str] | None = None) -> None:
    skip_env = ""
    for raw_line in raw.decode("utf-8", errors="strict").splitlines():
        clean = _strip_tex_comment_keep_url(raw_line)
        if skip_env:
            if f"\\end{{{skip_env}}}" in clean:
                skip_env = ""
            continue
        if em_s := _TEX_ENV_SKIP_RE[0].search(clean):
            if f"\\end{{{em_s.group(1)}}}" not in clean[em_s.end():]:
                skip_env = em_s.group(1)
            continue
        for pat in _TEX_DOI_PATTERNS:
            for m in pat.finditer(clean):
                _record_doi(targets, _clean_inline_doi(next(g for g in m.groups() if g is not None)), raw_map)
        for am in _BIB_ARXIV_ID_RE.finditer(clean):
            if doi_key := _valid_arxiv_doi(am.group("yy"), am.group("mm"), am.group("seq")):
                targets.add(doi_key)


def _scan_pdf_pages_targets(raw: bytes, targets: set[str], raw_map: dict[str, str] | None = None) -> None:
    lines = raw.decode("utf-8", errors="strict").splitlines()
    page_uris: tuple[str, ...] = ()
    consumed_spans: dict[int, list[tuple[int, int]]] = {}
    for idx, line in enumerate(lines):
        if line.startswith("%% PAGE "):
            page_uris = ()
            continue
        if line.startswith("# page_uris="):
            try:
                parsed = json.loads(line[len("# page_uris="):])
                page_uris = tuple(str(u) for u in parsed if isinstance(u, str)) if isinstance(parsed, list) else ()
            except ValueError:
                page_uris = ()
            continue
        if line.startswith("# source_pdf="):
            continue
        matched_spans: list[tuple[int, int]] = list(consumed_spans.get(idx, ()))
        overlaps = lambda a, b: any(max(a, cs) < min(b, ce) for cs, ce in matched_spans)
        em = _EOL_DOI_INTRO_RE.search(line)
        if em and overlaps(em.start(1), em.end(1)):
            em = None
        scan_line = line[:em.start()] if em else line
        for pat, grp in (*((p, None) for p in _TEX_DOI_PATTERNS), (_BARE_DOI_RE, 1)):
            for m in pat.finditer(scan_line):
                g_idx = grp if grp is not None else next(i for i, g in enumerate(m.groups(), 1) if g is not None)
                raw_span, s_pos = m.group(g_idx), m.start(g_idx)
                if raw_span.rstrip().endswith(":") or overlaps(s_pos, m.end(g_idx)):
                    continue
                if pat is _TEX_DOI_PATTERNS[3] and _DOI_STATUS_LINE_RE.match(f"{scan_line[s_pos:].rstrip()} {_next_content_line(lines, idx).lstrip()}"):
                    continue
                cand, is_interleaved = _rejoin_wrapped_doi(
                    lines, idx, scan_line, raw_span, _clean_inline_doi(raw_span), m.end(g_idx), page_uris,
                )
                if not cand or cand.casefold() == "doi":
                    continue
                e_pos = s_pos + len(cand) if raw_span.startswith(cand) else m.end(g_idx)
                matched_spans.append((s_pos, max(e_pos, m.end(g_idx))))
                if not is_interleaved:
                    _record_doi(targets, cand, raw_map)
        if em and not re.sub(r"^doi\s*:\s*", "", em.group(1).strip(), flags=re.IGNORECASE).strip():
            nxt_idx, nxt_raw = _next_content_entry(lines, idx)
            nxt_l = nxt_raw.lstrip()
            if nxt_idx >= 0 and re.fullmatch(r"10\.\d{0,9}", nxt_l.rstrip()):
                if reg_j := _join_reg_split(nxt_l.rstrip(), _next_content_line(lines, nxt_idx), page_uris):
                    _record_doi(targets, reg_j, raw_map)
            elif (
                nxt_idx >= 0 and not _VALID_EOL_CONT_RE.match(nxt_l)
                and not _EOL_DOI_INTRO_RE.fullmatch(nxt_l) and not _NEXT_REF_RE.match(nxt_l)
                and not _DOI_STATUS_LINE_RE.match(nxt_l)
                and (mm := _MALFORMED_NEXT_DOI_RE.match(nxt_raw))
            ):
                tok = mm.group("tok").rstrip(" \t.,;:")
                while tok.endswith(")") and tok.count(")") > tok.count("("):
                    tok = tok[:-1]
                if tok:
                    consumed_spans.setdefault(nxt_idx, []).append((mm.start("tok"), mm.start("tok") + len(tok)))
        prev = _prev_content_line(lines, idx)
        arxiv_matches = list(_PDF_ARXIV_ID_RE.finditer(line))
        if prev and _ARXIV_PREV_RE.search(prev):
            arxiv_matches.extend(_WRAP_ABS_ARXIV_RE.finditer(line))
        for am in arxiv_matches:
            if doi_key := _valid_arxiv_doi(am.group(1), am.group(2), am.group(3)):
                targets.add(doi_key)


def extract_corpus_citation_targets(artifacts: Mapping[str, bytes], *, packs: str = "auto",
                                    raw_map: dict[str, str] | None = None) -> list[str]:
    """Deterministically extract valid normalized DOIs and arXiv DOIs for selected probe packs."""
    selected = _selected_packs(packs)
    scan_arxiv = selected is None or "arxiv_tex_math" in selected
    scan_pdf = selected is None or "pdf_forensics" in selected
    targets: set[str] = set()
    for rel_path in sorted(artifacts):
        lower, raw = rel_path.casefold(), artifacts[rel_path]
        try:
            if scan_arxiv and lower.endswith(".bib"):
                _scan_bib_targets(raw, targets, raw_map)
            elif scan_arxiv and lower.endswith(".tex"):
                _scan_tex_targets(raw, targets, raw_map)
            elif scan_pdf and lower.endswith(".pdf_pages.txt"):
                _scan_pdf_pages_targets(raw, targets, raw_map)
        except (UnicodeDecodeError, ValueError):
            continue
    return sorted(targets)


def collect_sealed_metadata_dois(artifacts: Mapping[str, bytes]) -> set[str]:
    """Return DOIs already definitively resolved (found or confirmed authoritative 404)."""
    store, _, _ = _load_meta_store(artifacts)
    return {doi for doi, recs in store.items() if any(r.get("status") == "found" for r in recs) or _is_confirmed_404(recs)}


def _next_companion_meta_name(artifacts: Mapping[str, bytes]) -> str:
    existing = {p.casefold() for p in artifacts}
    def _collides(cand: str) -> bool:
        low = cand.casefold()
        return low in existing or any(p.startswith(low + "/") for p in existing)
    for cand in ("citations_metadata.json", "_qedcheck_online_citations_metadata.json"):
        if not _collides(cand):
            return cand
    idx = 2
    while _collides(name := f"_qedcheck_online_{idx}_citations_metadata.json"):
        idx += 1
    return name


def enrich_artifacts_online(
    artifacts: dict[str, bytes], *, mailto: str = "", opener: Any = None, timeout: float = 15.0, packs: str = "auto",
) -> tuple[dict[str, bytes], dict[str, Any], list[str]]:
    """Fetch missing citation metadata from Crossref/DataCite/OpenAlex into a new companion JSON artifact."""
    raw_map: dict[str, str] = {}
    targets = extract_corpus_citation_targets(artifacts, packs=packs, raw_map=raw_map)
    covered = collect_sealed_metadata_dois(artifacts)
    to_fetch = [d for d in targets if d not in covered]
    if not to_fetch:
        return artifacts, {"dois_detected": len(targets), "fetched": 0, "resolved": 0, "not_found": 0, "errors": 0, "injected_artifact": ""}, []
    fetch_list = [raw_map.get(d, d).replace("%", "%25") for d in to_fetch]
    raw_meta = fetch_citation_metadata(fetch_list, mailto=mailto, opener=opener, timeout=timeout)
    data = json.loads(raw_meta.decode("utf-8"))
    normalized_out: dict[str, Any] = {}
    if isinstance(data, Mapping):
        for d in to_fetch:
            rec = data.get(d)
            if not isinstance(rec, Mapping):
                rec = data.get(_normalize_fetch_target(d.replace("%", "%25")))
            if not isinstance(rec, Mapping):
                continue
            sk = d.replace("%", "%25")
            entry = {**rec, "doi": sk}
            if isinstance(rec.get("providers"), list):
                entry["providers"] = [{**p, "doi": sk} if isinstance(p, Mapping) else p for p in rec["providers"]]
            normalized_out[sk] = entry
    raw_meta = (json.dumps(normalized_out, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    counts = {"found": 0, "not_found": 0, "error": 0}
    for rec in normalized_out.values():
        st = str(rec.get("status") or "").casefold()
        if st in counts:
            counts[st] += 1
    meta_name = _next_companion_meta_name(artifacts)
    warnings = (
        [f"Online citation lookup failed for {counts['error']}/{len(to_fetch)} DOI/arXiv ref(s) (network/API error); those references were not verified."]
        if counts["error"] > 0 else []
    )
    stats = {
        "dois_detected": len(targets), "fetched": len(to_fetch), "resolved": counts["found"],
        "not_found": counts["not_found"], "errors": counts["error"], "injected_artifact": meta_name,
    }
    return {**artifacts, meta_name: raw_meta}, stats, warnings


def build_check_coverage(
    artifacts: Mapping[str, bytes], probe_res: Any, *,
    dois_detected: int, online: bool, online_stats: Mapping[str, Any],
    has_sealed_meta_input: bool, dois_unverified: int = 0,
    report_markdown: str | None = None, canonical_records: Sequence[Mapping[str, Any]] | None = None,
    selection_predicate: Any = None, authorized_aliases: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize evaluated surfaces and unverified gaps for transparent CLI reporting."""
    by_pack = {str(p.get("pack_id") or ""): (p.get("metadata") or {}) for p in ((probe_res.metadata or {}).get("packs") or ())}
    pdf_meta, arxiv_meta, bio_meta = by_pack.get("pdf_forensics") or {}, by_pack.get("arxiv_tex_math") or {}, by_pack.get("bio_ooxml_jats_pdb") or {}
    pdf_pages = sum(
        sum(1 for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.startswith("%% PAGE "))
        for p, raw in artifacts.items() if p.casefold().endswith(".pdf_pages.txt")
    )
    tables_extracted = 0
    for p, raw in artifacts.items():
        if p.casefold().endswith((".csv", ".tex")):
            try:
                tables_extracted += len(_parse_tables(p, raw))
            except (UnicodeDecodeError, ValueError, csv.Error):
                continue
    stat_unadj = sum(int(m.get("statcheck_unadjusted_evaluated", 0) or 0) for m in by_pack.values())
    stat_adj = sum(int(m.get("statcheck_adjusted_evaluated", 0) or 0) for m in by_pack.values())
    table_n_pct = sum(int(m.get("table_n_pct_cells_evaluated", 0) or 0) for m in by_pack.values())
    code_files, workbooks = len(arxiv_meta.get("scanned_py_files") or ()), int(bio_meta.get("workbook_count", 0) or 0)
    has_manuscript = any(p.casefold().endswith((".pdf", ".pdf_pages.txt", ".tex")) for p in artifacts)
    if online:
        citation_lookup = "sealed_metadata" if (int(online_stats.get("fetched", 0) or 0) == 0 and dois_detected > 0 and dois_unverified == 0) else "online"
    elif dois_detected > 0:
        citation_lookup = "sealed_metadata" if dois_unverified == 0 else ("partial_sealed_metadata" if dois_unverified < dois_detected else "offline")
    else:
        citation_lookup = "sealed_metadata" if has_sealed_meta_input else "offline"
    unverified: list[str] = []
    if not online and dois_unverified > 0:
        unverified.append("online_citation_lookup")
    if has_manuscript and code_files == 0 and workbooks == 0 and not (arxiv_meta.get("scanned_claim_files") or ()):
        unverified.append("cross_artifact_code_and_source_data")
    coverage: dict[str, Any] = {
        **{key: sum(int(m.get(key, 0) or 0) for m in by_pack.values())
           for key in ("equations_detected", "equations_lowered", "equations_abstained")},
        "pdf_pages": pdf_pages, "pdf_vector_files": len(pdf_meta.get("scanned_vector_files") or ()),
        "tables_extracted": tables_extracted, "statcheck_unadjusted": stat_unadj,
        "statcheck_adjusted": stat_adj, "statcheck_tests": stat_unadj + stat_adj,
        "table_n_pct_cells": table_n_pct, "dois_detected": int(dois_detected),
        "dois_unverified": int(dois_unverified), "citation_lookup": citation_lookup,
        "online_resolved": int(online_stats.get("resolved", 0) or 0) if online else 0,
        "online_not_found": int(online_stats.get("not_found", 0) or 0) if online else 0,
        "online_errors": int(online_stats.get("errors", 0) or 0) if online else 0,
        "code_files": code_files, "workbooks": workbooks, "unverified_surfaces": unverified,
    }
    if report_markdown is not None and canonical_records is not None:
        coverage["deliverable_truth_gate"] = run_deliverable_truth_gate(
            report_markdown, canonical_records, selection_predicate=selection_predicate,
            authorized_aliases=authorized_aliases,
        )
    return coverage
