from hashlib import sha256
import json
import re
from typing import Any, Mapping

from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from .citation_checks import _add_meta, _is_meta_json, _parse_bib_with_lines, _parse_year, _safe_text, normalize_doi
from .table_stats_checks import _strip_tex_comment, _tex_loc

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_BAD_BIB_KEYS = frozenset({"none", "null", "nan", "tbd", "todo", "placeholder", "unknown", "xxx", "n/a", "undefined"})
_ARXIV_WORD_RE = re.compile(r"\barxiv\b", re.IGNORECASE)
_ARXIV_ID_RE = re.compile(
    r"(?:arXiv(?:[:\s.]+(?:abs/|pdf/)?|\.org/(?:abs|pdf)/)|10\.48550/arXiv\.)(?P<yy>\d{2})(?P<mm>\d{2})\.(?P<seq>\d{4,5})(?:v\d+)?",
    re.IGNORECASE,
)
_BARE_ARXIV_RE = re.compile(r"^(?:arXiv[:\s]+)?(?P<yy>\d{2})(?P<mm>\d{2})\.(?P<seq>\d{4,5})(?:v\d+)?$", re.IGNORECASE)
_CITE_CMD_RE = re.compile(r"\\(?:[Cc]ite(?:t|p|alp|alt|author|year|yearpar)?|autocite|textcite|parencite)\*?(?:\s*\[[^\]]*\]){0,2}\s*\{([^}]*)\}")
_BIBITEM_RE = re.compile(r"\\bibitem(?:\[[^\]]*\])?\{([^}]+)\}")
_TEMPLATE_LEAK_RE = re.compile(r"\bMASK\d+\b|(?i:PLEASE FILL IN CAPTION HERE|Ambitious AI Researcher)")
_ENV_SKIP_RE = (re.compile(r"\\begin\{(verbatim|lstlisting|comment)\*?\}"), re.compile(r"\\end\{(verbatim|lstlisting|comment)\*?\}"))


def _atom(kind: str, locs: tuple[SourceLocator, ...], metrics: dict[str, Any], payload: dict[str, Any], *parts: Any) -> EvidenceAtom:
    aid = "hyg-" + sha256("\0".join(str(p) for p in (kind, *parts)).encode("utf-8")).hexdigest()[:20]
    return EvidenceAtom(aid, kind, _T5, locs, metrics=metrics, basis="fact", payload={"claim_id": aid, **payload})


def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], line_no: int, key: str) -> SourceLocator:
    tok = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
    return SourceLocator(rel_path, rel_path, file_sha, "tex_line_v1", coord=f"L{line_no}", series_key=key, raw_token=tok)


def _bib_key_loc(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], eline: int, key: str) -> SourceLocator:
    for ln in range(eline, min(len(lines), eline + 3) + 1):
        line = lines[ln - 1]
        if key:
            pat = rf"@[A-Za-z]+\s*[{{(]\s*({re.escape(key)})\s*," if ln == eline else rf"^\s*({re.escape(key)})\s*,"
            if m := re.search(pat, line):
                return _tex_loc(rel_path, raw_bytes, file_sha, ln, m.start(1), m.end(1), m.group(1), key)
            if ln > eline and (idx := line.find(key)) >= 0:
                return _tex_loc(rel_path, raw_bytes, file_sha, ln, idx, idx + len(key), key, key)
        elif m := re.search(r"@[A-Za-z]+\s*[{(]\s*,", line):
            return _tex_loc(rel_path, raw_bytes, file_sha, ln, m.start(), m.end(), m.group(0), f"{rel_path}:L{eline}")
    return _line_loc(rel_path, raw_bytes, file_sha, lines, eline, key or f"{rel_path}:L{eline}")


def _find_near(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], start_ln: int, pat: re.Pattern[str], key: str) -> tuple[int, SourceLocator]:
    for ln in range(max(1, start_ln), min(len(lines), start_ln + 6) + 1):
        if m := pat.search(lines[ln - 1]):
            return ln, _tex_loc(rel_path, raw_bytes, file_sha, ln, m.start(), m.end(), m.group(0), key)
    return start_ln, _line_loc(rel_path, raw_bytes, file_sha, lines, start_ln, key)


def _load_meta_store(artifacts: Mapping[str, bytes]) -> dict[str, list[dict[str, Any]]]:
    store: dict[str, list[dict[str, Any]]] = {}
    for rel_path in sorted(artifacts):
        if not _is_meta_json(rel_path): continue
        try: data = json.loads(artifacts[rel_path].decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, ValueError): continue
        if isinstance(data, Mapping):
            if isinstance(data.get("message"), Mapping): _add_meta(store, normalize_doi(data["message"].get("DOI") or ""), data)
            elif "is_retracted" in data or "authorships" in data: _add_meta(store, normalize_doi(data.get("doi") or ""), data)
            elif isinstance(data.get("results"), list):
                for item in data["results"]: _add_meta(store, "", item)
            else:
                branch = next((data[k] for k in ("dois", "works", "records") if isinstance(data.get(k), Mapping) and not normalize_doi(k).startswith("10.")), data)
                for k, v in branch.items(): _add_meta(store, normalize_doi(k), v)
    return store


def _arxiv_reason(yy_s: str, mm_s: str, seq_s: str, meta_store: Mapping[str, list[dict[str, Any]]]) -> tuple[str, str]:
    yy, mm, seq = int(yy_s), int(mm_s), int(seq_s)
    doi_key = f"10.48550/arxiv.{yy_s}{mm_s}.{seq_s}"
    if not (1 <= mm <= 12): return "invalid_month", doi_key
    if yy <= 25 and seq > 28000: return "sequence_overflow", doi_key
    recs = meta_store.get(doi_key, ())
    if (recs and not any(r.get("status") in {"found", "error"} for r in recs)
            and any(r.get("status") == "not_found" and (r.get("authoritative") or r.get("source") == "sealed_metadata") for r in recs)):
        return "arxiv_not_found", doi_key
    return "", doi_key


def _scan_bib_files(artifacts: Mapping[str, bytes], meta_store: Mapping[str, list[dict[str, Any]]]) -> tuple[list[EvidenceAtom], set[str], bool]:
    atoms: list[EvidenceAtom] = []
    defined_keys: set[str] = set()
    parsed_any = False
    for rel_path in sorted(artifacts):
        if not rel_path.casefold().endswith(".bib"): continue
        raw = artifacts[rel_path]
        try:
            entries = _parse_bib_with_lines(raw)
            lines = raw.decode("utf-8", errors="strict").splitlines()
        except (UnicodeDecodeError, ValueError):
            continue
        parsed_any, file_sha = True, sha256(raw).hexdigest()
        seen_keys: dict[str, list[tuple[int, SourceLocator, str]]] = {}
        seen_arxiv: set[tuple[str, str]] = set()
        for key, eline, fields, flines in entries:
            clean_k = key.strip()
            loc_k = _bib_key_loc(rel_path, raw, file_sha, lines, eline, clean_k)
            if not clean_k or clean_k.casefold() in _BAD_BIB_KEYS or any(c.isspace() or c in "{},=\\" for c in clean_k):
                atoms.append(_atom("MALFORMED_BIBTEX_KEY", (loc_k,), {"rel_path": rel_path, "line": eline, "bib_key": _safe_text(clean_k)}, {"rel_path": rel_path, "line": eline, "bib_key": _safe_text(clean_k)}, rel_path, eline, clean_k))
            else:
                defined_keys.add(clean_k.casefold())
                seen_keys.setdefault(clean_k.casefold(), []).append((eline, loc_k, clean_k))
            venue = " ".join(fields.get(f, "") for f in ("journal", "booktitle"))
            yr = _parse_year(fields.get("year"))
            if yr is None and _ARXIV_WORD_RE.search(venue) and (ym := re.search(r"\b(1[5-9]\d{2}|20\d{2})\b", venue)):
                yr = int(ym.group(1))
            if _ARXIV_WORD_RE.search(venue) and yr is not None and yr < 1991:
                v_ln = next((flines[f] for f in ("journal", "booktitle") if f in flines and _ARXIV_WORD_RE.search(fields.get(f, ""))), eline)
                _, v_loc = _find_near(rel_path, raw, file_sha, lines, v_ln, _ARXIV_WORD_RE, clean_k or rel_path)
                locs = [v_loc]
                if "year" in flines:
                    _, y_loc = _find_near(rel_path, raw, file_sha, lines, flines["year"], re.compile(rf"\b{yr}\b"), clean_k or rel_path)
                    if y_loc.coord != v_loc.coord: locs.append(y_loc)
                atoms.append(_atom("ANACHRONISTIC_PREPRINT_VENUE", tuple(locs), {"rel_path": rel_path, "line": v_ln, "year": yr, "bib_key": _safe_text(clean_k)}, {"rel_path": rel_path, "line": v_ln, "year": yr, "venue": "arXiv"}, rel_path, eline, clean_k, yr))
            entry_tag = f"{eline}:{clean_k}"
            for fld in ("eprint", "archiveprefix", "journal", "note", "url", "howpublished", "doi"):
                val = fields.get(fld, "")
                if not val: continue
                matches = list(_ARXIV_ID_RE.finditer(val))
                if not matches and fld == "eprint" and "arxiv" in fields.get("archiveprefix", "").casefold():
                    if bm := _BARE_ARXIV_RE.match(val.strip()): matches = [bm]
                for am in matches:
                    yy_s, mm_s, seq_s = am.group("yy"), am.group("mm"), am.group("seq")
                    reason, doi_key = _arxiv_reason(yy_s, mm_s, seq_s, meta_store)
                    if not reason or (entry_tag, doi_key) in seen_arxiv: continue
                    seen_arxiv.add((entry_tag, doi_key))
                    aln, aloc = _find_near(rel_path, raw, file_sha, lines, flines.get(fld, eline), re.compile(re.escape(am.group(0))), doi_key)
                    atoms.append(_atom("INVALID_OR_UNRESOLVED_ARXIV_ID", (aloc,), {"rel_path": rel_path, "line": aln, "arxiv_id": f"{yy_s}{mm_s}.{seq_s}", "doi": doi_key, "reason": reason, "bib_key": _safe_text(clean_k)}, {"rel_path": rel_path, "line": aln, "arxiv_id": f"{yy_s}{mm_s}.{seq_s}", "reason": reason}, rel_path, entry_tag, doi_key))
        for k_cf, occs in sorted(seen_keys.items()):
            if len(occs) >= 2:
                atoms.append(_atom("DUPLICATE_BIBTEX_KEY", tuple(loc for _, loc, _ in occs), {"rel_path": rel_path, "bib_key": _safe_text(occs[0][2]), "lines": [ln for ln, _, _ in occs], "count": len(occs)}, {"rel_path": rel_path, "bib_key": _safe_text(occs[0][2]), "lines": [ln for ln, _, _ in occs]}, rel_path, k_cf))
    return atoms, defined_keys, parsed_any


def scan_bib_and_arxiv_hygiene(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    """Scan .bib and .tex artifacts for BibTeX key hygiene, undefined citations, arXiv anomalies, and template leaks."""
    meta_store = _load_meta_store(artifacts)
    atoms, defined_keys, parsed_any_bib = _scan_bib_files(artifacts, meta_store)
    has_bbl = any(p.casefold().endswith(".bbl") for p in artifacts)
    tex_files: list[tuple[str, bytes, list[str]]] = []
    for rel_path in sorted(artifacts):
        if not rel_path.casefold().endswith(".tex"): continue
        raw = artifacts[rel_path]
        try: lines = raw.decode("utf-8", errors="strict").splitlines()
        except UnicodeDecodeError: continue
        tex_files.append((rel_path, raw, lines))
        for raw_line in lines:
            for bm in _BIBITEM_RE.finditer(_strip_tex_comment(raw_line)):
                for part in bm.group(1).split(","):
                    if k := part.strip(): defined_keys.add(k.casefold())
    for rel_path, raw, lines in tex_files:
        file_sha, in_skip = sha256(raw).hexdigest(), False
        seen_arxiv: set[tuple[int, str]] = set()
        seen_undef: set[tuple[int, str]] = set()
        for lno, raw_line in enumerate(lines, 1):
            stripped = _strip_tex_comment(raw_line)
            if _ENV_SKIP_RE[0].search(stripped): in_skip = True
            if in_skip:
                if _ENV_SKIP_RE[1].search(stripped): in_skip = False
                continue
            for lm in _TEMPLATE_LEAK_RE.finditer(stripped):
                loc = _tex_loc(rel_path, raw, file_sha, lno, lm.start(), lm.end(), lm.group(0), f"{rel_path}:L{lno}:tmpl")
                atoms.append(_atom("UNREPLACED_TEMPLATE_PLACEHOLDER", (loc,), {"rel_path": rel_path, "line": lno, "placeholder": _safe_text(lm.group(0))}, {"rel_path": rel_path, "line": lno, "placeholder": _safe_text(lm.group(0))}, rel_path, lno, lm.start(), lm.group(0)))
            for am in _ARXIV_ID_RE.finditer(stripped):
                yy_s, mm_s, seq_s = am.group("yy"), am.group("mm"), am.group("seq")
                reason, doi_key = _arxiv_reason(yy_s, mm_s, seq_s, meta_store)
                if reason and (lno, doi_key) not in seen_arxiv:
                    seen_arxiv.add((lno, doi_key))
                    loc = _tex_loc(rel_path, raw, file_sha, lno, am.start(), am.end(), am.group(0), doi_key)
                    atoms.append(_atom("INVALID_OR_UNRESOLVED_ARXIV_ID", (loc,), {"rel_path": rel_path, "line": lno, "arxiv_id": f"{yy_s}{mm_s}.{seq_s}", "doi": doi_key, "reason": reason}, {"rel_path": rel_path, "line": lno, "arxiv_id": f"{yy_s}{mm_s}.{seq_s}", "reason": reason}, rel_path, lno, doi_key))
            if parsed_any_bib and not has_bbl:
                for cm in _CITE_CMD_RE.finditer(stripped):
                    grp_start, pos = cm.start(1), 0
                    for seg in cm.group(1).split(","):
                        k, lead = seg.strip(), len(seg) - len(seg.lstrip())
                        k_s, k_e = grp_start + pos + lead, grp_start + pos + lead + len(k)
                        pos += len(seg) + 1
                        if not k or any(c in k for c in "*#\\${} \t") or k.casefold() in defined_keys or (lno, k.casefold()) in seen_undef:
                            continue
                        seen_undef.add((lno, k.casefold()))
                        loc = _tex_loc(rel_path, raw, file_sha, lno, k_s, k_e, k, k)
                        atoms.append(_atom("UNDEFINED_CITATION_KEY", (loc,), {"rel_path": rel_path, "line": lno, "cite_key": _safe_text(k)}, {"rel_path": rel_path, "line": lno, "cite_key": _safe_text(k)}, rel_path, lno, k))
    return atoms
