from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Any, Mapping, Sequence
import http.client, json, re, unicodedata, urllib.error, urllib.parse, urllib.request
from ...core.neutrality import check_lexical_neutrality
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from ...text_guards import canonical_title_tokens as _canonical_title_tokens, same_title_variant

def canonical_title_tokens(text: Any) -> tuple[str, ...]: return _canonical_title_tokens(text)

_T5, _T4 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE
_DOI_SYNTAX = re.compile(r"^10\.\d{4,9}/[^\s\x00-\x1f\x7f\ufffd]+\Z")
_PLACEHOLDER_SEG_RE = re.compile(r"(?:^|[/._-])(?:xxx+|tbd|todo|placeholder|pending)(?:$|[/._-])")
_DOI_STATUS_LINE_RE = re.compile(r"(?:in\s+press|not\s+(?:yet\s+)?assigned)(?=$|[^\w-])", re.IGNORECASE)
_GLUED_PMID_RE = re.compile(r"(?i)(?<=[A-Za-z0-9])(?:PMID|PMCID)\s*(?::[\s\d]*|$)$")
_AUTHOR_LIST_TRAILERS = ("et al.", "et al", "et.al.", "and others", "& al.", "& al")
_AUTHOR_LIST_SEPARATOR = re.compile(r"\s*(?:;|\band\b|&)\s*", re.IGNORECASE)
_GENERATIONAL_SUFFIXES = frozenset({"jr", "sr", "ii", "iii", "iv"})
_BIB_ENTRY_RE = re.compile(r"@([A-Za-z]+)\s*([{(])")
_CR_PUB_DATE_KEYS = ("issued", "published", "published-print", "published-online")
_TEX_DOI_PATTERNS = (
    re.compile(r"https?://(?:(?:dx\.|www\.)?doi\.org|doi\.acm\.org|doi\.ieeecomputersociety\.org)/((?:\\[_&%]|[^\s{}\"'<>\\])+)", re.IGNORECASE),
    re.compile(r"\\doi\s*\{([^}]+)\}", re.IGNORECASE),
    re.compile(r"(?:^|[\s{,;])doi\s*=\s*(?:\{([^}]+)\}|\"([^\"]+)\")", re.IGNORECASE),
    re.compile(r"\bdoi\s*:\s*(?!in\s+press(?![\w-])|not\s+(?:yet\s+)?assigned(?![\w-]))((?:\\[_&%]|[^\s{},;\"'<>\]\[\\])+)", re.IGNORECASE),
)
_ARXIV_LOOKUP_RE = re.compile(r"^(?:arXiv[:\s]+(?:abs/)?|https?://arxiv\.org/(?:abs|pdf)/|10\.48550/arXiv\.)(\d{2})(\d{2})\.(\d{4,5})(?:v\d+)?$", re.IGNORECASE)
_AUTH_SOURCES = frozenset({"crossref", "doi.org", "datacite"})
_RETRACTED_TITLE_PREFIX_RE = re.compile(r"^\s*(?:retracted(?:\s+article)?|withdrawn(?:\s+article)?)\s*[:\-–—]\s*", re.IGNORECASE)
_TEX_ENV_SKIP_RE = (re.compile(r"\\begin\{((?:verbatim|lstlisting|comment)\*?)\}"), re.compile(r"\\end\{((?:verbatim|lstlisting|comment)\*?)\}"))
_TEX_COMMENT_KEEP_URL_RE = re.compile(r"(\\(?:url|href)\s*\{(?:%[0-9A-Fa-f]{2}|[^}\\%]|\\.)*\})|(?<!\\)((?:\\\\)*)%.*$", re.IGNORECASE)
def _strip_tex_comment_keep_url(line: str) -> str: return _TEX_COMMENT_KEEP_URL_RE.sub(lambda m: m.group(1) if m.group(1) is not None else (m.group(2) or ""), line)
def _is_confirmed_404(recs: Sequence[Mapping[str, Any]], *, allow_sealed: bool = False) -> bool:
    if any(r.get("status") == "found" for r in recs): return False
    if any(r.get("_clean_dual_404") for r in recs): return True
    if any(r.get("status") == "error" for r in recs): return False
    return any(r.get("status") == "not_found" and (r.get("authoritative") or (allow_sealed and r.get("source") in {"sealed_metadata", "arxiv"})) for r in recs)

def _safe_text(text: Any) -> str:
    s = str(text or ""); return s if not check_lexical_neutrality(s) else f"[sha256:{sha256(s.encode('utf-8')).hexdigest()[:12]}]"

def _raw_doi_text(raw: Any) -> str:
    raw = re.sub(r"^https?://(?:(?:dx\.|www\.)?doi\.org|doi\.acm\.org|doi\.ieeecomputersociety\.org)/", "", str(raw or "").strip(), flags=re.IGNORECASE)
    s = str(raw or "").strip()
    while len(s) >= 2 and ((s[0] == s[-1] and s[0] in "\"'") or (s[0], s[-1]) in {("{", "}"), ("<", ">")}):
        s = s[1:-1].strip()
    s = s.replace(r"\_", "_").replace(r"\&", "&").replace(r"\%", "%")
    s = re.sub(r"^doi\s*:\s*", "", re.sub(r"^https?://(?:dx\.)?doi\.org/", "", s, flags=re.IGNORECASE), flags=re.IGNORECASE).strip()
    while len(s) >= 2 and s[0] == "{" and s[-1] == "}": s = s[1:-1].strip()
    return urllib.parse.unquote(s) if "%" in s else s

def normalize_doi(raw: Any) -> str:
    return _raw_doi_text(raw).casefold()

def _clean_inline_doi(raw: str) -> str:
    s = _GLUED_PMID_RE.sub("", raw.strip()).rstrip(",;:")
    if s.endswith(".") and not s.endswith(".."): s = s[:-1]
    while s.endswith(")") and s.count(")") > s.count("("): s = s[:-1]
    return s

def doi_syntax_error(doi: Any) -> str:
    norm = normalize_doi(doi)
    if not norm: return "doi_missing"
    if not _DOI_SYNTAX.fullmatch(norm): return "doi_syntax_invalid"
    reg, suffix = norm.split("/", 1); reg = reg[3:]
    raw_txt = _raw_doi_text(doi); raw_suf = raw_txt.split("/", 1)[1] if "/" in raw_txt else ""
    ph_suf = re.sub(r"(?<=[/._-])XXX(?=[/._-])", "", raw_suf).casefold()
    is_ph = (reg and set(reg) == {"0"}) or "..." in suffix or "***" in suffix or bool(_PLACEHOLDER_SEG_RE.search(ph_suf))
    return "doi_placeholder" if is_ph else ""

def _is_ordered_subseq(sub: tuple[str, ...], sup: tuple[str, ...]) -> bool:
    it = iter(sup); return all(tok in it for tok in sub)

def _is_initials_token(token: str) -> bool:
    segs = [seg for seg in token.replace("-", ".").split(".") if seg]; return bool(segs) and all(len(seg) == 1 and seg.isalpha() for seg in segs)

def canonical_first_author_surname(authors: Sequence[Any]) -> str:
    first = next((re.sub(r"[{}]", "", str(n)).strip() for n in (authors or ()) if str(n).strip()), "")
    if not first: return ""
    cleaned = first.rstrip(" ,;")
    for trailer in _AUTHOR_LIST_TRAILERS:
        if cleaned.lower().endswith(trailer): cleaned = cleaned[:len(cleaned) - len(trailer)].rstrip(" ,;"); break
    lead = _AUTHOR_LIST_SEPARATOR.split(cleaned, maxsplit=1)[0]; lead = lead.split(",", 1)[0] if "," in lead else lead
    tokens = lead.split()
    while len(tokens) > 1 and (tokens[-1].rstrip(".,").lower() in _GENERATIONAL_SUFFIXES or _is_initials_token(tokens[-1])): tokens.pop()
    if not tokens: return ""
    return "".join(c for c in unicodedata.normalize("NFKD", tokens[-1]) if unicodedata.category(c) != "Mn" and c.isalnum()).casefold()

def _scan_bib_value(text: str, pos: int, limit: int) -> tuple[str, int]:
    parts: list[str] = []
    while pos < limit:
        while pos < limit and text[pos].isspace(): pos += 1
        if pos >= limit: break
        ch = text[pos]
        if ch in ('{', '"'):
            bm, depth, start, pos = (ch == "{"), (1 if ch == "{" else 0), pos + 1, pos + 1
            while pos < limit:
                if text[pos] == "\\" and pos + 1 < limit: pos += 2; continue
                if text[pos] == "{": depth += 1
                elif text[pos] == "}":
                    depth -= 1
                    if bm and depth == 0: pos += 1; break
                    depth = max(0, depth)
                elif not bm and text[pos] == '"' and depth == 0: pos += 1; break
                pos += 1
            parts.append(text[start:pos - 1] if (bm and depth == 0) or (not bm and text[pos - 1:pos] == '"') else text[start:pos])
        else:
            start = pos
            while pos < limit and text[pos] not in ",#}\r\n": pos += 1
            parts.append(text[start:pos].strip())
        while pos < limit and text[pos].isspace(): pos += 1
        if pos < limit and text[pos] == "#": pos += 1; continue
        break
    return re.sub(r"\s+", " ", "".join(parts)).strip(), pos

def _parse_bib_with_lines(raw_bytes: bytes) -> list[tuple[str, int, dict[str, str], dict[str, int]]]:
    text, entries, i = raw_bytes.decode("utf-8", errors="strict").lstrip("\ufeff"), [], 0; n = len(text)
    while i < n:
        if text[i] == "%" and (i == 0 or text[i - 1] == "\n"):
            nxt = text.find("\n", i); i = n if nxt < 0 else nxt + 1; continue
        if text[i] != "@" or not (m := _BIB_ENTRY_RE.match(text, i)): i += 1; continue
        etype, open_ch = m.group(1).casefold(), m.group(2)
        close_ch, entry_line, depth, in_q, pos = ("}" if open_ch == "{" else ")"), text.count("\n", 0, i) + 1, 1, False, m.end()
        while pos < n and depth > 0:
            c = text[pos]
            if c == "\\" and pos + 1 < n: pos += 2; continue
            if c == '"' and depth == 1: in_q = not in_q
            elif not in_q: depth += 1 if c == open_ch else -1 if c == close_ch else 0
            pos += 1
        if depth != 0: raise ValueError("E_BIBTEX_UNCLOSED_ENTRY")
        body_start, body_end, i = m.end(), pos - 1, pos
        if etype in {"comment", "preamble", "string"} or (comma := text.find(",", body_start, body_end)) < 0: continue
        key, p, fields, flines = text[body_start:comma].strip(), comma + 1, {}, {}
        while p < body_end:
            while p < body_end and text[p] in " \t\r\n,": p += 1
            if p >= body_end or (eq := text.find("=", p, body_end)) < 0: break
            fline, fname = text.count("\n", 0, p) + 1, text[p:eq].strip().casefold()
            val, p = _scan_bib_value(text, eq + 1, body_end)
            if fname: fields[fname], flines[fname] = val, fline
        entries.append((key, entry_line, fields, flines))
    return entries

def parse_bibtex_entries(raw_bytes: bytes) -> list[tuple[str, int, dict[str, str]]]: return [(k, ln, fields) for k, ln, fields, _ in _parse_bib_with_lines(raw_bytes)]

def _parse_year(raw: Any) -> int | None:
    if isinstance(raw, int) and not isinstance(raw, bool): return raw
    return int(m.group(1)) if isinstance(raw, str) and (m := re.fullmatch(r"[\s{}]*((?:1[5-9]|20)\d{2})[\s{}a-zA-Z.,]*", raw)) else None

def _cr_year(msg: Mapping[str, Any], k: str) -> int | None:
    dp = msg[k].get("date-parts") if isinstance(msg.get(k), Mapping) else None
    return _parse_year(dp[0][0]) if isinstance(dp, list) and dp and isinstance(dp[0], list) and dp[0] and dp[0][0] is not None else None

def _cr_retracted(msg: Mapping[str, Any]) -> tuple[bool, str]:
    items = msg.get("updated-by")
    for item in ([items] if isinstance(items, dict) else items if isinstance(items, list) else ()):
        if not isinstance(item, dict): continue
        ev_type, ev_label = str(item.get("type") or "").casefold(), str(item.get("label") or "").casefold()
        if "partial" in ev_type or "partial" in ev_label: continue
        if any(w in ev_type or w in ev_label for w in ("retract", "withdraw")): return True, str(item.get("DOI") or item.get("type") or item.get("label") or "updated-by")
    if isinstance(rel := msg.get("relation"), Mapping):
        for k in rel:
            if "partial" not in (k_cf := str(k).casefold()) and any(w in k_cf for w in ("retract", "withdraw")): return True, str(k)
    return False, ""

def _cr_record(msg: Mapping[str, Any], default_doi: str = "") -> dict[str, Any]:
    t = msg.get("title"); title = str(t[0]) if isinstance(t, list) and t and t[0] is not None else str(t or "")
    authors = [" ".join(filter(None, (str(a.get("given") or ""), str(a.get("family") or "")))) or str(a.get("name") or "") for a in (msg.get("author") or ()) if isinstance(a, Mapping)]
    pub_years = [y for k in _CR_PUB_DATE_KEYS if (y := _cr_year(msg, k)) is not None]; cy = _cr_year(msg, "created")
    year, years = (pub_years[0], sorted(set(pub_years))) if pub_years else (cy, [cy] if cy is not None else [])
    ret, notice = _cr_retracted(msg)
    return {"doi": normalize_doi(msg.get("DOI") or default_doi), "status": "found", "authoritative": True, "source": "crossref", "title": title, "authors": authors, "year": year, "years": years, "retracted": ret, "retraction_notice": notice}

def _oa_record(work: Mapping[str, Any], default_doi: str = "") -> dict[str, Any]:
    authors = [str(a["author"].get("display_name") or "") for a in (work.get("authorships") or ()) if isinstance(a, Mapping) and isinstance(a.get("author"), Mapping) and a["author"].get("display_name")]
    if not authors and isinstance(work.get("authors"), list): authors = [str(x) for x in work["authors"] if str(x).strip()]
    ret = bool(work.get("is_retracted") or work.get("retracted"))
    return {"doi": normalize_doi(work.get("doi") or (work.get("ids") or {}).get("doi") or default_doi), "status": "found", "authoritative": False, "source": "openalex", "title": str(work.get("title") or work.get("display_name") or ""), "authors": authors, "year": _parse_year(work.get("publication_year") or work.get("year")), "retracted": ret, "retraction_notice": str(work.get("retraction_notice") or ("openalex:is_retracted" if ret else ""))}

def _dc_record(payload: Mapping[str, Any], default_doi: str = "") -> dict[str, Any]:
    data = payload.get("data") if isinstance(payload, Mapping) and isinstance(payload.get("data"), Mapping) else (payload if isinstance(payload, Mapping) else {}); attrs = data.get("attributes") if isinstance(data.get("attributes"), Mapping) else {}
    raw_doi = (attrs.get("doi") or data.get("id")) if attrs else None; ret_doi = normalize_doi(raw_doi) if isinstance(raw_doi, str) else ""
    if not attrs or not ret_doi or (default_doi and ret_doi != normalize_doi(default_doi)):
        return {"doi": ret_doi or normalize_doi(default_doi), "status": "error", "authoritative": True, "source": "datacite", "retracted": False, "retraction_notice": ""}
    titles = attrs.get("titles") or (); title = next((str(t.get("title") or "") for t in titles if isinstance(t, Mapping) and t.get("title")), str(titles[0]) if isinstance(titles, list) and titles and titles[0] is not None else "")
    authors = [" ".join(filter(None, (str(c.get("givenName") or ""), str(c.get("familyName") or "")))) or str(c.get("name") or "") for c in (attrs.get("creators") or ()) if isinstance(c, Mapping)]
    return {"doi": ret_doi, "status": "found", "authoritative": True, "source": "datacite", "title": title, "authors": authors, "year": _parse_year(attrs.get("publicationYear")), "retracted": False, "retraction_notice": ""}

def _add_meta(store: dict[str, list[dict[str, Any]]], doi: str, val: Any) -> None:
    if isinstance(val, list):
        for item in val: _add_meta(store, doi, item)
        return
    if not isinstance(val, Mapping): return
    if isinstance(val.get("providers"), list) and any(isinstance(x, Mapping) for x in val["providers"]):
        provs = [x for x in val["providers"] if isinstance(x, Mapping)]
        clean_dual = (not any(x.get("status") in {"found", "error"} for x in provs) and any(x.get("status") == "not_found" and x.get("authoritative") for x in provs) and any(x.get("status") == "not_found" and x.get("source") == "openalex" for x in provs))
        for item in provs: _add_meta(store, doi, {**item, "_clean_dual_404": True} if clean_dual else item)
        return
    if isinstance(val.get("message"), Mapping): rec = _cr_record(val["message"], doi)
    elif isinstance(val.get("data"), Mapping): rec = _dc_record(val, doi)
    elif "is_retracted" in val or "authorships" in val or "publication_year" in val: rec = _oa_record(val, doi)
    else:
        src = str(val.get("source") or val.get("provider") or "").casefold()
        auth = val["authoritative"] if isinstance(val.get("authoritative"), bool) else (src in _AUTH_SOURCES)
        status = str(val.get("status") or ("found" if any(k in val for k in ("title", "authors", "year", "retracted")) else "")).casefold()
        raw_a, ret = val.get("authors"), bool(val.get("retracted") or val.get("is_retracted"))
        auths = [raw_a] if isinstance(raw_a, str) else ([str(a) for a in raw_a if str(a).strip()] if isinstance(raw_a, (list, tuple)) else [])
        yrs = sorted({y for y in val["years"] if isinstance(y, int) and not isinstance(y, bool)}) if isinstance(val.get("years"), (list, tuple, set)) else []
        rec = {"doi": normalize_doi(val.get("doi") or doi), "status": status or "found", "authoritative": auth, "source": src or "sealed_metadata", "title": str(val.get("title") or ""), "authors": auths, "year": _parse_year(val.get("year")), "years": yrs, "retracted": ret, "retraction_notice": str(val.get("retraction_notice") or val.get("notice") or ""), "_clean_dual_404": bool(val.get("_clean_dual_404"))}
    if rec["doi"]: store.setdefault(rec["doi"], []).append(rec)

def _is_meta_json(rel_path: str) -> bool:
    n = PurePosixPath(rel_path).name.casefold(); return n in {"citations_metadata.json", "crossref.json", "openalex.json", "retraction_watch.json"} or n.endswith(("_citations_metadata.json", "_crossref.json", "_crossref_updates.json", "_openalex.json", "_retraction_watch.json"))

def _atom(kind: str, locs: tuple[SourceLocator, ...], metrics: dict[str, Any], payload: dict[str, Any], *parts: Any) -> EvidenceAtom:
    aid = "cite-" + sha256("\0".join(str(p) for p in (kind, *parts)).encode("utf-8")).hexdigest()[:20]; return EvidenceAtom(aid, kind, _T5, locs, metrics=metrics, basis="fact", payload={"claim_id": aid, **payload})

def _obs(rel_path: str, exc: Exception) -> EvidenceAtom:
    return EvidenceAtom("obs-" + sha256((rel_path + str(exc)).encode()).hexdigest()[:20], "PROBE_ENVIRONMENT_OBSTACLE", _T4, metrics={"artifact": rel_path, "error": type(exc).__name__}, basis="fact", payload={"error": str(exc)})

def scan_citations(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    atoms, meta_store, citations = [], {}, []
    for rel_path in sorted(artifacts):
        raw, lower = artifacts[rel_path], rel_path.casefold()
        try:
            if _is_meta_json(rel_path):
                data = json.loads(raw.decode("utf-8", errors="strict"))
                if isinstance(data, Mapping):
                    if isinstance(data.get("message"), Mapping): _add_meta(meta_store, normalize_doi(data["message"].get("DOI") or ""), data)
                    elif "is_retracted" in data or "authorships" in data: _add_meta(meta_store, normalize_doi(data.get("doi") or ""), data)
                    elif isinstance(data.get("results"), list):
                        for item in data["results"]: _add_meta(meta_store, "", item)
                    else:
                        for k, v in next((data[k] for k in ("dois", "works", "records") if isinstance(data.get(k), Mapping) and not normalize_doi(k).startswith("10.")), data).items(): _add_meta(meta_store, normalize_doi(k), v)
            elif lower.endswith(".bib"):
                lines = raw.decode("utf-8", errors="strict").splitlines()
                for key, eline, fields, flines in _parse_bib_with_lines(raw):
                    raw_doi = fields.get("doi") or (fields.get("url") if "doi.org/" in str(fields.get("url") or "").lower() else "")
                    if raw_doi and raw_doi.strip():
                        auths = [a for a in re.split(r"\s+\band\b\s+", fields["author"], flags=re.IGNORECASE) if a.strip()] if fields.get("author") else []
                        citations.append((rel_path, raw, lines, flines.get("doi") or flines.get("url") or eline, key, raw_doi.strip(), fields.get("title", ""), auths, _parse_year(fields.get("year"))))
            elif lower.endswith(".tex"):
                lines, cur_key, skip_env = raw.decode("utf-8", errors="strict").splitlines(), "", ""
                for lno, raw_line in enumerate(lines, 1):
                    clean = _strip_tex_comment_keep_url(raw_line)
                    if skip_env:
                        if f"\\end{{{skip_env}}}" in clean: skip_env = ""
                        continue
                    if em_s := _TEX_ENV_SKIP_RE[0].search(clean):
                        if f"\\end{{{em_s.group(1)}}}" not in clean[em_s.end():]: skip_env = em_s.group(1)
                        continue
                    if km := re.search(r"\\bibitem(?:\[[^\]]*\])?\{([^}]+)\}", clean): cur_key = km.group(1).strip()
                    seen_line: set[str] = set()
                    for pat_i, pat in enumerate(_TEX_DOI_PATTERNS):
                        for m in pat.finditer(clean):
                            cand = _clean_inline_doi(next(g for g in m.groups() if g is not None))
                            if re.fullmatch(r"#[1-9]", cand): continue
                            if pat_i == 3 and cand.casefold() in {"in", "not"} and lno < len(lines):
                                if _DOI_STATUS_LINE_RE.match(f"{cand} {lines[lno].strip()}"):
                                    continue
                            if pat_i == 3 and not cur_key and not (re.match(r"(?:10[.]|[0-9]+[.]|/)", cand) or re.fullmatch(r"(?i:todo|tbd|x+|placeholder|pending|0000|in|not|not-a-doi)", cand)): continue
                            if cand and (norm := normalize_doi(cand)) not in seen_line:
                                seen_line.add(norm); citations.append((rel_path, raw, lines, lno, cur_key, cand, "", [], None))
        except (UnicodeDecodeError, ValueError) as exc: atoms.append(_obs(rel_path, exc))
    by_doi_titles: dict[str, dict[tuple[str, ...], list[tuple[SourceLocator, str, str, frozenset[str], int | None]]]] = {}
    for rel_path, raw, lines, lno, key, raw_doi, title, authors, year in citations:
        err, norm = doi_syntax_error(raw_doi), normalize_doi(raw_doi)
        tok = lines[lno - 1].strip() if 1 <= lno <= len(lines) else ""; loc = SourceLocator(rel_path, rel_path, sha256(raw).hexdigest(), "tex_line_v1", coord=f"L{lno}", series_key=key or norm or f"{rel_path}:L{lno}", raw_token=tok)
        if err:
            atoms.append(_atom("INVALID_OR_PLACEHOLDER_DOI", (loc,), {"rel_path": rel_path, "line": lno, "raw_doi": _safe_text(raw_doi), "reason": err, "bib_key": key}, {"rel_path": rel_path, "line": lno, "reason": err}, rel_path, lno, key, raw_doi))
            continue
        if t_toks := canonical_title_tokens(title):
            variants = by_doi_titles.setdefault(norm, {})
            names = frozenset(filter(None, (canonical_first_author_surname([a]) for a in authors)))
            t_toks = next((old for old, entries in variants.items() if any(same_title_variant(old, t_toks, names, year, e[3], e[4]) for e in entries)), t_toks)
            variants.setdefault(t_toks, []).append((loc, _safe_text(title), key, names, year))
        if not (recs := meta_store.get(norm, ())): continue
        sn = _safe_text(norm)
        if ret_recs := [r for r in recs if r.get("retracted")]:
            notices = [r["retraction_notice"] for r in ret_recs if r.get("retraction_notice")]
            atoms.append(_atom("RETRACTED_CITATION_REFERENCE", (loc,), {"rel_path": rel_path, "line": lno, "doi": sn, "bib_key": key, "notices": [_safe_text(x) for x in notices]}, {"rel_path": rel_path, "line": lno, "doi": sn, "retraction_notice": _safe_text(notices[0]) if notices else ""}, rel_path, lno, key, norm))
        if found := [r for r in recs if r.get("status") == "found"]:
            ordered = [*[r for r in found if r.get("authoritative")], *[r for r in found if not r.get("authoritative")]]
            res_title = next((r["title"] for r in ordered if canonical_title_tokens(r.get("title"))), ""); res_auths = next((r["authors"] for r in ordered if canonical_first_author_surname(r.get("authors") or ())), ())
            res_title_toks, c_toks = canonical_title_tokens(res_title), canonical_title_tokens(title)
            title_cands = {res_title_toks} | ({stripped_toks} if ret_recs and (stripped_toks := canonical_title_tokens(_RETRACTED_TITLE_PREFIX_RE.sub("", res_title))) else set())
            main_cands = {mt for st in ([res_title, *([_RETRACTED_TITLE_PREFIX_RE.sub("", res_title)] if ret_recs else [])]) if (mc := re.search(r"[:：]", st)) and st[mc.end():].strip() and (mt := canonical_title_tokens(st[:mc.start()]))}
            c_s, r_s = canonical_first_author_surname(authors), canonical_first_author_surname(res_auths); author_ok = bool(c_s and r_s and c_s == r_s)
            res_years = {y for r in ordered for y in [r.get("year"), *((r.get("years") or ()) if isinstance(r.get("years"), (list, tuple, set)) else ())] if isinstance(y, int) and not isinstance(y, bool)}
            year_near = year_ok = year is not None and bool(res_years) and any(abs(year - ry) <= 1 for ry in res_years)
            title_exact = bool(c_toks and c_toks in title_cands)
            preprint_2yr_ok = bool(title_exact and author_ok and year is not None and bool(res_years) and any(0 <= ry - year <= 2 for ry in res_years))
            subtitle_ok = bool(author_ok and year_near and len(c_toks) >= 4 and c_toks in main_cands)
            title_ok = not (title and res_title) or title_exact or subtitle_ok or (author_ok and year_ok and len(c_toks) >= 6
                and any(len(cand) >= len(c_toks) and 100 * len(c_toks) >= 85 * len(cand) and _is_ordered_subseq(c_toks, cand) for cand in title_cands))
            mismatches = [ax for cond, ax in ((not title_ok, "title_mismatch"), (bool(c_s and r_s and c_s != r_s), "first_author_mismatch"), (year is not None and bool(res_years) and not (year_near or preprint_2yr_ok), "year_mismatch")) if cond]
            if mismatches:
                atoms.append(_atom("CITATION_METADATA_MISMATCH", (loc,), {"rel_path": rel_path, "line": lno, "doi": sn, "bib_key": key, "mismatch_axes": mismatches}, {"rel_path": rel_path, "line": lno, "doi": sn, "mismatch_axes": mismatches, "claimed_title": _safe_text(title), "resolved_title": _safe_text(res_title)}, rel_path, lno, key, norm, ",".join(mismatches)))
        elif _is_confirmed_404(recs):
            atoms.append(_atom("UNRESOLVED_DOI_404", (loc,), {"rel_path": rel_path, "line": lno, "doi": sn, "bib_key": key}, {"rel_path": rel_path, "line": lno, "doi": sn}, rel_path, lno, key, norm))
    for norm, variants in sorted(by_doi_titles.items()):
        if len(variants) >= 2: atoms.append(_atom("CONFLICTING_DOI_BINDING", tuple(e[0][0] for e in variants.values()), {"doi": _safe_text(norm), "variant_count": len(variants), "titles": [e[0][1] for e in variants.values()]}, {"doi": _safe_text(norm), "titles": [e[0][1] for e in variants.values()]}, norm))
    return atoms

def _normalize_fetch_target(raw: Any) -> str:
    s = str(raw or "").strip(); m = _ARXIV_LOOKUP_RE.match(s)
    return f"10.48550/arxiv.{m.group(1)}{m.group(2)}.{m.group(3)}" if m else normalize_doi(s)

def fetch_citation_metadata(dois: Sequence[str], *, mailto: str = "", opener: Any = None, timeout: float = 15.0, max_workers: int | None = None) -> bytes:
    from ... import __version__; ua = f"qedcheck/{__version__} (mailto:{mailto})" if mailto else f"qedcheck/{__version__} (+https://github.com/qedcheck/qedcheck)"
    headers, mq, out = {"User-Agent": ua, "Accept": "application/json"}, (f"?mailto={urllib.parse.quote(mailto, safe='')}" if mailto else ""), {}
    targets = sorted({n for d in dois if (n := _normalize_fetch_target(d)) and not doi_syntax_error(n if _ARXIV_LOOKUP_RE.match(str(d or "").strip()) else str(d or "").strip())})
    def _fetch_one(doi: str) -> tuple[str, dict[str, Any]]:
        open_fn, providers = (opener if opener is not None else urllib.request.build_opener()), []
        qdoi = urllib.parse.quote(doi, safe=""); is_arx = doi.startswith("10.48550/arxiv."); auth_src = "datacite" if is_arx else "crossref"
        def _q(source: str, url: str, auth: bool) -> None:
            try:
                req = urllib.request.Request(url, headers=headers)
                with (open_fn(req, timeout=timeout) if callable(open_fn) else open_fn.open(req, timeout=timeout)) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                if source == "crossref":
                    msg = payload.get("message") if isinstance(payload, Mapping) and isinstance(payload.get("message"), Mapping) else (payload if isinstance(payload, Mapping) and "DOI" in payload else None)
                    providers.append(_cr_record(msg, doi) if msg is not None else {"doi": doi, "status": "error", "authoritative": auth, "source": source})
                elif source == "datacite": providers.append(_dc_record(payload, doi) if isinstance(payload, Mapping) else {"doi": doi, "status": "error", "authoritative": auth, "source": source})
                else: providers.append(_oa_record(payload, doi) if isinstance(payload, Mapping) else {"doi": doi, "status": "error", "authoritative": auth, "source": source})
            except urllib.error.HTTPError as exc:
                if hasattr(exc, "close"): exc.close()
                providers.append({"doi": doi, "status": "not_found" if exc.code == 404 else "error", "authoritative": auth, "source": source})
            except (http.client.HTTPException, urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, ValueError) as exc:
                providers.append({"doi": doi, "status": "error", "authoritative": auth, "source": source, "error": type(exc).__name__})
        _q(auth_src, f"https://api.datacite.org/dois/{qdoi}" if is_arx else f"https://api.crossref.org/works/{qdoi}{mq}", True)
        if not is_arx and providers[0].get("status") == "not_found": _q("datacite", f"https://api.datacite.org/dois/{qdoi}", True)
        _q("openalex", f"https://api.openalex.org/works/https://doi.org/{qdoi}{mq}", False)
        if found := [p for p in providers if p.get("status") == "found"]:
            cr = next((p for p in found if p.get("authoritative")), found[0])
            yrs = sorted({y for p in found for y in [p.get("year"), *(p.get("years") or ())] if isinstance(y, int) and not isinstance(y, bool)})
            return doi, {"status": "found", "authoritative": any(p.get("authoritative") for p in found), "source": cr["source"], "title": next((p["title"] for p in found if p.get("title")), ""), "authors": next((p["authors"] for p in found if p.get("authors")), []), "year": next((p["year"] for p in found if p.get("year") is not None), None), "years": yrs, "retracted": any(p.get("retracted") for p in providers), "retraction_notice": next((p["retraction_notice"] for p in providers if p.get("retraction_notice")), ""), "providers": providers}
        auth_nf = any(p.get("status") == "not_found" and p.get("authoritative") for p in providers)
        auth_errs = [p for p in providers if p.get("status") == "error" and p.get("authoritative")]
        oa_err = any(p.get("status") == "error" and p.get("source") == "openalex" for p in providers)
        hard_err = any(not p.get("error") for p in auth_errs) or bool(auth_errs and not oa_err)
        if auth_nf and not hard_err:
            return doi, {"status": "not_found", "authoritative": True, "source": auth_src, "retracted": False, "providers": providers}
        return doi, {"status": "error" if any(p.get("status") == "error" for p in providers) else "not_found", "authoritative": False, "source": "openalex", "retracted": False, "providers": providers}
    workers = ((min(6, len(targets)) if opener is None else 1) if max_workers is None else max(1, min(int(max_workers), len(targets)))) if targets else 1
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool: out.update(pool.map(_fetch_one, targets))
    else: out.update(_fetch_one(doi) for doi in targets)
    return (json.dumps(out, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
