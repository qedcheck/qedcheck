from collections.abc import Mapping
from hashlib import sha256
import json, re
from typing import Any
from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, ProbeResult, SealedCorpus, SourceLocator
from ...text_guards import find_template_leaks, is_literal_bracket_q
from ..arxiv_tex_math.citation_checks import _DOI_STATUS_LINE_RE, _TEX_DOI_PATTERNS, _add_meta, _clean_inline_doi, _is_confirmed_404, _is_meta_json, _safe_text, doi_syntax_error, normalize_doi
from ..arxiv_tex_math.rate_grim_checks import scan_rate_grim_inconsistencies
from ..arxiv_tex_math.regression_grimmer_checks import scan_regression_and_grimmer
from ..arxiv_tex_math.table_stats_checks import _GRIM_PROSE_RES, _GRIM_UNIT_RE, _STAT_RE, _atom_hash, _eval_stat_match, _grim_check, _stat_clause_ctx
from .vector_checks import scan_pdf_vectors_json

_T5, _T4, _T3 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE, ForensicTier.T3_EXPLAINED_BENIGN_PATTERN
_BARE_DOI_RE = re.compile(r"(?<![A-Za-z0-9_.])(10\.\d{4,9}(?:/|%2[Ff])(?:[^\s{}\"'<>\\,;]+|(?=\s*$)))")
_EOL_DOI_INTRO_RE = re.compile(r"((?:\bdoi\s*:\s*)?https?://(?:dx\.)?doi\.(?:org/?)?|(?:\bdoi\s*:\s*)?https?://dx\.|\bdoi\s*:\s*)\s*$", re.IGNORECASE)
_BARE_REG_SLASH_RE, _STRUCT_SUFFIX_RE, _NEXT_REF_RE = re.compile(r"^10\.\d{4,9}(?:/|%2[Ff])$"), re.compile(r"^[A-Za-z0-9][^\s]*[/._-][A-Za-z0-9][^\s]*$"), re.compile(r"^(?:\[\d+\]|\(\d+\)\s+[A-Za-z]|\d+\.\s+[A-Za-z])")
_MALFORMED_NEXT_DOI_RE = re.compile(r"^\s*(?P<tok>(?:https?\s*:\s*//\s*(?:dx\s*\.\s*)?(?:doi\s*\.\s*org\s*(?:/\s*)?)?|(?:\bdoi\s*:\s*)?(?:dx\s*\.\s*)?doi\s*\.\s*org\s*(?:/\s*)?)(?:10\s*[.,]\s*\d{3,9}(?:\s*/\s*[^\s{}\"'<>\\,;().]+(?:\.[^\s{}\"'<>\\,;().]+|\.\s+\d+)*|\.\s*\d+)*|[^\s{}\"'<>\\,;()]*)|10\s*[.,]\s*\d{3,9}(?:\s*/\s*[^\s{}\"'<>\\,;().]+(?:\.[^\s{}\"'<>\\,;().]+|\.\s+\d+)*)+|10\s*[.,]\s*\d{4,9}(?=[.,;)]*\s*$)|(?:xxx+|tbd|todo|placeholder|pending)\b)", re.IGNORECASE)
_PDF_STAT_RE = re.compile(_STAT_RE.pattern.replace("χ2|", "χ2|χ²|").replace("|<=|>=", "|<=|>=|≤|≥"))
_STAT_TAG_RE = re.compile(r"(?<![A-Za-z0-9_\\])(?:t\s*\(\s*(?:df\s*=\s*)?\d+(?:\.\d+)?\s*\)|F\s*\(\s*\d+(?:\.\d+)?\s*,\s*\d+(?:\.\d+)?\s*\)|(?:χ2|χ²|chi(?:\^2|2))\s*\(\s*(?:df\s*=\s*)?\d+(?:\.\d+)?(?:\s*,\s*[Nn]\s*=\s*\d+)?\s*\)|(?:t|F|χ2|χ²|chi(?:\^2|2))\s*\(\s*(?:df\s*=\s*)?[+-]?\d[^)\n]*$)")
_UNRESOLVED_CITE_RE = re.compile(r"\(\?(?:[,;]\s*\?)*\)|\[\?(?:[,;]\s*\?)*\]|\b(?:Table|Tab\.|Figure|Fig\.|Section|Sec\.|Equation|Eq\.|Algorithm|Alg\.|Appendix|App\.|Theorem|Thm\.|Lemma|Proposition|Prop\.|Corollary|Ref\.|Refs\.)\s*\?\?(?![?A-Za-z0-9])")
_UNCERTAIN_Q_PRE_RE, _UNCERTAIN_Q_POST_RE = re.compile(r"(?:[(\[{,:;=/><~*]|['\u2019]|[A-Za-z\u00C0-\u02AF\u0370-\u03FF\u1D00-\u1EFF\u2080-\u2089][-\u2010\u2011]|\b(?:sp|ssp|var|cf|ca?)\.)\s*$"), re.compile(r"^\s*(?:['\u2019><\u21d2\u2192\u2190]|[-\u2010\u2011][A-Za-z\u00C0-\u02AF])")
_PROTO_FORM_RE, _CITE_ANCHOR_PRE_RE = re.compile(r"(?:^|[\s(\[{<>*])\*(?:[a-z\u00e0-\u02af\u0370-\u03ff][a-z0-9\u00e0-\u02af\u0370-\u03ff\u2080-\u2089-]*[-\u2010\u2011]|[a-z\u00e0-\u02af\u0370-\u03ff][a-z0-9\u00e0-\u02af\u0370-\u03ff\u2080-\u2089-]{1,}(?=[^\n]*(?:[<>]|['\u2018\u2019]|\b(?:q?PIE|PC|Proto-[A-Z]|OIr\.|OHG\.|OCS\.|Skt\.|Gk\.|Lat\.)\b)))"), re.compile(r"(?:\bet\s+al\.?|(?:^|[\s(\[{])\?)\s*$", re.I)
_ARXIV_ID_RE = re.compile(r"(?:arXiv(?:\s+preprint)?[,:\s]+(?:arXiv[:\s]+)?(?:abs/)?|arxiv\.org/(?:abs|pdf)/)(\d{2})(\d{2})\.(\d{4,5})(?:v\d+)?\b", re.IGNORECASE)
_WRAP_ABS_ARXIV_RE = re.compile(r"(?<![A-Za-z0-9_.])abs/(\d{2})(\d{2})\.(\d{4,5})(?:v\d+)?\b", re.IGNORECASE)
_ANACH_ARXIV_RE = re.compile(r"\barXiv\b(?![:\s]*(?:abs/)?\d{4}\.)[^.\n]{0,24}?\b(19[0-8]\d|1990)(?!\.\d|\d)", re.IGNORECASE)
_PAGE_HDR_RE, _UNNUM_REF_RE = re.compile(r"^\s*\d{1,4}\s*$"), re.compile(r"^[A-Z][A-Za-z'\u2019-]+(?:,\s+[A-Z]\.|(?:\s+(?:(?:and|&)\s+[A-Z][A-Za-z'\u2019-]+|et\s+al\.?))?\s*\(\d{4}\))")

def _is_pdf_artifact(rel_path: str) -> bool: return rel_path.casefold().endswith((".pdf", ".pdf_pages.txt", ".pdf_vectors.json"))
def _is_ling_q(line: str, start: int, end: int) -> bool:
    pre, post = line[:start], line[end:]
    return bool(_UNCERTAIN_Q_PRE_RE.search(pre) or _UNCERTAIN_Q_POST_RE.search(post) or _PROTO_FORM_RE.search(line) or (re.search(r"['\u2018][^'\u2019\n]{1,60}$", pre) and re.match(r"^[^'\u2019\n]{0,12}['\u2019]", post)))
def _obstacle(rel_path: str, exc: Exception) -> EvidenceAtom:
    aid = "obs-" + sha256((rel_path + type(exc).__name__ + str(exc)).encode("utf-8")).hexdigest()[:20]
    return EvidenceAtom(aid, "PROBE_ENVIRONMENT_OBSTACLE", _T4, metrics={"artifact": rel_path, "error": type(exc).__name__}, basis="fact", payload={"claim_id": aid, "error": _safe_text(str(exc))})
def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, start: int, end: int, raw_token: str, series_key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, file_sha, "code_line_v1", coord=f"L{line_no}@{start}:{end}", series_key=series_key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token: raise ValueError("E_PDF_LOCATOR_TOKEN_MISMATCH")
    return loc


def _load_meta_store(artifacts: Mapping[str, bytes]) -> tuple[dict[str, list[dict[str, Any]]], list[EvidenceAtom], list[str]]:
    store: dict[str, list[dict[str, Any]]] = {}
    obs_atoms, meta_files = [], []
    for rel_path in sorted(artifacts):
        if not _is_meta_json(rel_path):
            continue
        meta_files.append(rel_path)
        try:
            data = json.loads(artifacts[rel_path].decode("utf-8", errors="strict"))
            if isinstance(data, Mapping):
                if isinstance(data.get("message"), Mapping):
                    _add_meta(store, normalize_doi(data["message"].get("DOI") or ""), data)
                elif "is_retracted" in data or "authorships" in data:
                    _add_meta(store, normalize_doi(data.get("doi") or ""), data)
                elif isinstance(data.get("results"), list):
                    for item in data["results"]:
                        _add_meta(store, "", item)
                else:
                    branch = next((data[k] for k in ("dois", "works", "records")
                                   if isinstance(data.get(k), Mapping) and not normalize_doi(k).startswith("10.")), data)
                    for k, v in branch.items():
                        _add_meta(store, normalize_doi(k), v)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            obs_atoms.append(_obstacle(rel_path, exc))
    return store, obs_atoms, meta_files


def _is_meta_header(line: str) -> bool:
    s = line.strip(); return line.startswith(("# source_pdf=", "# page_uris=", "%% PAGE ")) or bool(_PAGE_HDR_RE.fullmatch(line)) or (len(s) == 1 and s in "-\u2010\u2011\u00ad")
def _next_content_entry(lines: list[str], idx: int) -> tuple[int, str]:
    for j in range(idx + 1, len(lines)):
        if not _is_meta_header(lines[j]): return (j, lines[j]) if lines[j].strip() else (-1, "")
    return -1, ""
def _next_content_line(lines: list[str], idx: int) -> str: return _next_content_entry(lines, idx)[1]
def _prev_content_line(lines: list[str], idx: int) -> str:
    for j in range(idx - 1, -1, -1):
        if not _is_meta_header(lines[j]): return lines[j] if lines[j].strip() else ""
    return ""
_PDF_STOP_RE = re.compile(r"^(?:Table|Figure|Fig\.|Section|Appendix)\s+\d+|^\d+(?:\.\d+)*\s+[A-Z]")
_URL_PFX_RE = re.compile(r"^https?://(?:dx\.)?doi\.org/", re.IGNORECASE)
_BAD_REG_SUF_RE = re.compile(r"^\d{1,2}/\d{2,4}$|^\d{1,3}$")
_CONT_TOK_RE = re.compile(r"^\s*([^\s{}\"'<>\\,;\]\[]+)")
_REG_CONT_RE = re.compile(r"^\s*(\d*(?:/|%2[Ff])[^\s{}\"'<>\\,;\]\[]+)")

def _join_reg_split(reg: str, nxt: str, page_uris: tuple[str, ...] = ()) -> str:
    if not nxt or _NEXT_REF_RE.match(nxt.lstrip()) or not (mc := _REG_CONT_RE.match(nxt)): return ""
    joined = _clean_inline_doi(reg + mc.group(1)); norm = normalize_doi(joined)
    if not re.match(r"^10\.\d{4,9}/", norm): return ""
    if reg == "10." or doi_syntax_error(joined) == "doi_placeholder" or (page_uris and any(normalize_doi(u) == norm or normalize_doi(u).startswith(norm) for u in page_uris)): return joined
    suf = norm.split("/", 1)[1]
    return "" if _BAD_REG_SUF_RE.fullmatch(suf) or not (len(suf) >= 4 or re.search(r"[^0-9]", suf)) else joined

def _emit_doi_atom(rel_path: str, line_no: int, s_pos: int, loc: SourceLocator, cand: str, norm: str,
                   meta_store: Mapping[str, list[dict[str, Any]]]) -> EvidenceAtom | None:
    if err := doi_syntax_error(cand):
        aid = "cite-" + _atom_hash("INVALID_OR_PLACEHOLDER_DOI", rel_path, line_no, s_pos, cand)
        return EvidenceAtom(aid, "INVALID_OR_PLACEHOLDER_DOI", _T5, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "raw_doi": _safe_text(cand), "reason": err},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "reason": err})
    if not (recs := meta_store.get(norm, ())): return None
    sn = _safe_text(norm)
    if ret_recs := [r for r in recs if r.get("retracted")]:
        notices = [r["retraction_notice"] for r in ret_recs if r.get("retraction_notice")]
        aid = "cite-" + _atom_hash("RETRACTED_CITATION_REFERENCE", rel_path, line_no, s_pos, norm)
        return EvidenceAtom(aid, "RETRACTED_CITATION_REFERENCE", _T5, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "doi": sn, "notices": [_safe_text(x) for x in notices]},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "doi": sn, "retraction_notice": _safe_text(notices[0]) if notices else ""})
    if _is_confirmed_404(recs):
        aid = "cite-" + _atom_hash("UNRESOLVED_DOI_404", rel_path, line_no, s_pos, norm)
        return EvidenceAtom(aid, "UNRESOLVED_DOI_404", _T5, (loc,), metrics={"rel_path": rel_path, "line": line_no, "doi": sn}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "doi": sn})
    return None

def _rejoin_wrapped_doi(lines: list[str], idx: int, line: str, raw_span: str, cand: str, e_pos: int, page_uris: tuple[str, ...] = ()) -> tuple[str, bool]:
    rstripped_len, nxt = len(line.rstrip()), _next_content_line(lines, idx)
    if e_pos == rstripped_len and (rm := re.fullmatch(r"10\.\d{0,9}", _URL_PFX_RE.sub("", raw_span.rstrip()))):
        return (j, False) if (j := _join_reg_split(rm.group(0), nxt, page_uris)) else (cand, False)
    if e_pos < rstripped_len and _BARE_REG_SLASH_RE.fullmatch(raw_span.strip()):
        if nxt and not _NEXT_REF_RE.match(nxt.lstrip()) and (mc := _CONT_TOK_RE.match(nxt)):
            cont = _clean_inline_doi(mc.group(1)); joined = _clean_inline_doi(raw_span.strip() + cont); j_norm = normalize_doi(joined)
            if page_uris and any(normalize_doi(u) == j_norm or normalize_doi(u).startswith(j_norm) for u in page_uris): return joined, False
            if _STRUCT_SUFFIX_RE.fullmatch(cont): return cand, True
        return cand, False
    if e_pos != rstripped_len or not (cand.endswith("/") or cand[-3:].casefold() == "%2f" or (("/" in cand or "%2f" in cand.casefold()) and raw_span.endswith("-"))):
        return cand, False
    if not nxt or _NEXT_REF_RE.match(nxt.lstrip()) or not (mc := _CONT_TOK_RE.match(nxt)): return cand, False
    cont = mc.group(1)
    if (cand.endswith("/") or cand[-3:].casefold() == "%2f") and not (any(ch.isdigit() or ch in "-_./" for ch in cont.rstrip(".")) or mc.end() == len(nxt.rstrip())): return cand, False
    return _clean_inline_doi(cand + cont), False


def _scan_line_citations(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], idx: int, line: str,
                         meta_store: Mapping[str, list[dict[str, Any]]], page_uris: tuple[str, ...] = (),
                         consumed_spans: dict[int, list[tuple[int, int]]] | None = None) -> list[EvidenceAtom]:
    atoms, seen, line_no, matched_spans = [], set(), idx + 1, list(consumed_spans.get(idx, ()) if consumed_spans else ())
    overlaps_consumed = lambda a, b: any(max(a, cs) < min(b, ce) for cs, ce in matched_spans)
    em = _EOL_DOI_INTRO_RE.search(line)
    if em and (overlaps_consumed(em.start(1), em.end(1)) or _DOI_STATUS_LINE_RE.match(_next_content_line(lines, idx).lstrip())): em = None
    scan_line = line[:em.start()] if em else line
    for pat, grp in (*((p, None) for p in _TEX_DOI_PATTERNS), (_BARE_DOI_RE, 1)):
        for m in pat.finditer(scan_line):
            g_idx = grp if grp is not None else next(i for i, g in enumerate(m.groups(), 1) if g is not None)
            raw_span, s_pos = m.group(g_idx), m.start(g_idx)
            if raw_span.rstrip().endswith(":") or overlaps_consumed(s_pos, m.end(g_idx)): continue
            if pat is _TEX_DOI_PATTERNS[3] and _DOI_STATUS_LINE_RE.match(f"{scan_line[s_pos:].rstrip()} {_next_content_line(lines, idx).lstrip()}"): continue
            cand, is_interleaved = _rejoin_wrapped_doi(lines, idx, scan_line, raw_span, _clean_inline_doi(raw_span), m.end(g_idx), page_uris)
            if not cand or cand.casefold() == "doi": continue
            raw_tok, e_pos = (cand, s_pos + len(cand)) if raw_span.startswith(cand) else (raw_span, m.end(g_idx))
            matched_spans.append((s_pos, max(e_pos, m.end(g_idx))))
            if (norm := normalize_doi(cand)) in seen: continue
            seen.add(norm)
            loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, e_pos, raw_tok, norm or f"{rel_path}:L{line_no}")
            if is_interleaved:
                aid = "cite-" + _atom_hash("AMBIGUOUS_COLUMN_INTERLEAVED_DOI", rel_path, line_no, s_pos, cand)
                atoms.append(EvidenceAtom(aid, "AMBIGUOUS_COLUMN_INTERLEAVED_DOI", _T3, (loc,),
                    metrics={"rel_path": rel_path, "line": line_no, "raw_doi": _safe_text(cand)},
                    basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no}))
            elif atom := _emit_doi_atom(rel_path, line_no, s_pos, loc, cand, norm, meta_store):
                atoms.append(atom)
    if em:
        full_tok = em.group(1).strip(); url_tok = re.sub(r"^doi\s*:\s*", "", full_tok, flags=re.IGNORECASE).strip()
        low_url, (nxt_idx, nxt_raw) = url_tok.casefold(), _next_content_entry(lines, idx); nxt_l = nxt_raw.lstrip()
        cont_pat = (r"^(?:10\.\d{4,9}(?:/|%2[Ff])|https?://(?:dx\.)?doi\.org/10\.(?:\d{4,9}(?:/|%2[Ff])|\d{0,9}\s*$))" if not low_url else r"^10\.\d{4,9}(?:/|%2[Ff])" if low_url.endswith("doi.org/") else r"^/10\.\d{4,9}(?:/|%2[Ff])" if low_url.endswith("doi.org") else r"^org/10\.\d{4,9}(?:/|%2[Ff])" if low_url.endswith("doi.") else r"^doi\.org/10\.\d{4,9}(?:/|%2[Ff])" if low_url.endswith("dx.") else "")
        reg_j = (_join_reg_split(nxt_l.rstrip(), _next_content_line(lines, nxt_idx), page_uris) if (not low_url and nxt_idx >= 0 and re.fullmatch(r"10\.\d{0,9}", nxt_l.rstrip())) else "")
        if reg_j:
            rtok = nxt_l.rstrip(); ns, tgt_ln, r_norm = nxt_raw.find(rtok), nxt_idx + 1, normalize_doi(reg_j)
            loc = _line_loc(rel_path, raw_bytes, file_sha, tgt_ln, ns, ns + len(rtok), rtok, r_norm or f"{rel_path}:L{tgt_ln}:eol_doi")
            if atom := _emit_doi_atom(rel_path, tgt_ln, ns, loc, reg_j, r_norm, meta_store): atoms.append(atom)
        elif not ((cont_pat and re.match(cont_pat, nxt_l, re.IGNORECASE)) or (not low_url and nxt_idx >= 0 and _EOL_DOI_INTRO_RE.fullmatch(nxt_l))):
            pre1 = line[:em.start()].rstrip()
            il_bm = (re.search(rf"(?<![:/A-Za-z0-9_.])({'/' if low_url.endswith('doi.org') else ''}10\.\d{{4,9}}(?:/|%2[Ff])[^\s{{}}\"'<>\\,;]+)[.,;)]*\s*$", nxt_raw)
                     if (low_url.endswith(("doi.org/", "doi.org")) and nxt_idx >= 0 and len(pre1) >= 24 and pre1[-1] in ".,;)" and not _NEXT_REF_RE.match(nxt_l) and not _UNNUM_REF_RE.match(nxt_l)) else None)
            if il_bm and nxt_raw[:il_bm.start(1)].strip() and not re.search(r"doi(?:\.org|\s*:)", nxt_raw[:il_bm.start(1)], re.IGNORECASE):
                b_doi = _clean_inline_doi(il_bm.group(1).lstrip("/")); b_norm = normalize_doi(b_doi)
                if not doi_syntax_error(b_doi) and not (page_uris and any(normalize_doi(u) == b_norm or normalize_doi(u).startswith(b_norm) for u in page_uris)):
                    s_pos = line.find(url_tok, em.start(1)); loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, s_pos + len(url_tok), url_tok, f"{rel_path}:L{line_no}:eol_doi")
                    aid = "cite-" + _atom_hash("AMBIGUOUS_COLUMN_INTERLEAVED_DOI", rel_path, line_no, s_pos, url_tok)
                    atoms.append(EvidenceAtom(aid, "AMBIGUOUS_COLUMN_INTERLEAVED_DOI", _T3, (loc,), metrics={"rel_path": rel_path, "line": line_no, "raw_doi": _safe_text(url_tok)}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no}))
            elif (mm := (_MALFORMED_NEXT_DOI_RE.match(nxt_raw) if (not url_tok and nxt_idx >= 0 and not _NEXT_REF_RE.match(nxt_l)) else None)) and (tok := mm.group("tok").rstrip(" \t.,;:")):
                while tok.endswith(")") and tok.count(")") > tok.count("("): tok = tok[:-1]
                ns, ne, tgt_ln = mm.start("tok"), mm.start("tok") + len(tok), nxt_idx + 1
                reason = doi_syntax_error(tok) or "doi_syntax_invalid"
                loc = _line_loc(rel_path, raw_bytes, file_sha, tgt_ln, ns, ne, tok, f"{rel_path}:L{tgt_ln}:eol_doi")
                if consumed_spans is not None: consumed_spans.setdefault(nxt_idx, []).append((ns, ne))
                aid = "cite-" + _atom_hash("INVALID_OR_PLACEHOLDER_DOI", rel_path, tgt_ln, ns, tok)
                atoms.append(EvidenceAtom(aid, "INVALID_OR_PLACEHOLDER_DOI", _T5, (loc,), metrics={"rel_path": rel_path, "line": tgt_ln, "raw_doi": _safe_text(tok), "reason": reason}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": tgt_ln, "reason": reason}))
            else:
                rep_tok, raw_doi_val = (url_tok or full_tok), ((_clean_inline_doi(url_tok) or url_tok) if url_tok else full_tok); s_pos = line.find(rep_tok, em.start(1))
                loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, s_pos + len(rep_tok), rep_tok, f"{rel_path}:L{line_no}:eol_doi")
                aid = "cite-" + _atom_hash("INVALID_OR_PLACEHOLDER_DOI", rel_path, line_no, s_pos, raw_doi_val)
                atoms.append(EvidenceAtom(aid, "INVALID_OR_PLACEHOLDER_DOI", _T5, (loc,), metrics={"rel_path": rel_path, "line": line_no, "raw_doi": _safe_text(raw_doi_val), "reason": "doi_syntax_invalid"}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "reason": "doi_syntax_invalid"}))
    return atoms

def _scan_line_hygiene_and_arxiv(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], idx: int, line: str,
                                 meta_store: Mapping[str, list[dict[str, Any]]], *, is_ling_doc: bool = False) -> list[EvidenceAtom]:
    atoms, line_no, seen_arxiv = [], idx + 1, set()
    prev = _prev_content_line(lines, idx)
    for m in _UNRESOLVED_CITE_RE.finditer(line):
        tok = m.group(0)
        if tok == "[?]" and is_literal_bracket_q(line, m.start(), m.end()): continue
        if tok == "(?)":
            pre_ctx = f"{prev} {line[:m.start()]}" if (prev and len(line[:m.start()].strip()) <= 8) else line[:m.start()]
            if not _CITE_ANCHOR_PRE_RE.search(pre_ctx) and (is_ling_doc or _is_ling_q(line, m.start(), m.end()) or (not line[:m.start()].strip() and prev and _UNCERTAIN_Q_PRE_RE.search(prev))): continue
        tier = _T5
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), tok, f"{rel_path}:L{line_no}:cite")
        aid = "cite-" + _atom_hash("UNRESOLVED_COMPILED_CITATION_MARKER", rel_path, line_no, m.start(), tok)
        atoms.append(EvidenceAtom(aid, "UNRESOLVED_COMPILED_CITATION_MARKER", tier, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "marker": _safe_text(tok)},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "marker": _safe_text(tok)}))
    for s_pos, e_pos, tok in find_template_leaks(line, case_insensitive_author=False):
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, e_pos, tok, f"{rel_path}:L{line_no}:tmpl")
        aid = "tmpl-" + _atom_hash("UNREPLACED_TEMPLATE_PLACEHOLDER", rel_path, line_no, s_pos, tok)
        atoms.append(EvidenceAtom(aid, "UNREPLACED_TEMPLATE_PLACEHOLDER", _T5, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "placeholder": _safe_text(tok)},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "placeholder": _safe_text(tok)}))
    arxiv_matches = list(_ARXIV_ID_RE.finditer(line))
    if prev and re.search(r"\barXiv[,:\s]*$", prev, re.IGNORECASE):
        arxiv_matches.extend(_WRAP_ABS_ARXIV_RE.finditer(line))
    for m in arxiv_matches:
        arxiv_id = f"{m.group(1)}{m.group(2)}.{m.group(3)}".lower()
        if (m.start(), arxiv_id) in seen_arxiv:
            continue
        seen_arxiv.add((m.start(), arxiv_id))
        yy, mm, seq = int(m.group(1)), int(m.group(2)), int(m.group(3))
        recs = meta_store.get(f"10.48550/arxiv.{arxiv_id}", ())
        reason = ("arxiv_invalid_month" if mm < 1 or mm > 12
                  else "arxiv_sequence_overflow" if yy <= 25 and seq > 28000
                  else "arxiv_not_found" if _is_confirmed_404(recs, allow_sealed=True)
                  else "")
        if reason:
            tok = m.group(0)
            loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), tok, f"arxiv:{arxiv_id}")
            aid = "arxiv-" + _atom_hash("INVALID_OR_UNRESOLVED_ARXIV_ID", rel_path, line_no, m.start(), arxiv_id, reason)
            atoms.append(EvidenceAtom(aid, "INVALID_OR_UNRESOLVED_ARXIV_ID", _T5, (loc,),
                metrics={"rel_path": rel_path, "line": line_no, "arxiv_id": arxiv_id, "reason": reason},
                basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "arxiv_id": arxiv_id, "reason": reason}))
    anach = _ANACH_ARXIV_RE.search(line) or (
        re.match(r"^\s*(19[0-8]\d|1990)(?!\.\d|\d)\b", line) if prev and re.search(r"\barXiv[,:\s]*$", prev, re.IGNORECASE) else None
    )
    if anach:
        tok = anach.group(0).strip()
        s_pos = line.find(tok, anach.start())
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, s_pos + len(tok), tok, f"{rel_path}:L{line_no}:anach")
        aid = "anach-" + _atom_hash("ANACHRONISTIC_PREPRINT_VENUE", rel_path, line_no, s_pos, tok)
        atoms.append(EvidenceAtom(aid, "ANACHRONISTIC_PREPRINT_VENUE", _T5, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "year": anach.group(1), "venue": "arXiv"},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "year": anach.group(1)}))
    return atoms


def _stat_clause_with_prev(lines: list[str], idx: int, target: str, start: int, end: int) -> str:
    return _stat_clause_ctx(lines, idx, target, start, end, stop_fn=lambda ln: not ln.strip() or _is_meta_header(ln) or bool(_PDF_STOP_RE.match(ln.lstrip())), cur_stop=bool(_PDF_STOP_RE.match(target.lstrip())))


def _scan_line_statcheck(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], idx: int, line: str,
                         counts: dict[str, int]) -> list[EvidenceAtom]:
    atoms, line_no, matched_starts = [], idx + 1, set()
    for m in _PDF_STAT_RE.finditer(line):
        matched_starts.add(m.start())
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), m.group(0), f"{rel_path}:L{line_no}:stat")
        if atom := _eval_stat_match(rel_path, line_no, m.start(), loc, m, _stat_clause_with_prev(lines, idx, line, m.start(), m.end()), counts):
            atoms.append(atom)
    if any(tm.start() not in matched_starts for tm in _STAT_TAG_RE.finditer(line)):
        if nxt := _next_content_line(lines, idx):
            joined = f"{line} {nxt}"
            for m in _PDF_STAT_RE.finditer(joined):
                if m.start() < len(line) < m.end() and m.start() not in matched_starts and (tok := line[m.start():len(line)]):
                    loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), len(line), tok, f"{rel_path}:L{line_no}:stat")
                    if atom := _eval_stat_match(rel_path, line_no, m.start(), loc, m, _stat_clause_with_prev(lines, idx, joined, m.start(), m.end()), counts):
                        atoms.append(atom)
    return atoms


def _scan_pdf_pages_txt(rel_path: str, raw_bytes: bytes, meta_store: Mapping[str, list[dict[str, Any]]],
                        counts: dict[str, int]) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    file_sha, lines = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict").splitlines()
    atoms, obs, seen_grim, page_uris, consumed_spans = [], [], set(), (), {}
    ling_hits = sum(1 for ln in lines if not ln.startswith(("# ", "%% PAGE ")) and any(m.group(0) == "(?)" and _is_ling_q(ln, m.start(), m.end()) for m in _UNRESOLVED_CITE_RE.finditer(ln)))
    is_ling_doc = ling_hits >= 2 and not any(m.group(0) != "(?)" for ln in lines if not ln.startswith(("# ", "%% PAGE ")) for m in _UNRESOLVED_CITE_RE.finditer(ln))
    for idx, line in enumerate(lines):
        line_no = idx + 1
        if line.startswith("%% PAGE "): page_uris = (); continue
        if line.startswith("# page_uris="):
            try:
                parsed = json.loads(line[len("# page_uris="):])
                if isinstance(parsed, list): page_uris = tuple(str(u) for u in parsed if isinstance(u, str))
            except ValueError: page_uris = ()
            continue
        if line.startswith("# source_pdf="): continue
        atoms.extend(_scan_line_citations(rel_path, raw_bytes, file_sha, lines, idx, line, meta_store, page_uris, consumed_spans))
        atoms.extend(_scan_line_hygiene_and_arxiv(rel_path, raw_bytes, file_sha, lines, idx, line, meta_store, is_ling_doc=is_ling_doc))
        for pat in _GRIM_PROSE_RES:
            for m in pat.finditer(line):
                pre_c = re.split(r"[.;!?\n]", line[:m.start()])[-1][-80:]
                post_c = re.split(r"[.;!?\n]", line[m.end():])[0][:32]
                if _GRIM_UNIT_RE.search(pre_c + " " + m.group(0) + " " + post_c):
                    continue
                ng = "n" if m.group("n") is not None else "n2"
                ntok, mtok = m.group(ng), m.group("m")
                loc_n = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:grim_n")
                loc_m = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start("m"), m.end("m"), mtok, f"{rel_path}:L{line_no}:grim_m")
                if (loc_n.coord, loc_m.coord) not in seen_grim and (res := _grim_check(rel_path, loc_n, loc_m, ntok, mtok)):
                    seen_grim.add((loc_n.coord, loc_m.coord))
                    atoms.append(res[0]); obs.append(res[1])
        atoms.extend(_scan_line_statcheck(rel_path, raw_bytes, file_sha, lines, idx, line, counts))
    rg_atoms, rg_obs = scan_regression_and_grimmer({rel_path: raw_bytes})
    atoms.extend(rg_atoms); obs.extend(rg_obs)
    atoms.extend(scan_rate_grim_inconsistencies(rel_path, raw_bytes))
    return atoms, obs


class PdfForensicsProbePack:
    """Universal PDF text/citation/stat and vector-plot consistency ProbePack."""

    pack_id = "pdf_forensics"

    def supports_corpus(self, corpus: SealedCorpus) -> bool:
        return any(_is_pdf_artifact(p) for p in corpus.artifacts)

    def probe(self, corpus: SealedCorpus) -> ProbeResult:
        if not corpus.artifacts:
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value})
        pdf_files = [p for p in sorted(corpus.artifacts) if p.casefold().endswith(".pdf")]
        page_files = [p for p in sorted(corpus.artifacts) if p.casefold().endswith(".pdf_pages.txt")]
        vector_files = [p for p in sorted(corpus.artifacts) if p.casefold().endswith(".pdf_vectors.json")]
        if not pdf_files and not page_files and not vector_files:
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value, "pdf_count": 0})
        atoms, obs = [], []
        counts = {"statcheck_unadjusted_evaluated": 0, "statcheck_adjusted_evaluated": 0}
        meta_store, meta_obs, meta_files = _load_meta_store(corpus.artifacts) if page_files else ({}, [], [])
        atoms.extend(meta_obs)
        for rel_path in vector_files:
            atoms.extend(scan_pdf_vectors_json(rel_path, corpus.artifacts[rel_path], artifacts=corpus.artifacts))
        for rel_path in page_files:
            try:
                p_atoms, p_obs = _scan_pdf_pages_txt(rel_path, corpus.artifacts[rel_path], meta_store, counts)
                atoms.extend(p_atoms); obs.extend(p_obs)
            except (UnicodeDecodeError, ValueError) as exc:
                atoms.append(_obstacle(rel_path, exc))
        tier = (_T5.value if any(a.tier == _T5 for a in atoms) else _T4.value if any(a.tier == _T4 for a in atoms)
                else ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value)
        return ProbeResult(self.pack_id, atoms=tuple(atoms), obligations=tuple(obs), metadata={
            "tier": tier, "pdf_count": len(pdf_files), "scanned_page_files": page_files,
            "scanned_vector_files": vector_files, "scanned_meta_files": meta_files,
            "finding_count": len(atoms), "obligation_count": len(obs), **counts,
        })
