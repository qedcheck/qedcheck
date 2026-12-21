from collections.abc import Mapping
from hashlib import sha256
import json
import re
from typing import Any

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, ProbeResult, SealedCorpus, SourceLocator
from ..arxiv_tex_math.citation_checks import (
    _TEX_DOI_PATTERNS, _add_meta, _clean_inline_doi, _is_meta_json, _safe_text, doi_syntax_error, normalize_doi,
)
from ..arxiv_tex_math.rate_grim_checks import scan_rate_grim_inconsistencies
from ..arxiv_tex_math.regression_grimmer_checks import scan_regression_and_grimmer
from ..arxiv_tex_math.table_stats_checks import (
    _GRIM_PROSE_RES, _GRIM_UNIT_RE, _STAT_RE, _atom_hash, _dec_places, _grim_check, chi2_pvalue, f_pvalue, t_pvalue,
)
from .vector_checks import scan_pdf_vectors_json

_T5, _T4 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE
_BARE_DOI_RE = re.compile(r"(?<![A-Za-z0-9_.])(10\.\d{4,9}/(?:[^\s{}\"'<>\\,;]+|(?=\s*$)))")
_PDF_STAT_RE = re.compile(_STAT_RE.pattern.removesuffix(r"(?![0-9.eE×\\])").replace("χ2|", "χ2|χ²|").replace("|<=|>=", "|<=|>=|≤|≥") + r"(?![0-9eE×\\]|\.\d)")
_STAT_OPS = {r"\leqslant": "<=", r"\leq": "<=", r"\le": "<=", "<=": "<=", "≤": "<=", r"\geqslant": ">=", r"\geq": ">=", r"\ge": ">=", ">=": ">=", "≥": ">=", "<": "<", ">": ">", "=": "="}
_UNRESOLVED_CITE_RE = re.compile(r"\(\?(?:[,;]\s*\?)*\)|\[\?(?:[,;]\s*\?)*\]|\b(?:Table|Tab\.|Figure|Fig\.|Section|Sec\.|Equation|Eq\.|Algorithm|Alg\.|Appendix|App\.|Theorem|Thm\.|Lemma|Proposition|Prop\.|Corollary|Ref\.|Refs\.)\s*\?\?(?![?A-Za-z0-9])")
_TEMPLATE_LEAK_RE = re.compile(r"\bMASK\d+\b|(?i:PLEASE FILL IN CAPTION HERE)|Ambitious AI Researcher")
_ARXIV_ID_RE = re.compile(r"(?:arXiv(?:\s+preprint)?[,:\s]+(?:arXiv[:\s]+)?(?:abs/)?|arxiv\.org/(?:abs|pdf)/)(\d{2})(\d{2})\.(\d{4,5})(?:v\d+)?\b", re.IGNORECASE)
_WRAP_ABS_ARXIV_RE = re.compile(r"(?<![A-Za-z0-9_.])abs/(\d{2})(\d{2})\.(\d{4,5})(?:v\d+)?\b", re.IGNORECASE)
_ANACH_ARXIV_RE = re.compile(r"\barXiv\b(?![:\s]*(?:abs/)?\d{4}\.)[^.\n]{0,24}?\b(19[0-8]\d|1990)(?!\.\d|\d)", re.IGNORECASE)
_PAGE_HDR_RE = re.compile(r"^\s*\d{1,4}\s*$")


def _is_pdf_artifact(rel_path: str) -> bool:
    return rel_path.casefold().endswith((".pdf", ".pdf_pages.txt", ".pdf_vectors.json"))


def _obstacle(rel_path: str, exc: Exception) -> EvidenceAtom:
    aid = "obs-" + sha256((rel_path + type(exc).__name__ + str(exc)).encode("utf-8")).hexdigest()[:20]
    return EvidenceAtom(aid, "PROBE_ENVIRONMENT_OBSTACLE", _T4, metrics={"artifact": rel_path, "error": type(exc).__name__},
                        basis="fact", payload={"claim_id": aid, "error": _safe_text(str(exc))})


def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, start: int, end: int, raw_token: str, series_key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, file_sha, "code_line_v1", coord=f"L{line_no}@{start}:{end}", series_key=series_key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token:
        raise ValueError("E_PDF_LOCATOR_TOKEN_MISMATCH")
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
    return line.startswith(("# source_pdf=", "%% PAGE ")) or bool(_PAGE_HDR_RE.fullmatch(line))


def _next_content_line(lines: list[str], idx: int) -> str:
    for j in range(idx + 1, len(lines)):
        if _is_meta_header(lines[j]):
            continue
        return lines[j] if lines[j].strip() else ""
    return ""


def _prev_content_line(lines: list[str], idx: int) -> str:
    for j in range(idx - 1, -1, -1):
        if _is_meta_header(lines[j]):
            continue
        return lines[j] if lines[j].strip() else ""
    return ""


def _rejoin_wrapped_doi(lines: list[str], idx: int, line: str, raw_span: str, cand: str, e_pos: int) -> str:
    if e_pos != len(line.rstrip()) or not (cand.endswith("/") or ("/" in cand and raw_span.endswith("-"))):
        return cand
    nxt = _next_content_line(lines, idx)
    if not nxt or re.match(r"^\[\d+\]", nxt.lstrip()):
        return cand
    if not (mc := re.match(r"^\s*([^\s{}\"'<>\\,;]+)", nxt)):
        return cand
    cont = mc.group(1)
    if cand.endswith("/") and not (any(ch.isdigit() or ch in "-_./" for ch in cont.rstrip(".")) or mc.end() == len(nxt.rstrip())):
        return cand
    return _clean_inline_doi(cand + cont)


def _scan_line_citations(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], idx: int, line: str,
                         meta_store: Mapping[str, list[dict[str, Any]]]) -> list[EvidenceAtom]:
    atoms, seen, line_no = [], set(), idx + 1
    for pat, grp in (*((p, None) for p in _TEX_DOI_PATTERNS), (_BARE_DOI_RE, 1)):
        for m in pat.finditer(line):
            g_idx = grp if grp is not None else next(i for i, g in enumerate(m.groups(), 1) if g is not None)
            raw_span, s_pos = m.group(g_idx), m.start(g_idx)
            if raw_span.rstrip().endswith(":"):
                continue
            cand = _rejoin_wrapped_doi(lines, idx, line, raw_span, _clean_inline_doi(raw_span), m.end(g_idx))
            if not cand or cand.casefold() == "doi" or (norm := normalize_doi(cand)) in seen:
                continue
            seen.add(norm)
            raw_tok, e_pos = (cand, s_pos + len(cand)) if raw_span.startswith(cand) else (raw_span, m.end(g_idx))
            loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, s_pos, e_pos, raw_tok, norm or f"{rel_path}:L{line_no}")
            if err := doi_syntax_error(cand):
                aid = "cite-" + _atom_hash("INVALID_OR_PLACEHOLDER_DOI", rel_path, line_no, s_pos, cand)
                atoms.append(EvidenceAtom(aid, "INVALID_OR_PLACEHOLDER_DOI", _T5, (loc,),
                    metrics={"rel_path": rel_path, "line": line_no, "raw_doi": _safe_text(cand), "reason": err},
                    basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "reason": err}))
                continue
            if not (recs := meta_store.get(norm, ())):
                continue
            if ret_recs := [r for r in recs if r.get("retracted")]:
                notices = [r["retraction_notice"] for r in ret_recs if r.get("retraction_notice")]
                aid = "cite-" + _atom_hash("RETRACTED_CITATION_REFERENCE", rel_path, line_no, s_pos, norm)
                atoms.append(EvidenceAtom(aid, "RETRACTED_CITATION_REFERENCE", _T5, (loc,),
                    metrics={"rel_path": rel_path, "line": line_no, "doi": norm, "notices": [_safe_text(x) for x in notices]},
                    basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "doi": norm, "retraction_notice": _safe_text(notices[0]) if notices else ""}))
            elif not any(r.get("status") == "found" for r in recs) and any(r.get("status") == "not_found" and r.get("authoritative") for r in recs) and not any(r.get("status") == "error" for r in recs):
                aid = "cite-" + _atom_hash("UNRESOLVED_DOI_404", rel_path, line_no, s_pos, norm)
                atoms.append(EvidenceAtom(aid, "UNRESOLVED_DOI_404", _T5, (loc,), metrics={"rel_path": rel_path, "line": line_no, "doi": norm},
                    basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "doi": norm}))
    return atoms


def _scan_line_hygiene_and_arxiv(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], idx: int, line: str,
                                 meta_store: Mapping[str, list[dict[str, Any]]]) -> list[EvidenceAtom]:
    atoms, line_no, seen_arxiv = [], idx + 1, set()
    prev = _prev_content_line(lines, idx)
    for m in _UNRESOLVED_CITE_RE.finditer(line):
        tok = m.group(0)
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), tok, f"{rel_path}:L{line_no}:cite")
        aid = "cite-" + _atom_hash("UNRESOLVED_COMPILED_CITATION_MARKER", rel_path, line_no, m.start(), tok)
        atoms.append(EvidenceAtom(aid, "UNRESOLVED_COMPILED_CITATION_MARKER", _T5, (loc,),
            metrics={"rel_path": rel_path, "line": line_no, "marker": _safe_text(tok)},
            basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "marker": _safe_text(tok)}))
    for m in _TEMPLATE_LEAK_RE.finditer(line):
        tok = m.group(0)
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), tok, f"{rel_path}:L{line_no}:tmpl")
        aid = "tmpl-" + _atom_hash("UNREPLACED_TEMPLATE_PLACEHOLDER", rel_path, line_no, m.start(), tok)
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
                  else "arxiv_not_found" if (recs and not any(r.get("status") == "found" for r in recs) and any(r.get("status") == "not_found" for r in recs) and not any(r.get("status") == "error" for r in recs))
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


def _scan_line_statcheck(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, line: str) -> list[EvidenceAtom]:
    atoms = []
    for m in _PDF_STAT_RE.finditer(line):
        val_tok, p_tok, op = m.group("val"), m.group("p"), _STAT_OPS[m.group("op")]
        stat_val, p_val = float(val_tok), float(p_tok)
        if m.group("t_tag"):
            kind, dfs, p_fn = "t", (float(m.group("t_df1")),), lambda v, d=float(m.group("t_df1")): t_pvalue(v, d)
        elif m.group("f_tag"):
            kind, dfs, p_fn = "F", (float(m.group("f_df1")), float(m.group("f_df2"))), lambda v, d1=float(m.group("f_df1")), d2=float(m.group("f_df2")): f_pvalue(v, d1, d2)
        else:
            kind, dfs, p_fn = "chi2", (float(m.group("x_df1")),), lambda v, d=float(m.group("x_df1")): chi2_pvalue(v, d)
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), m.group(0), f"{rel_path}:L{line_no}:stat")
        df_val: Any = dfs[0] if len(dfs) == 1 else list(dfs)
        if p_val < 0.0 or p_val > 1.0 or (kind in {"F", "chi2"} and stat_val < 0.0) or any(d <= 0.0 for d in dfs):
            aid = "statdom-" + _atom_hash(rel_path, line_no, m.start())
            atoms.append(EvidenceAtom(aid, "INVALID_STATISTICAL_DOMAIN", _T5, (loc,),
                metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val},
                basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no}))
            continue
        hu_stat, hu_p = 0.5 * 10 ** (-_dec_places(val_tok)), 0.5 * 10 ** (-_dec_places(p_tok))
        p_max, p_min, p_exact = p_fn(max(0.0, abs(stat_val) - hu_stat)), p_fn(abs(stat_val) + hu_stat), p_fn(abs(stat_val))
        inconsistent = (((p_val + hu_p < p_min or p_val - hu_p > p_max) and abs(p_val - p_exact) > 1e-4) if op == "="
                        else (p_min > p_val + 1e-9) if op in {"<", "<="} else (p_max < p_val - 1e-9))
        if inconsistent:
            rev = (((op == "=" and p_val < 0.05) or (op in {"<", "<="} and p_val <= 0.05)) and p_min > 0.05) or (op in {"=", ">", ">="} and p_val >= 0.05 and p_max < 0.05)
            aid = "stat-" + _atom_hash(rel_path, line_no, m.start())
            atoms.append(EvidenceAtom(aid, "STATCHECK_PVALUE_INCONSISTENCY", _T5, (loc,),
                metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val,
                         "computed_p_min": p_min, "computed_p_max": p_max, "decision_reversal": rev},
                basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no}))
    return atoms


def _scan_pdf_pages_txt(rel_path: str, raw_bytes: bytes, meta_store: Mapping[str, list[dict[str, Any]]]) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    file_sha, lines = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict").splitlines()
    atoms, obs, seen_grim = [], [], set()
    for idx, line in enumerate(lines):
        line_no = idx + 1
        if line.startswith(("# source_pdf=", "%% PAGE ")):
            continue
        atoms.extend(_scan_line_citations(rel_path, raw_bytes, file_sha, lines, idx, line, meta_store))
        atoms.extend(_scan_line_hygiene_and_arxiv(rel_path, raw_bytes, file_sha, lines, idx, line, meta_store))
        for pat in _GRIM_PROSE_RES:
            for m in pat.finditer(line):
                if _GRIM_UNIT_RE.search(m.group(0)) or _GRIM_UNIT_RE.match(line[m.end():m.end() + 20]):
                    continue
                ng = "n" if m.group("n") is not None else "n2"
                ntok, mtok = m.group(ng), m.group("m")
                loc_n = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:grim_n")
                loc_m = _line_loc(rel_path, raw_bytes, file_sha, line_no, m.start("m"), m.end("m"), mtok, f"{rel_path}:L{line_no}:grim_m")
                if (loc_n.coord, loc_m.coord) not in seen_grim and (res := _grim_check(rel_path, loc_n, loc_m, ntok, mtok)):
                    seen_grim.add((loc_n.coord, loc_m.coord))
                    atoms.append(res[0]); obs.append(res[1])
        atoms.extend(_scan_line_statcheck(rel_path, raw_bytes, file_sha, line_no, line))
    rg_atoms, rg_obs = scan_regression_and_grimmer({rel_path: raw_bytes})
    atoms.extend(rg_atoms)
    obs.extend(rg_obs)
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
        meta_store, meta_obs, meta_files = _load_meta_store(corpus.artifacts) if page_files else ({}, [], [])
        atoms.extend(meta_obs)
        for rel_path in vector_files:
            atoms.extend(scan_pdf_vectors_json(rel_path, corpus.artifacts[rel_path], artifacts=corpus.artifacts))
        for rel_path in page_files:
            try:
                p_atoms, p_obs = _scan_pdf_pages_txt(rel_path, corpus.artifacts[rel_path], meta_store)
                atoms.extend(p_atoms); obs.extend(p_obs)
            except (UnicodeDecodeError, ValueError) as exc:
                atoms.append(_obstacle(rel_path, exc))
        tier = (_T5.value if any(a.tier == _T5 for a in atoms) else _T4.value if any(a.tier == _T4 for a in atoms)
                else ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value)
        return ProbeResult(self.pack_id, atoms=tuple(atoms), obligations=tuple(obs), metadata={
            "tier": tier, "pdf_count": len(pdf_files), "scanned_page_files": page_files,
            "scanned_vector_files": vector_files, "scanned_meta_files": meta_files,
            "finding_count": len(atoms), "obligation_count": len(obs),
        })
