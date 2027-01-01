import csv, math, re
from fractions import Fraction
from hashlib import sha256
from io import StringIO
from typing import Any, Mapping
from ...core.extractors import extract_token
from ...core.obligations import compute_decimal_scale
from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, SourceLocator
from ...stats_context import ci_normal_z_declared, is_continuous_grim_header, is_continuous_grim_prose, is_non_arithmetic_mean, scalar_null_beta
from .table_stats_checks import (_FLOAT_END, _GRIM_M_HDR_RE, _GRIM_N_HDR_RE, _GRIM_UNIT_RE, _INT_N_END, _atom_hash, _dec_places, _header_group, _parse_tables, _strip_tex_comment, _tex_loc)
from ...tex_table_syntax import _attached_identifier_number
_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_CI_NUM_END = r"(?![0-9eE]|\.\d|(?:\s*\$)?(?:[\s~]|\\[,;! ])*(?:×|\u00b7|\\(?:times|cdot)(?![A-Za-z])))"
_PLAIN_NUM_RE = re.compile(r"[+-]?\d+(?:\.\d+)?")
_SD_HDR_RE = re.compile(r"^(?:(?:[\w-]+\s+)*(?:s\.?d\.?|std\.?(?:\s*dev\.?)?|stdev|standard\s+deviation))(?:\s*\([^)]*\))?$", re.I)
_EST_HDR_RE = re.compile(r"^(?:(?:[\w-]+\s+)*(?:estimate|est\.?|coef(?:ficient)?s?\.?|coeff\.?|beta|\\beta|β|effect(?:\s+size)?)|b)(?:\s*\([^)]*\))?$", re.I)
_RATIO_HDR_RE = re.compile(r"(?:(?i:\b(?:odds\s+ratio|hazard\s+ratio|risk\s+ratio|rate\s+ratio|relative\s+risk|incidence\s+rate\s+ratio)\b|exp\s*\()|\b(?:OR|HR|RR|IRR|aOR|aHR|aRR)\b)")
_SE_HDR_RE = re.compile(r"^(?:(?:[\w-]+\s+)*(?:s\.?e\.?|std\.?\s*err(?:or)?\.?|standard\s+error))(?:\s*\([^)]*\))?$", re.I)
_T_HDR_RE = re.compile(r"^(?:(?:[\w-]+\s+)*(?:t|z)(?:[\s-]*(?:stat(?:istic)?|val(?:ue)?|score|ratio))?)(?:\s*\([^)]*\))?$", re.I)
_CI_TXT_RE = re.compile(r"\b(?:c\.?i\.?|confidence\s+interval)\b", re.I)
_CI_EXCL_RE = re.compile(r"\b(?:width|length|coverage|level|margin)\b", re.I)
_CI_PM_EXCL_RE = re.compile(r"\b(?:width|length|coverage|level)\b", re.I)
_PM_CI_RE = re.compile(r"(?P<est>[+-]?\d+(?:\.\d+)?)\s*(?:\$?\s*(?:\\pm|\u00b1)\s*\$?)\s*(?P<margin>\d+(?:\.\d+)?)")
_CELL_95CI_RE = re.compile(r"95\s*\\?%\s*(?:c\.?i\.?|confidence\s+interval)", re.I)
_CI_LO_HDR_RE = re.compile(r"^(?:(?:9[059]%?\s*)?(?:ci[\s_-]*(?:low(?:er)?|min|lb|ll|lo)|lower(?:\s*(?:bound|limit))?[\s_-]*(?:9[059]%?\s*)?(?:ci|limit)?|low[\s_-]+9[059]%?|(?:low|min)[\s_-]+(?:9[059]%?\s*)?ci|lb|lcl|llci))(?:\s*\([^)]*\))?$", re.I)
_CI_HI_HDR_RE = re.compile(r"^(?:(?:9[059]%?\s*)?(?:ci[\s_-]*(?:upp(?:er)?|high|max|ub|ul|hi)|upper(?:\s*(?:bound|limit))?[\s_-]*(?:9[059]%?\s*)?(?:ci|limit)?|high[\s_-]+9[059]%?|(?:high|max)[\s_-]+(?:9[059]%?\s*)?ci|ub|ucl|ulci))(?:\s*\([^)]*\))?$", re.I)
_BARE_LU_RE = re.compile(r"^(?:lower|upper)(?:\s*\([^)]*\))?$", re.I)
_BRK_CI_RE = re.compile(r"(?:(?<![A-Za-z0-9_.])(?P<est>[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![\d.%\\])\$?\s*(?:\*+|\^\{[*†‡]+\})?\s*(?:\{?\s*\\(?:scriptsize|footnotesize|small|tiny)\s*)?)?[\[(]\s*(?:\\[,;! ]|\$)*\s*(?P<lo>[+-]?\d+(?:\.\d+)?)\s*(?:\$|\\[,;! ])*\s*(?:,|;|--|to|\u2013)\s*(?:\\[,;! ]|\$)*\s*(?P<hi>[+-]?\d+(?:\.\d+)?)\s*(?:\$|\\[,;! ])*\s*[\])]\s*\}?")
_N_TOK = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*[Nn]\s*\}}|(?<![A-Za-z0-9_\\])[Nn])\s*\$?\s*[:=]\s*(?P<n>\d+){_INT_N_END}|(?<![A-Za-z0-9_])[Ss]ample\s+[Ss]ize\s*[:=]\s*(?P<n2>\d+){_INT_N_END})"
_M_TOK = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage)\s*\}}|(?<![A-Za-z0-9_\\])(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage))\s*\$?\s*[:=]\s*(?P<m>[+-]?\d+\.\d+){_FLOAT_END})"
_SD_TOK = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*(?:S\.?D\.?|Std\.?(?:\s*Dev\.?)?|Stdev|s\.?d\.?)\s*\}}|(?<![A-Za-z0-9_\\])(?:SD|S\.D\.|Std\.?(?:\s*Dev\.?)?|Stdev|s\.?d\.?))\s*\$?\s*[:=]\s*(?P<sd>[+-]?\d+\.\d+){_FLOAT_END})"
_MID = r"(?:(?!(?<![Aa]vg)(?<![Ss]td)(?<![Ss]\.[Dd])\.\s)[^;\n]){1,48}?"
_GRIMMER_RES = (re.compile(rf"{_N_TOK}{_MID}{_M_TOK}{_MID}{_SD_TOK}"), re.compile(rf"{_N_TOK}{_MID}{_SD_TOK}{_MID}{_M_TOK}"), re.compile(rf"{_M_TOK}{_MID}{_SD_TOK}{_MID}{_N_TOK}"))
_UNIT_PFX_RE = re.compile(r"(?:\b(?:ms|tokens?|dBm?|MHz|GHz|kHz|Hz|USD|latency)\b|%|\\\$|\$(?=\s*\d))", re.I)
_CI_TAG = r"(?:(?P<pct>9[059])\s*\\?%\s*\$?\s*)?(?:\\(?:mathrm|text|textit)\s*\{\s*)?(?:CI|C\.I\.|confidence\s+interval)(?:\s*\})?"
_CI_SPAN = rf"(?:\\[,;! ]|\$)*[:=]?\s*(?:\\left\s*)?[\[(]\s*(?:\\[,;! ]|\$)*\s*(?P<lo>[+-]?\d+(?:\.\d+)?){_CI_NUM_END}\s*(?:\$|\\[,;! ])*\s*(?:,|;|--|to|\u2013)\s*(?:\\[,;! ]|\$)*\s*(?P<hi>[+-]?\d+(?:\.\d+)?){_CI_NUM_END}\s*(?:\$|\\[,;! ])*\s*(?:\\right\s*)?[\])]"
_EST_TAG = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*)?(?:est(?:imate)?|coef(?:ficient)?|beta|\\beta|β|effect|mean|diff(?:erence)?|slope|b|OR|aOR|HR|aHR|RR|IRR|AUC|SMD|MD)(?:\s*\}})?\s*\$?\s*[:=]\s*(?P<est>[+-]?\d+(?:\.\d+)?)(?![0-9eE%\\]|\.\d))"
_PROSE_EST_CI_RE = re.compile(rf"{_EST_TAG}(?:\$|[,;\s(]){{1,24}}?{_CI_TAG}{_CI_SPAN}")
_PROSE_PAR_CI_RE = re.compile(rf"(?<![A-Za-z0-9_.])(?P<est>[+-]?\d+(?:\.\d+)?)(?![0-9eE%\\]|\.\d)\s*(?:\\[,;! ]|\$)*\(\s*(?P<pct>9[059])\s*\\?%\s*\$?\s*(?:CI|C\.I\.|confidence\s+interval)\s*[:=,]?\s*[\[(]?\s*(?P<lo>[+-]?\d+(?:\.\d+)?){_CI_NUM_END}\s*(?:,|;|--|to|\u2013)\s*(?P<hi>[+-]?\d+(?:\.\d+)?){_CI_NUM_END}\s*[\])]?\s*\)")
_PROSE_CI_RE = re.compile(rf"{_CI_TAG}{_CI_SPAN}")
_BAD_EST_PFX_RE = re.compile(r"(?:[=<>≤≥]|\\(?:le|leq|ge|geq)|\b(?:p|t|z|F|N|df|SE|SD|chi2|R2))\s*$", re.I)
def _half_ulp(tok: str) -> Fraction:
    s = tok.strip()
    if "e" in s or "E" in s: mant, exp_s = re.split(r"[eE]", s, maxsplit=1); return Fraction(1, 2) * (Fraction(10) ** (int(exp_s) - _dec_places(mant)))
    return Fraction(1, 2 * 10 ** _dec_places(s))
def _is_terminating(vals: list[Any]) -> bool:
    try: compute_decimal_scale(vals); return True
    except (ValueError, ZeroDivisionError): return False
def _span_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, start: int, end: int, raw_token: str, key: str) -> SourceLocator:
    if rel_path.casefold().endswith(".tex"):
        return _tex_loc(rel_path, raw_bytes, file_sha, line_no, start, end, raw_token, key)
    loc = SourceLocator(rel_path, rel_path, file_sha, "code_line_v1", coord=f"L{line_no}@{start}:{end}", series_key=key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token: raise ValueError("E_LINE_LOCATOR_TOKEN_MISMATCH")
    return loc
def is_grimmer_possible(n: int, mean_tok: str, sd_tok: str) -> bool:
    """Return True if integer data of size n can yield rounded mean and SD (or input is ineligible)."""
    if isinstance(n, bool) or not isinstance(n, int) or not (2 <= n <= 99): return True
    m_s, s_s = mean_tok.strip(), sd_tok.strip()
    if not (_PLAIN_NUM_RE.fullmatch(m_s) and _PLAIN_NUM_RE.fullmatch(s_s)): return True
    d_m, d_s = _dec_places(m_s), _dec_places(s_s)
    if d_m < 1 or d_s < 1 or (s_f := Fraction(s_s)) < 0: return True
    m_f, h_m, h_s = Fraction(m_s), Fraction(1, 2 * 10**d_m), Fraction(1, 2 * 10**d_s)
    s_lo, s_hi = math.ceil(n * (m_f - h_m)), math.floor(n * (m_f + h_m))
    if s_lo > s_hi: return True
    v_lo, v_hi = max(Fraction(0), s_f - h_s) ** 2, (s_f + h_s) ** 2
    for s_val in range(s_lo, s_hi + 1):
        q, r = divmod(s_val, n)
        ss_min, s2_n = (n - r) * q * q + r * (q + 1) * (q + 1), Fraction(s_val * s_val, n)
        for denom in (n - 1, n):
            lo_int, hi_int = max(ss_min, math.ceil(denom * v_lo + s2_n)), math.floor(denom * v_hi + s2_n)
            if lo_int <= hi_int and (lo_int < hi_int or lo_int % 2 == s_val % 2): return True
    return False
def _pair_m_sd(m_cols: list[int], sd_cols: list[int], nj: int) -> list[tuple[int, int]]:
    ms, sds = [j for j in m_cols if j != nj], [j for j in sd_cols if j != nj]
    if not ms or not sds: return []
    if len(ms) == len(sds): return [(mj, sj) for mj, sj in zip(ms, sds) if mj != sj]
    if len(ms) == 1: return [(ms[0], sj) for sj in sds if sj != ms[0]]
    if len(sds) == 1: return [(mj, sds[0]) for mj in ms if mj != sds[0]]
    return [(mj, min(cands, key=lambda s: (abs(s - mj), s))) for mj in ms if (cands := [s for s in sds if s != mj])]
def _emit_grimmer(rel_path: str, n_val: int, m_tok: str, sd_tok: str, loc_n: SourceLocator, loc_m: SourceLocator, loc_sd: SourceLocator, seen: set[tuple[str, str, str]], atoms: list[EvidenceAtom]) -> None:
    key = (loc_n.coord, loc_m.coord, loc_sd.coord)
    if key in seen: return
    seen.add(key)
    aid = "grimmer-" + _atom_hash(rel_path, *key, n_val, m_tok, sd_tok)
    atoms.append(EvidenceAtom(aid, "GRIMMER_SD_INCONSISTENCY", _T5, (loc_n, loc_m), (loc_sd,),
        metrics={"n": n_val, "mean": m_tok.strip(), "sd": sd_tok.strip(), "mean_decimals": _dec_places(m_tok), "sd_decimals": _dec_places(sd_tok)},
        basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "n": n_val, "mean": m_tok.strip(), "sd": sd_tok.strip()}))
def scan_grimmer_inconsistencies(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Scan .tex/.csv tables and .tex/.txt prose for exact integer-parity GRIMMER SD incompatibilities."""
    low = rel_path.casefold()
    if not low.endswith((".tex", ".csv", ".txt")): return [], []
    atoms: list[EvidenceAtom] = []
    seen: set[tuple[str, str, str]] = set()
    ok_hdr = lambda h: not is_continuous_grim_header(h.text) and not h.had_dollar and not h.had_pct
    for tbl in _parse_tables(rel_path, raw_bytes):
        n_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text) and ok_hdr(h)]
        m_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_M_HDR_RE.fullmatch(h.text) and ok_hdr(h) and not is_non_arithmetic_mean(h.text)]
        sd_cols = [j for j, h in enumerate(tbl.headers) if _SD_HDR_RE.fullmatch(h.text) and ok_hdr(h) and not is_non_arithmetic_mean(h.text)]
        if not n_cols or not (pairs := _pair_m_sd(m_cols, sd_cols, nj := n_cols[0])): continue
        for row in tbl.rows:
            if nj >= len(row) or not (cn := row[nj]).raw_token or not cn.locator or cn.had_pct or cn.had_dollar or not cn.raw_token.strip().isdigit(): continue
            n_val = int(cn.raw_token.strip())
            for mj, sj in pairs:
                if mj >= len(row) or sj >= len(row): continue
                cm, csd = row[mj], row[sj]
                if cm.raw_token and cm.locator and csd.raw_token and csd.locator and not (cm.had_pct or cm.had_dollar or csd.had_pct or csd.had_dollar) and not is_grimmer_possible(n_val, cm.raw_token, csd.raw_token):
                    _emit_grimmer(rel_path, n_val, cm.raw_token, csd.raw_token, cn.locator, cm.locator, csd.locator, seen, atoms)
    if low.endswith((".tex", ".txt")):
        file_sha, is_tex = sha256(raw_bytes).hexdigest(), low.endswith(".tex")
        for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
            text = _strip_tex_comment(raw_line) if is_tex else raw_line
            for pat in _GRIMMER_RES:
                for m in pat.finditer(text):
                    tail = re.split(r"[.;\n]|\band\b", text[m.end():m.end() + 20], maxsplit=1)[0]
                    pfx = re.split(r"[.;\n]", text[:m.start()], maxsplit=1)[-1][-24:]
                    if _GRIM_UNIT_RE.search(m.group(0)) or _GRIM_UNIT_RE.search(tail) or _UNIT_PFX_RE.search(pfx) or is_continuous_grim_prose(text, m.start(), m.end(), m.end("m"), m.end("sd")) or is_non_arithmetic_mean(text[max(0, m.start("m") - 24):m.end("m")]): continue
                    ng = "n" if m.group("n") is not None else "n2"
                    ntok, mtok, sdtok = m.group(ng), m.group("m"), m.group("sd")
                    if not ntok.isdigit() or is_grimmer_possible(int(ntok), mtok, sdtok): continue
                    _emit_grimmer(rel_path, int(ntok), mtok, sdtok,
                        _span_loc(rel_path, raw_bytes, file_sha, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:grimmer_n"),
                        _span_loc(rel_path, raw_bytes, file_sha, line_no, m.start("m"), m.end("m"), mtok, f"{rel_path}:L{line_no}:grimmer_m"),
                        _span_loc(rel_path, raw_bytes, file_sha, line_no, m.start("sd"), m.end("sd"), sdtok, f"{rel_path}:L{line_no}:grimmer_sd"), seen, atoms)
    return atoms, []
def _table_null_beta(tbl: Any) -> Fraction | None:
    texts = [tbl.caption, *(h.text for h in tbl.headers)]
    for row in tbl.rows:
        if row and scalar_null_beta(row[0].text) is not None and all(c.val is None and not re.search(r"\d", c.text) for c in row[1:]):
            texts.append(row[0].text)
    vals = {v for v in (scalar_null_beta(t) for t in texts) if v is not None}
    return next(iter(vals)) if len(vals) == 1 else None
def _pair_reg_triples(est_cols: list[int], se_cols: list[int], t_cols: list[int]) -> list[tuple[int, int, int]]:
    if not (est_cols and se_cols and t_cols): return []
    if len(est_cols) == len(se_cols) == len(t_cols): return [(e, s, t) for e, s, t in zip(est_cols, se_cols, t_cols) if len({e, s, t}) == 3]
    out = []
    for idx, ej in enumerate(est_cols):
        nxt = est_cols[idx + 1] if idx + 1 < len(est_cols) else 10**9
        sc, tc = [s for s in se_cols if ej < s < nxt], [t for t in t_cols if ej < t < nxt]
        if len(sc) == 1 and len(tc) == 1 and len({ej, sc[0], tc[0]}) == 3: out.append((ej, sc[0], tc[0]))
    return out
def _emit_ci_checks( rel_path: str, coord_key: str, lo_tok: str, lo_val: Fraction, loc_lo: SourceLocator | None, hi_tok: str, hi_val: Fraction, loc_hi: SourceLocator | None, est_info: tuple[str, Fraction, SourceLocator | None] | None, se_info: tuple[str, Fraction, SourceLocator | None] | None, *, is_95: bool, is_ratio: bool, atoms: list[EvidenceAtom], obs: list[FormalObligation], ) -> None:
    h_lo, h_hi = _half_ulp(lo_tok), _half_ulp(hi_tok)
    eps_inv = h_lo + h_hi
    if lo_val - eps_inv > hi_val + eps_inv:
        aid = "ciinv-" + _atom_hash(rel_path, coord_key, lo_tok, hi_tok)
        atoms.append(EvidenceAtom(aid, "CONFIDENCE_INTERVAL_INVERSION", _T5, (loc_lo,) if loc_lo else (), (loc_hi,) if loc_hi else (),
            metrics={"ci_lower": lo_tok.strip(), "ci_upper": hi_tok.strip(), "eps": str(eps_inv)}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
        if loc_lo and loc_hi and _is_terminating([loc_lo.raw_token, loc_hi.raw_token, str(eps_inv)]):
            obs.append(FormalObligation(aid + ":bound_gap", "bound_gap", f"{rel_path}:{coord_key}:ci_inv", (loc_lo,), (loc_hi,), (loc_lo.raw_token,), (loc_hi.raw_token,), eps_str=str(eps_inv), claim_id=aid))
        return
    if est_info is not None:
        est_tok, est_val, loc_est = est_info
        eps_est = _half_ulp(est_tok) + max(h_lo, h_hi)
        side_pair = (("below_lower", lo_tok, loc_lo, est_tok, loc_est) if est_val + eps_est < lo_val - eps_est
                     else ("above_upper", est_tok, loc_est, hi_tok, loc_hi) if est_val - eps_est > hi_val + eps_est else None)
        if side_pair is not None:
            side, x_tok, x_loc, y_tok, y_loc = side_pair
            aid = "cicon-" + _atom_hash(rel_path, side, coord_key, est_tok, lo_tok, hi_tok)
            atoms.append(EvidenceAtom(aid, "CONFIDENCE_INTERVAL_CONTAINMENT_DISCREPANCY", _T5, (x_loc,) if x_loc else (), (y_loc,) if y_loc else (),
                metrics={"estimate": est_tok.strip(), "ci_lower": lo_tok.strip(), "ci_upper": hi_tok.strip(), "side": side, "eps": str(eps_est)},
                basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
            if x_loc and y_loc and _is_terminating([x_loc.raw_token, y_loc.raw_token, str(eps_est)]):
                obs.append(FormalObligation(aid + ":bound_gap", "bound_gap", f"{rel_path}:{coord_key}:{side}", (x_loc,), (y_loc,), (x_loc.raw_token,), (y_loc.raw_token,), eps_str=str(eps_est), claim_id=aid))
    if not is_ratio and is_95 and se_info is not None:
        se_tok, se_val, loc_se = se_info
        hw, min_hw = (hi_val - lo_val) / 2, Fraction("1.80") * max(Fraction(0), se_val - _half_ulp(se_tok))
        if se_val > 0 and hw > 0 and hw + h_lo + h_hi < min_hw:
            aid = "ciwid-" + _atom_hash(rel_path, coord_key, se_tok, lo_tok, hi_tok)
            atoms.append(EvidenceAtom(aid, "CONFIDENCE_INTERVAL_WIDTH_DISCREPANCY", _T5, (loc_se,) if loc_se else (),
                tuple(x for x in (loc_lo, loc_hi) if x is not None),
                metrics={"se": se_tok.strip(), "ci_lower": lo_tok.strip(), "ci_upper": hi_tok.strip(), "half_width": str(hw), "min_expected_hw": str(min_hw)},
                basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
def _locate_brk_tokens( rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], is_tex: bool, row_cells: tuple[Any, ...], row_idx: int, total_csv_rows: int, lo_tok: str, hi_tok: str, est_tok: str | None, line_cursor: list[int], ) -> tuple[SourceLocator | None, SourceLocator | None, SourceLocator | None, int | None]:
    brk_pat = re.compile(rf"[\[(]\s*(?:\\[,;! ]|\$)*\s*(?P<lo>{re.escape(lo_tok)})\s*(?:\$|\\[,;! ])*\s*(?:,|;|--|to|\u2013)\s*(?:\\[,;! ]|\$)*\s*(?P<hi>{re.escape(hi_tok)})\s*(?:\$|\\[,;! ])*\s*[\])]")
    if not is_tex:
        if len(lines) != total_csv_rows or not (0 <= row_idx < len(lines)) or len(ms := list(brk_pat.finditer(lines[row_idx]))) != 1:
            return None, None, None, None
        m, ln = ms[0], row_idx + 1
        loc_est = _span_loc(rel_path, raw_bytes, file_sha, ln, em.start("e"), em.end("e"), est_tok, f"{rel_path}:L{ln}:ci_est") if est_tok and (em := re.search(rf"(?P<e>{re.escape(est_tok)})\s*\**\s*$", lines[row_idx][:m.start()])) else None
        return _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("lo"), m.end("lo"), lo_tok, f"{rel_path}:L{ln}:ci_lo"), _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("hi"), m.end("hi"), hi_tok, f"{rel_path}:L{ln}:ci_hi"), loc_est, None
    hint_line = next((int(m.group(1)) for c in row_cells if c.locator and (m := re.match(r"L(\d+)@", c.locator.coord))), None)
    for ln in ([hint_line] if hint_line else range(line_cursor[0], len(lines) + 1)):
        txt = _strip_tex_comment(lines[ln - 1])
        if m := brk_pat.search(txt):
            loc_lo = _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("lo"), m.end("lo"), lo_tok, f"{rel_path}:L{ln}:ci_lo")
            loc_hi = _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("hi"), m.end("hi"), hi_tok, f"{rel_path}:L{ln}:ci_hi")
            loc_est = _span_loc(rel_path, raw_bytes, file_sha, ln, em.start("e"), em.end("e"), est_tok, f"{rel_path}:L{ln}:ci_est") if est_tok and (em := re.search(rf"(?P<e>{re.escape(est_tok)})\s*\$?\s*(?:\*+|\^\{{\*+\}})?\s*(?:\{{?\s*\\(?:scriptsize|footnotesize|small|tiny)\s*)?$", txt[:m.start()])) else None
            return loc_lo, loc_hi, loc_est, ln
    return None, None, None, None
def _locate_pm_tokens( rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], is_tex: bool, row_cells: tuple[Any, ...], row_idx: int, total_csv_rows: int, cell_loc: SourceLocator | None, est_tok: str, margin_tok: str, line_cursor: list[int], ) -> tuple[SourceLocator | None, SourceLocator | None, int | None]:
    pm_pat = re.compile(rf"(?P<est>{re.escape(est_tok)})(?:\s*\}})?(?:\s*\^\{{\*+\}}|\*+)?\s*(?:\\?%\s*)?(?:\$?\s*(?:\\pm|\u00b1)\s*\$?)\s*(?P<margin>{re.escape(margin_tok)})")
    if not is_tex:
        if len(lines) != total_csv_rows or not (0 <= row_idx < len(lines)) or len(ms := list(pm_pat.finditer(lines[row_idx]))) != 1:
            return None, None, None
        m, ln = ms[0], row_idx + 1
        return (_span_loc(rel_path, raw_bytes, file_sha, ln, m.start("est"), m.end("est"), est_tok, f"{rel_path}:L{ln}:ci_est"),
                _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("margin"), m.end("margin"), margin_tok, f"{rel_path}:L{ln}:ci_margin"), None)
    hint_line = next((int(m.group(1)) for c in (cell_loc, *row_cells) if c and (m := re.match(r"L(\d+)@", getattr(getattr(c, "locator", c), "coord", "")))), None)
    col_off = int(m.group(1)) if cell_loc and (m := re.match(r"L\d+@(\d+):", cell_loc.coord)) else 0
    for ln in ([hint_line] if hint_line else range(line_cursor[0], len(lines) + 1)):
        txt = _strip_tex_comment(lines[ln - 1])
        if m := (pm_pat.search(txt, col_off) or pm_pat.search(txt)):
            return (_span_loc(rel_path, raw_bytes, file_sha, ln, m.start("est"), m.end("est"), est_tok, f"{rel_path}:L{ln}:ci_est"),
                    _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("margin"), m.end("margin"), margin_tok, f"{rel_path}:L{ln}:ci_margin"), ln)
    return None, None, None
def _prose_unit(text: str, start: int, end: int) -> tuple[bool, bool]:
    bef, aft = text[max(0, start - 3):start], text[end:min(len(text), end + 3)]; return ("%" in aft or r"\%" in aft), ("$" in bef and not bef.endswith("$ ")) or r"\$" in bef
def scan_regression_consistency(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Scan .tex/.csv tables and .tex/.txt prose for regression t-stat and confidence-interval inconsistencies."""
    low = rel_path.casefold()
    if not low.endswith((".tex", ".csv", ".txt")): return [], []
    file_sha, lines = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict").splitlines()
    atoms: list[EvidenceAtom] = []
    obs: list[FormalObligation] = []
    is_tex, line_cursor = low.endswith(".tex"), [1]
    total_csv_rows = sum(1 for r in csv.reader(StringIO(raw_bytes.decode("utf-8", errors="strict"))) if any(c.strip() for c in r)) if low.endswith(".csv") else 0
    for t_idx, tbl in enumerate(_parse_tables(rel_path, raw_bytes)):
        hdrs = tbl.headers
        beta0 = _table_null_beta(tbl)
        ratio_cols = [j for j, h in enumerate(hdrs) if _RATIO_HDR_RE.search(h.text) and not _CI_TXT_RE.search(h.text)]
        has_ratio_tbl = bool(ratio_cols) or any(_RATIO_HDR_RE.search(h.text) for h in hdrs)
        est_cols = [j for j, h in enumerate(hdrs) if _EST_HDR_RE.fullmatch(h.text) and not _RATIO_HDR_RE.search(h.text) and not h.had_dollar]
        se_cols = [j for j, h in enumerate(hdrs) if _SE_HDR_RE.fullmatch(h.text) and not h.had_dollar]
        t_cols = [j for j, h in enumerate(hdrs) if _T_HDR_RE.fullmatch(h.text) and not h.had_dollar and not h.had_pct]
        ci_lo_cols, ci_hi_cols = [j for j, h in enumerate(hdrs) if _CI_LO_HDR_RE.fullmatch(h.text)], [j for j, h in enumerate(hdrs) if _CI_HI_HDR_RE.fullmatch(h.text)]
        if any(_BARE_LU_RE.fullmatch(hdrs[j].text) for j in ci_lo_cols + ci_hi_cols) and not (ci_lo_cols and ci_hi_cols and (est_cols or ratio_cols or se_cols or any(_CI_TXT_RE.search(h.text) for h in hdrs))):
            ci_lo_cols, ci_hi_cols = [], []
        ci_brk_cols = [j for j, h in enumerate(hdrs) if _CI_TXT_RE.search(h.text) and not _CI_EXCL_RE.search(h.text) and j not in ci_lo_cols and j not in ci_hi_cols]
        ci_pm_cols = [j for j, h in enumerate(hdrs) if (_CI_TXT_RE.search(h.text) or ("95" in h.text and "margin" in h.text.lower())) and not _CI_PM_EXCL_RE.search(h.text) and j not in ci_lo_cols and j not in ci_hi_cols]
        reg_triples = _pair_reg_triples(est_cols, se_cols, t_cols)
        split_ci_pairs = list(zip(ci_lo_cols, ci_hi_cols)) if len(ci_lo_cols) == len(ci_hi_cols) >= 1 else []
        pt_cols = sorted(set(est_cols + ratio_cols) - set(ci_brk_cols) - set(ci_pm_cols))
        for r_idx, row in enumerate(tbl.rows):
            for ej, sj, tj in reg_triples:
                if max(ej, sj, tj) >= len(row): continue
                cb, cse, ct = row[ej], row[sj], row[tj]
                if any(c.val is None or not c.raw_token or not c.locator or c.had_pct or c.had_dollar for c in (cb, cse, ct)) or hdrs[ej].had_pct or hdrs[sj].had_pct: continue
                bv, sev, tv = cb.val, cse.val, ct.val
                assert bv is not None and sev is not None and tv is not None
                b0_val = beta0 if beta0 is not None else Fraction(0)
                hb, hse, ht = _half_ulp(cb.raw_token), _half_ulp(cse.raw_token), _half_ulp(ct.raw_token)
                prods = [a * c for a in (tv - ht, tv + ht) for c in (max(Fraction(0), sev - hse), sev + hse)]
                d_lo, d_hi, resid = bv - hb - b0_val, bv + hb - b0_val, abs((bv - b0_val) - tv * sev)
                scale = max(abs(bv - b0_val), abs(tv * sev))
                if (d_hi < min(prods) or d_lo > max(prods)) and sev > 0 and resid > max(Fraction(1, 100) * scale, Fraction(0)):
                    eps_lin = hb + abs(tv) * hse + sev * ht + ht * hse
                    aid = "regt-" + _atom_hash(rel_path, cb.locator.coord, cse.locator.coord, ct.locator.coord)
                    extra_m = {"null_beta0": str(b0_val)} if b0_val != 0 else {}
                    atoms.append(EvidenceAtom(aid, "REGRESSION_T_STAT_DISCREPANCY", _T5, (cb.locator, cse.locator), (ct.locator,),
                        metrics={"beta": cb.raw_token.strip(), "se": cse.raw_token.strip(), "t": ct.raw_token.strip(), "eps_lin": str(eps_lin), **extra_m},
                        basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
                    if abs((bv - b0_val) - tv * sev) > eps_lin and _is_terminating([cb.raw_token, cse.raw_token, str(eps_lin), "1", str(-tv), str(b0_val)]):
                        obs.append(FormalObligation(aid + ":linear_sum", "linear_sum", f"{rel_path}:{cb.locator.coord}:reg_t", (cb.locator, cse.locator), (), (cb.raw_token, cse.raw_token), (), eps_str=str(eps_lin), bounds={"coeffs": ["1", str(-tv)], "const_target": str(b0_val)}, claim_id=aid))
            def _pick_est_se(ci_col: int) -> tuple[Any, Any, bool]:
                pj = ([p for p in pt_cols if p < ci_col] or pt_cols)[-1] if pt_cols else None
                est_i = (row[pj].raw_token, row[pj].val, row[pj].locator) if pj is not None and pj < len(row) and row[pj].val is not None and row[pj].raw_token and not row[pj].had_pct and not row[pj].had_dollar else None
                s_cands = [s for s in se_cols if pj is None or s > pj] or se_cols
                sj = min(s_cands, key=lambda s: abs(s - (pj if pj is not None else ci_col))) if s_cands else None
                se_i = (row[sj].raw_token, row[sj].val, row[sj].locator) if sj is not None and sj < len(row) and row[sj].val is not None and row[sj].raw_token and not row[sj].had_pct and not row[sj].had_dollar else None
                return est_i, se_i, has_ratio_tbl or (pj in ratio_cols if pj is not None else False)
            for lj, hj in split_ci_pairs:
                if max(lj, hj) >= len(row): continue
                clo, chi = row[lj], row[hj]
                if clo.val is None or chi.val is None or not clo.raw_token or not chi.raw_token or clo.had_pct != chi.had_pct or clo.had_dollar != chi.had_dollar: continue
                est_i, se_i, is_rat = _pick_est_se(lj)
                is_95 = ("95" in hdrs[lj].text or "95" in hdrs[hj].text) and not any(x in hdrs[lj].text + hdrs[hj].text for x in ("90", "80", "99"))
                _emit_ci_checks(rel_path, f"t{t_idx}r{r_idx}c{lj}", clo.raw_token, clo.val, clo.locator, chi.raw_token, chi.val, chi.locator, None if (clo.had_pct or clo.had_dollar) else est_i, se_i, is_95=is_95, is_ratio=is_rat, atoms=atoms, obs=obs)
            matched_ln: int | None = None
            for cj in ci_brk_cols:
                if cj >= len(row) or not (m := _BRK_CI_RE.search(row[cj].text)): continue
                lo_tok, hi_tok, emb_est = m.group("lo"), m.group("hi"), m.group("est")
                loc_lo, loc_hi, loc_emb, found_ln = _locate_brk_tokens(rel_path, raw_bytes, file_sha, lines, is_tex, row, r_idx + 1, total_csv_rows, lo_tok, hi_tok, emb_est, line_cursor)
                if found_ln is not None: matched_ln = found_ln
                est_i, se_i, is_rat = _pick_est_se(cj)
                if emb_est is not None: est_i = (emb_est, Fraction(emb_est), loc_emb)
                else:
                    tag = _header_group(hdrs[cj].text)
                    tagged = [p for p in pt_cols if tag and _header_group(hdrs[p].text) == tag]
                    if len(tagged) == 1:
                        pj = tagged[0]
                    elif cj > 0 and cj - 1 in pt_cols:
                        pj = cj - 1
                    else:
                        candidates = []
                        intermediate = hdrs[cj - 1].text if cj >= 1 else ""
                        skippable = _SE_HDR_RE.fullmatch(intermediate) or _SD_HDR_RE.fullmatch(intermediate) or _T_HDR_RE.fullmatch(intermediate) or re.fullmatch(r"p(?:-?value|val)?", intermediate, re.I)
                        if cj >= 2 and skippable and cj - 2 in pt_cols:
                            candidates = [cj - 2]
                        pj = candidates[0] if len(candidates) == 1 else None
                    est_i = (row[pj].raw_token, row[pj].val, row[pj].locator) if pj is not None and pj < len(row) and row[pj].val is not None and row[pj].raw_token and not row[pj].had_pct and not row[pj].had_dollar else None
                is_95 = "95" in hdrs[cj].text and not any(x in hdrs[cj].text for x in ("90", "80", "99"))
                _emit_ci_checks(rel_path, f"t{t_idx}r{r_idx}c{cj}", lo_tok, Fraction(lo_tok), loc_lo, hi_tok, Fraction(hi_tok), loc_hi, est_i, se_i, is_95=is_95, is_ratio=is_rat, atoms=atoms, obs=obs)
            for cj in range(len(row)):
                if not (cj in ci_pm_cols or _CELL_95CI_RE.search(row[cj].text)) or not (pm_m := _PM_CI_RE.search(row[cj].text)) or _BRK_CI_RE.search(row[cj].text):
                    continue
                est_tok, margin_tok = pm_m.group("est"), pm_m.group("margin")
                is_95 = ("95" in hdrs[cj].text or bool(_CELL_95CI_RE.search(row[cj].text))) and not any(x in hdrs[cj].text for x in ("90", "80", "99"))
                _, se_i, is_rat = _pick_est_se(cj)
                _, loc_m, found_ln = _locate_pm_tokens(rel_path, raw_bytes, file_sha, lines, is_tex, row, r_idx + 1, total_csv_rows, row[cj].locator, est_tok, margin_tok, line_cursor)
                if found_ln is not None: matched_ln = found_ln
                if not is_rat and is_95 and se_i is not None:
                    se_tok, se_val, loc_se = se_i
                    m_val, hm, hse = Fraction(margin_tok), _half_ulp(margin_tok), _half_ulp(se_tok)
                    z_decl = ci_normal_z_declared(hdrs[cj].text if cj < len(hdrs) else "", tbl.caption)
                    if z_decl:
                        eps_m = hm + Fraction("1.96") * hse
                        if se_val > 0 and abs(m_val - Fraction("1.96") * se_val) > eps_m:
                            aid = "regciw-" + _atom_hash(rel_path, f"t{t_idx}r{r_idx}c{cj}", margin_tok, se_tok)
                            atoms.append(EvidenceAtom(aid, "REGRESSION_CI_WIDTH_DISCREPANCY", _T5, (loc_m,) if loc_m else (), (loc_se,) if loc_se else (),
                                metrics={"margin": margin_tok, "se": se_tok.strip(), "expected_margin": str(Fraction("1.96") * se_val), "eps": str(eps_m)},
                                basis="fact", payload={"claim_id": aid, "family": "linear_sum", "rel_path": rel_path}))
                            if loc_m and loc_se and _is_terminating([margin_tok, se_tok, str(eps_m), "1", "1.96"]):
                                obs.append(FormalObligation(aid + ":linear_sum", "linear_sum", f"{rel_path}:t{t_idx}r{r_idx}c{cj}:reg_ci_pm", (loc_m,), (loc_se,), (margin_tok,), (se_tok,), eps_str=str(eps_m), bounds={"coeffs": ["1"], "target_coeff": "1.96"}, claim_id=aid))
                    else:
                        min_m = Fraction("1.80") * max(Fraction(0), se_val - hse)
                        if se_val > 0 and m_val + hm < min_m:
                            aid = "regciw-" + _atom_hash(rel_path, f"t{t_idx}r{r_idx}c{cj}", margin_tok, se_tok)
                            atoms.append(EvidenceAtom(aid, "REGRESSION_CI_WIDTH_DISCREPANCY", _T5, (loc_m,) if loc_m else (), (loc_se,) if loc_se else (),
                                metrics={"margin": margin_tok, "se": se_tok.strip(), "min_expected_margin": str(min_m)},
                                basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
            if matched_ln is not None: line_cursor[0] = matched_ln + 1
    if low.endswith((".tex", ".txt")):
        seen_ci: set[tuple[str, str]] = set()
        for ln, raw_line in enumerate(lines, 1):
            text = _strip_tex_comment(raw_line) if is_tex else raw_line
            for pat, chk_pfx in ((_PROSE_EST_CI_RE, False), (_PROSE_PAR_CI_RE, True), (_PROSE_CI_RE, False)):
                for m in pat.finditer(text):
                    reject_est = chk_pfx and (_BAD_EST_PFX_RE.search(text[:m.start("est")].rstrip()) or _attached_identifier_number(text, m.start("est")))
                    lo_tok, hi_tok = m.group("lo"), m.group("hi")
                    loc_lo = _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("lo"), m.end("lo"), lo_tok, f"{rel_path}:L{ln}:ci_lo")
                    loc_hi = _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("hi"), m.end("hi"), hi_tok, f"{rel_path}:L{ln}:ci_hi")
                    if (loc_lo.coord, loc_hi.coord) in seen_ci: continue
                    seen_ci.add((loc_lo.coord, loc_hi.coord))
                    lo_u, hi_u = _prose_unit(text, m.start("lo"), m.end("lo")), _prose_unit(text, m.start("hi"), m.end("hi"))
                    est_i = None
                    if not reject_est and "est" in m.groupdict() and (etok := m.group("est")) is not None and _prose_unit(text, m.start("est"), m.end("est")) == lo_u == hi_u:
                        est_i = (etok, Fraction(etok), _span_loc(rel_path, raw_bytes, file_sha, ln, m.start("est"), m.end("est"), etok, f"{rel_path}:L{ln}:ci_est"))
                    _emit_ci_checks(rel_path, f"L{ln}@{m.start('lo')}", lo_tok, Fraction(lo_tok), loc_lo, hi_tok, Fraction(hi_tok), loc_hi, est_i, None, is_95=False, is_ratio=False, atoms=atoms, obs=obs)
    return atoms, obs
def scan_regression_and_grimmer(artifacts: Mapping[str, bytes]) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Run GRIMMER and regression/CI consistency probes across .tex, .csv, and .txt/.pdf_pages.txt artifacts."""
    atoms, obs = [], []
    for rel_path in sorted(artifacts):
        if not rel_path.casefold().endswith((".tex", ".csv", ".txt")): continue
        raw = artifacts[rel_path]
        for fn in (scan_grimmer_inconsistencies, scan_regression_consistency):
            a_list, o_list = fn(rel_path, raw)
            atoms.extend(a_list); obs.extend(o_list)
    return atoms, obs
