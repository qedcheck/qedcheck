from bisect import bisect_right; from dataclasses import dataclass; from fractions import Fraction; from hashlib import sha256; from io import StringIO; import csv, math, re; from typing import Any, Mapping; from ...core.extractors import extract_token; from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, SourceLocator
from ...stats_context import (_FWER_MULT_RE, _FDR_MULT_RE, _POSTHOC_MULT_RE, _UNADJ_STAT_RE, _GRIM_UNIT_RE, _TEX_BLK_PFX, _TEX_CUT_RE, _TEX_STOP_RE, _stat_clause_ctx, t_pvalue, t_tail_intervals, f_pvalue, chi2_pvalue, is_continuous_grim_header, is_continuous_grim_prose, is_non_arithmetic_mean, parse_caption_n_pct, caption_says_all_pct, table_captions, table_multiplicity_notes, scalar_null_beta, caption_combined_n)
_T5, _T3, _NUM_RE, _COMMA_NUM_RE, _TEX_NEG_RE = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T3_EXPLAINED_BENIGN_PATTERN, re.compile(r"[+-]?\d+(?:\.\d+)?"), re.compile(r"[+-]?\d{1,3}(?:,\d{3})+(?:\.\d+)?"), re.compile(r"^(?:\$\s*-\s*\$|\u2212)\s*(?P<num>\d+(?:\.\d+)?)$"); _PM_CELL_RE, _TEX_TAB_RE, _TEX_WRAP_RE = re.compile(r"^(?:\\(?:textbf|mathbf|mathrm)\s*\{\s*)?(?P<neg>\$\s*-\s*\$|\u2212)?(?P<mean>[+-]?\d+(?:\.\d+)?)(?:\s*\})?(?:\s*(?:\^\{[*†‡]+\}|\*+))?\s*(?:(?P<pct>\\?%)\s*)?(?:\$?\s*(?:\\pm|\u00b1)\s*\$?)\s*(?P<err>\d+(?:\.\d+)?)$"), re.compile(r"\\begin\{(tabular\*?|tabularx|longtable)\}"), re.compile(r"^\\(?:textbf|mathbf|mathrm|textrm|text|underline|emph|textit|mbox|mathit)\s*"); _TEX_RULE_RE, _TOTAL_HDR_RE, _AVG_HDR_RE, _GRP_BREAK_HDR_RE = re.compile(r"^(?:\\(?:hline|toprule|midrule|bottomrule|end(?:first)?head|end(?:last)?foot)|\\(?:cline|noalign|rowcolor|cellcolor)\s*\{[^}]*\}|\\cmidrule(?:\([^)]*\))?\s*\{[^}]*\}|\\addlinespace(?:\s*\[[^\]]*\])?)+", re.I), re.compile(r"^(?:total|sum|overall\s+total)$", re.I), re.compile(r"^(?:avg\.?|average|mean)$", re.I), re.compile(r"^(?:total|sum|overall\s+total|all|avg\.?|average|mean)$", re.I)
_OVERLAP_AXIS_HDR_RE = re.compile(r"\b(?:stepped[\s-]*wedge|(?:control|ctrl|placebo|unexposed|pre)\s*(?:&|and|/|\+)\s*(?:intervention|treatment|exposed|active|post)|(?:intervention|treatment|exposed|active|post)\s*(?:&|and|/|\+)\s*(?:control|ctrl|placebo|unexposed|pre))\b", re.I); _OVERLAP_HDR_RE, _LONGITUDINAL_HDR_RE, _PCT_HDR_RE, _PCT_EXCL_RE = re.compile(_OVERLAP_AXIS_HDR_RE.pattern + r"|\b(?:(?<!non-)(?<!non\s)(?:cross-?over|overlap(?:ping)?)|multiple\s+responses?|cumulative)\b|\bcum\.(?!\w)", re.I), re.compile(r"\b(?:periods?|phases?|waves?|visits?|follow[\s-]*ups?|baseline|endline|midline|washout|time\s+\w+\s*\d+)\b", re.I), re.compile(r"\b(?:share|proportion|composition|distribution|percentage|pct)\b", re.I), re.compile(r"\b(?:accuracy|acc|score|loss|latency|win|f1|bleu|rouge|mmlu|gsm8k|error|success|pass|fail|drop|change|delta|rate|flip|share\s+of\s+(?:slice|subset|high)\b)\b", re.I)
_AVG_META_HDR_RE, _CSV_PCT_HDR_RE, _AGG_ROW_RE, _INTEGER_MEAN_HDR_RE, _GRIM_COUNT_HDR_RE = re.compile(r"\b(?:fraction|ratio|samples?|epochs?|steps?|params?|size|tokens?|shots?|budget|cost|latency|time|flops|rank|year|id|count)\b|#", re.I), re.compile(r"(?:%|\b(?:pct|percent|share|proportion|dist))", re.I), re.compile(r"\b(?:overall|average|total|combined)\b|\ball\b(?!\s+others?\b)", re.I), re.compile(r"\b(?:integer|likert|rating|binary|count)\b", re.I), re.compile(r"\b(?:n|count|denominator|sample[\s_-]*size|observations?|trials?)\b|#", re.I); _NON_ADD_RE, _ROW_NON_ADD_HDR_RE = re.compile(r"\b(?:mean|avg\.?|average|sd|std|stdev|se|sem|iqr|median|min|max|p|p-?value|pval|rate|ratio|accuracy|acc|f1|score|auc|auroc|bleu|rouge|perplexity|ppl|loss|latency|wall|runtime|elapsed|error|rmse|mae|mse|df|t|f|chi2|z|r|ci|year|age|pp|success|violations?|diff(?:erence)?|delta|learned|recall|precision|ndcg|mrr|fid|wer|cer)\b|pass@\d+|hit@\d+|%", re.I), re.compile(r"\b(?:mean|avg\.?|average|sd|std|stdev|se|sem|iqr|median|p|p-?value|pval|rate|ratio|accuracy|acc|f1|auc|auroc|bleu|rouge|perplexity|ppl|n|sample[\s_-]*size|year|id|df|tokens?|success|violations?)\b|%", re.I); _COL0_KEY_RE, _GRIM_N_HDR_RE, _GRIM_M_HDR_RE = re.compile(r"^(?:id|no\.?|#|index|idx|row|year|yr|date|month|day|step|epoch|round|iter|iteration|k|n|sample[\s_-]*size|subject|patient|participant|trial)$", re.I), re.compile(r"^(?:n|sample[\s_-]*size)(?:\s*\((?!.*?(?:mean|avg|average|median|std|sd))[^)]*\))?$", re.I), re.compile(r"^(?:(?:[\w\s]+\s+)?(?:mean|avg\.?|average)|m)(?:\s*(?:\([^)]*\)|[±].*|\\pm.*))?$", re.I)
_INT_N_END, _FLOAT_END = r"(?![0-9A-Za-z]|\.\d|,\d|,\s+\d{3}(?![0-9]|\.\d|\s*\\?%)|\\[,;! ]\s*\d|\{\s*,\s*\}\s*\d|[ \u00a0\u2009\u202f]\d{3}(?![0-9]|\.\d|\s*\\?%)|(?:\s*\$)?(?:[\s~]|\\[,;! ])*(?:×|\u00b7|\\(?:times|cdot)(?![A-Za-z])|\\?%))", r"(?![0-9eE]|\.\d|,\d|\\[,;! ]\s*\d|\{\s*,\s*\}\s*\d|[ \u00a0\u2009\u202f]\d{3}(?![0-9]|\.\d|\s*\\?%)|(?:\s*\$)?(?:[\s~]|\\[,;! ])*(?:×|\u00b7|\\(?:times|cdot)(?![A-Za-z])))"; _GRIM_N_TOK, _GRIM_M_TOK = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*[Nn]\s*\}}|(?<![A-Za-z0-9_\\])[Nn])\s*\$?\s*=\s*(?P<n>\d+){_INT_N_END}|(?<![A-Za-z0-9_])[Ss]ample\s+[Ss]ize\s*[:=]\s*(?P<n2>\d+){_INT_N_END})", rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage)\s*\}}|(?<![A-Za-z0-9_\\])(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage))\s*\$?\s*=\s*(?P<m>[+-]?\d+\.\d+){_FLOAT_END})"; _P_NUM = r"[+-]?(?:10\s*\^\s*(?:\{\s*[+-]?\d+\s*\}|[+-]?\d+)|(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+|\s*(?:\\(?:times|cdot)(?![A-Za-z])|[×·⋅])\s*10\s*\^\s*(?:\{\s*[+-]?\d+\s*\}|[+-]?\d+))?)"
_GRIM_PROSE_RES, _STAT_RE = (re.compile(rf"{_GRIM_N_TOK}(?P<mid>(?:(?!(?<![Aa]vg)\.\s)[^;\n]){{1,48}}?){_GRIM_M_TOK}"), re.compile(rf"{_GRIM_M_TOK}(?P<mid>(?:(?!(?<![Aa]vg)\.\s)[^;\n]){{1,48}}?){_GRIM_N_TOK}")), re.compile(rf"(?:(?P<t_tag>(?:\\(?:mathrm|textit|mathit)\s*\{{\s*t\s*\}}|(?<![A-Za-z0-9_\\])t)\s*(?:\\left\s*)?\(\s*(?:df\s*=\s*)?(?P<t_df1>[+-]?\d+(?:\.\d+)?)\s*(?:\\right\s*)?\))|(?P<f_tag>(?:\\(?:mathrm|textit|mathit)\s*\{{\s*F\s*\}}|(?<![A-Za-z0-9_\\])F)\s*(?:\\left\s*)?\(\s*(?P<f_df1>[+-]?\d+(?:\.\d+)?)\s*,\s*(?P<f_df2>[+-]?\d+(?:\.\d+)?)\s*(?:\\right\s*)?\))|(?P<x_tag>(?:\\chi\s*\^\s*\{{?\s*2\s*\}}?|χ2|(?<![A-Za-z0-9_\\])chi(?:\^2|2))\s*(?:\\left\s*)?\(\s*(?:df\s*=\s*)?(?P<x_df1>[+-]?\d+(?:\.\d+)?)(?:\s*,\s*[Nn]\s*=\s*\d+)?\s*(?:\\right\s*)?\)))\s*\$?\s*=\s*(?P<val>[+-]?(?:\d+(?:\.\d+)?|\.\d+)){_FLOAT_END}(?!\\|(?:\s*\$)?(?:[\s~]|\\[,;! ])*\\?%)\$?\s*[,;\s(]\s*\$?\s*(?:\\(?:mathrm|textit|mathit)\s*\{{\s*p\s*\}}|(?<![A-Za-z0-9_\\])p)\s*\$?\s*(?P<op>\\leqslant|\\leq|\\le(?![A-Za-z])|\\geqslant|\\geq|\\ge(?![A-Za-z])|<=|>=|<|>|=)\s*\$?\s*(?P<p>{_P_NUM}){_FLOAT_END}(?!\\|(?:\s*\$)?(?:[\s~]|\\[,;! ])*\\?%)"); _TEX_STAT_WRAP_RE = re.compile(r"(?:\\(?:mathrm|textit|mathit)\s*\{\s*(?:t|F)\s*\}|(?<![A-Za-z0-9_\\])(?:t|F|chi(?:\^2|2))|\\chi\s*\^\s*\{?\s*2\s*\}?|χ2)\s*(?:\\left\s*)?\(\s*(?:df\s*=\s*)?[+-]?\d[^)\n]*(?:\)|\s*$)"); _HDR_N_RE, _N_PCT_LBL_RE, _K_PCT_CELL_RE, _K_PCT_TEX_RE, _ROW_N_OVR_RE, _TBL_NPCT_CAVEAT_RE, _OP_MAP = re.compile(r"\(\s*[Nn]\s*=\s*(\d+)\s*\)"), re.compile(r"\b(?:n|no\.?|number|count)\s*\(\s*%\s*\)", re.I), re.compile(r"^(\d+)\s*\(\s*(\d+(?:\.\d+)?)\s*%?\s*\)$"), re.compile(r"^(\d+)\s*\(\s*(\d+(?:\.\d+)?)\s*(?:\\?%)?\s*\)$"), re.compile(r"\b(?:[Nn]\s*=\s*\d+|mean|sd|std|iqr|median|ci|se)\b", re.I), re.compile(r"\b(?:weighted|adjusted|missing|imputed|multiple|overlap|survey)\b", re.I), {r"\leqslant": "<=", r"\leq": "<=", r"\le": "<=", "<=": "<=", "≤": "<=", r"\geqslant": ">=", r"\geq": ">=", r"\ge": ">=", ">=": ">=", "≥": ">=", "<": "<", ">": ">", "=": "="}
def _atom_hash(*parts: Any) -> str: return sha256("\0".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:20]
def _dec_places(tok: str) -> int: return len(s.split(".", 1)[1]) if "." in (s := tok.strip()) else 0
def _header_group(text: str) -> str: return (lambda g: "" if g in {"%", "pct", "participants", "samples", "items", "likert", "mean", "score", "sd", "se", "n"} else g)(re.sub(r"[\s_-]+", " ", m.group(1)).casefold()) if (m := re.search(r"\(\s*([^()]+?)\s*\)\s*$", text)) else ""
def _p_value(tok: str) -> tuple[float, float]:
    if m := re.fullmatch(r"(?:(?P<a>[+-]?(?:\d+(?:\.\d+)?|\.\d+))(?:[eE]|(?:\\(?:times|cdot)|[×·⋅])10\^)\{?(?P<e>[+-]?\d+)\}?|(?P<sgn>[+-]?)10\^\{?(?P<e2>[+-]?\d+)\}?)", re.sub(r"\s+", "", tok)):
        a, exp = m.group("a") or (m.group("sgn") + "1"), int(m.group("e") or m.group("e2"))
        return float(a) * 10.0**exp, 0.5 * 10.0**(exp - _dec_places(a))
    return float(tok), 0.5 * 10.0**(-_dec_places(tok))
def _cell_hu(cell: "_Cell", *, int_zero: bool = True) -> Fraction: return Fraction(0) if (int_zero and cell.decimals == 0) else Fraction(1, 2 * 10**cell.decimals)
def _strip_tex_comment(line: str) -> str:
    i = 0
    while i < len(line) and line[i] != "%": i += 2 if line[i] == "\\" else 1
    return line[:i]
@dataclass(frozen=True)
class _Cell: text: str; raw_token: str | None; val: Fraction | None; decimals: int; locator: SourceLocator | None; had_pct: bool = False; had_dollar: bool = False; numeric_like: bool = False; src_loc: SourceLocator | None = None; span: int = 1
@dataclass(frozen=True)
class _Table: headers: tuple[_Cell, ...]; rows: tuple[tuple[_Cell, ...], ...]; non_additive: frozenset[int] = frozenset(); caption: str = ""
def _tex_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, start: int, end: int, raw_token: str, key: str) -> SourceLocator:
    if extract_token(raw_bytes, loc := SourceLocator(rel_path, rel_path, file_sha, "tex_line_v1", coord=f"L{line_no}@{start}:{end}", series_key=key, raw_token=raw_token)) != raw_token: raise ValueError("E_TEX_LOCATOR_TOKEN_MISMATCH")
    return loc
def _brace_span(text: str, pos: int) -> tuple[int, int] | None:
    while pos < len(text) and text[pos].isspace(): pos += 1
    if pos >= len(text) or text[pos] != "{": return None
    depth, start, pos = 1, pos + 1, pos + 1
    while pos < len(text) and depth > 0:
        if text[pos] == "\\" and pos + 1 < len(text): pos += 2; continue
        depth += (1 if text[pos] == "{" else -1 if text[pos] == "}" else 0); pos += 1
    return (start, pos) if depth == 0 else None
def _clean_tex_label(raw: str) -> str:
    s = re.sub(r"\\(?:textbf|mathbf|mathrm|textrm|text|underline|emph|textit|mbox|mathit)\s*\{([^{}]*)\}", r"\1", re.sub(r"\\multirow\s*(?:\[[^\]]*\])?\s*\{[^{}]*\}\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", raw).replace(r"\%", "%").replace(r"\$", "$").replace("$", ""))
    return re.sub(r"\s+", " ", re.sub(r"[{}]", "", re.sub(r"\\textcolor\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", s))).strip().rstrip(":")
def _unwrap_tex_cell(joined: str, s: int, e: int) -> tuple[int, int, bool, bool]:
    pct = dlr = False
    while s < e:
        while s < e and joined[s].isspace(): s += 1
        while e > s and joined[e - 1].isspace(): e -= 1
        if s >= e: break
        sub = joined[s:e]
        if m := _TEX_RULE_RE.match(sub): s += m.end()
        elif sub.endswith((r"\%", "%")): pct, e = True, e - (2 if sub.endswith(r"\%") else 1)
        elif sub.startswith(r"\$"): dlr, s = True, s + 2
        elif e - s >= 2 and joined[s] == joined[e - 1] == "$" and "$" not in joined[s + 1:e - 1]: s, e = s + 1, e - 1
        elif joined[s] == "{" and (bs := _brace_span(joined, s)) and bs[1] == e: s, e = bs[0], bs[1] - 1
        elif (m := _TEX_WRAP_RE.match(sub)) and (bs := _brace_span(joined, s + m.end())) and bs[1] == e: s, e = bs[0], bs[1] - 1
        elif (m := re.match(r"^\\textcolor\s*", sub)) and (c1 := _brace_span(joined, s + m.end())) and (c2 := _brace_span(joined, c1[1])) and c2[1] == e: s, e = c2[0], c2[1] - 1
        elif (m := re.match(r"^\\multirow\s*(?:\[[^\]]*\])?\s*", sub)) and (a1 := _brace_span(joined, s + m.end())) and (a2 := _brace_span(joined, a1[1])) and (a3 := _brace_span(joined, a2[1])) and a3[1] == e: s, e = a3[0], a3[1] - 1
        elif m := re.search(r"(\d)(?:\^\{[*†‡]+\}|\*+)$", sub): e -= len(sub) - m.end(1)
        else: break
    return s, e, pct, dlr
def _split_top_level(text: str, base: int, sep_kind: str) -> list[tuple[int, int]]:
    out, depth, start, i, n = [], 0, 0, 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if sep_kind == "row" and depth == 0 and i + 1 < n and text[i + 1] == "\\":
                out.append((base + start, base + i)); i += 2 + (i + 2 < n and text[i + 2] == "*")
                while i < n and text[i].isspace(): i += 1
                if i < n and text[i] == "[" and (j := text.find("]", i + 1)) != -1: i = j + 1
                start = i; continue
            i += 2; continue
        depth += (1 if ch == "{" else -1 if (ch == "}" and depth > 0) else 0)
        if sep_kind == "cell" and depth == 0 and ch == "&": out.append((base + start, base + i)); start = i + 1
        i += 1
    return [*out, (base + start, base + n)] if start < n else out
_CENSORED_RE = re.compile(r"^\$?\s*(?:[<>]=?|[≤≥]|\\(?:le|ge)(?:q(?:slant)?)?)\s*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\$?")
def _parse_tex_tables(rel_path: str, raw_bytes: bytes) -> list[_Table]:
    file_sha, lines = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict").splitlines()
    stripped, starts, pos = [_strip_tex_comment(line) for line in lines], [], 0
    for line in stripped: starts.append(pos); pos += len(line) + 1
    joined, tables, search_at = "\n".join(stripped), [], 0
    tcaps = table_captions(joined)
    while m := _TEX_TAB_RE.search(joined, search_at):
        env, opt = m.group(1), re.match(r"\s*(?:\[[^\]]*\])?", joined[m.end():]); cur = m.end() + (opt.end() if opt else 0)
        for _ in range(1 + (env in {"tabular*", "tabularx"})):
            if (bs := _brace_span(joined, cur)) is None: cur = -1; break
            cur = bs[1]
        if cur < 0: search_at = m.end(); continue
        body_start, depth, body_end = cur, 1, None
        for em in re.finditer(rf"\\(begin|end)\{{{re.escape(env)}\}}", joined[body_start:]):
            depth += 1 if em.group(1) == "begin" else -1
            if depth == 0: body_end, search_at = body_start + em.start(), body_start + em.end(); break
        if body_end is None: search_at = m.end(); continue
        parsed_rows: list[list[_Cell]] = []
        for rs, re_ in _split_top_level(joined[body_start:body_end], body_start, "row"):
            row_cells: list[_Cell] = []
            for cs, ce in _split_top_level(joined[rs:re_], rs, "cell"):
                s0, e0, pct, dlr = _unwrap_tex_cell(joined, cs, ce); colspan = 1
                if (mm := re.match(r"^\\multicolumn\s*", joined[s0:e0])) and (k_sp := _brace_span(joined, s0 + mm.end())) and (a_sp := _brace_span(joined, k_sp[1])) and (c_sp := _brace_span(joined, a_sp[1])) and c_sp[1] == e0:
                    k_str = joined[k_sp[0]:k_sp[1] - 1].strip(); colspan = int(k_str) if k_str.isdigit() and int(k_str) >= 1 else 1
                    s0, e0, p2, d2 = _unwrap_tex_cell(joined, c_sp[0], c_sp[1] - 1); pct, dlr = pct or p2, dlr or d2
                raw_sub = joined[s0:e0]; val = tok = loc = src_loc = None; dec = 0
                pm_m = _PM_CELL_RE.fullmatch(raw_sub) if colspan == 1 else None
                if pm_m and pm_m.group("pct"): pct = True
                if colspan == 1 and not pm_m and (neg_m := _TEX_NEG_RE.fullmatch(raw_sub)): val, dec = -Fraction(neg_m["num"]), _dec_places(neg_m["num"])
                elif pm_m and pm_m.group("neg"): val, dec = -Fraction(pm_m.group("mean")), _dec_places(pm_m.group("mean"))
                else:
                    ms_off, me_off = (s0 + pm_m.start("mean"), s0 + pm_m.end("mean")) if pm_m else (s0, e0)
                    num_sub = pm_m.group("mean") if pm_m else (raw_sub if colspan == 1 and _NUM_RE.fullmatch(raw_sub) else "")
                    if num_sub and (idx := bisect_right(starts, ms_off) - 1) >= 0 and 0 <= (cs_c := ms_off - starts[idx]) < (ce_c := me_off - starts[idx]) <= len(lines[idx]):
                        tok, val, dec = num_sub, Fraction(num_sub), _dec_places(num_sub)
                        loc = _tex_loc(rel_path, raw_bytes, file_sha, idx + 1, cs_c, ce_c, tok, f"{rel_path}:L{idx + 1}:tbl")
                is_kpct = colspan == 1 and val is None and bool(_K_PCT_TEX_RE.fullmatch(raw_sub))
                if is_kpct and (idx := bisect_right(starts, s0) - 1) >= 0 and 0 <= (cs_c := s0 - starts[idx]) < (ce_c := e0 - starts[idx]) <= len(lines[idx]):
                    src_loc = _tex_loc(rel_path, raw_bytes, file_sha, idx + 1, cs_c, ce_c, raw_sub, f"{rel_path}:L{idx + 1}:tbl")
                row_cells.append(_Cell(_clean_tex_label(raw_sub), tok, val, dec, loc, pct, dlr, val is not None or is_kpct or bool(_COMMA_NUM_RE.fullmatch(raw_sub)), src_loc or loc, colspan))
                row_cells.extend(_Cell("", None, None, 0, None) for _ in range(colspan - 1))
            if any(c.text or c.val is not None for c in row_cells): parsed_rows.append(row_cells)
        while parsed_rows and sum(bool(c.text) for c in parsed_rows[-1]) <= 1 and all(c.val is None for c in parsed_rows[-1]) and not any(scalar_null_beta(c.text) is not None for c in parsed_rows[-1]): parsed_rows.pop()
        first_num = next((i for i, r in enumerate(parsed_rows) if any(c.numeric_like for c in r)), len(parsed_rows)) or 1
        if first_num >= len(parsed_rows): continue
        hdr_rows, ncols = parsed_rows[:first_num], max(map(len, parsed_rows))
        while len(hdr_rows) > 1 + (hdr_rows[0][0].span == ncols) and any(_CENSORED_RE.fullmatch(c.text) for c in hdr_rows[-1]) and not any(_GRP_BREAK_HDR_RE.fullmatch(c.text) for c in hdr_rows[-1]): hdr_rows.pop()
        hdrs = tuple(next((h[j] for h in reversed(hdr_rows) if j < len(h) and h[j].text), _Cell("", None, None, 0, None)) for j in range(ncols))
        non_additive = frozenset(k for h in hdr_rows for j, c in enumerate(h) if c.span < ncols and _NON_ADD_RE.search(c.text) for k in range(j, j + c.span))
        cap = next((c for cs_, ce_, c in tcaps if cs_ <= m.start() <= ce_), "")
        tables.append(_Table(hdrs, tuple(map(tuple, parsed_rows[len(hdr_rows):])), non_additive, cap))
    return tables
def _csv_rc_loc(rel_path: str, raw_bytes: bytes, file_sha: str, r_idx: int, c_idx: int, raw_cell: str) -> SourceLocator:
    return SourceLocator(rel_path, rel_path, file_sha, "csv_rc_v1", coord=f"{r_idx}:{c_idx}", series_key=f"{rel_path}:R{r_idx}C{c_idx}", raw_token=raw_cell)
def _csv_pm_loc(rel_path: str, raw_bytes: bytes, file_sha: str, lines: list[str], n_rows: int, r_idx: int, raw_cell: str, mean_tok: str, c_idx: int) -> tuple[SourceLocator, str | None]:
    if len(lines) == n_rows and 0 <= r_idx < len(lines):
        ln_s, col, cs, in_q = lines[r_idx], 0, 0, False
        for i, ch in enumerate(ln_s):
            if ch == '"': in_q = not in_q
            elif ch == "," and not in_q:
                if col == c_idx: ce = i; break
                col += 1; cs = i + 1
        else: ce = len(ln_s)
        if col == c_idx and (idx := ln_s.find(raw_cell, cs, ce)) >= 0 and extract_token(raw_bytes, loc := SourceLocator(rel_path, rel_path, file_sha, "code_line_v1", coord=f"L{r_idx + 1}@{idx + raw_cell.find(mean_tok)}:{idx + raw_cell.find(mean_tok) + len(mean_tok)}", series_key=f"{rel_path}:R{r_idx}C{c_idx}", raw_token=mean_tok)) == mean_tok: return loc, mean_tok
    return _csv_rc_loc(rel_path, raw_bytes, file_sha, r_idx, c_idx, raw_cell), None
def _parse_csv_tables(rel_path: str, raw_bytes: bytes) -> list[_Table]:
    file_sha, text_raw = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict")
    lines, indexed = text_raw.splitlines(), [(r_idx, row) for r_idx, row in enumerate(csv.reader(StringIO(text_raw))) if any(c.strip() for c in row)]
    if len(indexed) < 2: return []
    parsed_rows: list[tuple[_Cell, ...]] = []
    for r_idx, row in indexed:
        cells = []
        for c_idx, raw_cell in enumerate(row):
            s = raw_cell.lstrip("\ufeff").strip(); pct = s.endswith((r"\%", "%"))
            cand = s[:-2].strip() if s.endswith(r"\%") else (s[:-1].strip() if s.endswith("%") else s)
            is_math = len(cand) >= 2 and cand[0] == cand[-1] == "$" and "$" not in cand[1:-1]
            pm_m = _PM_CELL_RE.fullmatch(cand[1:-1].strip() if is_math else cand)
            dlr, val, tok, dec, loc, src_loc = ("$" in s and not (is_math and pm_m)), None, None, 0, None, None
            if _NUM_RE.fullmatch(cand):
                val, dec, loc = Fraction(cand), _dec_places(cand), _csv_rc_loc(rel_path, raw_bytes, file_sha, r_idx, c_idx, raw_cell)
                tok = raw_cell if _NUM_RE.fullmatch(s) else None
            elif pm_m: pct, m_tok = pct or bool(pm_m.group("pct")), pm_m.group("mean"); val, dec = Fraction(m_tok), _dec_places(m_tok); loc, tok = _csv_pm_loc(rel_path, raw_bytes, file_sha, lines, len(indexed), r_idx, raw_cell, m_tok, c_idx)
            elif _K_PCT_CELL_RE.fullmatch(s): src_loc = _csv_rc_loc(rel_path, raw_bytes, file_sha, r_idx, c_idx, raw_cell)
            cells.append(_Cell(s.rstrip(":"), tok, val, dec, loc, pct, dlr, val is not None or bool(_COMMA_NUM_RE.fullmatch(cand)), src_loc or loc))
        parsed_rows.append(tuple(cells))
    return [_Table(parsed_rows[0], tuple(parsed_rows[1:]))]
def _parse_tables(rel_path: str, raw_bytes: bytes) -> list[_Table]: return _parse_csv_tables(rel_path, raw_bytes) if rel_path.casefold().endswith(".csv") else _parse_tex_tables(rel_path, raw_bytes) if rel_path.casefold().endswith(".tex") else []
def _grim_check(rel_path: str, loc_n: SourceLocator, loc_m: SourceLocator, n_tok: str, mean_tok: str) -> tuple[EvidenceAtom, FormalObligation] | None:
    if not n_tok.strip().isdigit() or (n_val := int(n_tok.strip())) < 2 or (d := _dec_places(mean_tok)) < 1 or n_val >= 10**d: return None
    mean_f, half_ulp = Fraction(mean_tok), Fraction(1, 2 * 10**d); lo, hi = n_val * (mean_f - half_ulp), n_val * (mean_f + half_ulp); s0 = math.floor(lo)
    if not (s0 < lo and hi < s0 + 1): return None
    aid = "grim-" + _atom_hash(rel_path, loc_n.coord, loc_m.coord, n_tok, mean_tok); return (EvidenceAtom(aid, "GRIM_MEAN_INCONSISTENCY", _T5, (loc_n,), (loc_m,), metrics={"n": n_val, "mean": mean_tok.strip(), "decimals": d, "half_ulp": str(half_ulp), "interval_lo": str(lo), "interval_hi": str(hi), "s0": s0}, basis="fact", payload={"claim_id": aid, "family": "grim", "rel_path": rel_path, "n": n_val, "mean": mean_tok.strip(), "decimals": d}), FormalObligation(aid + ":grim", "grim", f"{rel_path}:{loc_m.coord}:grim", (loc_n,), (loc_m,), (n_tok,), (mean_tok,), eps_str=str(half_ulp), claim_id=aid))
def _grim_n_col(tbl: _Table, n_cols: list[int], m_cols: list[int], mj: int) -> int | None:
    headers = tbl.headers
    tag = _header_group(headers[mj].text) if len(n_cols) >= 2 else ""
    tagged = [j for j in n_cols if tag and _header_group(headers[j].text) == tag]
    if len(tagged) == 1: nj = tagged[0]
    elif tag and any(_header_group(headers[j].text) for j in n_cols): return None
    elif len(n_cols) == 1: nj = n_cols[0]
    else:
        nj = min(n_cols, key=lambda j: (abs(j - mj), 0 if (j > mj) == (n_cols[0] > m_cols[0]) else 1, j))
        if abs(nj - mj) > 2: return None
    if nj == mj: return None
    if any(j not in m_cols and j not in n_cols and _GRIM_COUNT_HDR_RE.search(headers[j].text) for j in range(min(nj, mj) + 1, max(nj, mj))): return None
    return nj
def scan_grim_inconsistencies(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    atoms, obs, seen = [], [], set()
    for tbl in _parse_tables(rel_path, raw_bytes):
        n_cols, m_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text)], [j for j, h in enumerate(tbl.headers) if _GRIM_M_HDR_RE.fullmatch(h.text) and not is_continuous_grim_header(h.text) and not is_non_arithmetic_mean(h.text) and not h.had_dollar]
        if not n_cols or not m_cols: continue
        for row in tbl.rows:
            for mj in m_cols:
                nj = _grim_n_col(tbl, n_cols, m_cols, mj) if mj < len(row) else None
                if nj is None or nj >= len(row): continue
                cn, cm = row[nj], row[mj]
                continuous_csv = rel_path.casefold().endswith((".csv", ".tsv")) and cm.raw_token and _dec_places(cm.raw_token) >= 6 and not _INTEGER_MEAN_HDR_RE.search(tbl.headers[mj].text)
                if not cn.raw_token or not cn.locator or not cm.raw_token or not cm.locator or cm.had_pct or continuous_csv: continue
                if res := _grim_check(rel_path, cn.locator, cm.locator, cn.raw_token, cm.raw_token):
                    seen.add((cn.locator.coord, cm.locator.coord))
                    atoms.append(res[0])
                    obs.append(res[1])
    if rel_path.casefold().endswith(".tex"):
        file_sha = sha256(raw_bytes).hexdigest()
        for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
            stripped = _strip_tex_comment(raw_line)
            for pat in _GRIM_PROSE_RES:
                for m in pat.finditer(stripped):
                    if _GRIM_UNIT_RE.search(re.split(r"[.;!?\n]", stripped[:m.start()])[-1][-80:] + " " + m.group(0) + " " + re.split(r"[.;!?\n]", stripped[m.end():])[0][:32]): continue
                    if is_continuous_grim_prose(stripped, m.start(), m.end(), m.end("m")) or is_non_arithmetic_mean(stripped[max(0, m.start("m") - 24):m.end("m")]): continue
                    ng = "n" if m.group("n") is not None else "n2"; ntok, mtok = m.group(ng), m.group("m")
                    loc_n, loc_m = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:grim_n"), _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start("m"), m.end("m"), mtok, f"{rel_path}:L{line_no}:grim_m")
                    if (loc_n.coord, loc_m.coord) not in seen and (res := _grim_check(rel_path, loc_n, loc_m, ntok, mtok)): seen.add((loc_n.coord, loc_m.coord)); atoms.append(res[0]); obs.append(res[1])
    return atoms, obs
def _emit_linear(rel_path: str, kind: str, axis: str, cells: list[_Cell], target: _Cell | None, eps: Fraction, actual: Fraction, expected: Fraction, bounds: dict[str, Any], extra: dict[str, Any]) -> tuple[EvidenceAtom, FormalObligation | None]:
    locs, t_locs = tuple(c.locator for c in cells if c.locator is not None), (target.locator,) if (target and target.locator) else ()
    coord_key = target.locator.coord if (target and target.locator) else (locs[0].coord if locs else axis)
    aid = kind.lower()[:6] + "-" + _atom_hash(rel_path, kind, axis, coord_key)
    atom = EvidenceAtom(aid, kind, _T5, locs, t_locs, metrics={"axis": axis, "count": len(cells), "actual_sum": str(actual), "expected_value": str(expected), "eps": str(eps), **extra}, basis="fact", payload={"claim_id": aid, "family": "linear_sum", "rel_path": rel_path, "axis": axis})
    if len(locs) != len(cells) or not all(c.raw_token for c in cells) or (target is not None and (target.locator is None or not target.raw_token)): return atom, None
    return atom, FormalObligation(aid + ":linear_sum", "linear_sum", f"{rel_path}:{coord_key}:{axis}", locs, t_locs, tuple(c.raw_token for c in cells if c.raw_token is not None), ((target.raw_token,) if (target and target.raw_token is not None) else ()), eps_str=str(eps), bounds=bounds, claim_id=aid)
def _is_overlap_axis(hdrs: list[str], corner: str = "") -> bool: return bool((corner and _OVERLAP_HDR_RE.search(corner)) or any(_OVERLAP_AXIS_HDR_RE.search(h) for h in hdrs) or sum(bool(_LONGITUDINAL_HDR_RE.search(h)) for h in hdrs) >= 2)
def _label_cells(row: tuple[_Cell, ...]) -> tuple[_Cell, ...]: return row[:next((i for i, c in enumerate(row) if c.numeric_like), len(row))]
def _subtotal(row: tuple[_Cell, ...]) -> bool: return any(re.search(r"\bsub[\s-]*total\b", c.text, re.I) for c in _label_cells(row))
def _sum_acronym(tbl: _Table, row: tuple[_Cell, ...]) -> bool:
    labels = _label_cells(row)
    return any(c.text == "SUM" and sum(bool(j < len(r) and re.fullmatch(r"[A-Z]{2,5}", r[j].text)) for r in tbl.rows if r is not row) >= 2 and not any(re.match(r"(?:all|total|overall|combined)\b", x.text.strip(), re.I) for k, x in enumerate(labels) if k != j and x.text.strip()) for j, c in enumerate(labels))
def _avg_matches(cells: list[_Cell], tgt: _Cell) -> bool: return len(cells) >= 2 and tgt.val is not None and all(c.val is not None for c in cells) and abs(sum((c.val for c in cells if c.val is not None), Fraction(0)) - len(cells) * tgt.val) <= len(cells) * (max(_cell_hu(c) for c in cells) + _cell_hu(tgt, int_zero=False))
def _scale_distinct(cell: _Cell, kept: list[_Cell]) -> bool: return (cell.had_pct and not any(c.had_pct for c in kept)) or ((value := cell.val if cell.val is not None else Fraction(cell.text.replace(",", "")) if _COMMA_NUM_RE.fullmatch(cell.text) else None) is not None and abs(value) >= 1000 and all(c.val is not None and abs(c.val) < 200 for c in kept))
def _avg_row_cells(tbl: _Table, row: tuple[_Cell, ...], start: int, stop: int, tgt: _Cell) -> list[_Cell]: return cells if _avg_matches(cells := list(row[start:stop]), tgt) else list(row[min(valid):stop]) if (valid := [k for k in range(start + 1, stop - 1) if all(row[j].val is not None and not _AVG_META_HDR_RE.search(tbl.headers[j].text) for j in range(k, stop)) and all(_AVG_META_HDR_RE.search(tbl.headers[j].text) or _scale_distinct(row[j], list(row[k:stop])) for j in range(start, k))]) else cells
def _count_explains(tbl: _Table, j: int, nj: int, kj: int) -> bool: return len(valid := [r for r in tbl.rows if max(j, nj, kj) < len(r) and all(r[x].val is not None for x in (j, nj, kj)) and r[nj].val > 0 and r[kj].decimals == 0 and 0 <= r[kj].val <= r[nj].val]) >= 2 and (len({r[nj].val for r in valid}) > 1 or sum((r[kj].val for r in valid), Fraction(0)) != valid[0][nj].val) and all(abs(Fraction(100) * r[kj].val / r[nj].val - r[j].val) <= _cell_hu(r[j], int_zero=False) + Fraction(1, 10**9) for r in valid)
def _pct_independent(tbl: _Table, j: int) -> bool: return any(j < len(r) and r[j].val is not None and r[j].val < 90 and any(_AGG_ROW_RE.search(c.text) for c in _label_cells(r)) for r in tbl.rows) or any(kj != j and kj != nj and _count_explains(tbl, j, nj, kj) for nj in [k for k, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text)] for kj in range(max((len(tbl.headers), *(len(r) for r in tbl.rows)))))
def _check_axis(rel_path: str, axis: str, sum_lbl: str, title_lbl: str, data: list[_Cell], tgt: _Cell | None, pct_cells: list[_Cell], extra_key: str, atoms: list[EvidenceAtom], obs: list[FormalObligation], *, allow_sum: bool = True, overlap_axis: bool = False) -> None:
    is_tot, is_avg, res = bool(_TOTAL_HDR_RE.fullmatch(sum_lbl)), bool(_AVG_HDR_RE.fullmatch(sum_lbl)), None
    if any(c and c.val is None and _CENSORED_RE.match(c.text) for c in (*data, *pct_cells, tgt)): return
    data, pct_cells = [c for c in data if c.val is not None], [c for c in pct_cells if c.val is not None]
    if allow_sum and is_tot and tgt and tgt.val is not None and len(data) >= 2 and not _NON_ADD_RE.search(title_lbl) and not any(c.had_pct for c in (*data, tgt)):
        eps, s_val = (len(data) + 1) * max(_cell_hu(c) for c in (*data, tgt)), sum((c.val for c in data if c.val is not None), Fraction(0))
        if not ((overlap_axis or _OVERLAP_HDR_RE.search(title_lbl)) and all(c.val is not None and c.val >= 0 for c in data) and max(c.val for c in data if c.val is not None) - eps <= tgt.val <= s_val + eps):
            res = _emit_linear(rel_path, "TABLE_MARGINAL_SUM_DISCREPANCY", axis, data, tgt, eps, s_val, tgt.val, {"coeffs": ["1"] * len(data), "target_coeff": "1"}, {extra_key: title_lbl}) if abs(s_val - tgt.val) > eps else None
    elif is_avg and tgt and tgt.val is not None and len(data) >= 2:
        m_cnt = len(data); eps, s_val = m_cnt * (max(_cell_hu(c) for c in data) + _cell_hu(tgt, int_zero=False)), sum((c.val for c in data if c.val is not None), Fraction(0)); res = _emit_linear(rel_path, "TABLE_AVERAGE_DISCREPANCY", axis, data, tgt, eps, s_val, m_cnt * tgt.val, {"coeffs": ["1"] * m_cnt, "target_coeff": str(m_cnt)}, {extra_key: title_lbl}) if abs(s_val - m_cnt * tgt.val) > eps else None
    elif not (is_tot and tgt and tgt.val is not None) and _PCT_HDR_RE.search(title_lbl) and not _PCT_EXCL_RE.search(title_lbl) and len(pct_cells) >= 2 and all(0 <= (c.val or 0) <= 100 for c in pct_cells):
        s_val, eps = sum((c.val for c in pct_cells if c.val is not None), Fraction(0)), len(pct_cells) * max(_cell_hu(c) for c in pct_cells); res = _emit_linear(rel_path, "TABLE_PERCENTAGE_SUM_DISCREPANCY", axis, pct_cells, None, eps, s_val, Fraction(100), {"coeffs": ["1"] * len(pct_cells), "const_target": "100"}, {extra_key: title_lbl}) if (80 <= s_val <= 120 and abs(s_val - 100) > eps) else None
    if res is not None: atoms.append(res[0]); (obs.append(res[1]) if res[1] is not None else None)
def scan_table_n_pct_cells(rel_path: str, raw_bytes: bytes, counts: dict[str, int] | None = None) -> list[EvidenceAtom]:
    atoms = []
    for t_idx, tbl in enumerate(_parse_tables(rel_path, raw_bytes)):
        is_wt, override_n = parse_caption_n_pct(tbl.caption)
        if is_wt: continue
        col_n: dict[int, int] = {j: int(hm.group(1)) for j, h in enumerate(tbl.headers) if (hm := _HDR_N_RE.search(h.text))}
        if tbl.rows and tbl.rows[0] and tbl.rows[0][0].text.strip().upper() == "N":
            for j, c in enumerate(tbl.rows[0][1:], 1):
                if c.text.strip().isdigit(): col_n.setdefault(j, int(c.text.strip()))
        if not col_n: continue
        npct_rows = [r for r in tbl.rows if r and _N_PCT_LBL_RE.search(r[0].text) and not _ROW_N_OVR_RE.search(r[0].text)]
        # Caption N substitutes only smaller subgroup denominators, never multi-arm pooled totals.
        combined_cap = override_n is not None and len(col_n) >= 2 and (override_n == sum(col_n.values()) or caption_combined_n(tbl.caption))
        use_ovr = override_n is not None and override_n > 0 and not combined_cap and (len(npct_rows) == 1 or caption_says_all_pct(tbl.caption))
        active_npct = sub_ovr = False
        for r_idx, row in enumerate(tbl.rows):
            lbl = row[0].text if row else ""
            if len(row) == 1 or all(not c.text.strip() for c in row[1:]): sub_ovr = bool(_ROW_N_OVR_RE.search(lbl) or _TBL_NPCT_CAVEAT_RE.search(lbl))
            active_npct = (not (_TBL_NPCT_CAVEAT_RE.search(lbl) or _ROW_N_OVR_RE.search(lbl))) if _N_PCT_LBL_RE.search(lbl) else (False if (("(" in lbl and ")" in lbl) or _ROW_N_OVR_RE.search(lbl)) else active_npct)
            if not active_npct or sub_ovr: continue
            for j, col_n_val in col_n.items():
                n_val = override_n if (use_ovr and override_n is not None and override_n < col_n_val) else col_n_val
                if n_val <= 0 or j >= len(row) or (j < len(tbl.headers) and _TBL_NPCT_CAVEAT_RE.search(tbl.headers[j].text)) or not (cm := _K_PCT_CELL_RE.fullmatch(row[j].text.strip())) or (k_val := int(cm.group(1))) > n_val: continue
                pct_tok = cm.group(2)
                if counts is not None: counts["table_n_pct_cells_evaluated"] = counts.get("table_n_pct_cells_evaluated", 0) + 1
                if abs(Fraction(k_val * 100, n_val) - Fraction(pct_tok)) > Fraction(1, 2 * 10**_dec_places(pct_tok)) + Fraction(1, 10**9):
                    aid = "tnpct-" + _atom_hash(rel_path, t_idx, r_idx, j, k_val, n_val, pct_tok)
                    locs = (row[j].src_loc,) if row[j].src_loc else ()
                    atoms.append(EvidenceAtom(aid, "TABLE_N_PCT_DISCREPANCY", _T5, locs, metrics={"n": n_val, "k": k_val, "reported_pct": pct_tok}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path}))
    return atoms
def scan_table_arithmetic(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    atoms, obs = [], []
    for t_idx, tbl in enumerate(_parse_tables(rel_path, raw_bytes)):
        ncols, corner = max((len(tbl.headers), *(len(r) for r in tbl.rows))), tbl.headers[0].text if tbl.headers else ""
        if len(tbl.rows) >= 2:
            data_rows, has_sum_row, last_row = [r for r in tbl.rows[:-1] if not _subtotal(r)], len(tbl.rows) >= 3, tbl.rows[-1]
            rlbl, col_ov = (last_row[0].text if has_sum_row and last_row and not _sum_acronym(tbl, last_row) else ""), (_is_overlap_axis([r[0].text for r in data_rows if r], corner) if has_sum_row else False)
            for j in range(1, ncols):
                hdr, tgt = (tbl.headers[j].text if j < len(tbl.headers) else ""), (last_row[j] if has_sum_row and j < len(last_row) else None)
                independent = bool(qualifies := _PCT_HDR_RE.search(hdr) and not _PCT_EXCL_RE.search(hdr)) and _pct_independent(tbl, j)
                pct_cells = [] if independent else [r[j] for r in tbl.rows if j < len(r) and not _subtotal(r) and not (_TOTAL_HDR_RE.fullmatch(r[0].text) or _AVG_HDR_RE.fullmatch(r[0].text))]
                _check_axis(rel_path, f"t{t_idx}_col{j}", rlbl, hdr, [r[j] for r in data_rows if j < len(r)], tgt, pct_cells, "column_header", atoms, obs, allow_sum=j not in tbl.non_additive, overlap_axis=col_ov)
        if ncols >= 3:
            start_col, last_hdr = (0 if all(r and r[0].val is not None for r in tbl.rows) and not _COL0_KEY_RE.fullmatch(corner) else 1), (tbl.headers[-1].text if len(tbl.headers) == ncols else "")
            grp_start = max((j + 1 for j in range(start_col, ncols - 1) if j < len(tbl.headers) and _GRP_BREAK_HDR_RE.fullmatch(tbl.headers[j].text)), default=start_col)
            row_hdrs = [tbl.headers[j].text for j in range(grp_start, ncols - 1) if j < len(tbl.headers)]
            row_sum_ok, row_ov = not any(_ROW_NON_ADD_HDR_RE.search(h) for h in row_hdrs), _is_overlap_axis(row_hdrs, corner)
            for r_idx, row in enumerate(tbl.rows):
                rlbl, tgt = (row[0].text if start_col == 1 and row else ""), (row[ncols - 1] if ncols - 1 < len(row) else None)
                pct_cols = [j for j in range(1, ncols) if j < len(row) and not (j < len(tbl.headers) and (_TOTAL_HDR_RE.fullmatch(tbl.headers[j].text) or _AVG_HDR_RE.fullmatch(tbl.headers[j].text)))] if start_col == 1 else []
                pct_cells = [row[j] for j in pct_cols]
                if rel_path.casefold().endswith(".csv") and any(row[j].val is not None and (j >= len(tbl.headers) or not _CSV_PCT_HDR_RE.search(tbl.headers[j].text)) for j in pct_cols): pct_cells = []
                _check_axis(rel_path, f"t{t_idx}_row{r_idx}", last_hdr, rlbl, _avg_row_cells(tbl, row, grp_start, ncols - 1, tgt) if tgt and len(row) >= ncols and _AVG_HDR_RE.fullmatch(last_hdr) else row[grp_start:ncols - 1], tgt, pct_cells, "row_label", atoms, obs, allow_sum=row_sum_ok, overlap_axis=row_ov)
    return atoms, obs
def _intervals_ok(tails: list[tuple[float, float, float]], p_val: float, hu_p: float, op: str) -> bool:
    return any((((lo - hu_p <= p_val <= hi + hu_p) or abs(p_val - exact) <= 1e-4) if op == "=" else (lo <= p_val + 1e-9 if op in {"<", "<="} else hi >= p_val - 1e-9)) for lo, hi, exact in tails)
def _eval_stat_match(rel_path: str, line_no: int, start: int, loc: SourceLocator, m: re.Match[str], local_clause: str, counts: dict[str, int] | None = None) -> EvidenceAtom | None:
    val_tok, p_tok, op = m.group("val"), m.group("p"), _OP_MAP[m.group("op")]
    stat_val, (p_val, hu_p) = float(val_tok), _p_value(p_tok)
    kind, dfs, p_fn = (("t", (float(m.group("t_df1")),), lambda v, d=float(m.group("t_df1")): t_pvalue(v, d)) if m.group("t_tag") else ("F", (float(m.group("f_df1")), float(m.group("f_df2"))), lambda v, d1=float(m.group("f_df1")), d2=float(m.group("f_df2")): f_pvalue(v, d1, d2)) if m.group("f_tag") else ("chi2", (float(m.group("x_df1")),), lambda v, d=float(m.group("x_df1")): chi2_pvalue(v, d)))
    df_val: Any = dfs[0] if len(dfs) == 1 else list(dfs)
    if p_val < 0.0 or p_val > 1.0 or (kind in {"F", "chi2"} and stat_val < 0.0) or any(d <= 0.0 for d in dfs):
        aid = "statdom-" + _atom_hash(rel_path, line_no, start); return EvidenceAtom(aid, "INVALID_STATISTICAL_DOMAIN", _T5, (loc,), metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no})
    hu_stat = 0.5 * 10 ** (-_dec_places(val_tok))
    tails = t_tail_intervals(local_clause, stat_val, hu_stat, dfs[0]) if kind == "t" else None
    is_fwer, is_fdr, is_post = bool(_FWER_MULT_RE.search(local_clause)), bool(_FDR_MULT_RE.search(local_clause)), bool(_POSTHOC_MULT_RE.search(local_clause))
    if _UNADJ_STAT_RE.search(local_clause) and not ((ip := (pm.rsplit("(", 1)[1] if "(" in (pm := local_clause[:local_clause.rfind(m.group(0))]) else "") if m.group(0) in local_clause else "") and (_FWER_MULT_RE.search(ip) or _FDR_MULT_RE.search(ip) or _POSTHOC_MULT_RE.search(ip))): is_fwer = is_fdr = is_post = False
    if counts is not None and isinstance(tr := counts.get("_eval_trace"), list): tr.append((rel_path, line_no, kind, df_val, stat_val, op, p_val, ("adjusted" if (is_fwer or is_fdr or is_post) else "unadjusted")))
    if is_fwer or is_fdr or is_post:
        if counts is not None: counts["statcheck_adjusted_evaluated"] = counts.get("statcheck_adjusted_evaluated", 0) + 1
        p_min, p_max = p_fn(abs(stat_val) + hu_stat), p_fn(max(0.0, abs(stat_val) - hu_stat))
        eff_p_min = min(t[0] for t in tails) if tails is not None else p_min
        eff_p_max = max(t[1] for t in tails) if tails is not None else p_max
        if is_fwer and not is_post and op in {"=", "<", "<="} and p_val + (hu_p if op == "=" else 1e-9) < eff_p_min:
            aid = "stat-" + _atom_hash(rel_path, line_no, start); return EvidenceAtom(aid, "STATCHECK_PVALUE_INCONSISTENCY", _T5, (loc,), metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val, "computed_p_min": eff_p_min, "computed_p_max": eff_p_max, "decision_reversal": (((p_val < 0.05) if op == "=" else (p_val <= 0.05)) and eff_p_min > 0.05)}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no})
        adj_kind = "posthoc_or_resampling" if is_post else ("fwer_upward" if is_fwer else "fdr_or_generic")
        aid = "statadj-" + _atom_hash(rel_path, line_no, start); return EvidenceAtom(aid, "STATCHECK_MULTIPLICITY_ADJUSTED", _T3, (loc,), metrics={"adjustment": adj_kind, "stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no})
    if counts is not None: counts["statcheck_unadjusted_evaluated"] = counts.get("statcheck_unadjusted_evaluated", 0) + 1
    if tails is not None:
        if _intervals_ok(tails, p_val, hu_p, op): return None
        p_min, p_max = min(t[0] for t in tails), max(t[1] for t in tails)
    else:
        p_max, p_min, p_exact = p_fn(max(0.0, abs(stat_val) - hu_stat)), p_fn(abs(stat_val) + hu_stat), p_fn(abs(stat_val))
        bad = ((p_val + hu_p < p_min or p_val - hu_p > p_max) and abs(p_val - p_exact) > 1e-4) if op == "=" else ((p_min > p_val + 1e-9) if op in {"<", "<="} else (p_max < p_val - 1e-9))
        if not bad: return None
    rev = (((op == "=" and p_val < 0.05) or (op in {"<", "<="} and p_val <= 0.05)) and p_min > 0.05) or (op in {"=", ">", ">="} and p_val >= 0.05 and p_max < 0.05)
    aid = "stat-" + _atom_hash(rel_path, line_no, start)
    return EvidenceAtom(aid, "STATCHECK_PVALUE_INCONSISTENCY", _T5, (loc,), metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val, "computed_p_min": p_min, "computed_p_max": p_max, "decision_reversal": rev}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no})
def scan_statcheck_intervals(rel_path: str, raw_bytes: bytes, counts: dict[str, int] | None = None) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    if not rel_path.casefold().endswith(".tex"): return [], []
    file_sha, atoms, stripped_lines = sha256(raw_bytes).hexdigest(), [], [_strip_tex_comment(ln) for ln in raw_bytes.decode("utf-8", errors="strict").splitlines()]
    stop, offs, notes = lambda ln: not ln.strip() or bool(_TEX_STOP_RE.search(ln)) or ln.rstrip().endswith(r"\\"), [0], table_multiplicity_notes(stripped_lines)
    for ln in stripped_lines: offs.append(offs[-1] + len(ln) + 1)
    def _ctx(idx: int, target: str, s: int, e: int, abs_s: int) -> str:
        base = _stat_clause_ctx(stripped_lines, idx, target, s, e, stop_fn=stop, cut_re=_TEX_CUT_RE)
        note = next((nt for ns, ne, nt in notes if ns <= abs_s <= ne and not _UNADJ_STAT_RE.search(base)), "")
        return f"{base} {note}" if note else base
    for idx, stripped in enumerate(stripped_lines):
        line_no, matched_starts = idx + 1, set()
        for m in _STAT_RE.finditer(stripped):
            matched_starts.add(m.start()); loc = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), m.group(0), f"{rel_path}:L{line_no}:stat")
            if atom := _eval_stat_match(rel_path, line_no, m.start(), loc, m, _ctx(idx, stripped, m.start(), m.end(), offs[idx] + m.start()), counts): atoms.append(atom)
        if idx + 1 < len(stripped_lines) and not stripped.rstrip().endswith(r"\\") and any(tm.start() not in matched_starts for tm in _TEX_STAT_WRAP_RE.finditer(stripped)) and (nxt := stripped_lines[idx + 1].strip()) and not nxt.startswith(_TEX_BLK_PFX):
            joined = f"{stripped} {nxt}"
            for m in _STAT_RE.finditer(joined):
                if m.start() < len(stripped) < m.end() and m.start() not in matched_starts and (tok := stripped[m.start():len(stripped)]):
                    loc = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), len(stripped), tok, f"{rel_path}:L{line_no}:stat")
                    if atom := _eval_stat_match(rel_path, line_no, m.start(), loc, m, _ctx(idx, joined, m.start(), m.end(), offs[idx] + m.start()), counts): atoms.append(atom)
    return atoms, []
def scan_table_and_stats(artifacts: Mapping[str, bytes], counts: dict[str, int] | None = None) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    atoms, obs = [], []
    for rel_path in sorted(artifacts):
        if rel_path.casefold().endswith((".tex", ".csv")): a1, o1 = scan_grim_inconsistencies(rel_path, artifacts[rel_path]); a2, o2 = scan_table_arithmetic(rel_path, artifacts[rel_path]); a3, o3 = scan_statcheck_intervals(rel_path, artifacts[rel_path], counts); a4 = scan_table_n_pct_cells(rel_path, artifacts[rel_path], counts); atoms.extend((*a1, *a2, *a3, *a4)); obs.extend((*o1, *o2, *o3))
    return atoms, obs
