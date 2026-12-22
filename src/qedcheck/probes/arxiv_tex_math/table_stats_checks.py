from bisect import bisect_right
import csv, math, re
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from io import StringIO
from typing import Any, Mapping
from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, SourceLocator

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_FPMIN, _CF_EPS = 1.0e-300, 3.0e-14
_NUM_RE, _COMMA_NUM_RE = re.compile(r"[+-]?\d+(?:\.\d+)?"), re.compile(r"[+-]?\d{1,3}(?:,\d{3})+(?:\.\d+)?")
_TEX_NEG_RE = re.compile(r"^(?:\$\s*-\s*\$|\u2212)\s*(?P<num>\d+(?:\.\d+)?)$")
_PM_CELL_RE = re.compile(r"^(?:\\(?:textbf|mathbf|mathrm)\s*\{\s*)?(?P<neg>\$\s*-\s*\$|\u2212)?(?P<mean>[+-]?\d+(?:\.\d+)?)(?:\s*\})?(?:\s*(?:\^\{[*†‡]+\}|\*+))?\s*(?:(?P<pct>\\?%)\s*)?(?:\$?\s*(?:\\pm|\u00b1)\s*\$?)\s*(?P<err>\d+(?:\.\d+)?)$")
_TEX_TAB_RE = re.compile(r"\\begin\{(tabular\*?|tabularx|longtable)\}")
_TEX_RULE_RE = re.compile(r"^(?:\\(?:hline|toprule|midrule|bottomrule|end(?:first)?head|end(?:last)?foot)|\\(?:cline|noalign|rowcolor|cellcolor)\s*\{[^}]*\}|\\cmidrule(?:\([^)]*\))?\s*\{[^}]*\}|\\addlinespace(?:\s*\[[^\]]*\])?)+", re.I)
_TEX_WRAP_RE = re.compile(r"^\\(?:textbf|mathbf|mathrm|textrm|text|underline|emph|textit|mbox|mathit)\s*")
_TOTAL_HDR_RE, _AVG_HDR_RE = re.compile(r"^(?:total|sum|overall\s+total)$", re.I), re.compile(r"^(?:avg\.?|average|mean)$", re.I)
_GRP_BREAK_HDR_RE = re.compile(r"^(?:total|sum|overall\s+total|all|avg\.?|average|mean)$", re.I)
_PCT_HDR_RE = re.compile(r"\b(?:share|proportion|composition|distribution|percentage|pct)\b", re.I)
_PCT_EXCL_RE = re.compile(r"\b(?:accuracy|acc|score|loss|latency|win|f1|bleu|rouge|mmlu|gsm8k|error|success|pass|fail|drop|change|delta|rate)\b", re.I)
_NON_ADD_RE = re.compile(r"\b(?:mean|avg\.?|average|sd|std|stdev|se|sem|iqr|median|min|max|p|p-?value|pval|rate|ratio|accuracy|acc|f1|score|auc|auroc|bleu|rouge|perplexity|ppl|loss|latency|error|rmse|mae|mse|df|t|f|chi2|z|r|ci|year|age|pp|success|violations?|diff(?:erence)?|delta|learned|recall|precision|ndcg|mrr|fid|wer|cer)\b|pass@\d+|hit@\d+|%", re.I)
_ROW_NON_ADD_HDR_RE = re.compile(r"\b(?:mean|avg\.?|average|sd|std|stdev|se|sem|iqr|median|p|p-?value|pval|rate|ratio|accuracy|acc|f1|auc|auroc|bleu|rouge|perplexity|ppl|n|sample[\s_-]*size|year|id|df|tokens?|success|violations?)\b|%", re.I)
_COL0_KEY_RE = re.compile(r"^(?:id|no\.?|#|index|idx|row|year|yr|date|month|day|step|epoch|round|iter|iteration|k|n|sample[\s_-]*size|subject|patient|participant|trial)$", re.I)
_GRIM_N_HDR_RE = re.compile(r"^(?:n|sample[\s_-]*size)(?:\s*\((?!.*?(?:mean|avg|average|median|std|sd))[^)]*\))?$", re.I)
_GRIM_M_HDR_RE = re.compile(r"^(?:(?:[\w\s]+\s+)?(?:mean|avg\.?|average)|m)(?:\s*(?:\([^)]*\)|[±].*|\\pm.*))?$", re.I)
_GRIM_UNIT_RE = re.compile(r"\b(?:tokens?|hours?|hrs?|ms|seconds?|secs?|mb|gb|kb|tb|db|dbm|usd|cost|loss|latency|rate|ratio|score|percent|pct|rounds?|accuracy|acc|auc|f1|bleu|rouge|perplexity|ppl|rmse|mae|mse|throughput|fps|runtime|mhz|ghz|khz|hz)\b|%|\\\$|\$(?=\s*\d)", re.I)
_GRIM_N_TOK = r"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{\s*[Nn]\s*\}|(?<![A-Za-z0-9_\\])[Nn])\s*\$?\s*=\s*(?P<n>\d+)|(?<![A-Za-z0-9_])[Ss]ample\s+[Ss]ize\s*[:=]\s*(?P<n2>\d+))"
_GRIM_M_TOK = r"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{\s*(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage)\s*\}|(?<![A-Za-z0-9_\\])(?:[Mm]ean|[Mm]|[Aa]vg\.?|[Aa]verage))\s*\$?\s*=\s*(?P<m>[+-]?\d+\.\d+))"
_GRIM_MID = r"(?P<mid>(?:(?!(?<![Aa]vg)\.\s)[^;\n]){1,48}?)"
_GRIM_PROSE_RES = (re.compile(rf"{_GRIM_N_TOK}{_GRIM_MID}{_GRIM_M_TOK}"), re.compile(rf"{_GRIM_M_TOK}{_GRIM_MID}{_GRIM_N_TOK}"))
_STAT_RE = re.compile(
    r"(?:(?P<t_tag>(?:\\(?:mathrm|textit|mathit)\s*\{\s*t\s*\}|(?<![A-Za-z0-9_\\])t)\s*(?:\\left\s*)?\(\s*(?:df\s*=\s*)?(?P<t_df1>[+-]?\d+(?:\.\d+)?)\s*(?:\\right\s*)?\))|(?P<f_tag>(?:\\(?:mathrm|textit|mathit)\s*\{\s*F\s*\}|(?<![A-Za-z0-9_\\])F)\s*(?:\\left\s*)?\(\s*(?P<f_df1>[+-]?\d+(?:\.\d+)?)\s*,\s*(?P<f_df2>[+-]?\d+(?:\.\d+)?)\s*(?:\\right\s*)?\))|(?P<x_tag>(?:\\chi\s*\^\s*\{?\s*2\s*\}?|χ2|(?<![A-Za-z0-9_\\])chi(?:\^2|2))\s*(?:\\left\s*)?\(\s*(?:df\s*=\s*)?(?P<x_df1>[+-]?\d+(?:\.\d+)?)(?:\s*,\s*[Nn]\s*=\s*\d+)?\s*(?:\\right\s*)?\)))"
    r"\s*\$?\s*=\s*(?P<val>[+-]?(?:\d+(?:\.\d+)?|\.\d+))(?![0-9.eE×\\])\$?\s*[,;\s(]\s*\$?\s*(?:\\(?:mathrm|textit|mathit)\s*\{\s*p\s*\}|(?<![A-Za-z0-9_\\])p)\s*\$?\s*(?P<op>\\leqslant|\\leq|\\le(?![A-Za-z])|\\geqslant|\\geq|\\ge(?![A-Za-z])|<=|>=|<|>|=)\s*\$?\s*(?P<p>[+-]?(?:\d+(?:\.\d+)?|\.\d+))(?![0-9.eE×\\])"
)
def _atom_hash(*parts: Any) -> str: return sha256("\0".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:20]
def _dec_places(tok: str) -> int: return len(s.split(".", 1)[1]) if "." in (s := tok.strip()) else 0
def _nz(v: float) -> float: return _FPMIN if abs(v) < _FPMIN else v
def _cell_hu(cell: "_Cell", *, int_zero: bool = True) -> Fraction: return Fraction(0) if (int_zero and cell.decimals == 0) else Fraction(1, 2 * 10**cell.decimals)
def _strip_tex_comment(line: str) -> str:
    i = 0
    while i < len(line):
        if line[i] == "\\": i += 2
        elif line[i] == "%": return line[:i]
        else: i += 1
    return line

def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate regularized incomplete beta continued fraction via modified Lentz method."""
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 / _nz(1.0 - qab * x / qap); h = d
    for m in range(1, 301):
        m2, delta = 2 * m, 1.0
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)), -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d, c = 1.0 / _nz(1.0 + aa * d), _nz(1.0 + aa / c); delta = d * c; h *= delta
        if abs(delta - 1.0) <= _CF_EPS: break
    return h
def _reg_inc_beta(a: float, b: float, x: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0: return 0.0
    if x >= 1.0: return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x))
    return min(1.0, max(0.0, bt * _betacf(a, b, x) / a if x < (a + 1.0) / (a + b + 2.0) else 1.0 - bt * _betacf(b, a, 1.0 - x) / b))
def _reg_upper_gamma(a: float, x: float) -> float:
    """Compute regularized upper incomplete gamma Q(a, x) = 1 - P(a, x)."""
    if x <= 0.0: return 1.0
    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1.0:
        ap, term, total = a, 1.0 / a, 1.0 / a
        for _ in range(1, 10000):
            ap += 1.0; term *= x / ap; total += term
            if abs(term) <= abs(total) * _CF_EPS: break
        return min(1.0, max(0.0, 1.0 - total * math.exp(log_pref)))
    b, c, d = x + 1.0 - a, 1.0 / _FPMIN, 1.0 / _nz(x + 1.0 - a); h = d
    for i in range(1, 10000):
        an = -i * (i - a); b += 2.0; d, c = 1.0 / _nz(an * d + b), _nz(b + an / c); delta = d * c; h *= delta
        if abs(delta - 1.0) <= _CF_EPS: break
    return min(1.0, max(0.0, math.exp(log_pref) * h))

def t_pvalue(t_abs: float, df: float) -> float:
    """Compute exact two-tailed Student t p-value."""
    if df <= 0.0: raise ValueError("E_NONPOSITIVE_DF")
    return 1.0 if (ta := abs(t_abs)) == 0.0 else _reg_inc_beta(0.5 * df, 0.5, 0.0 if ta > 1.0e150 else df / (df + ta * ta))
def f_pvalue(f_val: float, df1: float, df2: float) -> float:
    """Compute exact upper-tail Snedecor F p-value."""
    if df1 <= 0.0 or df2 <= 0.0 or f_val < 0.0: raise ValueError("E_INVALID_F_DOMAIN")
    return 1.0 if f_val == 0.0 else _reg_inc_beta(0.5 * df2, 0.5 * df1, df2 / (df2 + df1 * f_val))
def chi2_pvalue(x2: float, df: float) -> float:
    """Compute exact upper-tail chi-square p-value."""
    if df <= 0.0 or x2 < 0.0: raise ValueError("E_INVALID_CHI2_DOMAIN")
    return 1.0 if x2 == 0.0 else _reg_upper_gamma(0.5 * df, 0.5 * x2)

@dataclass(frozen=True)
class _Cell:
    text: str; raw_token: str | None; val: Fraction | None; decimals: int; locator: SourceLocator | None; had_pct: bool = False; had_dollar: bool = False; numeric_like: bool = False
@dataclass(frozen=True)
class _Table:
    headers: tuple[_Cell, ...]; rows: tuple[tuple[_Cell, ...], ...]

def _tex_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, start: int, end: int, raw_token: str, key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, file_sha, "tex_line_v1", coord=f"L{line_no}@{start}:{end}", series_key=key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token: raise ValueError("E_TEX_LOCATOR_TOKEN_MISMATCH")
    return loc
def _brace_span(text: str, pos: int) -> tuple[int, int] | None:
    while pos < len(text) and text[pos].isspace(): pos += 1
    if pos >= len(text) or text[pos] != "{": return None
    depth, start, pos = 1, pos + 1, pos + 1
    while pos < len(text) and depth > 0:
        if text[pos] == "\\" and pos + 1 < len(text): pos += 2; continue
        depth += 1 if text[pos] == "{" else -1 if text[pos] == "}" else 0; pos += 1
    return (start, pos) if depth == 0 else None
def _clean_tex_label(raw: str) -> str:
    s = re.sub(r"\\multirow\s*(?:\[[^\]]*\])?\s*\{[^{}]*\}\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", raw)
    s = re.sub(r"\\(?:textbf|mathbf|mathrm|textrm|text|underline|emph|textit|mbox|mathit)\s*\{([^{}]*)\}", r"\1", s.replace(r"\%", "%").replace(r"\$", "$").replace("$", ""))
    return re.sub(r"\s+", " ", re.sub(r"[{}]", "", re.sub(r"\\textcolor\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", s))).strip().rstrip(":")
def _unwrap_tex_cell(joined: str, s: int, e: int) -> tuple[int, int, bool, bool]:
    pct, dlr = False, False
    while s < e:
        while s < e and joined[s].isspace(): s += 1
        while e > s and joined[e - 1].isspace(): e -= 1
        if s >= e: break
        sub = joined[s:e]
        if m := _TEX_RULE_RE.match(sub): s += m.end()
        elif sub.endswith(r"\%"): pct, e = True, e - 2
        elif sub.endswith("%"): pct, e = True, e - 1
        elif sub.startswith(r"\$"): dlr, s = True, s + 2
        elif e - s >= 2 and joined[s] == "$" and joined[e - 1] == "$" and "$" not in joined[s + 1:e - 1]: s, e = s + 1, e - 1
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
        if ch == "{": depth += 1
        elif ch == "}" and depth > 0: depth -= 1
        elif sep_kind == "cell" and depth == 0 and ch == "&": out.append((base + start, base + i)); start = i + 1
        i += 1
    return [*out, (base + start, base + n)] if start < n else out
def _parse_tex_tables(rel_path: str, raw_bytes: bytes) -> list[_Table]:
    file_sha, lines = sha256(raw_bytes).hexdigest(), raw_bytes.decode("utf-8", errors="strict").splitlines()
    stripped, starts, pos = [_strip_tex_comment(line) for line in lines], [], 0
    for line in stripped: starts.append(pos); pos += len(line) + 1
    joined, tables, search_at = "\n".join(stripped), [], 0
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
                raw_sub = joined[s0:e0]; val, tok, loc, dec = None, None, None, 0
                pm_m = _PM_CELL_RE.fullmatch(raw_sub) if colspan == 1 else None
                neg_m = _TEX_NEG_RE.fullmatch(raw_sub) if (colspan == 1 and not pm_m) else None
                if pm_m and pm_m.group("pct"): pct = True
                if neg_m: val, dec = -Fraction(neg_m.group("num")), _dec_places(neg_m.group("num"))
                elif pm_m and pm_m.group("neg"): val, dec = -Fraction(pm_m.group("mean")), _dec_places(pm_m.group("mean"))
                else:
                    ms_off, me_off = (s0 + pm_m.start("mean"), s0 + pm_m.end("mean")) if pm_m else (s0, e0)
                    num_sub = pm_m.group("mean") if pm_m else (raw_sub if colspan == 1 and _NUM_RE.fullmatch(raw_sub) else "")
                    if num_sub and (idx := bisect_right(starts, ms_off) - 1) >= 0 and 0 <= (cs_c := ms_off - starts[idx]) < (ce_c := me_off - starts[idx]) <= len(lines[idx]):
                        tok, val, dec = num_sub, Fraction(num_sub), _dec_places(num_sub)
                        loc = _tex_loc(rel_path, raw_bytes, file_sha, idx + 1, cs_c, ce_c, tok, f"{rel_path}:L{idx + 1}:tbl")
                row_cells.append(_Cell(_clean_tex_label(raw_sub), tok, val, dec, loc, pct, dlr, val is not None or bool(_COMMA_NUM_RE.fullmatch(raw_sub))))
                row_cells.extend(_Cell("", None, None, 0, None) for _ in range(colspan - 1))
            if any(c.text or c.val is not None for c in row_cells): parsed_rows.append(row_cells)
        while parsed_rows and sum(bool(c.text) for c in parsed_rows[-1]) <= 1 and all(c.val is None for c in parsed_rows[-1]): parsed_rows.pop()
        if len(parsed_rows) < 2: continue
        first_num = next((i for i, r in enumerate(parsed_rows) if any(c.numeric_like for c in r)), len(parsed_rows))
        hdr_rows = parsed_rows[:1] if first_num == 0 else parsed_rows[:first_num]
        if not (data_rows := parsed_rows[len(hdr_rows):]): continue
        ncols = max(len(r) for r in parsed_rows)
        hdrs = [hdr_rows[-1][j] if j < len(hdr_rows[-1]) and hdr_rows[-1][j].text else (hdr_rows[-2][j] if len(hdr_rows) >= 2 and j < len(hdr_rows[-2]) else _Cell("", None, None, 0, None)) for j in range(ncols)]
        tables.append(_Table(tuple(hdrs), tuple(tuple(r) for r in data_rows)))
    return tables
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
    loc = SourceLocator(rel_path, rel_path, file_sha, "csv_rc_v1", coord=f"{r_idx}:{c_idx}", series_key=f"{rel_path}:R{r_idx}C{c_idx}", raw_token=raw_cell)
    if extract_token(raw_bytes, loc) != raw_cell: raise ValueError("E_CSV_LOCATOR_TOKEN_MISMATCH")
    return loc, None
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
            dlr, val, tok, dec, loc = ("$" in s and not (is_math and pm_m)), None, None, 0, None
            if _NUM_RE.fullmatch(cand):
                val, dec, loc = Fraction(cand), _dec_places(cand), SourceLocator(rel_path, rel_path, file_sha, "csv_rc_v1", coord=f"{r_idx}:{c_idx}", series_key=f"{rel_path}:R{r_idx}C{c_idx}", raw_token=raw_cell)
                if extract_token(raw_bytes, loc) != raw_cell: raise ValueError("E_CSV_LOCATOR_TOKEN_MISMATCH")
                tok = raw_cell if _NUM_RE.fullmatch(s) else None
            elif pm_m: pct, m_tok = pct or bool(pm_m.group("pct")), pm_m.group("mean"); val, dec = Fraction(m_tok), _dec_places(m_tok); loc, tok = _csv_pm_loc(rel_path, raw_bytes, file_sha, lines, len(indexed), r_idx, raw_cell, m_tok, c_idx)
            cells.append(_Cell(s.rstrip(":"), tok, val, dec, loc, pct, dlr, val is not None or bool(_COMMA_NUM_RE.fullmatch(cand))))
        parsed_rows.append(tuple(cells))
    return [_Table(parsed_rows[0], tuple(parsed_rows[1:]))]
def _parse_tables(rel_path: str, raw_bytes: bytes) -> list[_Table]:
    low = rel_path.casefold()
    return _parse_csv_tables(rel_path, raw_bytes) if low.endswith(".csv") else _parse_tex_tables(rel_path, raw_bytes) if low.endswith(".tex") else []

def _grim_check(rel_path: str, loc_n: SourceLocator, loc_m: SourceLocator, n_tok: str, mean_tok: str) -> tuple[EvidenceAtom, FormalObligation] | None:
    if not n_tok.strip().isdigit(): return None
    n_val, d = int(n_tok.strip()), _dec_places(mean_tok)
    if n_val < 2 or d < 1 or n_val >= 10**d: return None
    mean_f, half_ulp = Fraction(mean_tok), Fraction(1, 2 * 10**d); lo, hi = n_val * (mean_f - half_ulp), n_val * (mean_f + half_ulp); s0 = math.floor(lo)
    if not (s0 < lo and hi < s0 + 1): return None
    aid = "grim-" + _atom_hash(rel_path, loc_n.coord, loc_m.coord, n_tok, mean_tok)
    return (EvidenceAtom(aid, "GRIM_MEAN_INCONSISTENCY", _T5, (loc_n,), (loc_m,), metrics={"n": n_val, "mean": mean_tok.strip(), "decimals": d, "half_ulp": str(half_ulp), "interval_lo": str(lo), "interval_hi": str(hi), "s0": s0}, basis="fact", payload={"claim_id": aid, "family": "grim", "rel_path": rel_path, "n": n_val, "mean": mean_tok.strip(), "decimals": d}),
            FormalObligation(aid + ":grim", "grim", f"{rel_path}:{loc_m.coord}:grim", (loc_n,), (loc_m,), (n_tok,), (mean_tok,), eps_str=str(half_ulp), claim_id=aid))
def scan_grim_inconsistencies(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Scan .tex prose and .tex/.csv tables for GRIM mean incompatibilities."""
    atoms, obs, seen = [], [], set()
    for tbl in _parse_tables(rel_path, raw_bytes):
        n_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text)]
        m_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_M_HDR_RE.fullmatch(h.text) and not _GRIM_UNIT_RE.search(h.text) and not h.had_dollar]
        if not n_cols or not m_cols: continue
        nj = n_cols[0]
        for row in tbl.rows:
            if nj >= len(row) or not row[nj].raw_token or not row[nj].locator: continue
            for mj in m_cols:
                if mj != nj and mj < len(row) and not row[mj].had_pct and row[mj].raw_token and row[mj].locator and (res := _grim_check(rel_path, row[nj].locator, row[mj].locator, row[nj].raw_token, row[mj].raw_token)):
                    seen.add((row[nj].locator.coord, row[mj].locator.coord)); atoms.append(res[0]); obs.append(res[1])
    if rel_path.casefold().endswith(".tex"):
        file_sha = sha256(raw_bytes).hexdigest()
        for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
            stripped = _strip_tex_comment(raw_line)
            for pat in _GRIM_PROSE_RES:
                for m in pat.finditer(stripped):
                    if _GRIM_UNIT_RE.search(m.group(0)) or _GRIM_UNIT_RE.match(stripped[m.end():m.end() + 20]): continue
                    ng = "n" if m.group("n") is not None else "n2"; ntok, mtok = m.group(ng), m.group("m")
                    loc_n = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:grim_n")
                    loc_m = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start("m"), m.end("m"), mtok, f"{rel_path}:L{line_no}:grim_m")
                    if (loc_n.coord, loc_m.coord) not in seen and (res := _grim_check(rel_path, loc_n, loc_m, ntok, mtok)):
                        seen.add((loc_n.coord, loc_m.coord)); atoms.append(res[0]); obs.append(res[1])
    return atoms, obs

def _emit_linear(rel_path: str, kind: str, axis: str, cells: list[_Cell], target: _Cell | None, eps: Fraction, actual: Fraction, expected: Fraction, bounds: dict[str, Any], extra: dict[str, Any]) -> tuple[EvidenceAtom, FormalObligation | None]:
    locs, t_locs = tuple(c.locator for c in cells if c.locator is not None), (target.locator,) if (target and target.locator) else ()
    coord_key = target.locator.coord if (target and target.locator) else (locs[0].coord if locs else axis)
    aid = kind.lower()[:6] + "-" + _atom_hash(rel_path, kind, axis, coord_key)
    atom = EvidenceAtom(aid, kind, _T5, locs, t_locs, metrics={"axis": axis, "count": len(cells), "actual_sum": str(actual), "expected_value": str(expected), "eps": str(eps), **extra}, basis="fact", payload={"claim_id": aid, "family": "linear_sum", "rel_path": rel_path, "axis": axis})
    if len(locs) != len(cells) or not all(c.raw_token for c in cells) or (target is not None and (target.locator is None or not target.raw_token)): return atom, None
    c_toks, y_toks = tuple(c.raw_token for c in cells if c.raw_token is not None), (target.raw_token,) if (target and target.raw_token is not None) else ()
    return atom, FormalObligation(aid + ":linear_sum", "linear_sum", f"{rel_path}:{coord_key}:{axis}", locs, t_locs, c_toks, y_toks, eps_str=str(eps), bounds=bounds, claim_id=aid)
def _check_axis(rel_path: str, axis: str, sum_lbl: str, title_lbl: str, data: list[_Cell], tgt: _Cell | None, pct_cells: list[_Cell], extra_key: str, atoms: list[EvidenceAtom], obs: list[FormalObligation], *, allow_sum: bool = True) -> None:
    is_tot, is_avg, res = bool(_TOTAL_HDR_RE.fullmatch(sum_lbl)), bool(_AVG_HDR_RE.fullmatch(sum_lbl)), None
    if allow_sum and is_tot and tgt and tgt.val is not None and len(data) >= 2 and not _NON_ADD_RE.search(title_lbl) and not any(c.had_pct for c in (*data, tgt)):
        eps, s_val = (len(data) + 1) * max(_cell_hu(c) for c in (*data, tgt)), sum((c.val for c in data if c.val is not None), Fraction(0))
        if abs(s_val - tgt.val) > eps: res = _emit_linear(rel_path, "TABLE_MARGINAL_SUM_DISCREPANCY", axis, data, tgt, eps, s_val, tgt.val, {"coeffs": ["1"] * len(data), "target_coeff": "1"}, {extra_key: title_lbl})
    elif is_avg and tgt and tgt.val is not None and len(data) >= 2:
        m_cnt = len(data); eps, s_val = m_cnt * (max(_cell_hu(c) for c in data) + _cell_hu(tgt, int_zero=False)), sum((c.val for c in data if c.val is not None), Fraction(0))
        if abs(s_val - m_cnt * tgt.val) > eps: res = _emit_linear(rel_path, "TABLE_AVERAGE_DISCREPANCY", axis, data, tgt, eps, s_val, m_cnt * tgt.val, {"coeffs": ["1"] * m_cnt, "target_coeff": str(m_cnt)}, {extra_key: title_lbl})
    elif not (is_tot and tgt and tgt.val is not None) and _PCT_HDR_RE.search(title_lbl) and not _PCT_EXCL_RE.search(title_lbl) and len(pct_cells) >= 2 and all(0 <= (c.val or 0) <= 100 for c in pct_cells):
        s_val, eps = sum((c.val for c in pct_cells if c.val is not None), Fraction(0)), len(pct_cells) * max(_cell_hu(c) for c in pct_cells)
        if 80 <= s_val <= 120 and abs(s_val - 100) > eps: res = _emit_linear(rel_path, "TABLE_PERCENTAGE_SUM_DISCREPANCY", axis, pct_cells, None, eps, s_val, Fraction(100), {"coeffs": ["1"] * len(pct_cells), "const_target": "100"}, {extra_key: title_lbl})
    if res is not None: atoms.append(res[0]); (obs.append(res[1]) if res[1] is not None else None)
def scan_table_arithmetic(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Scan .tex and .csv tables for marginal sum, average, and percentage composition discrepancies."""
    atoms, obs = [], []
    for t_idx, tbl in enumerate(_parse_tables(rel_path, raw_bytes)):
        ncols = max((len(tbl.headers), *(len(r) for r in tbl.rows)))
        has_sub = any(re.search(r"\bsub[\s-]*total\b", r[0].text, re.I) for r in tbl.rows[:-1] if r)
        if len(tbl.rows) >= 2 and not has_sub:
            has_sum_row = len(tbl.rows) >= 3; last_row = tbl.rows[-1]; rlbl = last_row[0].text if (has_sum_row and last_row) else ""
            for j in range(1, ncols):
                hdr, tgt = (tbl.headers[j].text if j < len(tbl.headers) else ""), (last_row[j] if (has_sum_row and j < len(last_row)) else None)
                col_data = [r[j] for r in tbl.rows[:-1] if j < len(r) and r[j].val is not None] if has_sum_row else []
                pct_cells = [r[j] for r in tbl.rows if j < len(r) and r[j].val is not None and not (_TOTAL_HDR_RE.fullmatch(r[0].text) or _AVG_HDR_RE.fullmatch(r[0].text))]
                _check_axis(rel_path, f"t{t_idx}_col{j}", rlbl, hdr, col_data, tgt, pct_cells, "column_header", atoms, obs)
        if ncols >= 3:
            start_col = 0 if (all(r and r[0].val is not None for r in tbl.rows) and not _COL0_KEY_RE.fullmatch(tbl.headers[0].text if tbl.headers else "")) else 1
            last_hdr = tbl.headers[-1].text if len(tbl.headers) == ncols else ""
            grp_start = max((j + 1 for j in range(start_col, ncols - 1) if j < len(tbl.headers) and _GRP_BREAK_HDR_RE.fullmatch(tbl.headers[j].text)), default=start_col)
            row_sum_ok = not any(_ROW_NON_ADD_HDR_RE.search(tbl.headers[j].text) for j in range(grp_start, ncols - 1) if j < len(tbl.headers))
            for r_idx, row in enumerate(tbl.rows):
                rlbl, tgt = (row[0].text if (start_col == 1 and row) else ""), (row[ncols - 1] if ncols - 1 < len(row) else None)
                row_data = [row[j] for j in range(grp_start, ncols - 1) if j < len(row) and row[j].val is not None]
                pct_cells = [row[j] for j in range(1, ncols) if j < len(row) and row[j].val is not None and not (j < len(tbl.headers) and (_TOTAL_HDR_RE.fullmatch(tbl.headers[j].text) or _AVG_HDR_RE.fullmatch(tbl.headers[j].text)))] if start_col == 1 else []
                _check_axis(rel_path, f"t{t_idx}_row{r_idx}", last_hdr, rlbl, row_data, tgt, pct_cells, "row_label", atoms, obs, allow_sum=row_sum_ok)
    return atoms, obs

def scan_statcheck_intervals(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Scan .tex lines for statistical test / p-value interval and domain inconsistencies."""
    if not rel_path.casefold().endswith(".tex"): return [], []
    file_sha, atoms = sha256(raw_bytes).hexdigest(), []
    op_map = {r"\leqslant": "<=", r"\leq": "<=", r"\le": "<=", "<=": "<=", r"\geqslant": ">=", r"\geq": ">=", r"\ge": ">=", ">=": ">=", "<": "<", ">": ">", "=": "="}
    for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
        for m in _STAT_RE.finditer(_strip_tex_comment(raw_line)):
            val_tok, p_tok, op = m.group("val"), m.group("p"), op_map[m.group("op")]; stat_val, p_val = float(val_tok), float(p_tok)
            if m.group("t_tag"): kind, dfs, p_fn = "t", (float(m.group("t_df1")),), lambda v, d=float(m.group("t_df1")): t_pvalue(v, d)
            elif m.group("f_tag"): kind, dfs, p_fn = "F", (float(m.group("f_df1")), float(m.group("f_df2"))), lambda v, d1=float(m.group("f_df1")), d2=float(m.group("f_df2")): f_pvalue(v, d1, d2)
            else: kind, dfs, p_fn = "chi2", (float(m.group("x_df1")),), lambda v, d=float(m.group("x_df1")): chi2_pvalue(v, d)
            loc = _tex_loc(rel_path, raw_bytes, file_sha, line_no, m.start(), m.end(), m.group(0), f"{rel_path}:L{line_no}:stat"); df_val: Any = dfs[0] if len(dfs) == 1 else list(dfs)
            if p_val < 0.0 or p_val > 1.0 or (kind in {"F", "chi2"} and stat_val < 0.0) or any(d <= 0.0 for d in dfs):
                aid = "statdom-" + _atom_hash(rel_path, line_no, m.start()); atoms.append(EvidenceAtom(aid, "INVALID_STATISTICAL_DOMAIN", _T5, (loc,), metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no})); continue
            hu_stat, hu_p = 0.5 * 10 ** (-_dec_places(val_tok)), 0.5 * 10 ** (-_dec_places(p_tok))
            p_max, p_min, p_exact = p_fn(max(0.0, abs(stat_val) - hu_stat)), p_fn(abs(stat_val) + hu_stat), p_fn(abs(stat_val))
            if not (((p_val + hu_p < p_min or p_val - hu_p > p_max) and abs(p_val - p_exact) > 1e-4) if op == "=" else (p_min > p_val + 1e-9) if op in {"<", "<="} else (p_max < p_val - 1e-9)): continue
            rev = (((op == "=" and p_val < 0.05) or (op in {"<", "<="} and p_val <= 0.05)) and p_min > 0.05) or (op in {"=", ">", ">="} and p_val >= 0.05 and p_max < 0.05)
            aid = "stat-" + _atom_hash(rel_path, line_no, m.start()); atoms.append(EvidenceAtom(aid, "STATCHECK_PVALUE_INCONSISTENCY", _T5, (loc,), metrics={"stat_kind": kind, "df": df_val, "stat_value": stat_val, "reported_op": op, "reported_p": p_val, "computed_p_min": p_min, "computed_p_max": p_max, "decision_reversal": rev}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no}))
    return atoms, []

def scan_table_and_stats(artifacts: Mapping[str, bytes]) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    """Run GRIM, table arithmetic, and statcheck probes across all .tex and .csv artifacts."""
    atoms, obs = [], []
    for rel_path in sorted(artifacts):
        if rel_path.casefold().endswith((".tex", ".csv")):
            for fn in (scan_grim_inconsistencies, scan_table_arithmetic, scan_statcheck_intervals):
                a_list, o_list = fn(rel_path, artifacts[rel_path]); atoms.extend(a_list); obs.extend(o_list)
    return atoms, obs
