from __future__ import annotations

from fractions import Fraction
import math
import re
from typing import Any

__all__ = [
    "is_non_arithmetic_mean", "is_normal_z_declared", "is_continuous_grim_header", "is_continuous_grim_prose",
    "parse_caption_n_pct", "caption_says_all_pct", "scalar_null_beta", "table_captions", "table_multiplicity_notes",
    "t_pvalue", "t_upper_tail", "t_lower_tail", "f_pvalue", "chi2_pvalue", "t_tail_intervals",
    "ci_normal_z_declared", "caption_combined_n",
    "_FWER_MULT_RE", "_FDR_MULT_RE", "_POSTHOC_MULT_RE", "_UNADJ_STAT_RE", "_GRIM_UNIT_RE",
    "_TEX_BLK_PFX", "_TEX_CUT_RE", "_TEX_STOP_RE", "_stat_clause_ctx",
]

_FPMIN, _CF_EPS = 1.0e-300, 3.0e-14
_UNADJ_PAT = r"\b(?:unadjusted|uncorrected|raw\s+p|pre-?(?:correction|adjustment)|without\s+(?:(?:any|multiplicity|p-?value)\s+)?(?:correction|adjustment))\b"
_UNADJ_STAT_RE = re.compile(_UNADJ_PAT, re.I)
_CONT_OVR_RE = re.compile(_UNADJ_PAT + r"|\b(?:separate(?:ly)?|independent(?:ly)?)\b", re.I)
_CONT_CUE_RE = re.compile(r"^(?:lastly|finally|similarly|likewise|furthermore|moreover|in\s+addition|additionally|by\s+contrast|in\s+contrast|conversely|however|meanwhile|next|second(?:ly)?|third(?:ly)?)\b(?!-)", re.I)
_ABBR_END_RE = re.compile(r"(?:\b(?:et\s+al|fig|figs|tab|sec|eq|ref|refs|vs|e\.g|i\.e|cf|ca|approx|avg|std|no|vol|pp|dr|prof|mr|mrs|ms|jr|sr))\.\Z", re.I)
_CONTRAST_SPLIT_RE = re.compile(r"(?:[,;]\s*|\s+\b)whereas\b|[,;]\s*(?:while|but)\b", re.I)
_SENT_END_RE = re.compile(r"[.!?][\"'\])]*(?:\s+|$)")
_FWER_MULT_RE = re.compile(
    r"\b(?:tukey(?:'s|\u2019s)?|hsd|bonferroni|holm|scheff[eé]|dunnett|[sš]id[aá]k|games[\s-]*howell|post[\s-]*hoc|"
    r"family[\s-]*wise\s+error|fwer|hommel|simes)\b", re.I)
_FDR_MULT_RE = re.compile(
    r"\b(?:fdr|benjamini|hochberg|by[\s-]*adjusted|p[._\s-]*(?:adj|corr|adjusted|corrected)|"
    r"(?:adjusted|corrected)\s+p\b|q\s*=|q[\s-]*values?|false\s+discovery\s+rate)\b", re.I)
_POSTHOC_MULT_RE = re.compile(
    r"\b(?:dunn(?:'s|\u2019s)?\s+test|nemenyi(?:'s|\u2019s)?|conover(?:'s|\u2019s)?|newman[\s-]*keuls|"
    r"duncan(?:'s|\u2019s)?\s+(?:test|multiple|range)|westfall[\s-]*young|permutation[\s-]*adjusted)\b", re.I)
_MULT_ANY_RE = re.compile(f"(?:{_FWER_MULT_RE.pattern})|(?:{_FDR_MULT_RE.pattern})|(?:{_POSTHOC_MULT_RE.pattern})", re.I)
_TEX_BLK_PFX = (r"\begin", r"\end", r"\section", r"\subsection", r"\subsubsection", r"\paragraph", r"\item", r"\hline", r"\toprule", r"\midrule", r"\bottomrule")
_TEX_STOP_RE = re.compile(r"\\(?:begin|end|caption)\s*\{|\\(?:section|subsection|subsubsection|paragraph|item|hline|toprule|midrule|bottomrule)\b")
_TEX_CUT_RE = re.compile(r"\\(?:begin|end)\s*\{[^}]*\}|\\caption\s*\{")

_NON_ARITH_MEAN_RE = re.compile(r"\b(?:geometric|harmonic|weighted|trimmed|winsorized)\s+(?:mean|avg\.?|average|s\.?d\.?|std\.?(?:\s*dev\.?)?|stdev|standard\s+deviation)\b", re.I)
_GRIM_UNIT_RE = re.compile(
    r"(?i:\b(?:tokens?|hours?|hrs?|ms|seconds?|secs?|mb|gb|kb|tb|db|dbm|usd|cost|loss|latency|rate|ratio|score|percent|pct|"
    r"rounds?|accuracy|acc|auc|f1|bleu|rouge|perplexity|ppl|rmse|mae|mse|throughput|fps|runtime|mhz|ghz|khz|hz|continuous|"
    r"minutes?|mins?|kg|g|mg|ug|cm|mm|km|ml|liters?|meters?|metres?|weights?|heights?|distances?|durations?|temperatures?|"
    r"speeds?|velocities|concentrations?|doses?|pressures?|prices?|revenues?|incomes?|response\s+times?|reaction\s+times?)\b|"
    r"\b(?:mmhg|bpm|kcal)\b|\b(?:geometric|harmonic|trimmed|winsorized|weighted)\s+(?:mean|avg\.?|average)\b|%|\(\s*years?\s*\)|\bmean\b[^.;()\n]{0,24}?\b\d+(?:\.\d+)?\s+years?\b|\$(?=\s*\d))|"
    r"(?-i:\\\$|\(\s*V\s*\)|(?<![A-Za-z])pH(?![A-Za-z])|(?<![A-Za-z])mmol\s*/\s*[Ll](?![A-Za-z])|"
    r"(?:°|\\(?:textdegree|circ|degree)\s*\}?)\s*C\b|\d(?:\.\d+)?\s+\$?V(?![A-Za-z]))"
)
_CS_UNITS_RE = re.compile(r"(?<![A-Za-z])pH(?![A-Za-z])|(?<![A-Za-z])mmol\s*/\s*[Ll](?![A-Za-z])|(?:°|\\(?:textdegree|circ|degree)\s*\}?)\s*C\b")
_HDR_YEARS_RE = re.compile(r"\([^()]*\byears?\b[^()]*\)", re.I)
_YEARS_AFTER_RE = re.compile(r"[\s$}\]]*years?\b", re.I)
_VOLT_AFTER_RE = re.compile(r"[\s$}]*\$?\s*V(?![A-Za-z])")
_NORMAL_Z_DECL_RE = re.compile(r"\b(?:z[\s-]*(?:interval|score|ci|based)|normal\s+(?:approx|ci|interval)|1\.96)\b", re.I)
_CAP_WEIGHTED_RE = re.compile(r"\bweighted\s+(?:percent(?:age)?s?|proportions?|rates?|shares?)\b", re.I)
_CAP_UNWEIGHTED_RE = re.compile(r"\bunweighted\s+percent(?:age)?s?\b", re.I)
_CAP_N1_RE = re.compile(r"\b(?:uses?|using|based\s+on|out\s+of|denominator(?:\s+of)?)\s+N\s*=\s*(\d+)", re.I)
_CAP_N2_RE = re.compile(r"\bN\s*=\s*(\d+)\s+(?:evaluable|valid|available|eligible|analyzed|analysed)\b", re.I)
_CAP_ALL_PCT_RE = re.compile(r"\ball\s+(?:reported\s+)?percentages?\b", re.I)
_TABLE_ENV_RE = re.compile(r"\\(begin|end)\{(table\*?)\}")
_TAB_ENV_RE = re.compile(r"\\(begin|end)\{(tabular\*?|tabularx|longtable)\}")
_UPPER_TAILS_RE = re.compile(r"(?:upper|right)[\s-]*(?:tailed|sided)", re.I)
_LOWER_TAILS_RE = re.compile(r"(?:lower|left)[\s-]*(?:tailed|sided)", re.I)
_ONE_TAILS_RE = re.compile(r"one[\s-]*(?:tailed|sided)", re.I)
_TWO_TAILS_RE = re.compile(r"two[\s-]*(?:tailed|sided)", re.I)


def _nz(v: float) -> float: return _FPMIN if abs(v) < _FPMIN else v
def is_non_arithmetic_mean(text: str) -> bool: return bool(_NON_ARITH_MEAN_RE.search(text))
def is_normal_z_declared(text: str) -> bool: return bool(_NORMAL_Z_DECL_RE.search(text))


def ci_normal_z_declared(ci_hdr: str, caption: str) -> bool:
    t_pat = r"\b(?:t[\s-]*based|t[\s-]*dist(?:ribution)?|student(?:'s)?[\s-]+t)\b"
    if re.search(t_pat, ci_hdr, re.I) or re.search(t_pat, caption, re.I):
        return False
    cap_z = re.search(r"(?:\bz[\s-]*(?:interval|based)\b|\bnormal\s+(?:approx|ci|interval)\b|(?<![\d.])1\.96(?!\d)|\bnormal\s+95\s*\\?%\s*ci\b)", caption, re.I)
    return bool(is_normal_z_declared(ci_hdr) or cap_z)


def caption_combined_n(caption: str) -> bool:
    return bool(re.search(r"\b(?:across\s+(?:both|all)\s+(?:arms|groups)|combined)\b", caption, re.I))
def caption_says_all_pct(caption: str) -> bool: return bool(_CAP_ALL_PCT_RE.search(caption))


def is_continuous_grim_header(hdr: str) -> bool:
    return bool(_GRIM_UNIT_RE.search(hdr) or _HDR_YEARS_RE.search(hdr) or _CS_UNITS_RE.search(hdr))


def is_continuous_grim_prose(line: str, match_start: int, match_end: int, mean_end: int, sd_end: int | None = None) -> bool:
    # Restrict unit windows to the enclosing sentence/clause so trailing units in the next sentence never leak.
    lefts = [m.end() for m in re.finditer(r"(?:[.;!?](?!\d)|\n)", line[:match_start])]
    lo = lefts[-1] if lefts else 0
    rm = re.search(r"(?:[.;!?](?!\d)|\n)", line[match_end:])
    hi = match_end + rm.start() if rm else len(line)
    seg = line[lo:hi]
    if re.search(r"\b(?:mmhg|bpm|kcal)\b", seg, re.I) or _CS_UNITS_RE.search(seg):
        return True
    if _YEARS_AFTER_RE.match(line[mean_end:min(hi, mean_end + 24)]) or _VOLT_AFTER_RE.match(line[mean_end:min(hi, mean_end + 24)]):
        return True
    return bool(sd_end is not None and _VOLT_AFTER_RE.match(line[sd_end:min(hi, sd_end + 24)]))


def parse_caption_n_pct(caption: str) -> tuple[bool, int | None]:
    weighted = bool(_CAP_WEIGHTED_RE.search(caption)) and not _CAP_UNWEIGHTED_RE.search(caption)
    m = _CAP_N1_RE.search(caption) or _CAP_N2_RE.search(caption)
    return weighted, int(m.group(1)) if m else None


def scalar_null_beta(text: str) -> Fraction | None:
    sci = r"(?:\s*(?:\\(?:times|cdot)|[*x×])\s*10\s*\^\s*(?:\{\s*(?P<exp>[+-]?\d{1,2})\s*\}|(?P<exp2>[+-]?\d))|[eE](?P<eexp>[+-]?\d{1,2}))"
    m = re.search(r"\bH\s*_?\s*\{?\s*0\s*\}?\s*[:=]\s*(?:\\beta|β|beta)(?![0-9A-Za-z_])\s*=\s*(?P<b>[+-]?\d+(?:\.\d+)?(?:\s*/\s*[+-]?\d+)?)(?:" + sci + ")?", text, re.I)
    if m is None:
        return None
    after = text[m.end():]
    if after and not (after[0].isspace() or after[0] in ",;)}]$%&" or (after[0] == "." and (len(after) == 1 or not after[1].isdigit()))):
        return None
    rest = after.lstrip()
    if rest.startswith("."):
        rest = rest[1:].lstrip()
    if re.match(r"^(?:\\(?:times|cdot|ast)\b|[*+^/-])", rest) or re.match(r"[\s,;]*(?:\\beta|β|beta)\s*\d*\s*=", rest, re.I):
        return None
    exp_s = m.group("exp") if m.group("exp") is not None else (m.group("exp2") if m.group("exp2") is not None else m.group("eexp"))
    try:
        val = Fraction(re.sub(r"\s+", "", m.group("b")))
        if exp_s is not None:
            exp = int(exp_s)
            return None if abs(exp) > 12 else val * (Fraction(10) ** exp)
        return val
    except (ValueError, ZeroDivisionError):
        return None


def _brace_inner(text: str, pos: int) -> tuple[int, int] | None:
    while pos < len(text) and text[pos].isspace(): pos += 1
    if pos >= len(text) or text[pos] != "{": return None
    depth, start = 1, pos + 1
    pos = start
    while pos < len(text) and depth > 0:
        if text[pos] == "\\" and pos + 1 < len(text): pos += 2; continue
        depth += (1 if text[pos] == "{" else -1 if text[pos] == "}" else 0); pos += 1
    return (start, pos - 1) if depth == 0 else None


def _paired_spans(pattern: re.Pattern[str], text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    stack: list[tuple[int, str]] = []
    for m in pattern.finditer(text):
        if m.group(1) == "begin":
            stack.append((m.end(), m.group(2)))
        elif stack and stack[-1][1] == m.group(2):
            s, _ = stack.pop()
            spans.append((s, m.start()))
    return spans


def table_captions(text: str) -> list[tuple[int, int, str]]:
    out = []
    for content_s, content_e in _paired_spans(_TABLE_ENV_RE, text):
        cap = ""
        for cm in re.finditer(r"\\caption\s*", text[content_s:content_e]):
            bs = _brace_inner(text, content_s + cm.end())
            if bs is not None and content_s + bs[0] >= content_s and bs[1] <= content_e:
                cap = text[bs[0]:bs[1]]
                break
        out.append((content_s, content_e, cap))
    return out


def table_multiplicity_notes(lines: list[str]) -> list[tuple[int, int, str]]:
    joined = "\n".join(lines)
    starts, pos = [], 0
    for ln in lines:
        starts.append(pos); pos += len(ln) + 1
    bounds = (*starts[1:], len(joined) + 1)
    tab_spans = _paired_spans(_TAB_ENV_RE, joined)
    notes = []
    for content_s, content_e in _paired_spans(_TABLE_ENV_RE, joined):
        pieces, cursor = [], content_s
        for ts, te in sorted(tab_spans):
            if te <= content_s or ts >= content_e: continue
            if ts > cursor: pieces.append((cursor, min(ts, content_e)))
            cursor = max(cursor, min(te, content_e))
        if cursor < content_e: pieces.append((cursor, content_e))
        good = []
        for ps, pe in pieces:
            for a, b in zip(starts, bounds):
                s, e = max(ps, a), min(pe, b)
                seg = joined[s:e].strip() if s < e else ""
                if seg and _MULT_ANY_RE.search(seg) and not _UNADJ_STAT_RE.search(seg): good.append(seg)
        # Promote only trailing-zone multicolumn footnotes with explicit footnote phrasing.
        mc_pat = r"\\multicolumn\s*\{[^{}]*\}\s*\{[^{}]*\}\s*"
        for ts, te in tab_spans:
            a0, b0 = max(ts, content_s), min(te, content_e)
            if a0 >= b0:
                continue
            seg_t = joined[a0:b0]
            for cm in re.finditer(mc_pat, seg_t):
                bs = _brace_inner(seg_t, cm.end())
                if bs is None:
                    continue
                inner, tail, q, ok_tail = seg_t[bs[0]:bs[1]], seg_t[bs[1] + 1:], 0, True
                while q < len(tail):
                    if (m2 := re.match(r"\s+|\\\\(?:\s*\[[^\]]*\])?|\\(?:bottomrule|hline|midrule|toprule)\b", tail[q:])):
                        q += m2.end(); continue
                    if (m3 := re.match(r"\\cline\s*", tail[q:])) and (bc := _brace_inner(tail, q + m3.end())) is not None:
                        q = bc[1] + 1; continue
                    if (m4 := re.match(r"\\multicolumn\s*", tail[q:])):
                        qq, ok_m = q + m4.end(), True
                        for _ in range(3):
                            bg = _brace_inner(tail, qq)
                            if bg is None: ok_m = False; break
                            qq = bg[1] + 1
                        if ok_m:
                            q = qq; continue
                    ok_tail = False; break
                plain = re.sub(r"\\(?:emph|textbf|textit|text|mathrm)\s*\{", " ", inner).lstrip(" ${")
                if ok_tail and re.match(r"(?:note\b|all\s+p-?values\b|p-?values\s+are\b)", plain, re.I) and _MULT_ANY_RE.search(inner) and not _UNADJ_STAT_RE.search(inner):
                    good.append(inner)
        if good: notes.append((content_s, content_e, " ".join(good)))
    return notes


def _local_stat_clause(text: str, start: int, end: int) -> str:
    lo, hi, n, clp = start, end, len(text), False
    for _ in range(80):
        if lo <= 0 or (ch := text[lo - 1]) in ")[];\n" or (ch == "." and not (0 < lo - 1 < n - 1 and text[lo - 2].isdigit() and text[lo].isdigit())) or (ch == "(" and clp): break
        clp, lo = clp or ch == "(", lo - 1
    for _ in range(40):
        if hi >= n or text[hi] in "()[];\n" or (text[hi] == "." and not (0 < hi < n - 1 and text[hi - 1].isdigit() and text[hi + 1].isdigit())): break
        hi += 1
    return text[lo:hi]


def _stat_clause_ctx(lines: list[str], idx: int, target: str, start: int, end: int, *, stop_fn: Any, cut_re: re.Pattern[str] | None = None, cur_stop: bool = False) -> str:
    nxt_t = (" " + lines[idx + 1].lstrip()) if (not target[end:].strip() and idx + 1 < len(lines) and not stop_fn(lines[idx + 1])) else ""
    local, post = _local_stat_clause(target, start, end), (pm.group(0) if (pm := re.match(r"^(?:[^,;\n.]|\.(?=\d))*", (target[end:] + nxt_t)[:40])) else "")
    if _UNADJ_STAT_RE.search(post) or _FWER_MULT_RE.search(local) or _UNADJ_STAT_RE.search(local):
        return (target[start:end] + post) if _UNADJ_STAT_RE.search(post) else local
    cuts = list(cut_re.finditer(target, 0, start)) if cut_re else []
    cut_pos, prev_parts, sent_breaks = (cuts[-1].end() if cuts else 0), [], 0
    if not cuts and not cur_stop:
        for j in range(idx - 1, max(-1, idx - 9), -1):
            if stop_fn(lines[j]) or not (s := lines[j].strip()): break
            if "\\multicolumn" in s: continue
            prev_parts.append(s); sent_breaks += sum(1 for m in _SENT_END_RE.finditer(s) if not _ABBR_END_RE.search(s[:m.start() + 1]))
            if sent_breaks >= 2: break
    lead = (" ".join(reversed(prev_parts)) + " ") if prev_parts else ""
    para, abs_s, abs_e, breaks = lead + target[cut_pos:], len(lead) + start - cut_pos, len(lead) + end - cut_pos, [0]
    for m in _SENT_END_RE.finditer(para, 0, abs_s):
        if not (para[p := m.start()] == "." and ((p + 1 < len(para) and para[p + 1].isdigit()) or _ABBR_END_RE.search(para[:p + 1]))): breaks.append(m.end())
    cur_s = breaks[-1]
    pre = para[cur_s:abs_s]
    cs = list(_CONTRAST_SPLIT_RE.finditer(pre)); pre = pre[cs[-1].start():] if cs else pre
    pre = pre[sc + 1:] if (sc := pre.rfind(";")) >= 0 and _CONT_OVR_RE.search(pre[sc + 1:]) else pre
    if _FWER_MULT_RE.search(pre) or _POSTHOC_MULT_RE.search(pre) or _UNADJ_STAT_RE.search(pre): return pre + target[start:end]
    if len(breaks) >= 2 and _CONT_CUE_RE.match(pre.lstrip()) and not _CONT_OVR_RE.search(para[cur_s:abs_e] + post):
        ps = para[breaks[-2]:cur_s]
        adj_prev = _FWER_MULT_RE.search(ps) or _FDR_MULT_RE.search(ps) or _POSTHOC_MULT_RE.search(ps)
        if adj_prev and not _UNADJ_STAT_RE.search(ps): return ps + pre + target[start:end]
    if _FDR_MULT_RE.search(local) or _POSTHOC_MULT_RE.search(local): return local
    return pre + target[start:end] if (_FDR_MULT_RE.search(pre) or _POSTHOC_MULT_RE.search(pre)) else local


def _betacf(a: float, b: float, x: float) -> float:
    qab, qap, qam, c = a + b, a + 1.0, a - 1.0, 1.0
    h = d = 1.0 / _nz(1.0 - qab * x / qap)
    for m in range(1, 301):
        m2, delta = 2 * m, 1.0
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)), -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d, c = 1.0 / _nz(1.0 + aa * d), _nz(1.0 + aa / c); delta = d * c; h *= delta
        if abs(delta - 1.0) <= _CF_EPS: break
    return h


def _reg_inc_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0 or x >= 1.0: return 0.0 if x <= 0.0 else 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x))
    return min(1.0, max(0.0, bt * _betacf(a, b, x) / a if x < (a + 1.0) / (a + b + 2.0) else 1.0 - bt * _betacf(b, a, 1.0 - x) / b))


def _reg_upper_gamma(a: float, x: float) -> float:
    if x <= 0.0: return 1.0
    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1.0:
        term = total = 1.0 / a; ap = a
        for _ in range(1, 10000):
            ap += 1.0; term *= x / ap; total += term
            if abs(term) <= abs(total) * _CF_EPS: break
        return min(1.0, max(0.0, 1.0 - total * math.exp(log_pref)))
    b, c, d = x + 1.0 - a, 1.0 / _FPMIN, 1.0 / _nz(x + 1.0 - a)
    h = d
    for i in range(1, 10000):
        an = -i * (i - a); b += 2.0
        d, c = 1.0 / _nz(an * d + b), _nz(b + an / c); delta = d * c; h *= delta
        if abs(delta - 1.0) <= _CF_EPS: break
    return min(1.0, max(0.0, math.exp(log_pref) * h))


def t_pvalue(t_abs: float, df: float) -> float:
    if df <= 0.0: raise ValueError("E_NONPOSITIVE_DF")
    return 1.0 if (ta := abs(t_abs)) == 0.0 else _reg_inc_beta(0.5 * df, 0.5, 0.0 if ta > 1.0e150 else df / (df + ta * ta))


def t_upper_tail(x: float, df: float) -> float:
    return 0.5 * t_pvalue(x, df) if x >= 0.0 else 1.0 - 0.5 * t_pvalue(-x, df)


def t_lower_tail(x: float, df: float) -> float:
    return 1.0 - 0.5 * t_pvalue(x, df) if x >= 0.0 else 0.5 * t_pvalue(-x, df)


def f_pvalue(f_val: float, df1: float, df2: float) -> float:
    if df1 <= 0.0 or df2 <= 0.0 or f_val < 0.0: raise ValueError("E_INVALID_F_DOMAIN")
    return 1.0 if f_val == 0.0 else _reg_inc_beta(0.5 * df2, 0.5 * df1, df2 / (df2 + df1 * f_val))


def chi2_pvalue(x2: float, df: float) -> float:
    if df <= 0.0 or x2 < 0.0: raise ValueError("E_INVALID_CHI2_DOMAIN")
    return 1.0 if x2 == 0.0 else _reg_upper_gamma(0.5 * df, 0.5 * x2)


def t_tail_intervals(local_clause: str, stat_val: float, hu_stat: float, df: float) -> list[tuple[float, float, float]] | None:
    if _TWO_TAILS_RE.search(local_clause):
        return None
    lo_s, hi_s = stat_val - hu_stat, stat_val + hu_stat
    if _UPPER_TAILS_RE.search(local_clause):
        return [(t_upper_tail(hi_s, df), t_upper_tail(lo_s, df), t_upper_tail(stat_val, df))]
    if _LOWER_TAILS_RE.search(local_clause):
        return [(t_lower_tail(lo_s, df), t_lower_tail(hi_s, df), t_lower_tail(stat_val, df))]
    if _ONE_TAILS_RE.search(local_clause):
        return [
            (t_upper_tail(hi_s, df), t_upper_tail(lo_s, df), t_upper_tail(stat_val, df)),
            (t_lower_tail(lo_s, df), t_lower_tail(hi_s, df), t_lower_tail(stat_val, df)),
        ]
    return None
