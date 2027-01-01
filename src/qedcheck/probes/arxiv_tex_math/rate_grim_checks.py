from __future__ import annotations

from fractions import Fraction
from hashlib import sha256
import math
import re
from typing import Any, Mapping

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from .table_stats_checks import _GRIM_N_HDR_RE, _INT_N_END, _TOTAL_HDR_RE, _atom_hash, _dec_places, _header_group, _parse_tables, _strip_tex_comment

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_EXCL_RE = re.compile(
    r"\b(?:weighted|adjusted|pooled|meta|change|delta|increase|decrease|reduction|improvement|"
    r"drop|gain|ci|confidence|mean|average|avg|std|sd|se|sem|median|iqr|accuracy|f1|auc|auroc|"
    r"bleu|rouge|recall|precision|ndcg|mrr|nominal|alpha|type[\s-]*i|fpr|fdr|within|agree|"
    r"recovers?|recovery|spread|threshold|upper\s+limit|lower\s+limit|clopper|bound|interval|"
    r"bootstrap|costs?|prices?|revenues?|budgets?|expenses?|expenditures?|spending|fees?|salaries|"
    r"salary|incomes?|profits?|savings?|latenc(?:y|ies)|runtimes?|durations?|throughputs?|"
    r"memor(?:y|ies)|bandwidth)\b|(?:increas|decreas|reduc|improv|declin)(?:e|ed|es|ing)\s+(?:by|from)\b|"
    r"\b(?:reduced|decreased|declined|dropped|changed|gained|fell)\s+by\b|"
    r"\b(?:relative|fold|percent(?:age)?)\s+(?:increase|decrease|reduction|change|drop|gain)\b|"
    r"pass@\d+|hit@\d+|±|\\pm",
    re.I,
)
_TBL_EXCL_RE = re.compile(r"\b(?:rate|share|proportion|distribution|composition|yield|survival|purity|utilization|porosity|inflation|wt)\b|%\s+of\s+total", re.I)
_DFLIP_HDR_RE = re.compile(r"(?:\\dflip\b|\bdflip\b)", re.I)
_RATE_CONFIG_HDR_RE = re.compile(r"\b(?:fraction|ratio|training|samples?|epochs?|steps?|params?|size|tokens?|shots?|budget|cost)\b", re.I)
_PROSE_LEVEL_EXCL_RE = re.compile(
    r"(?:\bwt\s*(?:\\?%|(?:was|is|of)\b)|\bporosity\s*(?:was|is|of|=|:)|"
    r"\binflation\s*(?:rate\s+)?(?:was|is|of|=|:)|"
    r"\b(?:gpu|cpu|memory|disk|resource\s+)?utilization\s*(?:was|is|of|=|:|averaged|reached)|"
    r"\bkm\s+share\b|\bkaplan[\s-]*meier\b|"
    r"\bpurity\s*(?:was|is|of|=|:)|\byield\s*(?:was|is|of|=|:))",
    re.I,
)
_SAMPLE_WORD = r"(?:patients|participants|subjects|samples|cases|individuals|respondents|trials|enrolled)\b"
_OF_N_PAT = rf"\bof\s+(?P<n2>\d{{1,4}}){_INT_N_END}\s+{_SAMPLE_WORD}"
_OF_N_AFTER_RE = re.compile(rf"^\s*\\?%\s*(?:[\$}}]\s*){{0,2}}\(?\s*{_OF_N_PAT}")
_FRAC_BEFORE_RE = re.compile(
    rf"(?<![\w.,/])(?P<num>\d{{1,4}})\s*(?P<sep>/|\s+of\s+)\s*(?P<den>\d{{1,4}}){_INT_N_END}"
    rf"(?P<sw>\s+{_SAMPLE_WORD})?\s*(?:\$|\}})?\s*\(?\s*\$?\s*$",
    re.I,
)
_FRAC_DATE_PFX_RE = re.compile(r"\b(?:on|dated|date|by)\s*$", re.I)
_FRAC_QUAL_PFX_RE = re.compile(r"\b(?:ratio|scale|allocation|odds|dose|factor)(?:\s+(?:of|is)\s*|\s*[:=]\s*)?\s*\$?\s*$", re.I)
_PLAIN_PCT_RE = re.compile(r"^\+?\d+(?:\.\d+)?$")
_VS_RE = re.compile(r"\b(?:vs\.?|versus)\b", re.I)
_THRESH_PFX_RE = re.compile(r"(?:\b(?:exceeds?|exceeding|below|above|under|over|at\s+least|at\s+most|span|spans?|spanning)\b|[<>]=?|\\(?:ge|le|geq|leq|geqslant|leqslant))\s*(?:\\textbf\{|\$)?\s*$", re.I)
_EXPLICIT_FRAC_AFTER_RE = re.compile(r"^\s*\}?\s*\$?\s*\(\s*(?:\\texttt\s*\{\s*|\$)?\d+\s*/\s*\d+")
_RANGE_AFTER_RE = re.compile(r"^\s*\}?\s*\$?\s*(?:--|[\u2013\u2014]|\bto\b)\s*(?:\$|\d)")
_N_PAT = rf"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{{\s*[Nn]\s*\}}|(?<![A-Za-z0-9_\\])[Nn])\s*\$?\s*=\s*(?P<n>\d{{1,4}}){_INT_N_END}|{_OF_N_PAT})"
_PCT_PAT = r"(?<!\[)(?P<pct>\d{1,2}\.\d{1,4})\s*(?:\\?%)"
_MID_NP = r"(?P<mid>(?:(?!(?<![Aa]vg)\.\s)[^;:\[\]\n]){0,48}?)"
_MID_PN = r"(?P<mid>(?:(?!(?<![Aa]vg)\.\s)[^;:,.\[\]\n]){0,32}?)"
_RATE_PROSE_RES = (
    re.compile(rf"{_N_PAT}{_MID_NP}{_PCT_PAT}"),
    re.compile(rf"{_PCT_PAT}{_MID_PN}{_N_PAT}"),
)
_SUBGROUP_SHARE_RE = re.compile(r"^\(\s*\$?\s*[Nn]\s*=\s*\d+\s*\$?\s*,\s*\d+(?:\.\d+)?\s*\\?%\s*\)$")


def check_rate_grim(n_val: int, pct_tok: str) -> dict[str, Any] | None:
    """Return impossibility witness if pct_tok (%) has no integer numerator under declared N."""
    tok = pct_tok.strip()
    d = _dec_places(tok)
    if n_val < 2 or n_val > 500 or d < 1 or n_val >= (10 ** (d + 2)) // 2:
        return None
    pct_f = Fraction(tok)
    if pct_f <= 0 or pct_f >= 100:
        return None
    half_ulp = Fraction(1, 2 * 10**d)
    lo = n_val * (pct_f - half_ulp) / 100
    hi = n_val * (pct_f + half_ulp) / 100
    k_lo = math.floor(lo)
    if not (k_lo < lo and hi < k_lo + 1):
        return None
    k_hi = k_lo + 1
    return {
        "n": n_val,
        "pct": tok,
        "decimals": d,
        "half_ulp_pct": str(half_ulp),
        "k_interval_lo": str(lo),
        "k_interval_hi": str(hi),
        "nearest_low_k": k_lo,
        "nearest_low_pct": f"{100.0 * k_lo / n_val:.{d}f}",
        "nearest_high_k": k_hi,
        "nearest_high_pct": f"{100.0 * k_hi / n_val:.{d}f}",
    }


def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, ext_id: str, line_no: int, start: int, end: int, raw_token: str, key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, file_sha, ext_id, coord=f"L{line_no}@{start}:{end}", series_key=key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token:
        raise ValueError("E_RATE_GRIM_LOCATOR_MISMATCH")
    return loc


def _emit_rate_atom(rel_path: str, loc_n: SourceLocator, loc_p: SourceLocator, witness: dict[str, Any]) -> EvidenceAtom:
    aid = "rgrim-" + _atom_hash(rel_path, loc_n.coord, loc_p.coord, witness["n"], witness["pct"])
    return EvidenceAtom(
        aid,
        "GRIM_RATE_INCONSISTENCY",
        _T5,
        (loc_n,),
        (loc_p,),
        metrics=witness,
        basis="fact",
        payload={
            "claim_id": aid,
            "rel_path": rel_path,
            "assumption": "integer numerator under declared N with standard half-ULP decimal rounding",
            **witness,
        },
    )


def _extract_pct_tok(cell: Any) -> str:
    if not cell.had_pct or not cell.locator or cell.had_dollar:
        return ""
    raw = cell.raw_token.strip() if cell.raw_token else ""
    if raw:
        return raw.lstrip("+") if _PLAIN_PCT_RE.fullmatch(raw) else ""
    if cell.val is None:
        return ""
    cand = cell.text.strip()
    cand = cand[:-2].strip() if cand.endswith(r"\%") else (cand[:-1].strip() if cand.endswith("%") else cand)
    return cand.lstrip("+") if _PLAIN_PCT_RE.fullmatch(cand) else ""


def _is_column_share(rows: tuple[tuple[Any, ...], ...], nj: int, pj: int) -> bool:
    explicit_total: int | None = None
    pairs: list[tuple[int, str, Fraction]] = []
    for row in rows:
        if row and _TOTAL_HDR_RE.fullmatch(row[0].text.strip()):
            if nj < len(row) and row[nj].raw_token and row[nj].raw_token.strip().isdigit():
                explicit_total = int(row[nj].raw_token.strip())
            continue
        if nj >= len(row) or pj >= len(row) or not row[nj].locator:
            continue
        ntok = row[nj].raw_token.strip() if row[nj].raw_token else ""
        ptok = _extract_pct_tok(row[pj]) if ntok.isdigit() else ""
        if not ntok.isdigit() or (n_r := int(ntok)) <= 0 or not ptok:
            continue
        pairs.append((n_r, ptok, Fraction(ptok)))
    if len(pairs) < 2:
        return False
    n_total = explicit_total if (explicit_total and explicit_total > 0) else sum(n_r for n_r, _, _ in pairs)
    if n_total <= 0:
        return False
    matches = sum(
        1 for n_r, ptok, pct_f in pairs
        if abs(Fraction(100 * n_r, n_total) - pct_f) <= Fraction(1, 2 * 10**_dec_places(ptok)) + Fraction(1, 20)
    )
    return matches >= 2


def _frac_valid(fm: re.Match[str], before_seg: str) -> bool:
    num_s, den_s = fm.group("num"), fm.group("den")
    num, den = int(num_s), int(den_s)
    if num > den or den <= 0:
        return False
    # Unlabelled slash fractions must not be academic years, zero-padded dates, or ratios.
    if fm.group("sep").strip() == "/" and not fm.group("sw"):
        if 1900 <= num < 2100 and (den == num + 1 or den == (num % 100) + 1):
            return False
        if (num == 24 and den == 7) or re.fullmatch(r"0\d+", num_s):
            return False
        pfx = before_seg[:fm.start()]
        if _FRAC_DATE_PFX_RE.search(pfx) or _FRAC_QUAL_PFX_RE.search(pfx):
            return False
    return True


def _resolve_denominator(text: str, match: re.Match[str]) -> tuple[int, int, bool]:
    # Prefer an explicit local subgroup denominator; otherwise fall back to the matched outer N.
    a0 = match.end("pct")
    am = _OF_N_AFTER_RE.match(text[a0:a0 + 64])
    if am is not None:
        s, e = a0 + am.start("n2"), a0 + am.end("n2")
        return s, e, True
    b0 = max(0, match.start("pct") - 48)
    bseg = text[b0:match.start("pct")]
    fms = list(_FRAC_BEFORE_RE.finditer(bseg))
    if fms:
        fm = fms[-1]
        if _frac_valid(fm, bseg):
            return b0 + fm.start("den"), b0 + fm.end("den"), True
    ng = "n" if match.group("n") is not None else "n2"
    return match.start(ng), match.end(ng), False


def scan_rate_grim_inconsistencies(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    """Scan .tex, .csv, and .txt/.pdf_pages.txt for percentage/sample-size rate-GRIM incompatibilities."""
    low = rel_path.casefold()
    if not low.endswith((".tex", ".csv", ".txt")):
        return []
    atoms: list[EvidenceAtom] = []
    seen: set[tuple[str, str]] = set()
    for tbl in _parse_tables(rel_path, raw_bytes):
        n_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text)]
        if not n_cols:
            continue
        n_col_set = set(n_cols)
        ncols = max((len(tbl.headers), *(len(r) for r in tbl.rows)), default=0)
        pct_cols = {j for j in range(ncols) if any(j < len(row) and _extract_pct_tok(row[j]) for row in tbl.rows)}
        outcome_pct_cols = {j for j in pct_cols if j >= len(tbl.headers) or not _RATE_CONFIG_HDR_RE.search(tbl.headers[j].text)}
        right_pairs = sum(j + 1 in n_col_set for j in outcome_pct_cols)
        left_pairs = sum(j - 1 in n_col_set for j in outcome_pct_cols)
        metric_first = right_pairs > left_pairs
        for pj in range(ncols):
            if pj in n_col_set:
                continue
            hdr = tbl.headers[pj].text if pj < len(tbl.headers) else ""
            if _EXCL_RE.search(hdr) or _TBL_EXCL_RE.search(hdr) or _DFLIP_HDR_RE.search(hdr):
                continue
            tag = _header_group(hdr)
            tagged = [j for j in n_cols if tag and _header_group(tbl.headers[j].text) == tag]
            if len(tagged) == 1:
                nj = tagged[0]
            elif tag and any(_header_group(tbl.headers[j].text) for j in n_cols):
                continue
            else:
                nj = pj + 1 if metric_first and pj + 1 in n_col_set else max((j for j in n_cols if j < pj), default=(n_cols[0] if len(n_cols) == 1 else None))
            if nj is None or _is_column_share(tbl.rows, nj, pj):
                continue
            for row in tbl.rows:
                if nj >= len(row) or pj >= len(row) or not row[nj].raw_token or not row[nj].locator or not row[nj].raw_token.strip().isdigit():
                    continue
                if any("±" in c.text or r"\pm" in c.text for c in row):
                    continue
                pct_tok = _extract_pct_tok(row[pj])
                if not pct_tok:
                    continue
                if witness := check_rate_grim(int(row[nj].raw_token.strip()), pct_tok):
                    key = (row[nj].locator.coord, row[pj].locator.coord)
                    if key not in seen:
                        seen.add(key)
                        atoms.append(_emit_rate_atom(rel_path, row[nj].locator, row[pj].locator, witness))

    if low.endswith((".tex", ".txt")):
        is_tex = low.endswith(".tex")
        ext_id = "tex_line_v1" if is_tex else "code_line_v1"
        file_sha = sha256(raw_bytes).hexdigest()
        for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
            if raw_line.startswith(("# source_pdf=", "# page_uris=", "%% PAGE ")):
                continue
            text = _strip_tex_comment(raw_line) if is_tex else raw_line
            for pat in _RATE_PROSE_RES:
                for m in pat.finditer(text):
                    # Resolve local subgroup denominator first; weak level phrases apply only to outer-N matches.
                    ds, de, is_local = _resolve_denominator(text, m)
                    # Bound exclusion check to enclosing clause and reject relative-change/estimator terms.
                    pre_seg = re.split(r"[.;\n]", text[:m.start()])[-1][-64:]
                    post_seg = re.split(r"[.;\n]", text[m.end():])[0][:28]
                    local_ctx = pre_seg + " " + m.group(0) + " " + post_seg
                    if _EXCL_RE.search(local_ctx) or (not is_local and _PROSE_LEVEL_EXCL_RE.search(local_ctx)):
                        continue
                    # Reject bracketed CI endpoints like [20.0%, 68.4%].
                    before_pct = text[max(0, m.start("pct") - 24):m.start("pct")]
                    if "[" in before_pct and "]" not in before_pct.split("[")[-1]:
                        continue
                    # For outer N, reject competing N= assignments, parenthetical jumps, and multi-arm vs. contrasts.
                    if not is_local and (re.search(r"(?<![A-Za-z0-9_\\])[Nn]\s*=", m.group("mid")) or re.search(r"\).*?\(", m.group("mid"))):
                        continue
                    if not is_local and (_VS_RE.search(m.group("mid")) or _VS_RE.search(text[max(0, m.start("pct") - 16):m.start("pct")])):
                        continue
                    # Reject explicit percentage ranges, trailing (k/M), and comparison cutoffs.
                    pct_after = text[m.end("pct"):m.end("pct") + 32].lstrip().lstrip("\\").lstrip("%")
                    if _RANGE_AFTER_RE.match(pct_after) or _EXPLICIT_FRAC_AFTER_RE.match(pct_after):
                        continue
                    if _THRESH_PFX_RE.search(text[max(0, m.start("pct") - 36):m.start("pct")]):
                        continue
                    # Reject subgroup-share parentheticals like ($n=246$, 17.6\%) where n is a numerator.
                    if m.start() > 0 and text[m.start() - 1] == "(" and m.end() < len(text) and text[m.end()] == ")":
                        if _SUBGROUP_SHARE_RE.fullmatch(text[m.start() - 1:m.end() + 1]):
                            continue
                    ntok, ptok = text[ds:de], m.group("pct")
                    if not (witness := check_rate_grim(int(ntok), ptok)):
                        continue
                    loc_n = _line_loc(rel_path, raw_bytes, file_sha, ext_id, line_no, ds, de, ntok, f"{rel_path}:L{line_no}:rgrim_n")
                    loc_p = _line_loc(rel_path, raw_bytes, file_sha, ext_id, line_no, m.start("pct"), m.end("pct"), ptok, f"{rel_path}:L{line_no}:rgrim_p")
                    key = (loc_n.coord, loc_p.coord)
                    if key not in seen:
                        seen.add(key)
                        atoms.append(_emit_rate_atom(rel_path, loc_n, loc_p, witness))
    return atoms


def scan_rate_grim(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    out: list[EvidenceAtom] = []
    for rel_path in sorted(artifacts):
        out.extend(scan_rate_grim_inconsistencies(rel_path, artifacts[rel_path]))
    return out
