from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from fractions import Fraction
import re
from typing import Any

from ...core.schema import JsonRecord, SourceLocator


class ColumnRole(str, Enum):
    AXIS = "AXIS"
    MEASURE = "MEASURE"
    SUMMARY = "SUMMARY"
    UNCERTAINTY = "UNCERTAINTY"
    SAMPLE_COUNT = "SAMPLE_COUNT"
    IDENTIFIER = "IDENTIFIER"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ColumnView(JsonRecord):
    block_id: str
    col: str
    col_idx: int
    role: ColumnRole
    header_text: str = ""
    banner_text: str = ""
    unit_token: str | None = None
    condition_tokens: tuple[str, ...] = ()
    sample_count: int | None = None
    axis_col: str | None = None
    data_rows: tuple[int, ...] = ()
    numeric_count: int = 0
    col_fingerprint: str = ""
    header_locators: tuple[SourceLocator, ...] = ()
    value_role: str = ""


@dataclass(frozen=True)
class TableBlock(JsonRecord):
    block_id: str
    filename: str
    file_sha256: str
    sheet_name: str
    xml_path: str
    xml_sha256: str
    r0: int
    r1: int
    c0: int
    c1: int
    header_rows: tuple[int, ...] = ()
    data_rows: tuple[int, ...] = ()
    banner: str = ""
    axis_col: str | None = None
    columns: dict[str, ColumnView] = field(default_factory=dict)
    header_locators: tuple[SourceLocator, ...] = ()
    axis_locators: tuple[SourceLocator, ...] = ()
    ambiguous_segmentation: bool = False
    axis_header: str = ""


@dataclass(frozen=True)
class ComparabilityWitness(JsonRecord):
    status: str
    src_block_id: str
    dst_block_id: str
    axis_aligned: bool
    header_compatible: bool
    src_banner: str
    dst_banner: str
    src_header_locators: tuple[SourceLocator, ...] = ()
    dst_header_locators: tuple[SourceLocator, ...] = ()
    reason: str = ""
    reason_code: str = ""
    src_value_roles: tuple[str, ...] = ()
    dst_value_roles: tuple[str, ...] = ()
    src_conditions: tuple[str, ...] = ()
    dst_conditions: tuple[str, ...] = ()


def extract_value_role(text: str) -> str:
    text = re.sub(r"[-_\s]+", " ", text.casefold())
    text = re.sub(r"\b(?:time|duration|\d+)\s*[\[(]?\s*min\b", "", text)
    for role, pattern in (("ABS_MAX", r"abs(?:olute)?\.? max(?:imum)?"), ("MAX_LIMIT", r"max(?:imum)?|upper limit"),
                          ("MIN_LIMIT", r"min(?:imum)?|lower limit"), ("TYPICAL", r"typ(?:ical)?"),
                          ("SIMULATED", r"simulat(?:ed|ion)|in silico"), ("OBSERVED", r"observed|measured|experimental")):
        if re.search(rf"\b(?:{pattern})\b", text):
            return role
    return ""


def extract_operating_conditions(text: str, extra_tokens: tuple[str, ...] = ()) -> frozenset[str]:
    text = re.sub(r"\s+", " ", text.lower().replace("−", "-").replace("µ", "u"))
    num = r"([+-]?(?:\d+(?:\.\d+)?|\.\d+))"
    temps = r"(?<![\w.])" + num + r"\s*(?:(?:°|deg)\s*)?([ck])\b"
    result = {"temp:" + n + u for n, u in re.findall(temps, text)}
    result.update("ph:" + n for n in re.findall(r"\bph\s*[:=]?\s*" + num, text))
    for domain in re.findall(r"\b(?:in[- ]vitro|in[- ]vivo|ex[- ]vivo|in[- ]silico|simulat(?:ed|ion)|experimental|bench)\b", text):
        domain = "simulated" if domain == "simulation" else "experimental" if domain == "bench" else domain
        result.add("domain:" + re.sub("[- ]", "_", domain))
    for mode in re.findall(r"\b(?:tx|rx|transmit|receive|forward|reverse|(?:open|closed)[- ]loop|cw|pulsed)\b", text):
        result.add("mode:" + {"transmit": "tx", "receive": "rx"}.get(mode, re.sub("[- ]", "_", mode)))
    for n, unit in re.findall(r"(?<![\w.])" + num + r"\s*([munp]?[va])\b", text):
        result.add("bias:" + n + unit)
    for n, unit in re.findall(r"@\s*" + num + r"\s*([a-z%]+)", text):
        if unit not in ("c", "k", "degc", "deg") and not re.fullmatch("[munp]?[va]", unit):
            result.add("at:" + n + unit)
    for token in extra_tokens:
        if clean := "_".join(token.lower().split()):
            result.update(extract_operating_conditions(token) or {"cond:" + clean})
    return frozenset(result)


def _qualifiers(block: TableBlock, col: str) -> tuple[str, frozenset[str]]:
    cv = block.columns.get(col)
    if cv is None:
        return extract_value_role(block.banner), extract_operating_conditions(block.banner)
    text = " ".join(filter(None, (cv.header_text, cv.banner_text, block.banner)))
    role = cv.value_role.strip().upper() or extract_value_role(text)
    return role, extract_operating_conditions(text, cv.condition_tokens)


def _incompatible(a: frozenset[str], b: frozenset[str], src: ColumnView | None, dst: ColumnView | None) -> bool:
    for cv, other in ((src, b), (dst, a)):
        if cv and cv.condition_tokens and not extract_operating_conditions("", cv.condition_tokens) <= other:
            return True
    for prefix in ("temp:", "domain:", "mode:", "ph:", "bias:", "at:", "cond:"):
        left, right = ({q for q in side if q.startswith(prefix)} for side in (a, b))
        if left != right and (prefix in ("temp:", "domain:", "mode:", "cond:") or left and right and left.isdisjoint(right)):
            return True
    return False


_CONC_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*(nM|nm|µM|uM|mM|pM|fM|M|pA|nA|µA|uA|mV|V|Hz|kHz|ms|mins?|s|hr|h|%)\b"
)
_UNIT_RE = re.compile(
    r"(?<![A-Za-z])(nM|nm|µM|uM|mM|pM|fM|pA|nA|µA|uA|mV|Hz|kHz|ms|mins?)(?![A-Za-z])"
)
_MUTANT_RE = re.compile(r"\b([A-Z]\d{1,4}[A-Za-z*]+)\b")
_DEL_RE = re.compile(r"(Δ[A-Za-z0-9-]+|\b(?:WT|wild-?type|KO|knockout|mock|control|ctrl|empty|vector)\b)", re.I)
_COND_RE = re.compile(
    r"\b(unstimulated|stimulated|oleoyl-?coa|pip2|activation|inactivation|block|release|"
    r"halothane|isoflurane|sevoflurane|linoleic|washout|vehicle|baseline|alone)\b", re.I
)
_CHAN_RE = re.compile(r"\b([A-Za-z]{2,8}[-_]?\d+(?:\.\d+)?|Puf\d+|Ccr4-Not|MBP)\b")
_N_RE = re.compile(r"(?:\b|[(])n\s*=\s*(\d+)")
_GENERIC_COL_RE = re.compile(r"^(?:repeat|rep|trial|sample|col|series|run)\s*\d*$|^n\s*=\s*\d+$", re.I)


def _norm_unit(unit: str) -> str:
    return unit.replace("µ", "u")


_PAREN_UNIT_RE = re.compile(r"[\(\[]\s*([A-Za-z\u00b5\u03bc%°/]{1,10})\s*[\)\]]")
_EXTRA_UNIT_RE = re.compile(r"(?<![A-Za-z])(secs?|hrs?|degC|kDa)(?![A-Za-z])")
_PAREN_SPAN_RE = re.compile(r"[\(\[][^\)\]]*[\)\]]")


def _hdr_units_and_qty(hdr: str) -> tuple[frozenset[str], str]:
    clean = (hdr or "").replace("\xa0", " ").strip()
    if not clean or _GENERIC_COL_RE.match(clean):
        return frozenset(), ""
    units = {_norm_unit(m.group(1)).replace("\u03bc", "u") for rx in (_UNIT_RE, _EXTRA_UNIT_RE, _PAREN_UNIT_RE) for m in rx.finditer(clean)}
    return frozenset(units), _PAREN_SPAN_RE.sub("", clean).strip().casefold()


def _hdr_conflict(ha: str, hb: str, tag: str) -> str | None:
    su, sq = _hdr_units_and_qty(ha)
    du, dq = _hdr_units_and_qty(hb)
    if su and du and not (su & du):
        return f"{tag}_unit_conflict:{sorted(su)}!={sorted(du)}"
    return f"{tag}_header_conflict:{sq}!={dq}" if sq and dq and sq != dq else None


def extract_semantic_tokens(text: str) -> dict[str, frozenset[str]]:
    clean = (text or "").replace("\xa0", " ").strip()
    if not clean:
        return {k: frozenset() for k in ("units", "concs", "mutants", "conditions", "channels", "sample_n")}
    units = {_norm_unit(m.group(1)) for m in _UNIT_RE.finditer(clean)}
    concs = set()
    for val, unit in _CONC_RE.findall(clean):
        nu = _norm_unit(unit)
        units.add(nu)
        concs.add(f"{val}:{nu}")
    mutants = {m.group(1).casefold() for m in _MUTANT_RE.finditer(clean)}
    mutants |= {m.group(1).casefold().replace("-", "") for m in _DEL_RE.finditer(clean)}
    return {
        "units": frozenset(units), "concs": frozenset(concs), "mutants": frozenset(mutants),
        "conditions": frozenset(m.group(1).casefold().replace("-", "") for m in _COND_RE.finditer(clean)),
        "channels": frozenset(m.group(1).casefold() for m in _CHAN_RE.finditer(clean)),
        "sample_n": frozenset(_N_RE.findall(clean)),
    }


def _header_quantity_set(block: TableBlock, cols: tuple[str, ...]) -> frozenset[str]:
    return frozenset(hdr.casefold() for col in cols if (cv := block.columns.get(col)) is not None
                     and (hdr := (cv.header_text or "").replace("\xa0", " ").strip()) and not _GENERIC_COL_RE.match(hdr))


def evaluate_comparability(src_block: TableBlock, dst_block: TableBlock, matched_cols: tuple[tuple[str, str], ...],
                           *, axis_aligned: bool, reason_override: str = "") -> ComparabilityWitness:
    src_banner, dst_banner = src_block.banner or "", dst_block.banner or ""
    src_cols, dst_cols = tuple(a for a, _ in matched_cols), tuple(b for _, b in matched_cols)
    src_hdrs = " ".join(filter(None, [src_banner, *(_header_quantity_set(src_block, src_cols))]))
    dst_hdrs = " ".join(filter(None, [dst_banner, *(_header_quantity_set(dst_block, dst_cols))]))
    if not axis_aligned:
        return ComparabilityWitness("REFUSED", src_block.block_id, dst_block.block_id, False, False, src_banner,
                                    dst_banner, src_block.header_locators, dst_block.header_locators,
                                    reason_override or "Axis alignment refused (missing or disjoint sampling grid).")
    src_roles, dst_roles, src_conds, dst_conds, refused = set(), set(), set(), set(), []
    for ca, cb in matched_cols:
        ra, sa = _qualifiers(src_block, ca)
        rb, sb = _qualifiers(dst_block, cb)
        src_roles.add(ra)
        dst_roles.add(rb)
        src_conds.update(sa)
        dst_conds.update(sb)
        role_conflict = ra != rb and {ra, rb} != {"", "OBSERVED"}
        if role_conflict or _incompatible(sa, sb, src_block.columns.get(ca), dst_block.columns.get(cb)):
            refused.append(f"{ca}->{cb}")
    evidence = dict(src_value_roles=tuple(sorted(src_roles - {""})), dst_value_roles=tuple(sorted(dst_roles - {""})),
                    src_conditions=tuple(sorted(src_conds)), dst_conditions=tuple(sorted(dst_conds)))
    if refused:
        code = "INCOMPATIBLE_CONDITION_OR_VALUE_ROLE"
        return ComparabilityWitness("REFUSED", src_block.block_id, dst_block.block_id, True, False, src_banner,
                                    dst_banner, src_block.header_locators, dst_block.header_locators,
                                    code + ":" + ",".join(refused), code, **evidence)
    st, dt = extract_semantic_tokens(src_hdrs), extract_semantic_tokens(dst_hdrs)
    conflicts: list[str] = []
    for dim in ("units", "concs", "mutants", "conditions", "channels", "sample_n"):
        sv, dv = st[dim], dt[dim]
        if sv and dv and not (sv & dv):
            conflicts.append(f"{dim}_conflict:{sorted(sv)}!={sorted(dv)}")
    for ca, cb in matched_cols:
        ha = src_block.columns[ca].header_text if ca in src_block.columns else ""
        hb = dst_block.columns[cb].header_text if cb in dst_block.columns else ""
        if (c := _hdr_conflict(ha, hb, f"col:{ca}->{cb}")) is not None:
            conflicts.append(c)
    if not conflicts:
        s_ax = src_block.axis_header or (src_block.columns[src_block.axis_col].header_text if src_block.axis_col in src_block.columns else "")
        d_ax = dst_block.axis_header or (dst_block.columns[dst_block.axis_col].header_text if dst_block.axis_col in dst_block.columns else "")
        if (c := _hdr_conflict(s_ax, d_ax, "axis")) is not None:
            conflicts.append(c)
    if not conflicts and src_banner.strip() and dst_banner.strip():
        s_clean = src_banner.replace("\xa0", " ").strip().casefold()
        d_clean = dst_banner.replace("\xa0", " ").strip().casefold()
        if s_clean != d_clean and not (st["concs"] or st["mutants"] or st["conditions"]) and not (dt["concs"] or dt["mutants"] or dt["conditions"]):
            conflicts.append(f"banner_mismatch:{s_clean}!={d_clean}")
    if conflicts:
        return ComparabilityWitness("CONTESTED", src_block.block_id, dst_block.block_id, True, False, src_banner,
                                    dst_banner, src_block.header_locators, dst_block.header_locators, ";".join(conflicts), **evidence)
    return ComparabilityWitness("ESTABLISHED", src_block.block_id, dst_block.block_id, True, True, src_banner,
                                dst_banner, src_block.header_locators, dst_block.header_locators,
                                reason_override or "Axis and semantic header scopes are compatible.", **evidence)


@dataclass(frozen=True)
class BlockEntry:
    wb: Any
    sheet: Any
    doi: str
    block: TableBlock
    measures: dict[str, dict[int, Any]]
    axis_rows: tuple[tuple[int, Fraction, Any], ...]


def _add_pair_hits(pair_hits, entries, plist, enforce_same_doi: bool, exact_floor: int = 0) -> None:
    for p in range(len(plist)):
        ei, ca = plist[p]
        for q in range(p + 1, len(plist)):
            ej, cb = plist[q]
            if ei != ej and (not enforce_same_doi or entries[ei].doi == entries[ej].doi):
                cur = pair_hits[(ei, ej)]
                cur[(ca, cb)] = max(cur[(ca, cb)], exact_floor) if exact_floor else cur[(ca, cb)] + 1


def shortlist_block_pairs(entries: list[BlockEntry], *, enforce_same_doi: bool = False):
    token_df: dict[str, int] = defaultdict(int)
    col_tokens: list[tuple[int, str, set[str]]] = []
    fp_groups: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for ei, ent in enumerate(entries):
        for col, vec in ent.measures.items():
            toks = {c.raw_v for c in vec.values()}
            col_tokens.append((ei, col, toks))
            fp_groups[ent.block.columns[col].col_fingerprint].append((ei, col))
            for tok in toks:
                token_df[tok] += 1
    freq_cap = max(32, len(col_tokens) // 4)
    postings: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for ei, col, toks in col_tokens:
        rare = [t for t in toks if token_df[t] <= freq_cap]
        for tok in (rare if len(rare) >= 2 else [t for t in toks if t not in {"0", "1", "-1"}][:64] or list(toks)):
            postings[tok].append((ei, col))
    pair_hits: dict[tuple[int, int], dict[tuple[str, str], int]] = defaultdict(lambda: defaultdict(int))
    max_post = max(64, len(col_tokens) // 2)
    for plist in postings.values():
        if 2 <= len(plist) <= max_post:
            _add_pair_hits(pair_hits, entries, plist, enforce_same_doi)
    for plist in fp_groups.values():
        if len(plist) >= 2:
            _add_pair_hits(pair_hits, entries, plist, enforce_same_doi, exact_floor=2)
    return pair_hits


def align_block_rows(a: BlockEntry, b: BlockEntry, min_rows: int, axis_cache: dict[int, Any] | None = None):
    if (a.block.axis_col is not None) != (b.block.axis_col is not None):
        return None
    if a.block.axis_col is None:
        n = min(len(a.block.data_rows), len(b.block.data_rows))
        return [(a.block.data_rows[k], b.block.data_rows[k], None, None) for k in range(n)] if n >= min_rows else None
    if min(len(a.axis_rows), len(b.axis_rows)) < min_rows:
        return None
    swapped = len(a.axis_rows) > len(b.axis_rows)
    small, large = (b, a) if swapped else (a, b)
    large_map = axis_cache.get(id(large)) if axis_cache is not None else None
    if large_map is None:
        large_map = defaultdict(list)
        for idx, (r, fv, cell) in enumerate(large.axis_rows):
            large_map[fv].append((idx, r, cell))
        if axis_cache is not None:
            axis_cache[id(large)] = large_map
    used, hits = {}, []
    for r, fv, cell in small.axis_rows:
        if (lst := large_map.get(fv)) and (pos := used.get(fv, 0)) < len(lst):
            used[fv] = pos + 1
            idx_l, rl, cell_l = lst[pos]
            hits.append((idx_l, rl, r, cell_l, cell) if swapped else (0, r, rl, cell, cell_l))
    if swapped:
        hits.sort(key=lambda item: item[0])
    return [(ra, rb, ca, cb) for _, ra, rb, ca, cb in hits] if len(hits) >= min_rows else None
