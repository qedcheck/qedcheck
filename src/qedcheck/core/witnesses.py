from __future__ import annotations

from bisect import bisect_left
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from typing import Any

from .schema import SourceLocator


@dataclass(frozen=True)
class MonotoneWitness:
    pairs: tuple[Any, Any]
    indices: tuple[int, int]
    x_tokens: tuple[str, str]
    y_tokens: tuple[str, str]
    gap: Fraction
    margin: Fraction
    repeated_input: bool = False


@dataclass(frozen=True)
class AffineHelly3Witness:
    kind: str
    pairs: tuple[Any, ...]
    indices: tuple[int, ...]
    x_tokens: tuple[str, ...]
    y_tokens: tuple[str, ...]
    side: str
    lambda_1: Fraction
    lambda_2: Fraction
    lambda_3: Fraction
    gap: Fraction
    margin: Fraction


@dataclass(frozen=True)
class UpperClipWitness:
    pairs: tuple[Any, Any]
    indices: tuple[int, int]
    v_tokens: tuple[str, str]
    x_tokens: tuple[str, str]
    y_tokens: tuple[str, str]
    anchor: str
    margin: Fraction
    axis_locators: tuple[SourceLocator, ...] = ()


@dataclass(frozen=True)
class DuplicateWitness:
    values_a: tuple[Any, ...]
    values_b: tuple[Any, ...]
    src_locators: tuple[SourceLocator, ...]
    dst_locators: tuple[SourceLocator, ...]
    x_tokens: tuple[str, ...]
    y_tokens: tuple[str, ...]
    exact_digest: str


@dataclass(frozen=True, slots=True)
class _Pt:
    idx: int
    x: Fraction
    y: Fraction
    x_tok: str
    y_tok: str
    raw: Any
    v: Fraction | None = None
    v_tok: str | None = None
    axis_loc: SourceLocator | None = None


def _tok(value: Any) -> tuple[str, Fraction]:
    return (str(value), value) if isinstance(value, Fraction) else ((s := str(value).strip()), Fraction(s))


def _eps(eps: Any) -> Fraction:
    val = Fraction(eps)
    if val < 0:
        raise ValueError("E_NEGATIVE_TOLERANCE")
    return val


def _parse(item: Any, idx: int) -> _Pt:
    if hasattr(item, "src") and hasattr(item, "dst"):
        sl, dl = getattr(item.src, "locator", None), getattr(item.dst, "locator", None)
        xt = sl.raw_token if sl is not None else str(getattr(item.src, "raw_token", ""))
        yt = dl.raw_token if dl is not None else str(getattr(item.dst, "raw_token", ""))
        vt = getattr(item, "x_token", None)
        vs = str(vt).strip() if vt is not None else None
        return _Pt(idx, Fraction(xt), Fraction(yt), xt, yt, item,
                   Fraction(vs) if vs is not None else None, vs, getattr(item, "src_axis_locator", None))
    if isinstance(item, Mapping):
        xt, xf = _tok(item["x"])
        yt, yf = _tok(item["y"])
        vt = item.get("v", item.get("x_token"))
        vs, vf = _tok(vt) if vt is not None else (None, None)
        return _Pt(idx, xf, yf, xt, yt, item, vf, vs, item.get("axis_locator"))
    if isinstance(item, (tuple, list)) and len(item) >= 2:
        if len(item) == 2:
            xt, xf = _tok(item[0])
            yt, yf = _tok(item[1])
            return _Pt(idx, xf, yf, xt, yt, item)
        vs, vf = _tok(item[0])
        xt, xf = _tok(item[1])
        yt, yf = _tok(item[2])
        ax = item[3] if len(item) > 3 and isinstance(item[3], SourceLocator) else None
        return _Pt(idx, xf, yf, xt, yt, item, vf, vs, ax)
    raise TypeError("E_UNSUPPORTED_WITNESS_PAIR")


def extract_monotone_witness(pairs: Sequence[Any], eps: Any = Fraction(1, 1000)) -> MonotoneWitness | None:
    two_eps = 2 * _eps(eps)
    pts = [_parse(item, i) for i, item in enumerate(pairs)]
    if len(pts) < 2:
        return None
    ordered = sorted(pts, key=lambda p: (p.x, -p.y, p.idx))
    best_p, best = ordered[0], None
    for cur in ordered[1:]:
        gap = best_p.y - cur.y
        if gap > two_eps:
            cand = (gap, -best_p.idx, -cur.idx, best_p, cur)
            if best is None or cand[:3] > best[:3]:
                best = cand
        if cur.y > best_p.y:
            best_p = cur
    if best is None:
        return None
    gap, _, _, p, q = best
    return MonotoneWitness((p.raw, q.raw), (p.idx, q.idx), (p.x_tok, q.x_tok),
                           (p.y_tok, q.y_tok), gap, gap - two_eps, p.x == q.x)


def _cross(a: _Pt, b: _Pt, c: _Pt) -> Fraction:
    return (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x)


def _push(hull: list[_Pt], pt: _Pt, lower: bool, idx_list: list[int] | None = None, idx: int = 0) -> None:
    while len(hull) >= 2 and (_cross(hull[-2], hull[-1], pt) <= 0 if lower else _cross(hull[-2], hull[-1], pt) >= 0):
        hull.pop()
        if idx_list is not None:
            idx_list.pop()
    hull.append(pt)
    if idx_list is not None:
        idx_list.append(idx)


def _build_hull(pts: list[_Pt], *, lower: bool) -> tuple[list[_Pt], list[int]]:
    hull, indices = [], []
    for i, pt in enumerate(pts):
        _push(hull, pt, lower, indices, i)
    return hull, indices


def _bridge_without(pts: list[_Pt], hull: list[_Pt], hull_idx: list[int], k: int, *, lower: bool) -> tuple[_Pt, _Pt] | None:
    q_x = pts[hull_idx[k]].x
    start, end = (hull_idx[k - 1] + 1 if k > 0 else 0), (hull_idx[k + 1] if k + 1 < len(hull) else len(pts))
    h = list(hull[:k])
    for i in range(start, end):
        if i != hull_idx[k]:
            _push(h, pts[i], lower)
    for j in range(k + 1, len(hull)):
        _push(h, hull[j], lower)
        if j > k + 1 and len(h) >= 2 and h[-2] is hull[j - 1] and h[-1] is hull[j]:
            h.extend(hull[j + 1:])
            break
    pos = bisect_left([pt.x for pt in h], q_x)
    return (h[pos - 1], h[pos]) if 0 < pos < len(h) and h[pos - 1].x < q_x < h[pos].x else None


def extract_affine_helly3_witness(pairs: Sequence[Any], eps: Any = Fraction(1, 1000)) -> AffineHelly3Witness | None:
    two_eps = 2 * _eps(eps)
    pts = [_parse(item, i) for i, item in enumerate(pairs)]
    if len(pts) < 2:
        return None
    groups: dict[Fraction, list[_Pt]] = {}
    for pt in pts:
        groups.setdefault(pt.x, []).append(pt)
    xs = sorted(groups)
    min_pts = [min(groups[x], key=lambda p: (p.y, p.idx)) for x in xs]
    max_pts = [max(groups[x], key=lambda p: (p.y, -p.idx)) for x in xs]
    best_triple = None
    if len(xs) >= 3:
        lo_hull, lo_idx = _build_hull(min_pts, lower=True)
        hi_hull, hi_idx = _build_hull(max_pts, lower=False)
        lk = hk = 0
        for q_i in range(1, len(xs) - 1):
            qx, q_max, q_min = xs[q_i], max_pts[q_i], min_pts[q_i]
            while lk + 1 < len(lo_hull) and lo_hull[lk + 1].x <= qx:
                lk += 1
            while hk + 1 < len(hi_hull) and hi_hull[hk + 1].x <= qx:
                hk += 1
            for hull, h_idx, k, lower, q_pt, side in (
                (lo_hull, lo_idx, lk, True, q_max, "upper"),
                (hi_hull, hi_idx, hk, False, q_min, "lower"),
            ):
                pr = ((hull[k], hull[k + 1]) if hull[k].x < qx < hull[k + 1].x
                      else (_bridge_without(min_pts if lower else max_pts, hull, h_idx, k, lower=lower)
                            if hull[k].x == qx and q_max.y > q_min.y else None))
                if pr is None:
                    continue
                p, r = pr
                l1, l3 = (r.x - q_pt.x) / (r.x - p.x), (q_pt.x - p.x) / (r.x - p.x)
                raw_gap = q_pt.y - l1 * p.y - l3 * r.y
                gap = raw_gap if side == "upper" else -raw_gap
                if gap > two_eps and (best_triple is None or gap > best_triple[0]):
                    best_triple = (gap, side, l1, l3, p, q_pt, r)
    if best_triple is not None:
        gap, side, l1, l3, p, q, r = best_triple
        return AffineHelly3Witness("affine_triple", (p.raw, q.raw, r.raw), (p.idx, q.idx, r.idx),
                                   (p.x_tok, q.x_tok, r.x_tok), (p.y_tok, q.y_tok, r.y_tok),
                                   side, l1, Fraction(1), l3, gap, gap - two_eps)
    best_dup = max(((hi.y - lo.y, hi, lo) for lo, hi in zip(min_pts, max_pts) if hi.y - lo.y > two_eps),
                   key=lambda item: item[0], default=None)
    if best_dup is None:
        return None
    dgap, hi, lo = best_dup
    return AffineHelly3Witness("repeated_input", (hi.raw, lo.raw), (hi.idx, lo.idx), (hi.x_tok, lo.x_tok),
                               (hi.y_tok, lo.y_tok), "repeated", Fraction(1), Fraction(1), Fraction(0), dgap, dgap - two_eps)


def extract_upper_clip_witness(pairs: Sequence[Any], eps: Any = Fraction(1, 10000), anchor: Any = "1") -> UpperClipWitness | None:
    tol, (anchor_str, anchor_frac) = _eps(eps), _tok(anchor)
    pts = [pt for i, item in enumerate(pairs) if (pt := _parse(item, i)).v is not None]
    if len(pts) < 2:
        return None
    by_v: dict[Fraction, list[_Pt]] = {}
    for pt in pts:
        by_v.setdefault(pt.v, []).append(pt)  # type: ignore[arg-type]
    best_p, best_pair = None, None
    for v_val in sorted(by_v):
        grp = by_v[v_val]
        if best_p is not None and best_p[0] > 0:
            a_margin, p = best_p
            for q in grp:
                b_margin = abs(q.y - anchor_frac) - tol
                if b_margin > 0:
                    cand = (min(a_margin, b_margin), -p.idx, -q.idx, p, q)
                    if best_pair is None or cand[:3] > best_pair[:3]:
                        best_pair = cand
        for pt in grp:
            a_margin = abs(pt.y - pt.x) - tol
            if best_p is None or a_margin > best_p[0]:
                best_p = (a_margin, pt)
    if best_pair is None:
        return None
    margin, _, _, p, q = best_pair
    return UpperClipWitness((p.raw, q.raw), (p.idx, q.idx), (p.v_tok or "", q.v_tok or ""),
                            (p.x_tok, q.x_tok), (p.y_tok, q.y_tok), anchor_str, margin,
                            tuple(loc for loc in (p.axis_loc, q.axis_loc) if loc is not None))


def extract_duplicate_witness(values_a: Sequence[Any], values_b: Sequence[Any]) -> DuplicateWitness | None:
    if not values_a or len(values_a) != len(values_b):
        return None
    src_locs, dst_locs, x_toks, y_toks = [], [], [], []
    for left, right in zip(values_a, values_b):
        ll = getattr(left, "locator", left if isinstance(left, SourceLocator) else None)
        rl = getattr(right, "locator", right if isinstance(right, SourceLocator) else None)
        xt, yt = (ll.raw_token if ll is not None else str(left).strip()), (rl.raw_token if rl is not None else str(right).strip())
        if Fraction(xt) != Fraction(yt):
            return None
        if ll is not None:
            src_locs.append(ll)
        if rl is not None:
            dst_locs.append(rl)
        x_toks.append(xt); y_toks.append(yt)
    return DuplicateWitness(tuple(values_a), tuple(values_b), tuple(src_locs), tuple(dst_locs),
                            tuple(x_toks), tuple(y_toks), sha256("\0".join(x_toks).encode("utf-8")).hexdigest())


__all__ = [
    "AffineHelly3Witness", "DuplicateWitness", "MonotoneWitness", "UpperClipWitness",
    "extract_affine_helly3_witness", "extract_duplicate_witness",
    "extract_monotone_witness", "extract_upper_clip_witness",
]
