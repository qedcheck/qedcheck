from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Mapping, Sequence
import math, re
from typing import Any

from ...vector_panels import extract_vector_panels

_SIM_RE = re.compile(r"simul|monte\s+carlo|empirical|\bmc\b", re.I)
_ANAL_RE = re.compile(r"analyt|theor|exact|closed-form|asymptot|bound", re.I)
_ALPHA_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_CURVE_POINT_CAP, _MAX_CHAIN_PROBES = 2000, 2_000_000

def _r3(val: Any) -> float:
    return 0.0 if (v := round(float(val), 3)) == 0.0 else v

def _rgb_tuple(color: Any) -> tuple[float, float, float] | None:
    if color is None or isinstance(color, bool):
        return None
    if isinstance(color, (int, float)):
        vals: tuple[float, float, float] = (float(color),) * 3
    elif isinstance(color, Sequence) and not isinstance(color, (str, bytes)):
        nums = [float(x) for x in color if isinstance(x, (int, float)) and not isinstance(x, bool)]
        if len(nums) == 1:
            vals = (nums[0], nums[0], nums[0])
        elif len(nums) == 3:
            vals = (nums[0], nums[1], nums[2])
        elif len(nums) == 4:
            c, m, y, k = nums
            vals = ((1.0 - c) * (1.0 - k), (1.0 - m) * (1.0 - k), (1.0 - y) * (1.0 - k))
        else:
            return None
    else:
        return None
    return tuple(max(0.0, min(1.0, v)) for v in vals) if all(math.isfinite(v) for v in vals) else None  # type: ignore[return-value]

def _fmt_color(rgb: tuple[float, float, float]) -> str:
    return f"{_r3(rgb[0]):.3f},{_r3(rgb[1]):.3f},{_r3(rgb[2]):.3f}"

def _is_white(rgb: tuple[float, float, float] | None) -> bool:
    return rgb is not None and all(c >= 0.98 for c in rgb)

def _pick_color(obj: Mapping[str, Any]) -> str:
    stroke, fill = bool(obj.get("stroke", True)), bool(obj.get("fill", False))
    sc, nsc = _rgb_tuple(obj.get("stroking_color")), _rgb_tuple(obj.get("non_stroking_color"))
    if stroke and sc is not None and (not fill or nsc is None or _is_white(nsc) or max(sc) - min(sc) >= 1e-3):
        return _fmt_color(sc)
    return _fmt_color(nsc) if (fill and nsc is not None) else (_fmt_color(sc) if sc is not None else (_fmt_color(nsc) if nsc is not None else "0.000,0.000,0.000"))

def _downsample_pts(pts: Sequence[Sequence[float]], cap: int = _CURVE_POINT_CAP) -> list[list[float]]:
    if len(pts) <= cap:
        return [[_r3(p[0]), _r3(p[1])] for p in pts]
    step = (len(pts) - 1) / (cap - 1)
    return [[_r3(pts[i][0]), _r3(pts[i][1])] for i in [round(k * step) for k in range(cap - 1)] + [len(pts) - 1]]

def _box_metrics(obj: Mapping[str, Any]) -> tuple[float, float, float, float, float, float] | None:
    pts = obj.get("pts") or ()
    if {"x0", "x1", "top", "bottom"} <= obj.keys():
        x0, x1, top, bottom = float(obj["x0"]), float(obj["x1"]), float(obj["top"]), float(obj["bottom"])
    elif pts:
        xs, ys = [float(p[0]) for p in pts], [float(p[1]) for p in pts]
        x0, x1, top, bottom = min(xs), max(xs), min(ys), max(ys)
    else:
        return None
    w, h = abs(float(obj.get("width", x1 - x0))), abs(float(obj.get("height", bottom - top)))
    return (x0, x1, top, bottom, w, h) if all(math.isfinite(v) for v in (x0, x1, top, bottom, w, h)) else None

def _is_thin_axis_rule_curve(cv: Mapping[str, Any]) -> bool:
    bm = _box_metrics(cv)
    return bm is not None and min(bm[4], bm[5]) <= 3.0 and max(bm[4], bm[5]) >= 10.0 and (len(cv.get("pts") or ()) <= 6 or (bool(cv.get("fill")) and not cv.get("stroke", True)))

def _is_closed_axis_box(chain: Sequence[tuple[float, float]]) -> bool:
    return len(chain) == 5 and math.hypot(chain[0][0] - chain[-1][0], chain[0][1] - chain[-1][1]) <= 0.15 and all(min(abs(b[0] - a[0]), abs(b[1] - a[1])) <= 0.15 for a, b in zip(chain, chain[1:]))

def _chain_lines_checked(lines_by_color: Mapping[str, list[tuple[tuple[float, float], tuple[float, float]]]]) -> tuple[list[dict[str, Any]], bool]:
    curves, probes = [], 0
    for color, segs in sorted(lines_by_color.items()):
        grid: dict[tuple[int, int], dict[int, None]] = {}
        keys = [((math.floor(s0[0] * 8.0), math.floor(s0[1] * 8.0)), (math.floor(s1[0] * 8.0), math.floor(s1[1] * 8.0))) for s0, s1 in segs]
        for idx, (k0, k1) in enumerate(keys):
            grid.setdefault(k0, {})[idx] = None
            grid.setdefault(k1, {})[idx] = None
        used = [False] * len(segs)
        for i, (s0, s1) in enumerate(segs):
            if used[i]:
                continue
            used[i] = True
            k0, k1 = keys[i]
            grid[k0].pop(i, None)
            grid[k1].pop(i, None)
            chain: deque[tuple[float, float]] = deque((s0, s1))
            for forward in (True, False):
                while True:
                    tip = chain[-1] if forward else chain[0]
                    gx, gy, best = math.floor(tip[0] * 8.0), math.floor(tip[1] * 8.0), None
                    for dx in (-1, 0, 1):
                        for dy in (-1, 0, 1):
                            for j in grid.get((gx + dx, gy + dy), ()):
                                if best is not None and j >= best[0]:
                                    break
                                probes += 1
                                if probes >= _MAX_CHAIN_PROBES:
                                    return [], True
                                q0, q1 = segs[j]
                                if math.hypot(q0[0] - tip[0], q0[1] - tip[1]) <= 0.1:
                                    best = (j, q1)
                                    break
                                if math.hypot(q1[0] - tip[0], q1[1] - tip[1]) <= 0.1:
                                    best = (j, q0)
                                    break
                    if best is None:
                        break
                    j, pt = best
                    used[j] = True
                    a0, a1 = keys[j]
                    grid[a0].pop(j, None)
                    grid[a1].pop(j, None)
                    chain.append(pt) if forward else chain.appendleft(pt)
            pts = list(chain)
            if len(pts) >= 5 and not _is_closed_axis_box(pts):
                curves.append({"color": color, "points": _downsample_pts(pts)})
    return curves, False


def _chain_lines(lines_by_color: Mapping[str, list[tuple[tuple[float, float], tuple[float, float]]]]) -> list[dict[str, Any]]:
    return _chain_lines_checked(lines_by_color)[0]


def _extract_crosshairs_checked(lines: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    cands: list[tuple[str, float, float, float, float, float, int, int]] = []
    grid: dict[tuple[str, int, int], dict[int, None]] = {}
    for line in lines:
        pts = line.get("pts") or ()
        if not line.get("stroke", True) or len(pts) != 2:
            continue
        (x0, y0), (x1, y1) = (float(pts[0][0]), float(pts[0][1])), (float(pts[1][0]), float(pts[1][1]))
        dx, dy, length = x1 - x0, y1 - y0, math.hypot(x1 - x0, y1 - y0)
        if 1.5 <= length <= 14.0 and math.isfinite(length):
            idx, col, mx, my = len(cands), _pick_color(line), 0.5 * (x0 + x1), 0.5 * (y0 + y1)
            gx, gy = math.floor(mx * 0.5), math.floor(my * 0.5)
            cands.append((col, mx, my, dx, dy, length, gx, gy))
            grid.setdefault((col, gx, gy), {})[idx] = None
    used, markers, probes = [False] * len(cands), [], 0
    for i, (c1, mx1, my1, dx1, dy1, l1, gx, gy) in enumerate(cands):
        grid[(c1, gx, gy)].pop(i, None)
        if used[i]:
            continue
        best_j = None
        for ddx in (-1, 0, 1):
            for ddy in (-1, 0, 1):
                for j in grid.get((c1, gx + ddx, gy + ddy), ()):
                    if best_j is not None and j >= best_j:
                        break
                    probes += 1
                    if probes >= _MAX_CHAIN_PROBES:
                        return [], True
                    _, mx2, my2, dx2, dy2, l2, _, _ = cands[j]
                    if abs(dx1 * dx2 + dy1 * dy2) <= 0.15 * l1 * l2 and math.hypot(mx1 - mx2, my1 - my2) <= min(1.2, 0.55 * min(l1, l2)):
                        best_j = j
                        break
        if best_j is not None:
            _, mx2, my2, _, _, l2, gx2, gy2 = cands[best_j]
            used[i] = used[best_j] = True
            grid[(c1, gx2, gy2)].pop(best_j, None)
            markers.append({"color": c1, "kind": "cross", "x": _r3(0.5 * (mx1 + mx2)), "y": _r3(0.5 * (my1 + my2)), "size": _r3(0.5 * (l1 + l2))})
    return markers, False


def _extract_crosshairs(lines: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return _extract_crosshairs_checked(lines)[0]


def _is_closed_curve(obj: Mapping[str, Any]) -> bool:
    pts = obj.get("pts") or ()
    return bool(obj.get("fill")) or any(op and op[0] == "h" for op in (obj.get("path") or ())) or (len(pts) >= 3 and math.hypot(float(pts[0][0]) - float(pts[-1][0]), float(pts[0][1]) - float(pts[-1][1])) <= 1.5)


def _extract_shape_marker(obj: Mapping[str, Any], *, is_rect: bool) -> dict[str, Any] | None:
    if (box := _box_metrics(obj)) is None:
        return None
    x0, x1, top, bottom, w, h = box
    if not (1.5 <= w <= 12.0 and 1.5 <= h <= 12.0 and 0.5 <= (w / h) <= 2.0) or (not is_rect and not _is_closed_curve(obj)):
        return None
    return {"color": _pick_color(obj), "kind": "shape", "x": _r3(0.5 * (x0 + x1)), "y": _r3(0.5 * (top + bottom)), "size": _r3(0.5 * (w + h))}


def _is_legend_box_obj(obj: Mapping[str, Any], *, is_rect: bool) -> bool:
    white_fill = bool(obj.get("fill")) and _is_white(_rgb_tuple(obj.get("non_stroking_color")))
    return (white_fill or bool(obj.get("stroke"))) and (is_rect or (_is_closed_curve(obj) and (white_fill or len(obj.get("pts") or ()) <= 12)))


def _drop_legend_markers(page: Any, markers: list[dict[str, Any]], pw: float, ph: float) -> list[dict[str, Any]]:
    try:
        raw_words = page.extract_words(x_tolerance=1.5) if hasattr(page, "extract_words") else ()
    except TypeError:
        raw_words = page.extract_words()
    words = sorted(((float(w["x0"]), float(w["x1"]), float(w["top"]), float(w["bottom"])) for w in (raw_words or ()) if _ALPHA_WORD_RE.search(str(w.get("text") or ""))), key=lambda t: t[0])
    if not words or not markers:
        return markers
    w_xs, boxes = [w[0] for w in words], []
    for is_rect, seq in ((False, page.curves or ()), (True, page.rects or ())):
        for obj in seq:
            if not _is_legend_box_obj(obj, is_rect=is_rect) or (bm := _box_metrics(obj)) is None or not (25.0 <= bm[4] <= 0.65 * pw and 12.0 <= bm[5] <= 0.45 * ph):
                continue
            x0, x1, top, bot = bm[0], bm[1], bm[2], bm[3]
            for wi in range(bisect_left(w_xs, x0 - 2.0), len(words)):
                wx0, wx1, wt, wb = words[wi]
                if wx0 > x1 + 2.0:
                    break
                if wx1 <= x1 + 2.0 and top - 2.0 <= wt and wb <= bot + 2.0:
                    boxes.append((x0, x1, top, bot))
                    break
    if not boxes:
        return markers
    m_ord = sorted(range(len(markers)), key=lambda idx: markers[idx]["x"])
    m_xs = [markers[idx]["x"] for idx in m_ord]
    drop_idx: set[int] = set()
    for x0, x1, top, bottom in boxes:
        inside: dict[str, list[int]] = {}
        for pos in range(bisect_left(m_xs, x0 - 1.0), bisect_right(m_xs, x1 + 1.0)):
            idx = m_ord[pos]
            mk = markers[idx]
            if top - 1.0 <= mk["y"] <= bottom + 1.0:
                inside.setdefault(mk["color"], []).append(idx)
        for idxs in inside.values():
            if len(idxs) <= 3:
                drop_idx.update(idxs)
    return [mk for idx, mk in enumerate(markers) if idx not in drop_idx]


def extract_vector_page(page: Any, p_idx: int, page_text: str, *, dense: bool = False) -> dict[str, Any]:
    pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
    has_lbl = bool(_SIM_RE.search(page_text) and _ANAL_RE.search(page_text))
    empty = {"page": p_idx, "width": _r3(pw), "height": _r3(ph), "has_sim_vs_anal_labels": has_lbl, "curves": [], "markers": []}
    if dense and not has_lbl:
        return empty
    markers, xh_trunc = _extract_crosshairs_checked(page.lines or ())
    if xh_trunc:
        return empty
    curves = []
    for curve in (page.curves or ()):
        pts, bm = (curve.get("pts") or ()), _box_metrics(curve)
        filled_poly = bool(curve.get("fill")) and (not curve.get("stroke", True) or (len(pts) >= 6 and _is_closed_curve(curve)))
        if not filled_poly and len(pts) >= 4 and curve.get("stroke", True) and bm is not None and max(bm[4], bm[5]) > 12.0:
            curves.append({"color": _pick_color(curve), "points": _downsample_pts(pts)})
        elif mk := _extract_shape_marker(curve, is_rect=False):
            markers.append(mk)
    for rect in (page.rects or ()):
        if mk := _extract_shape_marker(rect, is_rect=True):
            markers.append(mk)
    lines_by_color: dict[str, list[tuple[tuple[float, float], tuple[float, float]]]] = {}
    for line in (page.lines or ()):
        pts = line.get("pts") or ()
        if line.get("stroke", True) and len(pts) == 2 and math.hypot(float(pts[1][0]) - float(pts[0][0]), float(pts[1][1]) - float(pts[0][1])) > 1e-4:
            lines_by_color.setdefault(_pick_color(line), []).append(((float(pts[0][0]), float(pts[0][1])), (float(pts[1][0]), float(pts[1][1]))))
    chained, ch_trunc = _chain_lines_checked(lines_by_color)
    if ch_trunc:
        return empty
    curves.extend(chained)
    markers = _drop_legend_markers(page, markers, pw, ph)
    curves.sort(key=lambda c: (c["color"], c["points"]))
    markers.sort(key=lambda m: (m["color"], m["kind"], m["x"], m["y"], m["size"]))
    out = {"page": p_idx, "width": _r3(pw), "height": _r3(ph), "has_sim_vs_anal_labels": has_lbl, "curves": curves, "markers": markers}
    panels, c_pids, m_pids = extract_vector_panels(page, curves, markers, pw, ph, _SIM_RE, _ANAL_RE)
    if panels:
        for c, pid in zip(curves, c_pids):
            if pid is not None:
                c["panel_id"] = pid
        for m, pid in zip(markers, m_pids):
            if pid is not None:
                m["panel_id"] = pid
        out["panels"] = panels
    return out


def _edge_components(edges: Sequence[dict[str, Any]], tol: float = 4.0) -> list[list[dict[str, Any]]]:
    h_edges = [e for e in edges if e.get("orientation") == "h"]
    v_edges = [e for e in edges if e.get("orientation") == "v"]
    nh, nv = len(h_edges), len(v_edges)
    if nh < 2 or nv < 2:
        return []
    v_edges.sort(key=lambda e: 0.5 * (float(e["x0"]) + float(e["x1"])))
    v_xs = [0.5 * (float(e["x0"]) + float(e["x1"])) for e in v_edges]
    parent = list(range(nv + nh))
    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    def union(a: int, b: int) -> int:
        ra, rb = find(a), find(b)
        if ra != rb: parent[rb] = ra
        return ra
    size = 1
    while size < nv:
        size <<= 1
    tree = [-2] * (2 * size)
    def combine(a: int, b: int) -> int:
        if a == -2: return b
        if b == -2: return a
        if a == -1 or b == -1: return -1
        fa, fb = find(a), find(b)
        return fa if fa == fb else -1
    def set_leaf(idx: int, val: int) -> None:
        pos = size + idx; tree[pos] = val; pos >>= 1
        while pos:
            tree[pos] = combine(tree[2 * pos], tree[2 * pos + 1]); pos >>= 1
    def query(u: int, nl: int, nr: int, ql: int, qr: int, h_id: int) -> None:
        if nr < ql or nl > qr or tree[u] == -2: return
        if ql <= nl and nr <= qr and tree[u] >= 0:
            tree[u] = union(h_id, tree[u]); return
        mid = (nl + nr) >> 1
        query(2 * u, nl, mid, ql, qr, h_id); query(2 * u + 1, mid + 1, nr, ql, qr, h_id)
        tree[u] = combine(tree[2 * u], tree[2 * u + 1])
    events: list[tuple[float, int, int]] = []
    for i, ve in enumerate(v_edges):
        vt, vb = min(float(ve["top"]), float(ve["bottom"])), max(float(ve["top"]), float(ve["bottom"]))
        events.append((vt - tol, 0, i)); events.append((vb + tol, 2, i))
    for j, he in enumerate(h_edges):
        events.append((0.5 * (float(he["top"]) + float(he["bottom"])), 1, j))
    events.sort()
    for _, kind, idx in events:
        if kind == 0: set_leaf(idx, find(idx))
        elif kind == 2: set_leaf(idx, -2)
        else:
            he = h_edges[idx]
            hx0, hx1 = min(float(he["x0"]), float(he["x1"])), max(float(he["x0"]), float(he["x1"]))
            ql, qr = bisect_left(v_xs, hx0 - tol), bisect_right(v_xs, hx1 + tol) - 1
            if ql <= qr: query(1, 0, size - 1, ql, qr, nv + idx)
    groups: dict[int, list[dict[str, Any]]] = {}
    for i, ve in enumerate(v_edges): groups.setdefault(find(i), []).append(ve)
    for j, he in enumerate(h_edges): groups.setdefault(find(nv + j), []).append(he)
    return list(groups.values())


def _safe_edge_groups(edges: Sequence[dict[str, Any]], max_pairs: int) -> list[list[dict[str, Any]]]:
    nh = sum(1 for e in edges if e.get("orientation") == "h")
    nv = len(edges) - nh
    if nh < 2 or nv < 2:
        return []
    if nh * nv <= max_pairs:
        return [list(edges)]
    kept: list[list[dict[str, Any]]] = []
    for grp in _edge_components(edges):
        gh = sum(1 for e in grp if e.get("orientation") == "h")
        gv = len(grp) - gh
        if gh >= 2 and gv >= 2 and gh * gv <= max_pairs:
            kept.append(grp)
    return kept
