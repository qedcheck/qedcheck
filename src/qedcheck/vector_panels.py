from collections.abc import Mapping, Sequence
import math
import re
from typing import Any
__all__ = ["extract_vector_panels", "partition_page_panels"]
_MISSING = object()
Box = tuple[float, float, float, float]
Pts = list[tuple[float, float]]
Bucket = tuple[int | None, Any, bool, dict[str, list[tuple[float, float, Pts]]], dict[str, list[tuple[float, float]]]]
def _r3(val: float) -> float: return 0.0 if (v := round(float(val), 3)) == 0.0 else v

def _area(box: Sequence[float]) -> float: return max(0.0, box[2] - box[0]) * max(0.0, box[3] - box[1])

def _bbox_gap(a: Sequence[float], b: Sequence[float]) -> float:
    return math.hypot(max(0.0, a[0] - b[2], b[0] - a[2]), max(0.0, a[1] - b[3], b[1] - a[3]))
def _iou(a: Sequence[float], b: Sequence[float]) -> float:
    ix, iy = max(0.0, min(a[2], b[2]) - max(a[0], b[0])), max(0.0, min(a[3], b[3]) - max(a[1], b[1]))
    inter = ix * iy
    union = _area(a) + _area(b) - inter
    return inter / union if union > 0.0 else 0.0
def _obj_box(obj: Mapping[str, Any]) -> Box | None:
    try:
        if {"x0", "x1", "top", "bottom"} <= obj.keys():
            x0, x1, y0, y1 = float(obj["x0"]), float(obj["x1"]), float(obj["top"]), float(obj["bottom"])
        else:
            pts = obj.get("pts") or ()
            if not pts:
                return None
            xs, ys = [float(p[0]) for p in pts], [float(p[1]) for p in pts]
            x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
    except (TypeError, ValueError, IndexError, KeyError):
        return None
    if not all(math.isfinite(v) for v in (x0, x1, y0, y1)):
        return None
    return (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))
def _curve_pts(curve: Mapping[str, Any]) -> Pts:
    out = []
    for p in (curve.get("points") or curve.get("pts") or ()):
        try:
            if isinstance(p, Sequence) and not isinstance(p, (str, bytes)) and len(p) >= 2:
                x, y = float(p[0]), float(p[1])
                if math.isfinite(x) and math.isfinite(y):
                    out.append((x, y))
        except (TypeError, ValueError, IndexError):
            continue
    return out
def _curve_center(pts: Pts) -> tuple[float, float]:
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    return 0.5 * (min(xs) + max(xs)), 0.5 * (min(ys) + max(ys))
def _curve_in_box(pts: Pts, box: Sequence[float], tol: float = 2.0) -> bool:
    if not pts:
        return False
    x0, y0, x1, y1 = box
    inside = sum(1 for x, y in pts if x0 - tol <= x <= x1 + tol and y0 - tol <= y <= y1 + tol)
    cx, cy = _curve_center(pts)
    return inside * 2 >= len(pts) or (x0 - tol <= cx <= x1 + tol and y0 - tol <= cy <= y1 + tol)
def _size_ok(box: Sequence[float], pw: float, ph: float) -> bool:
    w, h = box[2] - box[0], box[3] - box[1]
    return 40.0 <= w <= 0.96 * pw and 30.0 <= h <= 0.92 * ph and not (w >= 0.95 * pw and h >= 0.92 * ph)
def _axis_frame_candidates(page: Any, pw: float, ph: float) -> list[Box]:
    cands: list[Box] = []
    for rect in (getattr(page, "rects", None) or ()):
        box, nsc = _obj_box(rect), rect.get("non_stroking_color")
        white = (isinstance(nsc, (int, float)) and not isinstance(nsc, bool) and nsc >= 0.98) or (isinstance(nsc, (list, tuple)) and len(nsc) in (1, 3) and all(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0.98 for v in nsc))
        if box is not None and (rect.get("stroke") or white) and _size_ok(box, pw, ph):
            cands.append(box)
    segs_h: list[tuple[float, float, float]] = []
    segs_v: list[tuple[float, float, float]] = []
    objs = [(o, True) for o in (getattr(page, "lines", None) or ())] + [(o, False) for o in (getattr(page, "curves", None) or ())]
    for obj, is_line in objs:
        box, pts = _obj_box(obj), obj.get("pts") or ()
        if box is None or not obj.get("stroke", True) or (not is_line and not (3 <= len(pts) <= 6)):
            continue
        w, h = box[2] - box[0], box[3] - box[1]
        if w >= 40.0 and h <= 2.5:
            segs_h.append((box[0], box[2], 0.5 * (box[1] + box[3])))
        if h >= 30.0 and w <= 2.5:
            segs_v.append((0.5 * (box[0] + box[2]), box[1], box[3]))
        if not is_line and w > 2.5 and h > 2.5:
            for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
                x0, x1, y0, y1 = float(x0), float(x1), float(y0), float(y1)
                if abs(y1 - y0) <= 2.5 and abs(x1 - x0) >= 40.0:
                    segs_h.append((min(x0, x1), max(x0, x1), 0.5 * (y0 + y1)))
                if abs(x1 - x0) <= 2.5 and abs(y1 - y0) >= 30.0:
                    segs_v.append((0.5 * (x0 + x1), min(y0, y1), max(y0, y1)))
        ops = obj.get("path") or ()
        closed = any(op and str(op[0]).lower() == "h" for op in ops) or math.hypot(float(pts[0][0]) - float(pts[-1][0]), float(pts[0][1]) - float(pts[-1][1])) <= 2.0
        if not is_line and closed and _size_ok(box, pw, ph):
            cands.append(box)
    for hx0, hx1, hy in segs_h:
        for vx, vy0, vy1 in segs_v:
            if any(abs(hx - vx) <= 4.0 and abs(hy - vy) <= 4.0 for hx in (hx0, hx1) for vy in (vy0, vy1)):
                box = (min(hx0, vx), min(hy, vy0, vy1), max(hx1, vx), max(hy, vy0, vy1))
                if _size_ok(box, pw, ph):
                    cands.append(box)
    return cands
def _marker_clusters(markers: Sequence[Mapping[str, Any]], radius: float = 24.0) -> list[Box]:
    pts = [(float(m["x"]), float(m["y"])) for m in markers]
    parent = list(range(len(pts)))
    def find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a
    grid: dict[tuple[int, int], list[int]] = {}
    for i, (x, y) in enumerate(pts):
        gx, gy = math.floor(x / radius), math.floor(y / radius)
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for j in grid.get((gx + dx, gy + dy), ()):
                    if math.hypot(x - pts[j][0], y - pts[j][1]) <= radius:
                        ra, rb = find(i), find(j)
                        if ra != rb:
                            parent[max(ra, rb)] = min(ra, rb)
        grid.setdefault((gx, gy), []).append(i)
    roots = sorted({find(i) for i in range(len(pts))})
    return [(min(pts[i][0] for i in g), min(pts[i][1] for i in g), max(pts[i][0] for i in g), max(pts[i][1] for i in g)) for r in roots for g in [[i for i in range(len(pts)) if find(i) == r]] if len(g) >= 4]
def _merge_nearby(boxes: list[Box], gap: float = 10.0) -> list[Box]:
    merged = list(boxes)
    while True:
        pair = next(((i, j) for i in range(len(merged)) for j in range(i + 1, len(merged)) if max(0.0, merged[i][0] - merged[j][2], merged[j][0] - merged[i][2]) <= gap and max(0.0, merged[i][1] - merged[j][3], merged[j][1] - merged[i][3]) <= gap), None)
        if pair is None:
            return merged
        i, j = pair
        a, b = merged[i], merged[j]
        merged[i] = (min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3]))
        merged.pop(j)
def _encloses(b: Sequence[float], a: Sequence[float]) -> bool:
    return b[0] <= a[0] + 1.0 and b[1] <= a[1] + 1.0 and b[2] >= a[2] - 1.0 and b[3] >= a[3] - 1.0 and _area(a) < 0.85 * _area(b)
def _interior_graphics(page: Any, box: Box) -> int:
    objs = list(getattr(page, "rects", None) or ()) + [c for c in (getattr(page, "curves", None) or ()) if c.get("fill")]
    return sum(1 for g in objs if (gb := _obj_box(g)) is not None and max(gb[2] - gb[0], gb[3] - gb[1]) >= 15.0 and min(gb[2] - gb[0], gb[3] - gb[1]) >= 2.0 and _area(gb) < 0.5 * _area(box) and gb[0] >= box[0] - 0.5 and gb[2] <= box[2] + 0.5 and gb[1] >= box[1] - 0.5 and gb[3] <= box[3] + 0.5)
def _pad_extent(b: Box) -> Box:
    x0, y0, x1, y1 = b
    if x1 - x0 < 1.0:
        cx = 0.5 * (x0 + x1)
        x0, x1 = cx - 1.0, cx + 1.0
    if y1 - y0 < 1.0:
        cy = 0.5 * (y0 + y1)
        y0, y1 = cy - 1.0, cy + 1.0
    return (x0, y0, x1, y1)
def _find_panel_boxes(page: Any, curves: Sequence[Mapping[str, Any]], markers: Sequence[Mapping[str, Any]], pw: float, ph: float) -> list[Box]:
    mxy = [(float(m["x"]), float(m["y"])) for m in markers]
    bearing = []
    for box in _axis_frame_candidates(page, pw, ph):
        m_in = sum(1 for x, y in mxy if box[0] - 2 <= x <= box[2] + 2 and box[1] - 2 <= y <= box[3] + 2)
        if m_in >= 4 or _interior_graphics(page, box) >= 2 or any(_curve_in_box(_curve_pts(c), box) for c in curves):
            bearing.append(box)
    frames: list[Box] = []
    for box in sorted(bearing, key=lambda b: (_area(b), b)):
        if all(_iou(box, kept) < 0.70 for kept in frames):
            frames.append(box)
    stage1 = [b for b in frames if not any(_iou(a1, a2) < 0.1 for i, a1 in enumerate(frames) for a2 in frames[i + 1:] if a1 != b and a2 != b and _encloses(b, a1) and _encloses(b, a2))]
    kept_frames = [x for x in stage1 if not any(y != x and _encloses(y, x) and _area(x) < 0.85 * _area(y) for y in stage1)]
    cbox_pts = [_curve_pts(c) for c in curves]
    c_boxes = [(min(x for x, _ in p), min(y for _, y in p), max(x for x, _ in p), max(y for _, y in p)) for p in cbox_pts if len(p) >= 5]
    clusters = _merge_nearby(c_boxes + _marker_clusters(markers))
    if kept_frames:
        extra = [c for c in clusters if all(_bbox_gap(c, f) >= 12.0 for f in kept_frames)]
        return kept_frames + extra if (len(kept_frames) >= 2 or extra) else kept_frames
    spatial: list[Box] = []
    for c in sorted(clusters, key=lambda b: (-_area(b), b)):
        if all(_bbox_gap(c, s) >= 12.0 for s in spatial):
            spatial.append(c)
    return spatial
def _page_words(page: Any) -> list[Mapping[str, Any]]:
    fn = getattr(page, "extract_words", None)
    if not callable(fn):
        return []
    for kwargs in ({"x_tolerance": 1.5}, {}):
        try:
            return list(fn(**kwargs) or ())
        except Exception:
            continue
    return []

def extract_vector_panels(page: Any, curves: Sequence[Mapping[str, Any]], markers: Sequence[Mapping[str, Any]], pw: float, ph: float, sim_re: re.Pattern[str], anal_re: re.Pattern[str]) -> tuple[list[dict[str, Any]], list[int | None], list[int | None]]:
    boxes = [_pad_extent(b) for b in _find_panel_boxes(page, curves, markers, pw, ph)]
    if len(boxes) < 2:
        return [], [None] * len(curves), [None] * len(markers)
    boxes.sort(key=lambda b: (round(b[1], 1), round(b[0], 1), round(b[2], 1), round(b[3], 1)))
    geom = [(i, b, _area(b), 0.5 * (b[0] + b[2]), 0.5 * (b[1] + b[3])) for i, b in enumerate(boxes)]
    c_pids: list[int | None] = []
    for c in curves:
        pts = _curve_pts(c)
        cx, cy = _curve_center(pts) if pts else (0.0, 0.0)
        hits = [(area, math.hypot(cx - pcx, cy - pcy), i) for i, b, area, pcx, pcy in geom if _curve_in_box(pts, b, 2.0)]
        c_pids.append(min(hits)[2] if hits else None)
    m_pids: list[int | None] = []
    for m in markers:
        mx, my = float(m["x"]), float(m["y"])
        hits = [(area, math.hypot(mx - pcx, my - pcy), i) for i, b, area, pcx, pcy in geom if b[0] - 2 <= mx <= b[2] + 2 and b[1] - 2 <= my <= b[3] + 2]
        m_pids.append(min(hits)[2] if hits else None)
    word_groups: list[list[tuple[float, float, str]]] = [[] for _ in boxes]
    for w in _page_words(page):
        try:
            wx0, wx1, wy0, wy1 = float(w["x0"]), float(w["x1"]), float(w["top"]), float(w["bottom"])
        except (KeyError, TypeError, ValueError):
            continue
        wx, wy = 0.5 * (wx0 + wx1), 0.5 * (wy0 + wy1)
        inside = [(area, math.hypot(wx - pcx, wy - pcy), i) for i, b, area, pcx, pcy in geom if b[0] - 2 <= wx <= b[2] + 2 and b[1] - 2 <= wy <= b[3] + 2]
        if inside:
            word_groups[min(inside)[2]].append((round(wy0, 1), wx0, str(w.get("text") or "")))
            continue
        ranked = sorted((_bbox_gap((wx0, wy0, wx1, wy1), b), area, i, b) for i, b, area, _, _ in geom)
        d1, _, i1, b1 = ranked[0]
        near_v = d1 <= 45.0 and wx1 >= b1[0] - 15.0 and wx0 <= b1[2] + 15.0
        near_h = d1 <= 35.0 and wy1 >= b1[1] - 10.0 and wy0 <= b1[3] + 10.0
        if (near_v or near_h) and ranked[1][0] - d1 >= 2.0:
            word_groups[i1].append((round(wy0, 1), wx0, str(w.get("text") or "")))
    panels = []
    for idx, b in enumerate(boxes):
        text = " ".join(t for _, _, t in sorted(word_groups[idx]))
        panels.append({"panel_id": idx, "bbox": [_r3(v) for v in b], "has_sim_vs_anal_labels": bool(sim_re.search(text) and anal_re.search(text))})
    return panels, c_pids, m_pids
def _target_for(meta: Any, hits: list, by_pid: dict) -> int | None:
    ep = meta.get("panel_id", _MISSING) if isinstance(meta, Mapping) else _MISSING
    if ep is _MISSING:
        return min(hits)[2] if hits else None
    if ep is None:
        return None
    if isinstance(ep, bool) or not isinstance(ep, (int, str)):
        raise ValueError("invalid_vector_page")
    return by_pid.get(ep)

def partition_page_panels(page: Mapping[str, Any], parsed_curves: Sequence[tuple[str, float, float, Pts, Any]], parsed_markers: Sequence[tuple[str, float, float, Any]]) -> list[Bucket]:
    def legacy_bucket() -> list[Bucket]:
        cb: dict[str, list[tuple[float, float, Pts]]] = {}
        mb: dict[str, list[tuple[float, float]]] = {}
        for color, cx0, cx1, pts, _ in parsed_curves:
            cb.setdefault(color, []).append((cx0, cx1, list(pts)))
        for color, mx, my, _ in parsed_markers:
            mb.setdefault(color, []).append((mx, my))
        return [(None, None, bool(page.get("has_sim_vs_anal_labels", False)), cb, mb)]
    if "panels" not in page or page["panels"] is None:
        return legacy_bucket()
    panels = page["panels"]
    if not isinstance(panels, list):
        raise ValueError("invalid_vector_page")
    if not panels:
        return legacy_bucket()
    seen_ids: set[Any] = set()
    geom, by_pid = [], {}
    for idx, p in enumerate(panels):
        if not isinstance(p, Mapping):
            raise ValueError("invalid_vector_page")
        pid, bbox = p.get("panel_id"), p.get("bbox")
        if isinstance(pid, bool) or not (isinstance(pid, int) or (isinstance(pid, str) and pid)) or pid in seen_ids:
            raise ValueError("invalid_vector_page")
        if not isinstance(bbox, (list, tuple)) or len(bbox) != 4 or not isinstance(p.get("has_sim_vs_anal_labels"), bool):
            raise ValueError("invalid_vector_page")
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in bbox):
            raise ValueError("invalid_vector_page")
        coords = [float(v) for v in bbox]
        if not (coords[0] < coords[2] and coords[1] < coords[3]):
            raise ValueError("invalid_vector_page")
        seen_ids.add(pid)
        by_pid[pid] = idx
        b = (coords[0], coords[1], coords[2], coords[3])
        geom.append((idx, b, _area(b), 0.5 * (b[0] + b[2]), 0.5 * (b[1] + b[3])))
    cbuckets: list[dict[str, list[tuple[float, float, Pts]]]] = [{} for _ in panels]
    mbuckets: list[dict[str, list[tuple[float, float]]]] = [{} for _ in panels]
    for color, cx0, cx1, pts, meta in parsed_curves:
        cx, cy = _curve_center(pts) if pts else (0.5 * (cx0 + cx1), 0.0)
        hits = [(area, math.hypot(cx - pcx, cy - pcy), i) for i, b, area, pcx, pcy in geom if _curve_in_box(pts, b, 2.0)]
        target = _target_for(meta, hits, by_pid)
        if target is not None:
            cbuckets[target].setdefault(color, []).append((cx0, cx1, list(pts)))
    for color, mx, my, meta in parsed_markers:
        hits = [(area, math.hypot(mx - pcx, my - pcy), i) for i, b, area, pcx, pcy in geom if b[0] - 2 <= mx <= b[2] + 2 and b[1] - 2 <= my <= b[3] + 2]
        target = _target_for(meta, hits, by_pid)
        if target is not None:
            mbuckets[target].setdefault(color, []).append((mx, my))
    return [(idx, p["panel_id"], p["has_sim_vs_anal_labels"], cbuckets[idx], mbuckets[idx]) for idx, p in enumerate(panels)]
