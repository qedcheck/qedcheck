from collections.abc import Mapping, Sequence
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
import math
import re
from typing import Any

_SIM_RE = re.compile(r"simul|monte\s+carlo|empirical|\bmc\b", re.IGNORECASE)
_ANAL_RE = re.compile(r"analyt|theor|exact|closed-form|asymptot|bound", re.IGNORECASE)
_ALPHA_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_ALGO_HDR_RE = re.compile(r"^\s*(?:Algorithm|Procedure|Listing)\s+\d+\b", re.IGNORECASE)
_TICK_NUM_RE = re.compile(r"^[-+\u2212]?\d+(?:[.,]\d+)?%?$")
_DIFF_HDR_RE = re.compile(r"^@@\s*-\d+")
_CURVE_POINT_CAP = 2000

def _require_pdfplumber() -> Any:
    """Lazy-import optional pdfplumber dependency or raise E_PDF_EXTRA_REQUIRED."""
    try: import pdfplumber
    except ImportError as exc: raise ImportError("E_PDF_EXTRA_REQUIRED: install qedcheck[pdf]") from exc
    return pdfplumber

def _r3(val: Any) -> float:
    return 0.0 if (v := round(float(val), 3)) == 0.0 else v

def _ensure_inherited_layout(page: Any) -> None:
    """Preserve outer Form XObject graphics-state colors when building pdfplumber layout."""
    if hasattr(page, "_layout") or not hasattr(page, "pdf") or not hasattr(page, "page_obj"):
        return
    try:
        from pdfminer.pdfinterp import PDFPageInterpreter
        from pdfplumber.page import PDFPageAggregatorWithMarkedContent
    except ImportError:
        return

    class _ColorFormInterpreter(PDFPageInterpreter):
        def __init__(self, rsrcmgr: Any, device: Any, *, inherit_gs: Any = None) -> None:
            super().__init__(rsrcmgr, device)
            self._inherit_gs = inherit_gs
        def subinterp(self) -> "_ColorFormInterpreter":
            interp = _ColorFormInterpreter(self.rsrcmgr, self.device, inherit_gs=self.graphicstate.copy())
            interp.parent_stream_ids.update(self.parent_stream_ids | self.stream_ids)
            return interp
        def init_state(self, ctm: Any) -> None:
            super().init_state(ctm)
            if self._inherit_gs is not None:
                gs, ig = self.graphicstate, self._inherit_gs
                gs.scolor, gs.ncolor, gs.scs, gs.ncs = ig.scolor, ig.ncolor, ig.scs, ig.ncs

    try:
        dev = PDFPageAggregatorWithMarkedContent(page.pdf.rsrcmgr, pageno=page.page_number, laparams=page.pdf.laparams)
        _ColorFormInterpreter(page.pdf.rsrcmgr, dev).process_page(page.page_obj)
        page._layout = dev.get_result()
    except Exception:
        return

def _rgb_tuple(color: Any) -> tuple[float, float, float] | None:
    if color is None or isinstance(color, bool): return None
    if isinstance(color, (int, float)): vals: tuple[float, float, float] = (float(color),) * 3
    elif isinstance(color, Sequence) and not isinstance(color, (str, bytes)):
        nums = [float(x) for x in color if isinstance(x, (int, float)) and not isinstance(x, bool)]
        if len(nums) == 1: vals = (nums[0], nums[0], nums[0])
        elif len(nums) == 3: vals = (nums[0], nums[1], nums[2])
        elif len(nums) == 4:
            c, m, y, k = nums
            vals = ((1.0 - c) * (1.0 - k), (1.0 - m) * (1.0 - k), (1.0 - y) * (1.0 - k))
        else: return None
    else: return None
    return tuple(max(0.0, min(1.0, v)) for v in vals) if all(math.isfinite(v) for v in vals) else None  # type: ignore[return-value]

def _fmt_color(rgb: tuple[float, float, float]) -> str: return f"{_r3(rgb[0]):.3f},{_r3(rgb[1]):.3f},{_r3(rgb[2]):.3f}"
def _is_white(rgb: tuple[float, float, float] | None) -> bool: return rgb is not None and all(c >= 0.98 for c in rgb)

def _pick_color(obj: Mapping[str, Any]) -> str:
    stroke, fill = bool(obj.get("stroke", True)), bool(obj.get("fill", False))
    sc, nsc = _rgb_tuple(obj.get("stroking_color")), _rgb_tuple(obj.get("non_stroking_color"))
    if stroke and sc is not None and (not fill or nsc is None or _is_white(nsc) or max(sc) - min(sc) >= 1e-3):
        return _fmt_color(sc)
    if fill and nsc is not None:
        return _fmt_color(nsc)
    return _fmt_color(sc) if sc is not None else (_fmt_color(nsc) if nsc is not None else "0.000,0.000,0.000")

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
    else: return None
    w, h = abs(float(obj.get("width", x1 - x0))), abs(float(obj.get("height", bottom - top)))
    return (x0, x1, top, bottom, w, h) if all(math.isfinite(v) for v in (x0, x1, top, bottom, w, h)) else None

def _is_closed_axis_box(chain: Sequence[tuple[float, float]]) -> bool:
    return (len(chain) == 5 and math.hypot(chain[0][0] - chain[-1][0], chain[0][1] - chain[-1][1]) <= 0.15
            and all(min(abs(b[0] - a[0]), abs(b[1] - a[1])) <= 0.15 for a, b in zip(chain, chain[1:])))

def _chain_lines(lines_by_color: Mapping[str, list[tuple[tuple[float, float], tuple[float, float]]]]) -> list[dict[str, Any]]:
    curves: list[dict[str, Any]] = []
    for color, segs in sorted(lines_by_color.items()):
        used = [False] * len(segs)
        for i, (s0, s1) in enumerate(segs):
            if used[i]: continue
            used[i], chain = True, [s0, s1]
            for forward in (True, False):
                while True:
                    end = chain[-1] if forward else chain[0]
                    nxt = next(((j, q1 if math.hypot(q0[0] - end[0], q0[1] - end[1]) <= 0.1 else q0)
                                for j, (q0, q1) in enumerate(segs) if not used[j] and (
                                    math.hypot(q0[0] - end[0], q0[1] - end[1]) <= 0.1 or math.hypot(q1[0] - end[0], q1[1] - end[1]) <= 0.1)), None)
                    if nxt is None: break
                    used[nxt[0]] = True
                    chain.append(nxt[1]) if forward else chain.insert(0, nxt[1])
            if len(chain) >= 5 and not _is_closed_axis_box(chain):
                curves.append({"color": color, "points": _downsample_pts(chain)})
    return curves

def _extract_crosshairs(lines: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    cands: list[tuple[str, float, float, float, float, float]] = []
    for line in lines:
        pts = line.get("pts") or ()
        if not line.get("stroke", True) or len(pts) != 2: continue
        (x0, y0), (x1, y1) = (float(pts[0][0]), float(pts[0][1])), (float(pts[1][0]), float(pts[1][1]))
        dx, dy, length = x1 - x0, y1 - y0, math.hypot(x1 - x0, y1 - y0)
        if 1.5 <= length <= 14.0 and math.isfinite(length):
            cands.append((_pick_color(line), 0.5 * (x0 + x1), 0.5 * (y0 + y1), dx, dy, length))
    used, markers = [False] * len(cands), []
    for i, (c1, mx1, my1, dx1, dy1, l1) in enumerate(cands):
        if used[i]: continue
        for j in range(i + 1, len(cands)):
            c2, mx2, my2, dx2, dy2, l2 = cands[j]
            if not used[j] and c1 == c2 and abs(dx1 * dx2 + dy1 * dy2) <= 0.15 * l1 * l2 and math.hypot(mx1 - mx2, my1 - my2) <= min(1.2, 0.55 * min(l1, l2)):
                used[i] = used[j] = True
                markers.append({"color": c1, "kind": "cross", "x": _r3(0.5 * (mx1 + mx2)), "y": _r3(0.5 * (my1 + my2)), "size": _r3(0.5 * (l1 + l2))})
                break
    return markers

def _is_closed_curve(obj: Mapping[str, Any]) -> bool:
    pts = obj.get("pts") or ()
    return bool(obj.get("fill")) or any(op and op[0] == "h" for op in (obj.get("path") or ())) or (
        len(pts) >= 3 and math.hypot(float(pts[0][0]) - float(pts[-1][0]), float(pts[0][1]) - float(pts[-1][1])) <= 1.5)

def _extract_shape_marker(obj: Mapping[str, Any], *, is_rect: bool) -> dict[str, Any] | None:
    if (box := _box_metrics(obj)) is None: return None
    x0, x1, top, bottom, w, h = box
    if not (1.5 <= w <= 12.0 and 1.5 <= h <= 12.0 and 0.5 <= (w / h) <= 2.0): return None
    if not is_rect and not _is_closed_curve(obj): return None
    return {"color": _pick_color(obj), "kind": "shape", "x": _r3(0.5 * (x0 + x1)), "y": _r3(0.5 * (top + bottom)), "size": _r3(0.5 * (w + h))}

def _is_legend_box_obj(obj: Mapping[str, Any], *, is_rect: bool) -> bool:
    white_fill = bool(obj.get("fill")) and _is_white(_rgb_tuple(obj.get("non_stroking_color")))
    if not (white_fill or bool(obj.get("stroke"))): return False
    return True if is_rect else (_is_closed_curve(obj) and (white_fill or len(obj.get("pts") or ()) <= 12))

def _drop_legend_markers(page: Any, markers: list[dict[str, Any]], pw: float, ph: float) -> list[dict[str, Any]]:
    try: raw_words = page.extract_words(x_tolerance=1.5) if hasattr(page, "extract_words") else ()
    except TypeError: raw_words = page.extract_words()
    words = [w for w in (raw_words or ()) if _ALPHA_WORD_RE.search(str(w.get("text") or ""))]
    if not words or not markers: return markers
    boxes = []
    for is_rect, seq in ((False, page.curves or ()), (True, page.rects or ())):
        for obj in seq:
            if _is_legend_box_obj(obj, is_rect=is_rect) and (bm := _box_metrics(obj)) is not None:
                x0, x1, top, bottom, w, h = bm
                if 25.0 <= w <= 0.65 * pw and 12.0 <= h <= 0.45 * ph and any(x0 - 2 <= float(wd["x0"]) and float(wd["x1"]) <= x1 + 2 and top - 2 <= float(wd["top"]) and float(wd["bottom"]) <= bottom + 2 for wd in words):
                    boxes.append((x0, x1, top, bottom))
    if not boxes: return markers
    drop_idx: set[int] = set()
    for x0, x1, top, bottom in boxes:
        inside: dict[str, list[int]] = {}
        for idx, mk in enumerate(markers):
            if x0 - 1.0 <= mk["x"] <= x1 + 1.0 and top - 1.0 <= mk["y"] <= bottom + 1.0:
                inside.setdefault(mk["color"], []).append(idx)
        for idxs in inside.values():
            if len(idxs) <= 3: drop_idx.update(idxs)
    return [mk for idx, mk in enumerate(markers) if idx not in drop_idx]

def _extract_vector_page(page: Any, p_idx: int, page_text: str) -> dict[str, Any]:
    _ensure_inherited_layout(page)
    pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
    curves, markers = [], _extract_crosshairs(page.lines or ())
    for curve in (page.curves or ()):
        pts, bm = (curve.get("pts") or ()), _box_metrics(curve)
        filled_poly = bool(curve.get("fill")) and (not curve.get("stroke", True) or (len(pts) >= 6 and _is_closed_curve(curve)))
        if not filled_poly and len(pts) >= 4 and curve.get("stroke", True) and bm is not None and max(bm[4], bm[5]) > 12.0:
            curves.append({"color": _pick_color(curve), "points": _downsample_pts(pts)})
        elif mk := _extract_shape_marker(curve, is_rect=False): markers.append(mk)
    for rect in (page.rects or ()):
        if mk := _extract_shape_marker(rect, is_rect=True): markers.append(mk)
    lines_by_color: dict[str, list[tuple[tuple[float, float], tuple[float, float]]]] = {}
    for line in (page.lines or ()):
        pts = line.get("pts") or ()
        if line.get("stroke", True) and len(pts) == 2:
            p0, p1 = (float(pts[0][0]), float(pts[0][1])), (float(pts[1][0]), float(pts[1][1]))
            if math.hypot(p1[0] - p0[0], p1[1] - p0[1]) > 1e-4:
                lines_by_color.setdefault(_pick_color(line), []).append((p0, p1))
    curves.extend(_chain_lines(lines_by_color))
    markers = _drop_legend_markers(page, markers, pw, ph)
    curves.sort(key=lambda c: (c["color"], c["points"]))
    markers.sort(key=lambda m: (m["color"], m["kind"], m["x"], m["y"], m["size"]))
    return {"page": p_idx, "width": _r3(pw), "height": _r3(ph),
            "has_sim_vs_anal_labels": bool(_SIM_RE.search(page_text) and _ANAL_RE.search(page_text)),
            "curves": curves, "markers": markers}

def _wide_hlines(page: Any, pw: float) -> list[tuple[float, float, float]]:
    if pw <= 0: return []
    out = [(min(float(ln["x0"]), float(ln["x1"])), max(float(ln["x0"]), float(ln["x1"])), float(ln["top"]))
           for ln in (page.lines or ()) if abs(float(ln["y0"]) - float(ln["y1"])) <= 1.5 and abs(float(ln["x1"]) - float(ln["x0"])) >= 0.25 * pw]
    out.extend((float(rc["x0"]), float(rc["x1"]), 0.5 * (float(rc["top"]) + float(rc["bottom"])))
               for rc in (page.rects or ()) if float(rc["height"]) <= 3.0 and float(rc["width"]) >= 0.25 * pw)
    return out

def _booktabs_bands(page: Any, hlines: Sequence[tuple[float, float, float]], pw: float, ph: float) -> list[tuple[float, float, float, float]]:
    if pw <= 0 or ph <= 0 or len(hlines) < 2: return []
    groups: list[list[tuple[float, float, float]]] = []
    for x0, x1, y in sorted(hlines, key=lambda r: r[2]):
        for grp in groups:
            if abs(grp[0][0] - x0) <= 4.0 and abs(grp[0][1] - x1) <= 4.0: grp.append((x0, x1, y)); break
        else: groups.append([(x0, x1, y)])
    out: list[tuple[float, float, float, float]] = []
    for grp in groups:
        grp.sort(key=lambda r: r[2])
        if len(grp) >= 2 and grp[0][2] < 0.08 * ph and grp[1][2] - grp[0][2] > 60.0: grp = grp[1:]
        if len(grp) < 2: continue
        bands, cur = [], [grp[0]]
        for item in grp[1:]:
            if item[2] - cur[-1][2] > 0.48 * ph:
                if len(cur) >= 2: bands.append(cur)
                cur = [item]
            else: cur.append(item)
        if len(cur) >= 2: bands.append(cur)
        for b in bands:
            if len(b) == 2 and b[1][2] - b[0][2] > 65.0: continue
            bx0, bx1 = max(0.0, min(r[0] for r in b) - 1.0), min(pw, max(r[1] for r in b) + 1.0)
            by0, by1 = max(0.0, b[0][2] + 0.5), min(ph, b[-1][2] - 0.2)
            if by1 - by0 < 12.0 or bx1 - bx0 < 20.0: continue
            vlines = sum(1 for ln in (page.lines or ()) if abs(float(ln["x0"]) - float(ln["x1"])) <= 1.5
                         and abs(float(ln["y1"]) - float(ln["y0"])) >= 10.0 and bx0 - 2.0 <= float(ln["x0"]) <= bx1 + 2.0
                         and float(ln["bottom"]) >= by0 and float(ln["top"]) <= by1)
            if vlines < 2 and not _ALGO_HDR_RE.match((page.crop((bx0, by0, bx1, min(by1, b[1][2] + 1.0))).extract_text(x_tolerance=1.5) or "").strip()):
                out.append((bx0, by0, bx1, by1))
    return out

def _valid_table_grid(page: Any, bbox: tuple[float, float, float, float], raw_tbl: Any, *, min_fill: float) -> list[list[str]] | None:
    rows = [[re.sub(r"\s+", " ", ("" if c is None else str(c)).replace("\r", " ").replace("\n", " ")).strip() for c in row]
            for row in (raw_tbl or ()) if row]
    ncols = max((len(r) for r in rows), default=0)
    if len(rows) < 2 or ncols < 2 or sum(1 for r in rows for c in r if c) / (len(rows) * ncols) < min_fill: return None
    active = [r for r in rows if any(r)]
    active_cols = sum(1 for ci in range(ncols) if any(ci < len(r) and r[ci] for r in rows))
    if len(active) < 2 or active_cols < 2 or sum(1 for r in active if sum(1 for c in r if c) >= 2) < 2: return None
    non_empty = [c for r in active for c in r if c]
    if all(_TICK_NUM_RE.fullmatch(c) for c in non_empty) or (active[0] and _DIFF_HDR_RE.match(active[0][0])): return None
    bx0, by0, bx1, by1 = bbox
    if ncols >= 4 and (bx1 - bx0) / ncols < 18.0: return None
    if sum(1 for ch in (page.chars or ()) if bx0 - 2 <= float(ch["x0"]) <= bx1 + 2 and by0 - 2 <= float(ch["top"]) <= by1 + 2 and not ch.get("upright", True)) >= 3: return None
    if sum(1 for cv in (page.curves or ()) if len(cv.get("pts") or ()) >= 4 and float(cv["x1"]) >= bx0 and float(cv["x0"]) <= bx1 and float(cv["bottom"]) >= by0 and float(cv["top"]) <= by1) >= 2: return None
    return active

def _extract_page_tables(page: Any, bands: Sequence[tuple[float, float, float, float]]) -> list[list[list[str]]]:
    kept = [rows for to in (page.find_tables() or ())
            if (rows := _valid_table_grid(page, to.bbox, to.extract(x_tolerance=1.5), min_fill=0.35)) is not None]
    if kept or not bands: return kept
    ts = {"vertical_strategy": "text", "horizontal_strategy": "text", "snap_y_tolerance": 4, "intersection_x_tolerance": 10}
    return [rows for bbox in bands for to in (page.crop(bbox).find_tables(ts) or ())
            if (rows := _valid_table_grid(page, bbox, to.extract(x_tolerance=1.5), min_fill=0.40)) is not None]

def _extract_page_text(page: Any, bands: Sequence[tuple[float, float, float, float]]) -> str:
    pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
    words = (page.extract_words(x_tolerance=1.5) or ()) if pw > 0 else ()
    raw_txt = lambda: (page.extract_text(x_tolerance=1.5) or "").replace("\r\n", "\n").replace("\r", "\n")
    if pw <= 0 or ph <= 0 or len(words) < 20: return raw_txt()
    rows: list[list[Mapping[str, Any]]] = []
    for w in sorted(words, key=lambda item: (float(item["top"]), float(item["x0"]))):
        if rows and abs(float(w["top"]) - float(rows[-1][0]["top"])) <= 3.5: rows[-1].append(w)
        else: rows.append([w])
    cands = []
    for k in range(42, 59):
        gx, sr, cr = (k / 100.0) * pw, 0, 0
        for row in rows:
            if any(float(w["x0"]) < gx < float(w["x1"]) for w in row): cr += 1
            elif (ls := [w for w in row if float(w["x1"]) <= gx - 2.0]) and (rs := [w for w in row if float(w["x0"]) >= gx + 2.0]):
                if min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) >= 8.0: sr += 1
        cands.append((sr - 2 * cr, gx, sr))
    best = max(cands, key=lambda t: t[0])
    if best[0] <= 0 or best[2] < 8: return raw_txt()
    gx = best[1]
    full_y = [(b[1], b[3]) for b in bands if b[0] < gx - 15.0 and b[2] > gx + 15.0]
    runs: list[list[Any]] = []
    for row in rows:
        ry0, ry1 = min(float(w["top"]) for w in row), max(float(w["bottom"]) for w in row)
        ls, rs = [w for w in row if float(w["x1"]) <= gx], [w for w in row if float(w["x0"]) >= gx]
        full = (any(y0 - 2.0 <= 0.5 * (ry0 + ry1) <= y1 + 2.0 for y0, y1 in full_y)
                or any(float(w["x0"]) < gx < float(w["x1"]) for w in row)
                or bool(ls and rs and min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) < 8.0))
        if runs and runs[-1][0] == full:
            runs[-1][1].append(row); runs[-1][2], runs[-1][3] = min(runs[-1][2], ry0), max(runs[-1][3], ry1)
        else: runs.append([full, [row], ry0, ry1])
    parts: list[str] = []
    for idx, (full, rlist, ry0, ry1) in enumerate(runs):
        y0 = 0.0 if idx == 0 else max(0.0, 0.5 * (runs[idx - 1][3] + ry0))
        y1 = ph if idx == len(runs) - 1 else min(ph, 0.5 * (ry1 + runs[idx + 1][2]))
        has_2 = (not full and sum(1 for r in rlist if any(float(w["x1"]) <= gx for w in r)) >= 2
                 and sum(1 for r in rlist if any(float(w["x0"]) >= gx for w in r)) >= 2)
        for box in (((0.0, y0, gx, y1), (gx, y0, pw, y1)) if has_2 else ((0.0, y0, pw, y1),)):
            if chunk := (page.crop(box).extract_text(x_tolerance=1.5) or "").strip(): parts.append(chunk)
    return "\n".join(parts).replace("\r\n", "\n").replace("\r", "\n")

def extract_pdf_artifacts(pdf_rel_path: str, pdf_bytes: bytes) -> dict[str, bytes]:
    """Deterministically project a PDF into UTF-8 page text, table CSVs, and vector JSON."""
    pdfplumber = _require_pdfplumber()
    pdf_sha = sha256(pdf_bytes).hexdigest()
    stem = pdf_rel_path[:-4] if pdf_rel_path.lower().endswith(".pdf") else pdf_rel_path
    out: dict[str, bytes] = {}
    page_chunks, vector_pages = [f"# source_pdf={pdf_rel_path} sha256={pdf_sha}"], []
    with pdfplumber.open(BytesIO(pdf_bytes)) as pdf:
        for p_idx, page in enumerate(pdf.pages, 1):
            _ensure_inherited_layout(page)
            pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
            bands = _booktabs_bands(page, _wide_hlines(page, pw), pw, ph)
            txt = _extract_page_text(page, bands)
            page_chunks.append(f"%% PAGE {p_idx}\n{txt.rstrip()}")
            for t_idx, rows in enumerate(_extract_page_tables(page, bands), 1):
                buf = StringIO()
                csv.writer(buf, lineterminator="\n").writerows(rows)
                out[f"{stem}.pdf_table_p{p_idx}_t{t_idx}.csv"] = buf.getvalue().encode("utf-8")
            vector_pages.append(_extract_vector_page(page, p_idx, txt))
    out[f"{stem}.pdf_pages.txt"] = ("\n".join(page_chunks) + "\n").encode("utf-8")
    vec_doc = {"schema": "QEDCHECK_PDF_VECTORS_V1", "source_pdf": pdf_rel_path, "source_pdf_sha256": pdf_sha, "pages": vector_pages}
    out[f"{stem}.pdf_vectors.json"] = (json.dumps(vec_doc, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    return out

def prepare_pdf_artifacts(artifacts: Mapping[str, bytes]) -> dict[str, bytes]:
    """Return a copy of artifacts enriched with companion projections for any unextracted PDF."""
    merged = dict(artifacts)
    for rel_path in sorted(artifacts):
        if rel_path.casefold().endswith(".pdf") and f"{rel_path[:-4]}.pdf_pages.txt" not in merged:
            for k, v in extract_pdf_artifacts(rel_path, artifacts[rel_path]).items():
                merged.setdefault(k, v)
    return merged
