from bisect import bisect_left, bisect_right
from collections.abc import Mapping, Sequence
import csv, json, re, urllib.parse
from hashlib import sha256
from io import BytesIO, StringIO
from typing import Any
from .vector_extract import (
    _box_metrics, _chain_lines, _drop_legend_markers, _edge_components, _extract_crosshairs, _is_thin_axis_rule_curve, _safe_edge_groups, extract_vector_page,
)

_ALGO_HDR_RE = re.compile(r"^\s*(?:Algorithm|Procedure|Listing)\s+\d+\b", re.I)
_TICK_NUM_RE, _DIFF_HDR_RE, _SUB_DF_RE = re.compile(r"^[-+\u2212]?\d+(?:[.,]\d+)?%?$"), re.compile(r"^@@\s*-\d+"), re.compile(r"^\(\s*\d+(?:\.\d+)?(?:\s*,\s*\d+(?:\.\d+)?)?\s*\)$")
_DENSE_GEOM_PRIMS, _MAX_TABLE_EDGE_PAIRS = 4000, 8192


def _require_pdfplumber() -> Any:
    try: import pdfplumber
    except ImportError as exc: raise ImportError("E_PDF_EXTRA_REQUIRED: install qedcheck[pdf]") from exc
    return pdfplumber


def _ensure_inherited_layout(page: Any) -> None:
    if hasattr(page, "_layout") or not hasattr(page, "pdf") or not hasattr(page, "page_obj"): return
    try:
        from pdfminer.pdfinterp import PDFPageInterpreter
        from pdfplumber.page import PDFPageAggregatorWithMarkedContent
    except ImportError: return
    class _ColorFormInterpreter(PDFPageInterpreter):
        def __init__(self, rsrcmgr: Any, device: Any, *, inherit_gs: Any = None) -> None:
            super().__init__(rsrcmgr, device); self._inherit_gs = inherit_gs
        def subinterp(self) -> "_ColorFormInterpreter":
            interp = _ColorFormInterpreter(self.rsrcmgr, self.device, inherit_gs=self.graphicstate.copy())
            interp.parent_stream_ids.update(self.parent_stream_ids | self.stream_ids); return interp
        def init_state(self, ctm: Any) -> None:
            super().init_state(ctm)
            if (ig := self._inherit_gs) is not None: gs = self.graphicstate; gs.scolor, gs.ncolor, gs.scs, gs.ncs = ig.scolor, ig.ncolor, ig.scs, ig.ncs
    try:
        dev = PDFPageAggregatorWithMarkedContent(page.pdf.rsrcmgr, pageno=page.page_number, laparams=page.pdf.laparams)
        _ColorFormInterpreter(page.pdf.rsrcmgr, dev).process_page(page.page_obj); page._layout = dev.get_result()
    except Exception: return


def _extract_vector_page(page: Any, p_idx: int, page_text: str, *, dense: bool = False) -> dict[str, Any]:
    _ensure_inherited_layout(page)
    return extract_vector_page(page, p_idx, page_text, dense=dense)


def _collect_page_uris(page: Any) -> list[str]:
    uris: set[str] = set()
    for obj in (*(getattr(page, "hyperlinks", None) or ()), *(getattr(page, "annots", None) or ())):
        if not isinstance(obj, Mapping): continue
        raw = obj.get("uri") or ((obj.get("A") or {}).get("URI") if isinstance(obj.get("A"), Mapping) else None)
        if isinstance(raw, (bytes, bytearray)): raw = raw.decode("utf-8", errors="ignore")
        if isinstance(raw, str) and (u := urllib.parse.unquote(raw.strip())).lower().startswith(("http://", "https://", "doi:")): uris.add(u)
    return sorted(uris)


def _normalize_stat_subscript_chars(chars: list[dict[str, Any]]) -> list[tuple[dict[str, Any], float, float, float, float]]:
    saved, n = [], len(chars)
    for i, ch in enumerate(chars):
        if ch.get("text", "") not in {"t", "F", "χ"}: continue
        if i > 0 and str(chars[i - 1].get("text", "")).isalpha() and abs(float(ch["x0"]) - float(chars[i - 1]["x1"])) < 3.0 and abs(float(ch["top"]) - float(chars[i - 1]["top"])) <= 2.0: continue
        b_size, b_top, b_bot, b_y0, b_y1, b_x0 = float(ch.get("size") or 0.0), float(ch["top"]), float(ch["bottom"]), float(ch["y0"]), float(ch["y1"]), float(ch["x0"])
        b_h = max(b_bot - b_top, b_size, 1.0)
        if b_size <= 0.0: continue
        j, prev_x1, sub = i + 1, float(ch["x1"]), []
        while j < n and (sc := chars[j]).get("text", "") and float(sc.get("size") or 0.0) <= 0.88 * b_size and 0.5 <= float(sc["top"]) - b_top <= 0.75 * b_h and -0.5 <= float(sc["x0"]) - prev_x1 <= 4.5:
            sub.append(sc); prev_x1 = float(sc["x1"]); j += 1
        if not sub or not _SUB_DF_RE.fullmatch("".join(str(c.get("text", "")) for c in sub)): continue
        k = j
        while k < n and str(chars[k].get("text", "")) in {" ", "\xa0"} and abs(float(chars[k]["top"]) - b_top) <= 2.0 and k - j <= 3:
            prev_x1 = max(prev_x1, float(chars[k]["x1"])); k += 1
        if k >= n or str(chars[k].get("text", "")) not in {"=", "<", ">", "≤", "≥"}: continue
        e_top, e_x0 = float(chars[k]["top"]), float(chars[k]["x0"])
        if not ((abs(e_top - b_top) <= 2.0 and -0.5 <= e_x0 - prev_x1 <= 6.0) or (4.0 <= e_top - b_top <= 2.2 * b_h and e_x0 < b_x0)): continue
        for sc in sub:
            saved.append((sc, float(sc["top"]), float(sc["bottom"]), float(sc["y0"]), float(sc["y1"])))
            sc["top"], sc["bottom"], sc["y0"], sc["y1"] = b_top, b_bot, b_y0, b_y1
    return saved


def _wide_hlines(page: Any, pw: float) -> list[tuple[float, float, float]]:
    if pw <= 0: return []
    out = [(min(float(ln["x0"]), float(ln["x1"])), max(float(ln["x0"]), float(ln["x1"])), float(ln["top"])) for ln in (page.lines or ()) if abs(float(ln["y0"]) - float(ln["y1"])) <= 1.5 and abs(float(ln["x1"]) - float(ln["x0"])) >= 0.25 * pw]
    out.extend((float(rc["x0"]), float(rc["x1"]), 0.5 * (float(rc["top"]) + float(rc["bottom"]))) for rc in (page.rects or ()) if float(rc["height"]) <= 3.0 and float(rc["width"]) >= 0.25 * pw)
    by_y: dict[float, list[tuple[float, float]]] = {}
    for cv in (page.curves or ()):
        if _is_thin_axis_rule_curve(cv) and (bm := _box_metrics(cv)) is not None and bm[5] <= 3.0: by_y.setdefault(round(bm[2] + bm[3]) / 2.0, []).append((bm[0], bm[1]))
    for yk, segs in sorted(by_y.items()):
        segs.sort(); c0, c1 = segs[0]
        for a, b in segs[1:]:
            if a <= c1 + 2.0: c1 = max(c1, b)
            else:
                if c1 - c0 >= 0.25 * pw: out.append((c0, c1, yk))
                c0, c1 = a, b
        if c1 - c0 >= 0.25 * pw: out.append((c0, c1, yk))
    return out


def _booktabs_bands(page: Any, hlines: Sequence[tuple[float, float, float]], pw: float, ph: float, *, text_page: Any = None) -> list[tuple[float, float, float, float]]:
    if pw <= 0 or ph <= 0 or len(hlines) < 2: return []
    tpage = text_page if text_page is not None else page
    groups: list[list[tuple[float, float, float]]] = []
    for x0, x1, y in sorted(hlines, key=lambda r: r[2]):
        for grp in groups:
            if abs(grp[0][0] - x0) <= 4.0 and abs(grp[0][1] - x1) <= 4.0: grp.append((x0, x1, y)); break
        else: groups.append([(x0, x1, y)])
    v_lines = sorted(((float(ln["x0"]), float(ln["top"]), float(ln["bottom"])) for ln in (page.lines or ()) if abs(float(ln["x0"]) - float(ln["x1"])) <= 1.5 and abs(float(ln["y1"]) - float(ln["y0"])) >= 10.0), key=lambda t: t[0])
    v_xs = [v[0] for v in v_lines]
    out: list[tuple[float, float, float, float]] = []
    for grp in groups:
        grp.sort(key=lambda r: r[2])
        if len(grp) >= 2 and grp[0][2] < 0.08 * ph and grp[1][2] - grp[0][2] > 60.0: grp = grp[1:]
        if len(grp) < 2: continue
        bands, cur = [], [grp[0]]
        for item in grp[1:]:
            if item[2] - cur[-1][2] > 0.48 * ph: (bands.append(cur) if len(cur) >= 2 else None); cur = [item]
            else: cur.append(item)
        if len(cur) >= 2: bands.append(cur)
        for b in bands:
            if len(b) == 2 and b[1][2] - b[0][2] > 65.0: continue
            bx0, bx1, by0, by1 = max(0.0, min(r[0] for r in b) - 1.0), min(pw, max(r[1] for r in b) + 1.0), max(0.0, b[0][2] + 0.5), min(ph, b[-1][2] - 0.2)
            if by1 - by0 < 12.0 or bx1 - bx0 < 20.0: continue
            vlines = sum(1 for vi in range(bisect_left(v_xs, bx0 - 2.0), bisect_right(v_xs, bx1 + 2.0)) if v_lines[vi][2] >= by0 and v_lines[vi][1] <= by1)
            hdr_y1 = min(by1, max(by0 + 1.0, b[1][2] + 1.0))
            if vlines < 2 and not _ALGO_HDR_RE.match((tpage.crop((bx0, by0, bx1, hdr_y1)).extract_text(x_tolerance=1.5) or "").strip()): out.append((bx0, by0, bx1, by1))
    return out


def _valid_table_grid(page: Any, bbox: tuple[float, float, float, float], raw_tbl: Any, *, min_fill: float) -> list[list[str]] | None:
    rows = [[re.sub(r"\s+", " ", ("" if c is None else str(c)).replace("\r", " ").replace("\n", " ")).strip() for c in row] for row in (raw_tbl or ()) if row]
    ncols = max((len(r) for r in rows), default=0)
    if len(rows) < 2 or ncols < 2 or sum(1 for r in rows for c in r if c) / (len(rows) * ncols) < min_fill: return None
    active = [r for r in rows if any(r)]
    if len(active) < 2 or sum(1 for ci in range(ncols) if any(ci < len(r) and r[ci] for r in rows)) < 2 or sum(1 for r in active if sum(1 for c in r if c) >= 2) < 2: return None
    if all(_TICK_NUM_RE.fullmatch(c) for r in active for c in r if c) or (active[0] and _DIFF_HDR_RE.match(active[0][0])): return None
    bx0, by0, bx1, by1 = bbox
    if ncols >= 4 and (bx1 - bx0) / ncols < 18.0: return None
    rot_cnt = 0
    for ch in (page.chars or ()):
        if not ch.get("upright", True) and bx0 - 2 <= float(ch["x0"]) <= bx1 + 2 and by0 - 2 <= float(ch["top"]) <= by1 + 2:
            rot_cnt += 1
            if rot_cnt >= 3: return None
    cv_cnt = 0
    for cv in (page.curves or ()):
        if not _is_thin_axis_rule_curve(cv) and len(cv.get("pts") or ()) >= 4 and float(cv["x1"]) >= bx0 and float(cv["x0"]) <= bx1 and float(cv["bottom"]) >= by0 and float(cv["top"]) <= by1:
            cv_cnt += 1
            if cv_cnt >= 2: return None
    return active


def _boxes_overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> bool:
    return min(a[2], b[2]) > max(a[0], b[0]) + 1.0 and min(a[3], b[3]) > max(a[1], b[1]) + 1.0


def _open_sided_curve_tables(page: Any, *, text_page: Any = None) -> list[tuple[tuple[float, float, float, float], list[list[str]]]]:
    pw, ph, tpage = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0), (text_page if text_page is not None else page)
    h_segs, v_segs, by_y = [], [], {}
    for cv in (page.curves or ()):
        if not _is_thin_axis_rule_curve(cv) or (bm := _box_metrics(cv)) is None: continue
        if bm[5] <= 3.0 and bm[4] >= 10.0: ym = 0.5 * (bm[2] + bm[3]); h_segs.append((bm[0], bm[1], ym)); by_y.setdefault(round(ym * 2) / 2, []).append((bm[0], bm[1]))
        elif bm[4] <= 3.0 and bm[5] >= 10.0: v_segs.append((0.5 * (bm[0] + bm[1]), bm[2], bm[3]))
    if not h_segs or not v_segs: return []
    v_segs.sort(key=lambda t: t[0]); v_xs_all = [v[0] for v in v_segs]
    att_h = sorted((x0, x1, y) for y, segs in by_y.items() for x0, x1 in segs if any(v_segs[vi][1] - 2 <= y <= v_segs[vi][2] + 2 for vi in range(bisect_left(v_xs_all, x0 - 2.0), bisect_right(v_xs_all, x1 + 2.0))))
    if not att_h: return []
    y_rows, groups, cur = sorted({h[2] for h in att_h}), [], [sorted({h[2] for h in att_h})[0]]
    for y in y_rows[1:]:
        if y - cur[-1] > 25.0: groups.append((cur[0], cur[-1])); cur = [y]
        else: cur.append(y)
    groups.append((cur[0], cur[-1])); out: list[tuple[tuple[float, float, float, float], list[list[str]]]] = []
    for by0, by1 in groups:
        band_h = [h for h in att_h if by0 - 0.5 <= h[2] <= by1 + 0.5]; bx0, bx1 = min(h[0] for h in band_h), max(h[1] for h in band_h)
        if bx1 - bx0 < 0.25 * pw or by1 - by0 < 12.0: continue
        iv = [v_segs[vi][0] for vi in range(bisect_right(v_xs_all, bx0 + 5.0), bisect_left(v_xs_all, bx1 - 5.0)) if v_segs[vi][2] >= by0 - 2.0 and v_segs[vi][1] <= by1 + 2.0]
        if not iv: continue
        v_xs = [iv[0]] + [x for i, x in enumerate(iv[1:], 1) if x - iv[i - 1] > 4.0]
        h_ys = sorted({yk for yk, segs in by_y.items() if by0 - 1.0 <= yk <= by1 + 1.0 and any(a < bx1 and b > bx0 for a, b in segs)})
        if (len(v_xs) + 1 >= 4 and (bx1 - bx0) / (len(v_xs) + 1) < 18.0) or (len(v_xs) + 2) * len(h_ys) > _MAX_TABLE_EDGE_PAIRS: continue
        ts = {"vertical_strategy": "explicit", "horizontal_strategy": "explicit", "explicit_vertical_lines": [bx0, *v_xs, bx1], "explicit_horizontal_lines": h_ys, "snap_tolerance": 3}
        bbox = (max(0.0, bx0 - 1.0), max(0.0, by0 - 1.0), min(pw, bx1 + 1.0), min(ph, by1 + 1.0))
        for to in (tpage.crop(bbox).find_tables(ts) or ()):
            if (rows := _valid_table_grid(page, bbox, to.extract(x_tolerance=1.5), min_fill=0.30)) is not None: out.append((bbox, rows))
    return out


def _find_guarded_tables(page: Any, *, dense: bool, text_page: Any = None) -> list[Any]:
    pw, tpage = float(getattr(page, "width", 0.0) or 0.0), (text_page if text_page is not None else page)
    if not dense:
        try:
            from pdfplumber.table import TableFinder
            deferred: list[list[dict[str, Any]]] = []
            class _GuardedFinder(TableFinder):
                def get_edges(self) -> list[dict[str, Any]]:
                    groups = _safe_edge_groups(super().get_edges(), _MAX_TABLE_EDGE_PAIRS)
                    if not groups: return []
                    flat = [e for grp in groups for e in grp]
                    fh = sum(1 for e in flat if e.get("orientation") == "h")
                    if fh * (len(flat) - fh) <= _MAX_TABLE_EDGE_PAIRS: return flat
                    deferred.extend(groups); return []
            tbls = list(_GuardedFinder(page).tables or ())
            for grp in deferred:
                bv, bh = [e for e in grp if e.get("orientation") == "v"], [e for e in grp if e.get("orientation") == "h"]
                tbls.extend(tpage.find_tables({"vertical_strategy": "explicit", "horizontal_strategy": "explicit", "explicit_vertical_lines": bv, "explicit_horizontal_lines": bh}) or ())
            return tbls
        except Exception: return list(page.find_tables() or ())
    mk = lambda o, x0, x1, t, b: {"object_type": "line_edge", "orientation": o, "x0": x0, "x1": x1, "top": t, "bottom": b, "doctop": t, "width": x1 - x0, "height": b - t}
    cands: list[dict[str, Any]] = []
    for ln in (page.lines or ()):
        if not ln.get("stroke", True): continue
        x0, x1, t, b = min(float(ln["x0"]), float(ln["x1"])), max(float(ln["x0"]), float(ln["x1"])), min(float(ln["top"]), float(ln["bottom"])), max(float(ln["top"]), float(ln["bottom"]))
        if x1 - x0 <= 1.5 and b - t >= 8.0: cands.append(mk("v", x0, x1, t, b))
        elif b - t <= 1.5 and x1 - x0 >= 10.0: cands.append(mk("h", x0, x1, t, b))
    for rc in (page.rects or ()):
        x0, x1, t, b, w, h = float(rc["x0"]), float(rc["x1"]), float(rc["top"]), float(rc["bottom"]), abs(float(rc["width"])), abs(float(rc["height"]))
        if h <= 3.0 and w >= 10.0: cands.append(mk("h", x0, x1, t, b))
        elif w <= 3.0 and h >= 8.0: cands.append(mk("v", x0, x1, t, b))
        elif rc.get("stroke") and w >= 10.0 and h >= 8.0: cands.extend((mk("h", x0, x1, t, t), mk("h", x0, x1, b, b), mk("v", x0, x0, t, b), mk("v", x1, x1, t, b)))
    if not cands: return []
    char_pts = sorted((float(c["top"]), float(c["x0"])) for c in (tpage.chars or ()) if c.get("upright", True) and str(c.get("text") or "").strip())
    char_ys = [p[0] for p in char_pts]
    out_tbls: list[Any] = []
    for grp in _edge_components(cands):
        bv, bh = [e for e in grp if e["orientation"] == "v"], [e for e in grp if e["orientation"] == "h"]
        nx, ny = len({round(e["x0"] / 3.0) for e in bv}), len({round(e["top"] / 3.0) for e in bh})
        by0, by1, bx0, bx1 = min(e["top"] for e in grp), max(e["bottom"] for e in grp), min(e["x0"] for e in grp), max(e["x1"] for e in grp)
        n_ch = sum(1 for ci in range(bisect_left(char_ys, by0 - 2.0), bisect_right(char_ys, by1 + 2.0)) if bx0 - 2.0 <= char_pts[ci][1] <= bx1 + 2.0)
        if nx < 2 or ny < 2 or n_ch < 2 or nx * ny > _MAX_TABLE_EDGE_PAIRS or nx > int(pw / 9.0) + 6 or (nx - 1) * (ny - 1) * 0.15 > max(n_ch, 16): continue
        out_tbls.extend(tpage.find_tables({"vertical_strategy": "explicit", "horizontal_strategy": "explicit", "explicit_vertical_lines": bv, "explicit_horizontal_lines": bh}) or ())
    return out_tbls


def _extract_page_tables(page: Any, bands: Sequence[tuple[float, float, float, float]], *, dense: bool = False, text_page: Any = None) -> list[list[list[str]]]:
    tpage = text_page if text_page is not None else page
    items = list(_open_sided_curve_tables(page, text_page=tpage))
    for to in _find_guarded_tables(page, dense=dense, text_page=tpage):
        if any(_boxes_overlap(to.bbox, cb) for cb, _ in items): continue
        if (rows := _valid_table_grid(page, to.bbox, to.extract(x_tolerance=1.5), min_fill=0.35)) is not None: items.append((to.bbox, rows))
    if bands:
        ts = {"vertical_strategy": "text", "horizontal_strategy": "text", "snap_y_tolerance": 4, "intersection_x_tolerance": 10}
        for bbox in bands:
            if any(_boxes_overlap(bbox, cb) for cb, _ in items): continue
            for to in (tpage.crop(bbox).find_tables(ts) or ()):
                if (rows := _valid_table_grid(page, bbox, to.extract(x_tolerance=1.5), min_fill=0.40)) is not None: items.append((bbox, rows))
    items.sort(key=lambda t: (round(t[0][1], 1), round(t[0][0], 1)))
    return [rows for _, rows in items]


def _extract_page_text(page: Any, bands: Sequence[tuple[float, float, float, float]]) -> str:
    pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
    all_words = (page.extract_words(x_tolerance=1.5) or ()) if pw > 0 else ()
    raw_txt = lambda: (page.extract_text(x_tolerance=1.5) or "").replace("\r\n", "\n").replace("\r", "\n")
    words = [w for w in all_words if bool(w.get("upright", True)) and (float(w["bottom"]) - float(w["top"])) <= max(36.0, 3.5 * max(1.0, float(w["x1"]) - float(w["x0"])))]
    if pw <= 0 or ph <= 0 or len(words) < 20: return raw_txt()
    rows: list[list[Mapping[str, Any]]] = []
    for w in sorted(words, key=lambda item: (float(item["top"]), float(item["x0"]))):
        if rows and abs(float(w["top"]) - float(rows[-1][0]["top"])) <= 3.5: rows[-1].append(w)
        else: rows.append([w])
    def _scan_gutters(rng: range) -> tuple[int, float, int, int]:
        cands = []
        for k in rng:
            gx, sr, cr, cr_body = (k / 100.0) * pw, 0, 0, 0
            for row in rows:
                rmid = sum(float(w["top"]) for w in row) / len(row)
                if any(float(w["x0"]) < gx < float(w["x1"]) for w in row): cr += 1; cr_body += int(0.14 * ph <= rmid <= 0.90 * ph)
                elif (ls := [w for w in row if float(w["x1"]) <= gx - 2.0]) and (rs := [w for w in row if float(w["x0"]) >= gx + 2.0]) and min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) >= 8.0: sr += 1
            cands.append((sr - 2 * cr, gx, sr, cr_body))
        return max(cands, key=lambda t: t[0])
    best = _scan_gutters(range(42, 59))
    short_ok = False
    if best[0] > 0 and 4 <= best[2] < 8 and len(rows) <= 16 and best[3] == 0:
        gx0, f_bands = best[1], [(b[1], b[3]) for b in bands if b[0] < best[1] - 15.0 and b[2] > best[1] + 15.0]
        nb = [r for r in rows if not any(y0 - 2.0 <= 0.5 * (min(float(w["top"]) for w in r) + max(float(w["bottom"]) for w in r)) <= y1 + 2.0 for y0, y1 in f_bands)]
        _cross = lambda r: any(float(w["x0"]) < gx0 < float(w["x1"]) for w in r) or bool((ls := [w for w in r if float(w["x1"]) <= gx0]) and (rs := [w for w in r if float(w["x0"]) >= gx0]) and min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) < 8.0)
        srows = [(r, ls, rs) for r in nb if (ls := [w for w in r if float(w["x1"]) <= gx0 - 2.0]) and (rs := [w for w in r if float(w["x0"]) >= gx0 + 2.0]) and min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) >= 8.0]
        if len(srows) >= 4 and sum(1 for r in nb if _cross(r)) <= 1:
            sy0, sy1 = min(float(r[0]["top"]) for r, _, _ in srows), max(float(r[0]["bottom"]) for r, _, _ in srows)
            prose = sum(1 for _, ls, rs in srows for lt, rt in (("".join(str(w.get("text") or "") for w in ls), "".join(str(w.get("text") or "") for w in rs)),) if len(ls) >= 2 and len(rs) >= 2 and len(lt) >= 12 and len(rt) >= 12 and sum(c.isalpha() for c in lt) >= 6 and sum(c.isalpha() for c in rt) >= 6)
            col_kv = sum(1 for _, ls, _ in srows if str(ls[-1].get("text") or "").rstrip().endswith(":"))
            lx0, lx1 = min(float(w["x0"]) for _, ls, _ in srows for w in ls), max(float(w["x1"]) for _, ls, _ in srows for w in ls)
            rx0, rx1 = min(float(w["x0"]) for _, _, rs in srows for w in rs), max(float(w["x1"]) for _, _, rs in srows for w in rs)
            short_ok = (prose >= 4 and col_kv * 2 < len(srows) and not any(_cross(r) for r in nb if sy0 - 2.0 <= float(r[0]["top"]) <= sy1 + 2.0) and lx0 <= 0.22 * pw and rx1 >= 0.75 * pw and lx1 - lx0 >= 0.22 * pw and rx1 - rx0 >= 0.22 * pw and rx0 - lx1 <= 0.20 * pw)
    if (best[0] <= 0 or best[2] < 8) and not short_ok:
        asym = _scan_gutters(range(18, 42))
        if asym[0] <= 0 or asym[2] < 8 or asym[3] != 0: return raw_txt()
        best = asym
    gx, full_y, runs = best[1], [(b[1], b[3]) for b in bands if b[0] < best[1] - 15.0 and b[2] > best[1] + 15.0], []
    for row in rows:
        ry0, ry1 = min(float(w["top"]) for w in row), max(float(w["bottom"]) for w in row)
        ls, rs = [w for w in row if float(w["x1"]) <= gx], [w for w in row if float(w["x0"]) >= gx]
        full = any(y0 - 2.0 <= 0.5 * (ry0 + ry1) <= y1 + 2.0 for y0, y1 in full_y) or any(float(w["x0"]) < gx < float(w["x1"]) for w in row) or bool(ls and rs and min(float(w["x0"]) for w in rs) - max(float(w["x1"]) for w in ls) < 8.0)
        if runs and runs[-1][0] == full: runs[-1][1].append(row); runs[-1][2], runs[-1][3] = min(runs[-1][2], ry0), max(runs[-1][3], ry1)
        else: runs.append([full, [row], ry0, ry1])
    parts, prev_cut = [], 0.0
    for idx, (full, rlist, ry0, ry1) in enumerate(runs):
        y0 = 0.0 if idx == 0 else prev_cut
        y1 = ph if idx == len(runs) - 1 else min(ph, max(y0, 0.5 * (min(ry1, runs[idx + 1][2]) + runs[idx + 1][2])))
        prev_cut = y1
        if y1 - y0 <= 1e-3: continue
        has_2 = not full and sum(1 for r in rlist if any(float(w["x1"]) <= gx for w in r)) >= 2 and sum(1 for r in rlist if any(float(w["x0"]) >= gx for w in r)) >= 2
        for box in (((0.0, y0, gx, y1), (gx, y0, pw, y1)) if has_2 else ((0.0, y0, pw, y1),)):
            if box[2] - box[0] > 1e-3 and box[3] - box[1] > 1e-3 and (chunk := (page.crop(box).extract_text(x_tolerance=1.5) or "").strip()): parts.append(chunk)
    return "\n".join(parts).replace("\r\n", "\n").replace("\r", "\n")


def extract_pdf_artifacts(pdf_rel_path: str, pdf_bytes: bytes) -> dict[str, bytes]:
    pdfplumber = _require_pdfplumber()
    pdf_sha, stem, out = sha256(pdf_bytes).hexdigest(), (pdf_rel_path[:-4] if pdf_rel_path.lower().endswith(".pdf") else pdf_rel_path), {}
    page_chunks, vector_pages = [f"# source_pdf={pdf_rel_path} sha256={pdf_sha}"], []
    with pdfplumber.open(BytesIO(pdf_bytes)) as pdf:
        for p_idx, page in enumerate(pdf.pages, 1):
            _ensure_inherited_layout(page); pw, ph = float(getattr(page, "width", 0.0) or 0.0), float(getattr(page, "height", 0.0) or 0.0)
            dense = (len(page.lines or ()) + len(page.rects or ()) + len(page.curves or ())) > _DENSE_GEOM_PRIMS
            tpage = page.filter(lambda obj: obj.get("object_type") == "char") if (dense and hasattr(page, "filter")) else page
            bands = _booktabs_bands(page, _wide_hlines(page, pw), pw, ph, text_page=tpage)
            saved_chars = _normalize_stat_subscript_chars(list(tpage.chars or ()))
            try: txt = _extract_page_text(tpage, bands)
            finally:
                for sc, top, bot, y0, y1 in saved_chars: sc["top"], sc["bottom"], sc["y0"], sc["y1"] = top, bot, y0, y1
            uris = _collect_page_uris(page)
            page_chunks.append(f"%% PAGE {p_idx}" + (f"\n# page_uris={json.dumps(uris, ensure_ascii=False)}" if uris else "") + f"\n{txt.rstrip()}")
            for t_idx, rows in enumerate(_extract_page_tables(page, bands, dense=dense, text_page=tpage), 1):
                buf = StringIO(); csv.writer(buf, lineterminator="\n").writerows(rows); out[f"{stem}.pdf_table_p{p_idx}_t{t_idx}.csv"] = buf.getvalue().encode("utf-8")
            vector_pages.append(extract_vector_page(page, p_idx, txt, dense=dense))
    out[f"{stem}.pdf_pages.txt"] = ("\n".join(page_chunks) + "\n").encode("utf-8")
    out[f"{stem}.pdf_vectors.json"] = (json.dumps({"schema": "QEDCHECK_PDF_VECTORS_V1", "source_pdf": pdf_rel_path, "source_pdf_sha256": pdf_sha, "pages": vector_pages}, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    return out


def prepare_pdf_artifacts(artifacts: Mapping[str, bytes]) -> dict[str, bytes]:
    merged = dict(artifacts)
    for rel_path in sorted(artifacts):
        if rel_path.casefold().endswith(".pdf") and f"{rel_path[:-4]}.pdf_pages.txt" not in merged:
            for k, v in extract_pdf_artifacts(rel_path, artifacts[rel_path]).items(): merged.setdefault(k, v)
    return merged
