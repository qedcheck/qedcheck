from collections.abc import Mapping, Sequence
from hashlib import sha256
import json
import math
import statistics
from typing import Any

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from ...vector_panels import partition_page_panels

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_T4 = ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE


def _point_to_polyline_dist(px: float, py: float, pts: Sequence[Sequence[float]]) -> float:
    """Return exact minimum Euclidean distance from (px, py) to polyline pts."""
    if not pts:
        return math.inf
    if len(pts) == 1:
        return math.hypot(px - float(pts[0][0]), py - float(pts[0][1]))
    min_d2 = math.inf
    x0, y0 = float(pts[0][0]), float(pts[0][1])
    for pt in pts[1:]:
        x1, y1 = float(pt[0]), float(pt[1])
        dx, dy = x1 - x0, y1 - y0
        seg_len2 = dx * dx + dy * dy
        if seg_len2 <= 0.0:
            d2 = (px - x0) ** 2 + (py - y0) ** 2
        else:
            t = ((px - x0) * dx + (py - y0) * dy) / seg_len2
            t = 0.0 if t < 0.0 else (1.0 if t > 1.0 else t)
            d2 = (px - (x0 + t * dx)) ** 2 + (py - (y0 + t * dy)) ** 2
        if d2 < min_d2:
            min_d2 = d2
        x0, y0 = x1, y1
    return math.sqrt(min_d2)


def _dedup_markers(markers: Sequence[tuple[float, float]], tol: float = 0.5) -> list[tuple[float, float]]:
    kept: list[tuple[float, float]] = []
    for mx, my in sorted(markers):
        for kx, ky in reversed(kept):
            if mx - kx > tol:
                kept.append((mx, my)); break
            if math.hypot(mx - kx, my - ky) <= tol:
                break
        else:
            kept.append((mx, my))
    return kept


def _json_loc(rel_path: str, raw_bytes: bytes, file_sha: str, coord: str, series_key: str) -> SourceLocator:
    probe = SourceLocator(rel_path, rel_path, file_sha, "json_pointer_v1", coord=coord, series_key=series_key)
    tok = extract_token(raw_bytes, probe)
    loc = SourceLocator(rel_path, rel_path, file_sha, "json_pointer_v1", coord=coord, series_key=series_key, raw_token=tok)
    if extract_token(raw_bytes, loc) != tok:
        raise ValueError("E_JSON_LOCATOR_TOKEN_MISMATCH")
    return loc


def _obstacle(rel_path: str, reason: str, *, locators: tuple[SourceLocator, ...] = ()) -> EvidenceAtom:
    aid = "obs-" + sha256(f"{rel_path}\0{reason}".encode("utf-8")).hexdigest()[:20]
    return EvidenceAtom(
        aid,
        "PROBE_ENVIRONMENT_OBSTACLE",
        _T4,
        locators=locators,
        metrics={"artifact": rel_path, "reason": reason},
        basis="fact",
        payload={"claim_id": aid, "rel_path": rel_path, "reason": reason},
    )


def scan_pdf_vectors_json(
    rel_path: str,
    raw_bytes: bytes,
    *,
    artifacts: Mapping[str, bytes] | None = None,
) -> list[EvidenceAtom]:
    """Detect zero-residual alignment between vector markers and fitted/analytical curves."""
    try:
        data = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [_obstacle(rel_path, "invalid_json")]
    if not isinstance(data, Mapping) or data.get("schema") != "QEDCHECK_PDF_VECTORS_V1" or not isinstance(data.get("pages"), list):
        return [_obstacle(rel_path, "invalid_vector_schema")]

    file_sha = sha256(raw_bytes).hexdigest()
    source_pdf = str(data.get("source_pdf") or "")
    declared_sha = str(data.get("source_pdf_sha256") or "").lower()
    if artifacts is not None and source_pdf and source_pdf in artifacts:
        if sha256(artifacts[source_pdf]).hexdigest() != declared_sha:
            locs = (_json_loc(rel_path, raw_bytes, file_sha, "/source_pdf_sha256", rel_path),) if "source_pdf_sha256" in data else ()
            return [_obstacle(rel_path, "source_pdf_sha256_mismatch", locators=locs)]

    atoms: list[EvidenceAtom] = []
    for p_idx, page in enumerate(data["pages"]):
        if not isinstance(page, Mapping):
            return [_obstacle(rel_path, "invalid_vector_page")]
        page_no = page.get("page", p_idx + 1)
        try:
            parsed_curves: list[tuple[str, float, float, list[tuple[float, float]], Any]] = []
            for curve in (page.get("curves") or ()):
                raw_pts = curve.get("points") or ()
                pts = [(float(pt[0]), float(pt[1])) for pt in raw_pts if isinstance(pt, (list, tuple)) and len(pt) >= 2]
                if len(pts) >= 5 and all(math.isfinite(x) and math.isfinite(y) for x, y in pts):
                    xs = [p[0] for p in pts]
                    parsed_curves.append((str(curve.get("color") or ""), min(xs), max(xs), pts, curve))
            parsed_markers: list[tuple[str, float, float, Any]] = []
            for mk in (page.get("markers") or ()):
                if isinstance(mk, Mapping) and "x" in mk and "y" in mk:
                    mx, my = float(mk["x"]), float(mk["y"])
                    if math.isfinite(mx) and math.isfinite(my):
                        parsed_markers.append((str(mk.get("color") or ""), mx, my, mk))
            buckets = partition_page_panels(page, parsed_curves, parsed_markers)
        except (TypeError, ValueError, AttributeError, KeyError):
            return [_obstacle(rel_path, "invalid_vector_page")]

        for panel_idx, panel_id, has_labels, curves_by_color, markers_by_color in buckets:
            if not has_labels or not curves_by_color:
                continue
            for m_color in sorted(markers_by_color):
                dedup = _dedup_markers(markers_by_color[m_color])
                if len(dedup) < 8:
                    continue
                m_xmin, m_xmax = min(x for x, _ in dedup), max(x for x, _ in dedup)
                distinct_curves = sorted(c for c in curves_by_color if c != m_color)
                if has_labels and distinct_curves:
                    distinct_color = True
                    cand_curves = [(c_color, c) for c_color in distinct_curves for c in curves_by_color[c_color]]
                elif has_labels and m_color in curves_by_color:
                    distinct_color = False
                    cand_curves = [(m_color, c) for c in curves_by_color[m_color]]
                else:
                    continue
                overlapping = [(c_color, c) for c_color, c in cand_curves if c[1] >= m_xmin - 2.0 and c[0] <= m_xmax + 2.0]
                if not overlapping:
                    continue
                residuals: list[float] = []
                matched_curve_colors: set[str] = set()
                for mx, my in dedup:
                    covering = [
                        (c_color, _point_to_polyline_dist(mx, my, pts))
                        for c_color, (cx0, cx1, pts) in overlapping
                        if cx0 - 2.0 <= mx <= cx1 + 2.0
                    ]
                    if covering:
                        best_color, best_dist = min(covering, key=lambda item: item[1])
                        residuals.append(best_dist)
                        if best_dist <= 0.15:
                            matched_curve_colors.add(best_color)
                if len(residuals) < (8 if distinct_color else 12):
                    continue
                median_res = statistics.median(residuals)
                max_res = max(residuals)
                inlier_count = sum(1 for r in residuals if r <= 0.15)
                inlier_fraction = inlier_count / len(residuals)
                matched = (
                    (
                        inlier_count >= 8
                        and inlier_fraction >= 0.85
                        and median_res <= 0.15
                        and (len(matched_curve_colors) <= 1 or has_labels or inlier_fraction >= 0.90)
                    )
                    if distinct_color
                    else (inlier_fraction >= 0.90 and median_res <= 0.05)
                )
                if matched:
                    curve_color = ",".join(sorted(matched_curve_colors))
                    if panel_idx is not None:
                        skey = f"{rel_path}:p{page_no}:panel{panel_id}:{m_color}"
                        aid = "vecres-" + sha256(f"{rel_path}\0{page_no}\0{panel_id}\0{m_color}\0{curve_color}".encode("utf-8")).hexdigest()[:20]
                        p_ptr = f"/pages/{p_idx}/panels/{panel_idx}/panel_id"
                    else:
                        skey = f"{rel_path}:p{page_no}:{m_color}"
                        aid = "vecres-" + sha256(f"{rel_path}\0{page_no}\0{m_color}\0{curve_color}".encode("utf-8")).hexdigest()[:20]
                        p_ptr = f"/pages/{p_idx}/page" if "page" in page else f"/pages/{p_idx}"
                    loc_page = _json_loc(rel_path, raw_bytes, file_sha, p_ptr, skey)
                    locs = (
                        (loc_page, _json_loc(rel_path, raw_bytes, file_sha, "/source_pdf_sha256", skey))
                        if "source_pdf_sha256" in data else (loc_page,)
                    )
                    metrics: dict[str, Any] = {
                        "page": page_no,
                        "marker_count": len(residuals),
                        "inlier_count": inlier_count,
                        "inlier_fraction": round(inlier_fraction, 6),
                        "marker_color": m_color,
                        "curve_color": curve_color,
                        "median_residual_pt": round(median_res, 6),
                        "max_residual_pt": round(max_res, 6),
                        "distinct_color": distinct_color,
                        "has_sim_vs_anal_labels": has_labels,
                    }
                    payload: dict[str, Any] = {"claim_id": aid, "rel_path": rel_path, "source_pdf": source_pdf, "page": page_no}
                    if panel_idx is not None:
                        metrics["panel_id"] = panel_id
                        payload["panel_id"] = panel_id
                    atoms.append(EvidenceAtom(aid, "VECTOR_MARKER_CURVE_ZERO_RESIDUAL", _T5, locators=locs, metrics=metrics, basis="fact", payload=payload))
    return atoms
