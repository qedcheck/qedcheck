from hashlib import sha256
import re

from ...core.schema import SourceLocator
from .ooxml import (ParsedCell, ParsedSheet, ParsedWorkbook, col_to_index, index_to_col,
                    is_grid, locator as cell_locator, parse_exact_fraction, sheet_index)
from .table_ir import ColumnRole, ColumnView, TableBlock

_UNCERTAINTY_RE = re.compile(
    r"(?:^|\b)(?:s\.?e\.?m\.?|s\.?d\.?|std(?:\s*\.?\s*error)?|stdev(?:\.[sp])?|se|sd|"
    r"ci|95%\s*ci|error|err|variance|var(?:\.s)?|t-?test|p-?value|pvalue)(?:\b|$)", re.I,
)
_SAMPLE_COUNT_RE = re.compile(
    r"^(?:n|sample[\s_-]*(?:size|count)|count|no\.?\s*of\s*(?:samples?|replicates?))$|"
    r"\(#\)|(?:^|\b)(?:counts?|peptides?|psms?|hits?|reads?|events?|number\s+of|replicates)(?:\b|$)", re.I,
)
_MISSING_TOKENS = frozenset({"na", "n/a", "nan", "nd", "n.d.", "null", "none", "-", "--", "\u2014",
                             "missing", "ud", "undetected", "blq", "#n/a", "#na", "#div/0!", "#value!"})
_SUMMARY_RE = re.compile(
    r"(?:^|\b)(?:mean|ave|avg|average|median|sum|total|v50|slope\d*|bottom|top|"
    r"ic50|ec50|hill\s*slope|best-?fit|r2|r\s*squared|mean\s*diff\.?)(?:\b|$)", re.I,
)
_AXIS_HEADER_RE = re.compile(
    r"(?:^|\b)(?:time|mins?|minutes?|secs?|seconds?|ms|hrs?|hours?|days?|weeks?|voltage|"
    r"volts?|mv|potential|conc(?:entration)?|dose|temp(?:erature)?|wavelength|freq(?:uency)?|"
    r"hz|khz|mhz|radius|distance|length|index|step|frame|cycle|trial|age|ph|"
    r"um|µm|nm|nM|µM|uM|mM|pM|c[A-Z][a-z]+\s*\()(?:$|\b)", re.I,
)
_SUMMARY_FORMULAS = ("AVERAGE(", "STDEV", "VAR", "TTEST(", "T.TEST(", "SUM(", "COUNT(")


def _is_missing_cell(cell: ParsedCell) -> bool:
    if cell.is_numeric:
        return False
    txt = (cell.display or "").replace("\xa0", " ").strip().casefold()
    return not txt or txt in _MISSING_TOKENS


def _row_bands(rows_sorted: list[int], nonempty_rows: dict[int, tuple[ParsedCell, ...]]) -> list[tuple[int, int]]:
    if not rows_sorted:
        return []
    bands: list[tuple[int, int]] = []
    start = prev_r = rows_sorted[0]
    init_cells = nonempty_rows[start]
    saw_num = any(c.is_numeric for c in init_cells)
    data_text_cols = {c.col for c in init_cells if not c.is_numeric and not _is_missing_cell(c)} if saw_num else set()
    for r in rows_sorted[1:]:
        row_cells = nonempty_rows[r]
        has_num = any(c.is_numeric for c in row_cells)
        text_cols = {c.col for c in row_cells if not c.is_numeric and not _is_missing_cell(c)}
        continuation = any(_is_missing_cell(c) for c in row_cells) or (bool(text_cols) and text_cols <= data_text_cols)
        if r - prev_r >= 3 or (saw_num and not has_num and bool(text_cols) and not continuation):
            bands.append((start, prev_r))
            start, saw_num = r, has_num
            data_text_cols = set(text_cols) if has_num else set()
        else:
            saw_num = saw_num or has_num
            if has_num and text_cols:
                data_text_cols.update(text_cols)
        prev_r = r
    bands.append((start, prev_r))
    return bands


def _top_merged_spans(merged_bounds, r0: int, r1: int, first_data_row: int):
    cutoff = first_data_row - 1 if first_data_row > r0 else min(r0 + 1, r1)
    spans = [(c0, c1, mr0, master) for c0, mr0, c1, mr1, master in merged_bounds
             if c1 > c0 and r0 <= mr0 <= cutoff and mr1 <= cutoff and master is not None
             and not master.is_numeric and not _is_missing_cell(master)]
    spans.sort(key=lambda item: (item[0], -item[1], item[2]))
    col_span: dict[int, tuple[int, int, ParsedCell]] = {}
    for c0, c1, _, master in spans:
        for ci in range(c0, c1 + 1):
            if ci not in col_span:
                col_span[ci] = (c0, c1, master)
    return col_span


def _split_col_panels(col_cells: dict[int, list[ParsedCell]], merged_bounds, r0: int, r1: int) -> list[list[int]]:
    if not col_cells:
        return []
    first_data = min((c.row for items in col_cells.values() for c in items if c.is_numeric), default=r1 + 1)
    col_span = _top_merged_spans(merged_bounds, r0, r1, first_data)
    cols = sorted(col_cells)
    groups: list[list[int]] = [[cols[0]]]
    for cur in cols[1:]:
        prev = groups[-1][-1]
        sp_prev, sp_cur = col_span.get(prev), col_span.get(cur)
        same_span = sp_prev is not None and sp_cur is not None and sp_prev[:2] == sp_cur[:2]
        if not same_span and cur - prev > 1:
            groups.append([cur])
        else:
            groups[-1].append(cur)
    panels: list[list[int]] = []
    for grp in groups:
        grp_banners = {(col_span[c][0], col_span[c][1]) for c in grp if c in col_span}
        sub: list[list[int]] = [[grp[0]]]
        for cur in grp[1:]:
            prev = sub[-1][-1]
            sp_prev, sp_cur = col_span.get(prev), col_span.get(cur)
            same_span = sp_prev is not None and sp_cur is not None and sp_prev[:2] == sp_cur[:2]
            diff_spans = sp_prev is not None and sp_cur is not None and sp_prev[:2] != sp_cur[:2]
            shared_left_axis = sp_prev is None and sp_cur is not None and len(grp_banners) >= 2
            if not same_span and (diff_spans or shared_left_axis):
                sub.append([cur])
            else:
                sub[-1].append(cur)
        panels.extend(sub)
    return panels


def _is_strictly_monotone(num_cells: list[ParsedCell]) -> bool:
    if len(num_cells) < 2:
        return False
    prev = parse_exact_fraction(num_cells[0].raw_v)
    if prev is None:
        return False
    direction = 0
    for cell in num_cells[1:]:
        cur = parse_exact_fraction(cell.raw_v)
        if cur is None or cur == prev:
            return False
        step = 1 if cur > prev else -1
        if direction == 0:
            direction = step
        elif step != direction:
            return False
        prev = cur
    return direction != 0


def _col_fingerprint(num_cells: list[ParsedCell]) -> str:
    h = sha256()
    for c in num_cells:
        h.update((c.raw_v or "").encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def _classify_column(
    col: str, col_idx: int, cells_in_block: list[ParsedCell], own_header: str,
    *, is_leftmost_numeric: bool, has_right_numeric: bool,
) -> tuple[ColumnRole, list[ParsedCell]]:
    num_cells = [c for c in cells_in_block if c.is_numeric]
    text_data_cells = [c for c in cells_in_block if not c.is_numeric and not _is_missing_cell(c)]
    if len(num_cells) < 2 or len(num_cells) < len(text_data_cells):
        return ColumnRole.IDENTIFIER, num_cells
    hdr = own_header.replace("\xa0", " ").strip()
    formulas = [c.formula.upper() for c in num_cells if c.formula]
    if _UNCERTAINTY_RE.search(hdr) or any(f.startswith(("STDEV", "VAR", "TTEST", "T.TEST")) for f in formulas):
        return ColumnRole.UNCERTAINTY, num_cells
    if _SAMPLE_COUNT_RE.search(hdr):
        vals = [parse_exact_fraction(c.raw_v) for c in num_cells]
        if all(v is not None and v.denominator == 1 and v >= 0 for v in vals):
            return ColumnRole.SAMPLE_COUNT, num_cells
    if _SUMMARY_RE.search(hdr) or any(f.startswith(_SUMMARY_FORMULAS) for f in formulas):
        return ColumnRole.SUMMARY, num_cells
    if _is_strictly_monotone(num_cells):
        if hdr and _AXIS_HEADER_RE.search(hdr):
            return ColumnRole.AXIS, num_cells
        if is_leftmost_numeric and (is_grid(num_cells) or (has_right_numeric and len(num_cells) >= 4)):
            return ColumnRole.AXIS, num_cells
    return ColumnRole.MEASURE, num_cells


def _build_block(
    sheet: ParsedSheet, wb: ParsedWorkbook | None, panel_cols: list[int],
    col_cells: dict[int, list[ParsedCell]], merged_bounds, r0: int, r1: int,
    band_axes: list[tuple[int, str, list[ParsedCell], list[SourceLocator], str]],
) -> TableBlock | None:
    cells_by_col = {ci: sorted(col_cells[ci], key=lambda c: c.row) for ci in panel_cols}
    first_data = min((c.row for items in cells_by_col.values() for c in items if c.is_numeric), default=None)
    if first_data is None:
        return None
    header_rows = tuple(sorted({c.row for items in cells_by_col.values() for c in items if c.row < first_data}))
    data_rows = tuple(sorted({c.row for items in cells_by_col.values() for c in items if c.row >= first_data}))
    c0, c1 = min(panel_cols), max(panel_cols)
    col_span = _top_merged_spans(merged_bounds, r0, r1, first_data)

    # Banner & header locators (merged spans covering panel + single-cell banner rows above multi-col header)
    banner_parts: list[str] = []
    header_locs: list[SourceLocator] = []
    seen_refs: set[str] = set()
    for ci in panel_cols:
        if ci in col_span:
            _, _, master = col_span[ci]
            if master.ref not in seen_refs and master.display:
                seen_refs.add(master.ref)
                banner_parts.append(master.display.strip())
                if wb is not None:
                    header_locs.append(cell_locator(wb, sheet, master))
    row_text_counts: dict[int, list[ParsedCell]] = {}
    for ci in panel_cols:
        for c in cells_by_col[ci]:
            if c.row < first_data and not _is_missing_cell(c):
                row_text_counts.setdefault(c.row, []).append(c)
    banner_only_rows = {r for r, items in row_text_counts.items()
                        if len(items) == 1 and len(panel_cols) >= 2 and items[0].ref not in seen_refs
                        and any(r2 > r for r2 in row_text_counts)}
    for r in sorted(banner_only_rows):
        cell = row_text_counts[r][0]
        seen_refs.add(cell.ref)
        banner_parts.append(cell.display.strip())
        if wb is not None:
            header_locs.append(cell_locator(wb, sheet, cell))

    # Numeric column ordering to detect leftmost numeric column in block
    num_col_indices = [ci for ci in panel_cols if sum(1 for c in cells_by_col[ci] if c.row >= first_data and c.is_numeric) >= 2]
    if not num_col_indices:
        return None
    leftmost_num = min(num_col_indices)

    own_headers: dict[int, str] = {}
    own_locs: dict[int, tuple[SourceLocator, ...]] = {}
    for ci in panel_cols:
        hcells = [c for c in cells_by_col[ci] if c.row < first_data and not _is_missing_cell(c)
                  and c.row not in banner_only_rows and c.ref not in seen_refs]
        # Also include single-col merged header covering just this column
        for mc0, mr0, mc1, mr1, master in merged_bounds:
            if mc0 == mc1 == ci and r0 <= mr0 < first_data and master is not None and not _is_missing_cell(master):
                if master not in hcells:
                    hcells.append(master)
        hcells.sort(key=lambda c: c.row)
        own_headers[ci] = " ".join(c.display.strip() for c in hcells)
        own_locs[ci] = tuple(cell_locator(wb, sheet, c) for c in hcells) if wb is not None else ()
        header_locs.extend(own_locs[ci])

    # Check if leftmost column is a single constant/first-row ID label (e.g. 1688-1 'Puf3 WT')
    if len(panel_cols) >= 2 and panel_cols[0] < leftmost_num:
        left_all = [c for c in cells_by_col[panel_cols[0]] if not c.is_numeric and not _is_missing_cell(c)]
        id_cells = [c for c in left_all if c.row >= first_data] or left_all
        if len(id_cells) == 1 and id_cells[0].row <= first_data and id_cells[0].ref not in seen_refs:
            banner_parts.insert(0, id_cells[0].display.strip())
            if wb is not None:
                header_locs.append(cell_locator(wb, sheet, id_cells[0]))

    banner = " ".join(dict.fromkeys(p.replace("\xa0", " ").strip() for p in banner_parts if p.strip()))
    file_sha = wb.file_sha256 if wb is not None else sheet.xml_sha256
    fname = wb.filename if wb is not None else sheet.xml_path
    block_id = sha256(f"{file_sha}:{sheet.name}:{r0}:{r1}:{c0}:{c1}".encode()).hexdigest()[:16]

    raw_roles: dict[int, tuple[ColumnRole, list[ParsedCell]]] = {}
    for ci in panel_cols:
        data_cells = [c for c in cells_by_col[ci] if c.row >= first_data]
        raw_roles[ci] = _classify_column(
            index_to_col(ci), ci, data_cells, own_headers[ci],
            is_leftmost_numeric=(ci == leftmost_num), has_right_numeric=(ci < max(num_col_indices)),
        )

    local_axes = [ci for ci in panel_cols if raw_roles[ci][0] == ColumnRole.AXIS]
    axis_col: str | None = None
    axis_hdr = ""
    axis_locs: tuple[SourceLocator, ...] = ()
    if local_axes:
        ax_ci = local_axes[0]
        axis_col, axis_hdr = index_to_col(ax_ci), own_headers[ax_ci]
        ax_nums = raw_roles[ax_ci][1]
        if wb is not None and len(ax_nums) <= 4096:
            axis_locs = tuple(cell_locator(wb, sheet, c) for c in ax_nums)
        band_axes.append((ax_ci, axis_col, ax_nums, list(axis_locs), axis_hdr))
    elif band_axes:
        # Bind nearest left band axis whose row range overlaps this block
        left_axes = [item for item in band_axes if item[0] < c0]
        if left_axes:
            _, axis_col, _, b_locs, axis_hdr = left_axes[-1]
            axis_locs = tuple(b_locs)

    columns: dict[str, ColumnView] = {}
    for ci in panel_cols:
        col_str = index_to_col(ci)
        role, num_cells = raw_roles[ci]
        fp = _col_fingerprint(num_cells) if role == ColumnRole.MEASURE else ""
        columns[col_str] = ColumnView(
            block_id=block_id, col=col_str, col_idx=ci, role=role,
            header_text=own_headers[ci], banner_text=banner,
            axis_col=axis_col if role != ColumnRole.AXIS else None,
            data_rows=tuple(c.row for c in num_cells), numeric_count=len(num_cells),
            col_fingerprint=fp, header_locators=own_locs[ci],
        )
    return TableBlock(
        block_id=block_id, filename=fname, file_sha256=file_sha, sheet_name=sheet.name,
        xml_path=sheet.xml_path, xml_sha256=sheet.xml_sha256, r0=r0, r1=r1, c0=c0, c1=c1,
        header_rows=header_rows, data_rows=data_rows, banner=banner, axis_col=axis_col,
        columns=columns, header_locators=tuple(dict.fromkeys(header_locs)), axis_locators=axis_locs,
        axis_header=axis_hdr,
    )


def segment_sheet(sheet: ParsedSheet, wb: ParsedWorkbook | None = None) -> list[TableBlock]:
    idx = sheet_index(sheet)
    if not idx.nonempty_rows:
        return []
    rows_sorted = sorted(idx.nonempty_rows)
    bands = _row_bands(rows_sorted, idx.nonempty_rows)
    blocks: list[TableBlock] = []
    row_i = 0
    for br0, br1 in bands:
        col_cells: dict[int, list[ParsedCell]] = {}
        while row_i < len(rows_sorted) and rows_sorted[row_i] <= br1:
            r = rows_sorted[row_i]
            row_i += 1
            if r >= br0:
                for c in idx.nonempty_rows[r]:
                    col_cells.setdefault(col_to_index(c.col), []).append(c)
        panels = _split_col_panels(col_cells, idx.merged_bounds, br0, br1)
        band_axes: list[tuple[int, str, list[ParsedCell], list[SourceLocator], str]] = []
        for panel in panels:
            p_row_map: dict[int, list[ParsedCell]] = {}
            for ci in panel:
                for c in col_cells[ci]:
                    p_row_map.setdefault(c.row, []).append(c)
            sub_bands = _row_bands(sorted(p_row_map), p_row_map)
            sb_cells: list[dict[int, list[ParsedCell]]] = [{} for _ in sub_bands]
            for ci in panel:
                bi = 0
                for c in col_cells[ci]:
                    while bi + 1 < len(sub_bands) and c.row > sub_bands[bi][1]:
                        bi += 1
                    sb_cells[bi].setdefault(ci, []).append(c)
            for (sr0, sr1), sub_cols in zip(sub_bands, sb_cells):
                if sub_cols:
                    block = _build_block(sheet, wb, sorted(sub_cols), sub_cols, idx.merged_bounds, sr0, sr1, band_axes)
                    if block is not None:
                        blocks.append(block)
    return blocks
