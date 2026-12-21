from dataclasses import dataclass
from fractions import Fraction
import gc
from itertools import combinations
import math
from typing import Any, Mapping

from ...core.schema import SourceLocator
from ..arxiv_tex_math.table_stats_checks import t_pvalue


def _ttest_ind_pvalue(xs: list[float], ys: list[float], *, equal_var: bool) -> float:
    nx, ny = len(xs), len(ys)
    mx, my = sum(xs) / nx, sum(ys) / ny
    vx, vy = sum((x - mx) ** 2 for x in xs) / (nx - 1), sum((y - my) ** 2 for y in ys) / (ny - 1)
    if equal_var: df, se = nx + ny - 2, math.sqrt((((nx - 1) * vx + (ny - 1) * vy) / (nx + ny - 2)) * (1.0 / nx + 1.0 / ny))
    else:
        sx, sy = vx / nx, vy / ny
        df, se = (((sx + sy) ** 2) / d if (d := (sx * sx) / (nx - 1) + (sy * sy) / (ny - 1)) > 0 else 0.0), math.sqrt(sx + sy)
    return (1.0 if mx == my else 0.0) if (se == 0.0 or df <= 0.0) else t_pvalue(abs(mx - my) / se, df)
from .ooxml import (NumericAtom, atom_id, clearance, col_to_index, column_header, formula_args,
                    is_fsc_curve, is_grid, levenshtein, locator, numeric, parse_exact_fraction,
                    range_refs, sheet_index, split_cell_ref)
from .structural import rounding_interval
from .table_ir import (BlockEntry, ColumnRole, ComparabilityWitness, align_block_rows,
                       evaluate_comparability, shortlist_block_pairs)
from .table_layout import segment_sheet


@dataclass(frozen=True)
class SparseDiffPair:
    row_index: int
    x_token: str | None
    src: NumericAtom
    dst: NumericAtom
    levenshtein: int
    closer_to_anchor: bool
    src_axis_locator: SourceLocator | None = None
    dst_axis_locator: SourceLocator | None = None


@dataclass(frozen=True)
class SparseDiffAtom:
    atom_id: str
    src_file_sha256: str
    dst_file_sha256: str
    src_sheet: str
    dst_sheet: str
    src_cols: tuple[str, ...]
    dst_cols: tuple[str, ...]
    paired_count: int
    exact_count: int
    diff_count: int
    missing_one_count: int
    anchor_value: str
    closer_count: int
    low_lev_count: int
    all_aligned_pairs: tuple[SparseDiffPair, ...]
    diff_pairs: tuple[SparseDiffPair, ...]
    untested_models: tuple[str, ...] = ("selective_manual_cell_reanalysis",)
    src_block_id: str = ""
    dst_block_id: str = ""
    comparability: ComparabilityWitness | None = None


@dataclass(frozen=True)
class DuplicateReplicateAtom:
    atom_id: str
    file_sha256: str
    sheet: str
    member_path: str
    member_sha256: str
    group_range: str
    col_a: str
    col_b: str
    shared_rows: tuple[int, ...]
    values_a: tuple[NumericAtom, ...]
    values_b: tuple[NumericAtom, ...]
    missing_mask_diff_rows: tuple[int, ...]
    consuming_formulas: tuple[str, ...]
    sensitivity_summary: dict[str, Any]


@dataclass(frozen=True)
class FormulaCacheConflictAtom:
    atom_id: str
    locator: Any
    formula: str
    cached_token: str
    recomputed_value: str
    relative_error: float


@dataclass(frozen=True)
class SummaryStatAtom:
    atom_id: str
    locator: Any
    check_kind: str
    reported_token: str
    n_value: int
    decimals: int
    feasible: bool
    detail: str


def expand_range(c1, r1, c2, r2):
    return range_refs(f"{c1}{r1}:{c2}{r2}")


def _evaluate(sheet, formula, omit=frozenset()):
    if (parsed := formula_args(formula)) is None:
        return None
    name, args = parsed
    arrays = []
    try:
        for arg in args:
            if arg.subtype == "NUMBER":
                arrays.append([Fraction(arg.value)])
            else:
                cells = [sheet.cells.get(ref) for ref in range_refs(arg.value) if ref not in omit]
                if any(c and c.cell_type == "e" for c in cells):
                    return None
                arrays.append([parse_exact_fraction(c.raw_v) or Fraction(c.raw_v) for c in cells if c and c.is_numeric])
        values = [value for array in arrays for value in array]
        if name in {"TTEST", "T.TEST"}:
            if (len(args) != 4 or any(a.subtype != "RANGE" for a in args[:2]) or any(a.subtype != "NUMBER" for a in args[2:])
                    or arrays[3][0] == 1 or arrays[2][0] not in (1, 2) or arrays[3][0] not in (2, 3) or min(len(arrays[0]), len(arrays[1])) < 2):
                return None
            result = float(_ttest_ind_pvalue([float(x) for x in arrays[0]], [float(x) for x in arrays[1]], equal_var=arrays[3][0] == 2)) * float(arrays[2][0]) / 2
        elif name == "COUNT": result = Fraction(len(values))
        elif name == "SUM": result = sum(values, Fraction())
        elif not values: return None
        elif name in {"AVERAGE", "REF"}: result = sum(values) / len(values)
        else:
            variance = sum((v - sum(values) / len(values)) ** 2 for v in values) / (len(values) - (name not in {"STDEV.P", "STDEVP"}))
            result = variance if name in {"VAR", "VAR.S"} else math.sqrt(variance)
        return (str(result), float(result)) if math.isfinite(float(result)) else None
    except (ValueError, OverflowError, ZeroDivisionError):
        return None


def eval_bounded_formula(sheet, formula):
    return _evaluate(sheet, formula)


def scan_formula_cache_conflicts(wb, rel_tol=1e-5):
    if not math.isfinite(rel_tol) or rel_tol < 0:
        raise ValueError("rel_tol must be finite and nonnegative")
    result = []
    for sheet in wb.sheets.values():
        for cell in sheet.cells.values():
            actual = eval_bounded_formula(sheet, cell.formula) if cell.formula and cell.is_numeric else None
            if actual is None:
                continue
            cached = parse_exact_fraction(cell.raw_v) or Fraction(cell.raw_v)
            error = abs(cached - Fraction(actual[0])) / max(abs(cached), abs(Fraction(actual[0])), Fraction(1, 10**300))
            if error > Fraction(str(rel_tol)):
                result.append(FormulaCacheConflictAtom(atom_id(wb.file_sha256, sheet.name, cell.ref),
                                                       locator(wb, sheet, cell), cell.formula, cell.raw_v, actual[0], float(error)))
    return result


def _sensitivity(sheet, formulas, col):
    records, flipped = [], False
    for ref in sorted(formulas):
        formula = sheet.cells[ref].formula
        kind, args = formula_args(formula)
        omit = {r for arg in args if arg.subtype == "RANGE" for r in range_refs(arg.value) if sheet.cells.get(r) and sheet.cells[r].col == col}
        before, after = _evaluate(sheet, formula), _evaluate(sheet, formula, omit)
        flipped |= bool(before and after and (before[1] < .05) != (after[1] < .05)) if kind in {"TTEST", "T.TEST"} else False
        records.append({"coord": ref, "kind": kind, "with": before[0] if before else None, "without": after[0] if after else None,
                        "delta": str(Fraction(after[0]) - Fraction(before[0])) if before and after else None,
                        "status": "COMPUTED" if before and after else "NOT_EXAMINABLE"})
    return {"formula_results": records, "alpha_005_flipped": flipped, "mean_deltas": [r for r in records if r["kind"] == "AVERAGE"],
            "stdev_deltas": [r for r in records if r["kind"].startswith("STDEV")], "p_value_shifts": [r for r in records if r["kind"] in {"TTEST", "T.TEST"}]}


def scan_formula_linked_duplicates(wb, min_shared_rows=5):
    result, benign, seen_mirrors = [], [], set()
    kinds = {"AVERAGE", "STDEV", "STDEV.S", "STDEV.P", "STDEVP", "VAR", "VAR.S", "TTEST", "T.TEST", "REF"}
    for sheet in wb.sheets.values():
        groups, mirrors = {}, {}
        for cell in sheet.cells.values():
            parsed = formula_args(cell.formula) if cell.formula else None
            if not parsed or parsed[0] not in kinds:
                continue
            if parsed[0] == "REF":
                src = sheet.cells.get(range_refs(parsed[1][0].value)[0])
                if src and src.is_numeric and src.formula and formula_args(src.formula) and (sheet.name, src.ref, cell.ref) not in seen_mirrors:
                    seen_mirrors.add((sheet.name, src.ref, cell.ref))
                    benign.append(clearance("FORMULA_PLOT_MIRROR", wb, sheet, [src], other_cells=[cell], note="Direct formula reference; cached equality is checked separately."))
                continue
            key = tuple((t.subtype, t.value) for t in parsed[1]), parsed[0]
            if key in mirrors and key not in seen_mirrors:
                seen_mirrors.add(key)
                benign.append(clearance("FORMULA_PLOT_MIRROR", wb, sheet, [mirrors[key]], other_cells=[cell], note="Same supported formula and identical source ranges."))
            mirrors[key] = cell
            for arg in parsed[1]:
                if arg.subtype == "RANGE":
                    refs = range_refs(arg.value)
                    cols = sorted({split_cell_ref(r)[0] for r in refs}, key=col_to_index)
                    for a, b in combinations(cols, 2):
                        rows, formulas = groups.setdefault((a, b), (set(), set()))
                        rows.update(split_cell_ref(r)[1] for r in refs)
                        formulas.add(cell.ref)
        for (a, b), (rows, formulas) in groups.items():
            left = {r: c for r in rows if (c := sheet.cells.get(f"{a}{r}")) and c.is_numeric}
            right = {r: c for r in rows if (c := sheet.cells.get(f"{b}{r}")) and c.is_numeric}
            shared = sorted(left.keys() & right.keys())
            if len(shared) < min_shared_rows or any(left[r].raw_v != right[r].raw_v for r in shared):
                continue
            cells = [left[r] for r in shared]
            if not _has_two_values(cells):
                continue
            if is_grid(cells):
                benign.append(clearance("MONOTONIC_X_AXIS", wb, sheet, cells, other_cells=[right[r] for r in shared], note="Identical monotone grid."))
                continue
            result.append(DuplicateReplicateAtom(
                atom_id(wb.file_sha256, sheet.name, a, b, shared), wb.file_sha256, sheet.name, sheet.xml_path, sheet.xml_sha256,
                f"{a}{min(rows)}:{b}{max(rows)}", a, b, tuple(shared), tuple(numeric(wb, sheet, left[r]) for r in shared),
                tuple(numeric(wb, sheet, right[r]) for r in shared), tuple(sorted(left.keys() ^ right.keys())),
                tuple(f"{r}={sheet.cells[r].formula}" for r in sorted(formulas)), _sensitivity(sheet, formulas, b)))
    return result, benign


def _has_two_values(cells) -> bool:
    first_f, first_s = None, None
    for c in cells:
        if first_s is None: first_s = c.raw_v
        elif c.raw_v != first_s:
            if first_f is None: first_f = parse_exact_fraction(first_s) or Fraction(first_s)
            if (parse_exact_fraction(c.raw_v) or Fraction(c.raw_v)) != first_f: return True
    return False


def _collect_entries(workbooks, min_rows: int, book_dois: Mapping[str, str] | None):
    entries, benign, seen_axes, seen_cids, gc_on = [], [], set(), set(), gc.isenabled()
    gc.disable()
    try:
        for wb in workbooks:
            doi = (book_dois.get(wb.filename) or book_dois.get(wb.file_sha256) or "") if book_dois is not None else ""
            for sheet in wb.sheets.values():
                idx = sheet_index(sheet)
                for block in segment_sheet(sheet, wb):
                    ax_map = idx.col_numeric.get(block.axis_col, {}) if block.axis_col else {}
                    ax_cells = [ax_map[r] for r in block.data_rows if r in ax_map]
                    ax_key = (wb.file_sha256, tuple(c.raw_v for c in ax_cells))
                    if len(ax_cells) >= 2 and ax_key not in seen_axes:
                        seen_axes.add(ax_key)
                        clr = clearance("MONOTONIC_X_AXIS", wb, sheet, ax_cells, note="Monotone axis excluded from measured series comparison.")
                        if clr.clearance_id not in seen_cids:
                            seen_cids.add(clr.clearance_id), benign.append(clr)
                    measures = {col: vec for col, cv in block.columns.items()
                                if cv.role == ColumnRole.MEASURE and cv.numeric_count >= min_rows
                                and _has_two_values((vec := {r: idx.col_numeric[col][r] for r in cv.data_rows if r in idx.col_numeric.get(col, {})}).values())}
                    if not measures:
                        continue
                    ax_rows = tuple((r, fv, ax_map[r]) for r in block.data_rows if r in ax_map and (fv := parse_exact_fraction(ax_map[r].raw_v)) is not None)
                    entries.append(BlockEntry(wb, sheet, doi, block, measures, ax_rows))
        return entries, benign, seen_cids
    finally:
        if gc_on:
            gc.enable()


def scan_aligned_sparse_diffs(workbooks, *, min_rows=8, min_exact_frac=.70, max_exact_frac=.9999,
                              anchor_value="1", book_dois: Mapping[str, str] | None = None):
    anchor, result, seen_clearances, axis_cache = Fraction(anchor_value), [], set(), {}
    entries, benign, seen_cids = _collect_entries(workbooks, min_rows, book_dois)
    min_hits = min(2, math.ceil(min_rows * min_exact_frac))
    for (ei, ej), col_counts in sorted(shortlist_block_pairs(entries, enforce_same_doi=book_dois is not None).items()):
        a, b = entries[ei], entries[ej]
        if not (aligned := align_block_rows(a, b, min_rows, axis_cache)):
            continue
        cands = []
        for (ca, cb), hits in col_counts.items():
            if hits < min_hits and a.block.columns[ca].col_fingerprint != b.block.columns[cb].col_fingerprint:
                continue
            va, vb = a.measures[ca], b.measures[cb]
            shared = [(ra, rb, caa, cab) for ra, rb, caa, cab in aligned if ra in va and rb in vb]
            if len(shared) >= min_rows and (exact := sum(va[ra].raw_v == vb[rb].raw_v for ra, rb, _, _ in shared)) / len(shared) >= min_exact_frac:
                cands.append((exact / len(shared), len(shared), exact, ca, cb, shared))
        if not cands:
            continue
        used_a, used_b, matched = set(), set(), []
        for _, _, exact_c, ca, cb, shared in sorted(cands, key=lambda x: (-x[0], -x[1], col_to_index(x[3]), col_to_index(x[4]))):
            if ca not in used_a and cb not in used_b:
                matched.append((ca, cb, shared, exact_c)), used_a.add(ca), used_b.add(cb)
        matched.sort(key=lambda item: col_to_index(item[0]))
        total_paired, exact_total = sum(len(sh) for _, _, sh, _ in matched), sum(ex for _, _, _, ex in matched)
        diff_count = total_paired - exact_total
        missing = sum(len(a.measures[ca]) + len(b.measures[cb]) - 2 * len(sh) for ca, cb, sh, _ in matched)
        witness = evaluate_comparability(a.block, b.block, tuple((ca, cb) for ca, cb, _, _ in matched), axis_aligned=True)
        fsc = all(is_fsc_curve(column_header(a.sheet, ca, min(ra for ra, _, _, _ in sh)) + " " + column_header(b.sheet, cb, min(rb for _, rb, _, _ in sh))) for ca, cb, sh, _ in matched)
        prefix = all(all(a.measures[ca][ra].raw_v == b.measures[cb][rb].raw_v for ra, rb, _, _ in sh[:3]) for ca, cb, sh, _ in matched)
        mechanism = "CRYOEM_FSC_CURVE_PAIR" if fsc and prefix else None
        if not diff_count and not missing and witness.status == "ESTABLISHED": mechanism = mechanism or "SHARED_CONSTRUCT_CONTROL"
        if mechanism is None and a.wb.file_sha256 == b.wb.file_sha256 and missing > total_paired: mechanism = "DIFFERENT_ROW_SCHEMA"
        if mechanism:
            ca, cb, sh, _ = matched[0]
            ckey = (mechanism, tuple(sorted(a.block.columns[x].col_fingerprint for x, _, _, _ in matched)), tuple(sorted(b.block.columns[y].col_fingerprint for _, y, _, _ in matched)))
            if ckey not in seen_clearances:
                seen_clearances.add(ckey)
                clr = clearance(mechanism, a.wb, a.sheet, [a.measures[ca][ra] for ra, _, _, _ in sh], b.wb, b.sheet, [b.measures[cb][rb] for _, rb, _, _ in sh], note="Header-bound mechanism candidate, not an intent finding.")
                if clr.clearance_id not in seen_cids: seen_cids.add(clr.clearance_id), benign.append(clr)
        elif diff_count and min_exact_frac <= exact_total / total_paired <= max_exact_frac:
            nontrivial_exact = {t for ca, cb, sh, _ in matched for ra, rb, _, _ in sh
                                if (t := a.measures[ca][ra].raw_v) == b.measures[cb][rb].raw_v
                                and (fv := parse_exact_fraction(t)) is not None and (fv.denominator != 1 or abs(fv) > 10)}
            if len(nontrivial_exact) < 4:
                continue
            pairs = []
            for ca, cb, sh, _ in matched:
                va, vb = a.measures[ca], b.measures[cb]
                for ra, rb, caa, cab in sh:
                    cell_a, cell_b = va[ra], vb[rb]
                    fa, fb = parse_exact_fraction(cell_a.raw_v), parse_exact_fraction(cell_b.raw_v)
                    xt = caa.raw_v if caa is not None else None
                    pairs.append(SparseDiffPair(
                        ra, xt, numeric(a.wb, a.sheet, cell_a, xt), numeric(b.wb, b.sheet, cell_b), levenshtein(cell_a.raw_v, cell_b.raw_v),
                        abs(fb - anchor) < abs(fa - anchor), locator(a.wb, a.sheet, caa) if caa is not None else None, locator(b.wb, b.sheet, cab) if cab is not None else None))
            diff = [p for p in pairs if p.src.locator.raw_token != p.dst.locator.raw_token]
            untested = ("selective_manual_cell_reanalysis",) + (() if any(p.x_token is not None for p in pairs) else ("contiguous_upper_clip",))
            aid = atom_id(a.wb.file_sha256, a.sheet.name, b.wb.file_sha256, b.sheet.name, a.block.block_id, b.block.block_id, [(ca, cb) for ca, cb, _, _ in matched])
            result.append(SparseDiffAtom(
                aid, a.wb.file_sha256, b.wb.file_sha256, a.sheet.name, b.sheet.name, tuple(ca for ca, _, _, _ in matched),
                tuple(cb for _, cb, _, _ in matched), len(pairs), len(pairs) - len(diff), len(diff), missing, anchor_value,
                sum(p.closer_to_anchor for p in diff), sum(p.levenshtein <= 2 for p in diff), tuple(pairs), tuple(diff),
                untested, a.block.block_id, b.block.block_id, witness))
    return result, benign


def _summary(check, token, n, loc, feasible, decimals, detail):
    return SummaryStatAtom(atom_id(check, n, token, loc), loc, check, token, n, decimals, feasible, detail)


def check_grim(reported_mean_token, n, loc):
    if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
        raise ValueError("GRIM requires a positive integer sample size")
    low, high, decimals = rounding_interval(reported_mean_token)
    return _summary("GRIM", reported_mean_token, n, loc, math.ceil(low * n) <= math.floor(high * n), decimals, f"Closed integer-sum interval [{low * n}, {high * n}].")


def check_grimmer(reported_sd_token, n, loc):
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError("GRIMMER requires an integer sample size of at least two")
    low, high, decimals = rounding_interval(reported_sd_token)
    low, denominator = max(low, Fraction(0)), n * (n - 1)
    return _summary("GRIMMER", reported_sd_token, n, loc, math.ceil(low * low * denominator) <= math.floor(high * high * denominator), decimals, "Exact rational sample-variance rounding interval over integer observations.")
