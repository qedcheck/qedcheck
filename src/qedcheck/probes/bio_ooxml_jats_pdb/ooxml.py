from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import gc, posixpath, re, weakref
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from ...core.schema import BenignClearance, SourceLocator

_CELL_COORD_RE = re.compile(r"^\$?([A-Za-z]+)\$?([1-9]\d*)$")


@lru_cache(maxsize=4096)
def col_to_index(col: str) -> int:
    s = col.strip().upper()
    if not s or not s.isalpha():
        raise ValueError("Invalid column letter: " + col)
    val = 0
    for ch in s:
        val = val * 26 + (ord(ch) - 64)
    return val


@lru_cache(maxsize=4096)
def index_to_col(idx: int) -> str:
    if idx < 1:
        raise ValueError("Column index must be >= 1")
    out: list[str] = []
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(65 + rem))
    return "".join(reversed(out))


def split_cell_ref(coord: str) -> tuple[str, int]:
    m = _CELL_COORD_RE.match(coord.strip())
    if not m:
        raise ValueError("Invalid cell coordinate: " + coord)
    return m.group(1).upper(), int(m.group(2))


def _range_boundaries(rng: str) -> tuple[int | None, int | None, int | None, int | None]:
    parts = rng.strip().split(":")
    if len(parts) == 1:
        c, r = split_cell_ref(parts[0])
        ci = col_to_index(c)
        return ci, r, ci, r
    if len(parts) == 2:
        c1, r1 = split_cell_ref(parts[0])
        c2, r2 = split_cell_ref(parts[1])
        return col_to_index(c1), r1, col_to_index(c2), r2
    raise ValueError("Invalid range: " + rng)
MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_SD_TAG, _ROW_TAG, _C_TAG = f"{MAIN}sheetData", f"{MAIN}row", f"{MAIN}c"
_V_TAG, _F_TAG, _IS_TAG, _T_TAG = f"{MAIN}v", f"{MAIN}f", f"{MAIN}is", f"{MAIN}t"
_MCS_TAG, _MC_TAG = f"{MAIN}mergeCells", f"{MAIN}mergeCell"
_NUM_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$")
_REF_RE = re.compile(r"^([A-Za-z]+)([1-9]\d*)$")
FUNCTIONS = {"SUM", "COUNT", "AVERAGE", "STDEV", "STDEV.S", "STDEV.P", "STDEVP",
             "VAR", "VAR.S", "TTEST", "T.TEST"}


@dataclass(frozen=True, slots=True)
class ParsedCell:
    ref: str
    col: str
    row: int
    raw_v: str | None
    display: str | None
    formula: str | None
    cell_type: str
    is_numeric: bool


@dataclass(frozen=True)
class ParsedSheet:
    name: str
    xml_path: str
    xml_sha256: str
    cells: dict[str, ParsedCell]
    merged_ranges: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedWorkbook:
    filename: str
    file_sha256: str
    sheets: dict[str, ParsedSheet]


@dataclass(frozen=True)
class NumericAtom:
    locator: SourceLocator
    row_index: int | None
    x_value_token: str | None
    exact_num: str
    exact_den: str


@dataclass(frozen=True)
class SheetIndex:
    col_numeric: dict[str, dict[int, ParsedCell]]
    col_headers: dict[str, tuple[ParsedCell, ...]]
    nonempty_rows: dict[int, tuple[ParsedCell, ...]]
    merged_bounds: tuple[tuple[int, int, int, int, ParsedCell | None], ...]


_SHEET_INDEX_CACHE: dict[int, SheetIndex] = {}


@lru_cache(maxsize=65536)
def parse_exact_fraction(raw_v):
    try:
        return Fraction(raw_v)
    except (ValueError, ZeroDivisionError, TypeError, OverflowError):
        return None


def _split_ref_fast(ref: str, row_str: str, row_int: int) -> tuple[str, int]:
    if row_str and ref.endswith(row_str):
        col = ref[:-len(row_str)]
        if col and col.isalpha():
            return col.upper(), row_int
    match = _REF_RE.match(ref)
    return (match.group(1).upper(), int(match.group(2))) if match else split_cell_ref(ref)


def _decode_display(typ, raw, is_el, strings):
    if typ == "s":
        try:
            idx = int(raw)
            return strings[idx] if idx >= 0 else None
        except (IndexError, ValueError, TypeError):
            return None
    if typ == "inlineStr":
        return "".join(n.text for n in is_el.iter() if n.tag == _T_TAG and n.text) if is_el is not None else ""
    return raw

def _sheet(data, name, path, strings):
    root = ET.fromstring(data)
    sd = root.find(_SD_TAG)
    row_iter = sd if sd is not None else root.findall(f".//{_ROW_TAG}")
    masters, pending_shared, cells, num_match = {}, [], {}, _NUM_RE.match
    for row_el in row_iter:
        if row_el.tag != _ROW_TAG:
            continue
        r_str = row_el.attrib.get("r", "")
        r_int = int(r_str) if r_str.isdigit() else 0
        for c in row_el:
            if c.tag != _C_TAG:
                continue
            ref, typ = c.attrib["r"], c.attrib.get("t", "n")
            col, row = _split_ref_fast(ref, r_str, r_int)
            raw = formula = is_el = None
            for sub in c:
                st = sub.tag
                if st == _V_TAG: raw = sub.text
                elif st == _IS_TAG: is_el = sub
                elif st == _F_TAG:
                    ft = sub.attrib.get("t", "normal")
                    if ft == "shared" and (si := sub.attrib.get("si")) is not None:
                        if sub.text: masters[si], formula = (ref, sub.text), sub.text
                        else: pending_shared.append((ref, si))
                    elif ft == "normal":
                        formula = sub.text
            is_num = typ == "n" and raw is not None and num_match(raw.strip()) is not None
            cells[ref] = ParsedCell(ref, col, row, raw, _decode_display(typ, raw, is_el, strings), formula, typ, is_num)
    if pending_shared:
        try:
            from openpyxl.formula.translate import Translator
        except ModuleNotFoundError:
            Translator = None
        if Translator is not None:
            for ref, si in pending_shared:
                cell, minfo = cells.get(ref), masters.get(si)
                if cell is not None and minfo is not None:
                    try: tr = Translator("=" + minfo[1], origin=minfo[0]).translate_formula(ref).lstrip("=")
                    except Exception: tr = None
                    if tr:
                        cells[ref] = ParsedCell(cell.ref, cell.col, cell.row, cell.raw_v, cell.display, tr, cell.cell_type, cell.is_numeric)
    mc = root.find(_MCS_TAG)
    merges = tuple(m.attrib["ref"] for m in (mc if mc is not None else root.findall(f".//{_MC_TAG}")) if m.tag == _MC_TAG and "ref" in m.attrib)
    root.clear()
    return ParsedSheet(name, path, sha256(data).hexdigest(), cells, merges)

def parse_xlsx_bytes(data: bytes, filename: str = "workbook.xlsx") -> ParsedWorkbook:
    gc_on = gc.isenabled()
    gc.disable()
    try:
        with ZipFile(BytesIO(data)) as archive:
            rels = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
            paths = {r.get("Id"): posixpath.normpath(posixpath.join("xl", r.get("Target"))).lstrip("/")
                     for r in rels if r.get("TargetMode") != "External"}
            sp = next((paths[r.get("Id")] for r in rels if r.get("Type", "").endswith("/sharedStrings")), "xl/sharedStrings.xml")
            strings = ["".join(t.text or "" for t in si.findall(f".//{MAIN}t"))
                       for si in ET.fromstring(archive.read(sp))] if sp in archive.namelist() else []
            sheets = {it.get("name"): _sheet(archive.read(paths[it.get(f"{REL}id")]), it.get("name"), paths[it.get(f"{REL}id")], strings)
                      for it in ET.fromstring(archive.read("xl/workbook.xml")).findall(f"{MAIN}sheets/{MAIN}sheet")}
        return ParsedWorkbook(filename, sha256(data).hexdigest(), sheets)
    finally:
        if gc_on:
            gc.enable()

def sheet_index(sheet: ParsedSheet) -> SheetIndex:
    sid = id(sheet)
    if (cached := _SHEET_INDEX_CACHE.get(sid)) is not None:
        return cached
    col_numeric, col_headers, rows_map = {}, {}, {}
    for cell in sheet.cells.values():
        if cell.is_numeric:
            col_numeric.setdefault(cell.col, {})[cell.row] = cell
            rows_map.setdefault(cell.row, []).append(cell)
        elif (cell.display and cell.display.strip()) or cell.formula or (cell.raw_v and cell.raw_v.strip()):
            rows_map.setdefault(cell.row, []).append(cell)
            if cell.display and cell.display.strip():
                col_headers.setdefault(cell.col, []).append(cell)
    merged_list = [(a, r, b, e, sheet.cells.get(f"{index_to_col(a)}{r}"))
                   for m in sheet.merged_ranges for a, r, b, e in (_range_boundaries(m),) if None not in (a, r, b, e)]
    idx = SheetIndex(
        {col: dict(sorted(rows.items())) for col, rows in col_numeric.items()},
        {col: tuple(sorted(items, key=lambda c: c.row)) for col, items in col_headers.items()},
        {row: tuple(sorted(items, key=lambda c: col_to_index(c.col))) for row, items in rows_map.items()},
        tuple(merged_list))
    _SHEET_INDEX_CACHE[sid] = idx
    try: weakref.finalize(sheet, _SHEET_INDEX_CACHE.pop, sid, None)
    except TypeError: pass
    return idx


def levenshtein(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        current = [i]
        for j, y in enumerate(b, 1):
            current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (x != y)))
        previous = current
    return previous[-1]


def range_refs(value: str) -> list[str]:
    if any(c in value for c in "![], "):
        raise ValueError("Only explicit same-sheet cell ranges are supported")
    a, r, b, s = _range_boundaries(value.upper())
    if None in (a, r, b, s) or not (1 <= a <= b <= 16384 and 1 <= r <= s <= 1048576):
        raise ValueError("Not a bounded Excel range")
    if (b - a + 1) * (s - r + 1) > 100000:
        raise ValueError("Range exceeds bounded evaluator capacity")
    return [f"{index_to_col(col)}{row}" for row in range(r, s + 1) for col in range(a, b + 1)]


def formula_args(formula: str):
    try:
        from openpyxl.formula import Tokenizer
        from openpyxl.formula.tokenizer import TokenizerError
    except ModuleNotFoundError:
        return None
    try:
        tokens = [t for t in Tokenizer("=" + formula.removeprefix("=")).items if t.type != "WHITE-SPACE"]
        if len(tokens) == 1 and (tokens[0].type, tokens[0].subtype) == ("OPERAND", "RANGE"):
            refs = range_refs(tokens[0].value)
            return ("REF", tokens) if len(refs) == 1 and ":" not in tokens[0].value else None
        if len(tokens) < 3 or (tokens[0].type, tokens[0].subtype) != ("FUNC", "OPEN"):
            return None
        name = tokens[0].value[:-1].upper()
        if name not in FUNCTIONS or (tokens[-1].type, tokens[-1].subtype) != ("FUNC", "CLOSE"):
            return None
        inner = tokens[1:-1]
        if len(inner) % 2 != 1:
            return None
        for i, token in enumerate(inner):
            if i % 2:
                if (token.type, token.subtype, token.value) != ("SEP", "ARG", ","):
                    return None
            elif token.type != "OPERAND" or token.subtype not in {"RANGE", "NUMBER"}:
                return None
            elif token.subtype == "RANGE":
                range_refs(token.value)
            elif parse_exact_fraction(token.value) is None:
                return None
        return name, inner[::2]
    except (ValueError, IndexError, TypeError, TokenizerError):
        return None


def locator(wb, sheet, cell):
    raw_token = (cell.display or "") if cell.cell_type == "inlineStr" and cell.raw_v is None else (cell.raw_v or "")
    return SourceLocator(
        artifact_id=wb.filename, rel_path=wb.filename, sha256=wb.file_sha256,
        extractor_id="ooxml_cell_v1", member=sheet.xml_path, member_sha256=sheet.xml_sha256,
        coord=cell.ref, series_key=cell.col, raw_token=raw_token,
        locator_extra=(("sheet", sheet.name),))


def numeric(wb, sheet, cell, x=None):
    value = parse_exact_fraction(cell.raw_v) or Fraction(cell.raw_v)
    return NumericAtom(locator(wb, sheet, cell), cell.row, x, str(value.numerator), str(value.denominator))


def atom_id(*parts):
    return sha256(repr(parts).encode("utf-8")).hexdigest()


def clearance(mechanism, wb, sheet, cells, other_wb=None, other_sheet=None, other_cells=None, note=""):
    other_wb, other_sheet = other_wb or wb, other_sheet or sheet
    left, right = list(cells)[:3], list(other_cells if other_cells is not None else cells)[:3]
    identity = atom_id(mechanism, wb.file_sha256, sheet.name, [c.ref for c in left],
                       other_wb.file_sha256, other_sheet.name, [c.ref for c in right])
    pairs = tuple((numeric(wb, sheet, a), numeric(other_wb, other_sheet, b))
                  for a, b in zip(left, right) if a.is_numeric and b.is_numeric)
    return BenignClearance(identity, mechanism, tuple(locator(wb, sheet, c) for c in left),
                           tuple(locator(other_wb, other_sheet, c) for c in right), pairs, note)


def is_grid(cells):
    values = [parse_exact_fraction(c.raw_v) or Fraction(c.raw_v) for c in cells]
    steps = [b - a for a, b in zip(values, values[1:])]
    monotone = bool(steps) and (all(s > 0 for s in steps) or all(s < 0 for s in steps))
    return monotone and (len(set(steps)) == 1 or all(v.denominator == 1 for v in values))


def is_fsc_curve(headers) -> bool:
    text = headers if isinstance(headers, str) else " ".join(str(item) for item in headers if item)
    return any(token in text.casefold() for token in ("fsc", "tightmask", "noisesub", "unmasked"))


def column_vectors(sheet):
    return {col: dict(rows) for col, rows in sheet_index(sheet).col_numeric.items()}


def column_header(sheet, col, first_row):
    idx = sheet_index(sheet)
    headers = {c.ref: c for c in idx.col_headers.get(col, ()) if c.row < first_row}
    col_idx = col_to_index(col)
    for a, _, b, end, master in idx.merged_bounds:
        if a <= col_idx <= b and end < first_row and master is not None and master.display and not master.is_numeric:
            headers[master.ref] = master
    return " ".join(c.display.strip().casefold() for c in sorted(headers.values(), key=lambda c: c.row))
