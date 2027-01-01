from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import re
from typing import Any, Callable

from .core.schema import SourceLocator


__all__ = [
    "_Cell",
    "_PM_CELL_RE",
    "_TEX_RULE_RE",
    "_TEX_WRAP_RE",
    "_attached_identifier_number",
    "_brace_span",
    "_cell_indented",
    "_clean_tex_label",
    "_paired_counts_round",
    "_summary_panels",
    "_top_level_rows",
    "_unwrap_tex_cell",
]


@dataclass(frozen=True)
class _Cell:
    text: str
    raw_token: str | None
    val: Fraction | None
    decimals: int
    locator: SourceLocator | None
    had_pct: bool = False
    had_dollar: bool = False
    numeric_like: bool = False
    src_loc: SourceLocator | None = None
    span: int = 1
    indented: bool = False


_WRAP_NAMES = r"underline|textbf|mathbf|textrm|textit|mathrm|mathit|uline|emph|mbox|text"
_TEX_WRAP_RE = re.compile(rf"^\\(?:{_WRAP_NAMES})(?![A-Za-z])\s*")
_TEX_RULE_RE = re.compile(
    r"^(?:\\(?:hline|toprule|midrule|bottomrule|end(?:first)?head|end(?:last)?foot)|"
    r"\\(?:cline|noalign|rowcolor|cellcolor)\s*\{[^}]*\}|"
    r"\\cmidrule(?:\([^)]*\))?\s*\{[^}]*\}|\\addlinespace(?:\s*\[[^\]]*\])?)+", re.I)
_PHANTOM_RE = re.compile(r"\\(?:hphantom|vphantom|phantom)(?![A-Za-z])\s*")
_INDENT_RE = re.compile(r"^\\(?:qquad|quad)(?![A-Za-z])|^\\hspace(?![A-Za-z])\s*\{[^{}]*\}")
_FOOTNOTE_MARK = r"(?:\\(?:dagger|ddagger|ast|star)(?![A-Za-z])|[*†‡]+)"
_TEXT_FOOTNOTE_MARK = rf"(?:{_FOOTNOTE_MARK}|[a-zA-Z])"
_FOOTNOTE_TAIL_RE = re.compile(
    rf"(?:\$\s*\^\s*\{{\s*[a-zA-Z]\s*\}}\s*\$"
    rf"|\$\s*\^\s*(?:\{{\s*{_FOOTNOTE_MARK}\s*\}}|{_FOOTNOTE_MARK})\s*\$"
    rf"|\^\s*(?:\{{\s*{_FOOTNOTE_MARK}\s*\}}|{_FOOTNOTE_MARK})"
    rf"|\\textsuperscript\s*\{{\s*{_TEXT_FOOTNOTE_MARK}\s*\}}|[*†‡]+)$")
_PM_CELL_RE = re.compile(
    rf"^(?:\\(?:{_WRAP_NAMES})(?![A-Za-z])\s*\{{\s*)?(?:(?P<neg>\$\s*\\?-\s*\$|\u2212)\s*)?"
    r"\$?\s*(?P<mean>[+-]?\d+(?:\.\d+)?)\s*\$?(?:\s*\})?"
    r"\s*(?:\^\{[*†‡]+\}|\*+)?\s*(?:(?P<pct>\\?%)\s*)?"
    r"(?:\$?\s*(?:\\pm|\u00b1)\s*\$?)\s*\$?\s*(?P<err>\d+(?:\.\d+)?)\s*\$?\s*\}?$")


def _brace_span(text: str, pos: int) -> tuple[int, int] | None:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text) or text[pos] != "{":
        return None
    depth, start, pos = 1, pos + 1, pos + 1
    while pos < len(text) and depth > 0:
        if text[pos] == "\\" and pos + 1 < len(text):
            pos += 2
            continue
        depth += 1 if text[pos] == "{" else -1 if text[pos] == "}" else 0
        pos += 1
    return (start, pos) if depth == 0 else None


def _clean_tex_label(raw: str) -> str:
    s = re.sub(r"\\multirow\s*(?:\[[^\]]*\])?\s*\{[^{}]*\}\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", raw)
    s = re.sub(rf"\\(?:{_WRAP_NAMES})(?![A-Za-z])\s*\{{([^{{}}]*)\}}", r"\1", s)
    s = re.sub(r"\\textcolor\s*\{[^{}]*\}\s*\{([^{}]*)\}", r"\1", s)
    s = s.replace(r"\%", "%").replace(r"\$", "$").replace("$", "")
    return re.sub(r"\s+", " ", re.sub(r"[{}]", "", s)).strip().rstrip(":")


def _trailing_phantom(joined: str, s: int, e: int) -> int | None:
    for m in reversed(list(_PHANTOM_RE.finditer(joined, s, e))):
        if (bs := _brace_span(joined, m.end())) is not None and bs[1] == e:
            return m.start()
    return None


def _unwrap_tex_cell(joined: str, s: int, e: int) -> tuple[int, int, bool, bool]:
    pct = dlr = False
    while s < e:
        while s < e and joined[s].isspace():
            s += 1
        while e > s and joined[e - 1].isspace():
            e -= 1
        if s >= e:
            break
        sub = joined[s:e]
        if m := _TEX_RULE_RE.match(sub):
            s += m.end()
        elif sub.endswith((r"\%", "%")):
            pct, e = True, e - (2 if sub.endswith(r"\%") else 1)
        elif sub.startswith(r"\$"):
            dlr, s = True, s + 2
        elif e - s >= 2 and joined[s] == joined[e - 1] == "$" and "$" not in joined[s + 1:e - 1]:
            s, e = s + 1, e - 1
        elif joined[s] == "{" and (bs := _brace_span(joined, s)) and bs[1] == e:
            s, e = bs[0], bs[1] - 1
        elif (m := _TEX_WRAP_RE.match(sub)) and (bs := _brace_span(joined, s + m.end())) and bs[1] == e:
            s, e = bs[0], bs[1] - 1
        elif (m := re.match(r"^\\textcolor\s*", sub)) and (c1 := _brace_span(joined, s + m.end())) and (c2 := _brace_span(joined, c1[1])) and c2[1] == e:
            s, e = c2[0], c2[1] - 1
        elif (m := re.match(r"^\\multirow\s*(?:\[[^\]]*\])?\s*", sub)) and (a1 := _brace_span(joined, s + m.end())) and (a2 := _brace_span(joined, a1[1])) and (a3 := _brace_span(joined, a2[1])) and a3[1] == e:
            s, e = a3[0], a3[1] - 1
        elif (m := _PHANTOM_RE.match(sub)) and (bs := _brace_span(joined, s + m.end())):
            s = bs[1]
        elif (phantom_s := _trailing_phantom(joined, s, e)) is not None:
            e = phantom_s
        elif _FOOTNOTE_TAIL_RE.search(sub):
            e = s + _FOOTNOTE_TAIL_RE.search(sub).start()
        else:
            break
    return s, e, pct, dlr


def _cell_indented(raw: str) -> bool:
    raw = raw.lstrip()
    while m := _TEX_RULE_RE.match(raw):
        raw = raw[m.end():].lstrip()
    return bool(_INDENT_RE.match(raw))


def _section_row(row: tuple[Any, ...]) -> bool:
    return bool(row and row[0].span >= 2 and all(not c.text and c.val is None for c in row[1:]))


def _summary_panels(rows: tuple[tuple[Any, ...], ...], is_summary: Callable[[tuple[Any, ...]], bool], is_subtotal: Callable[[tuple[Any, ...]], bool]) -> list[tuple[list[tuple[Any, ...]], tuple[Any, ...] | None]]:
    panels, pending, closed = [], [], False
    for row in rows:
        if is_summary(row):
            panels.append((pending, row))
            closed = True
        elif _section_row(row):
            if closed:
                pending, closed = [], False
        elif not is_subtotal(row):
            if closed:
                pending, closed = [], False
            pending.append(row)
    if (pending and not closed) or not panels:
        panels.append((pending, None))
    return panels


def _top_level_rows(rows: list[tuple[Any, ...]], col: int, half_ulp: Callable[..., Fraction], pct_mode: bool = False) -> list[tuple[Any, ...]]:
    groups, i = [], 0
    while i < len(rows):
        children = []
        j = i + 1
        while j < len(rows) and rows[j][0].indented:
            children.append(rows[j])
            j += 1
        if children and not rows[i][0].indented:
            groups.append((rows[i], children))
        i = j
    if not groups:
        return rows
    excluded = set()
    for parent, children in groups:
        if parent[col].val is None or any(c[col].val is None for c in children):
            continue
        cells = [parent[col], *(c[col] for c in children)]
        eps = len(cells) * max(half_ulp(c, int_zero=not pct_mode) for c in cells)
        if abs(sum((c.val for c in cells[1:]), Fraction(0)) - cells[0].val) > eps:
            return rows
        excluded.update(id(c) for c in children)
    collapsed = [r for r in rows if id(r) not in excluded]
    if len(collapsed) == 1:
        return next((children for parent, children in groups if parent is collapsed[0] and len(children) >= 2), collapsed)
    return collapsed


def _paired_counts_round(rows: list[tuple[Any, ...]], pct_col: int, total_row: tuple[Any, ...] | None, half_ulp: Callable[..., Fraction]) -> bool:
    ncols = max((len(r) for r in rows), default=0)
    for k in range(ncols):
        if k == pct_col or any(k >= len(r) for r in rows):
            continue
        counts = [r[k] for r in rows]
        if not all(c.val is not None and c.decimals == 0 and c.val >= 0 and not c.had_pct for c in counts):
            continue
        total = sum((c.val for c in counts), Fraction(0))
        if total <= 0:
            continue
        if total_row is not None and k < len(total_row):
            target = total_row[k]
            if target.val is not None and target.decimals == 0 and not target.had_pct and target.val != total:
                continue
        if all(abs(Fraction(100) * c.val / total - r[pct_col].val) <= half_ulp(r[pct_col], int_zero=False) + Fraction(1, 10**9) for c, r in zip(counts, rows)):
            return True
    return False


def _attached_identifier_number(text: str, start: int) -> bool:
    if start <= 0:
        return False
    prev = text[start - 1]
    if prev in "@/":
        return True
    if text[start:start + 1] in {"+", "-"} and re.match(r"[A-Za-z0-9_]", prev):
        return True
    return start >= 2 and prev == "-" and bool(re.match(r"[A-Za-z0-9_]", text[start - 2]))
