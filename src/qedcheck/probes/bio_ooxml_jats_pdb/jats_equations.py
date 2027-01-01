"""Read equation slots from article markup, keeping the original source spans."""
from bisect import bisect_right
from dataclasses import replace
from hashlib import sha256
from html.parser import HTMLParser
import re
from xml.etree import ElementTree as ET
from xml.parsers import expat

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from ...equation_ast import (
    Div, EquationAST, EquationAbstention, EquationObligation, EquationScanResult, Expr, RatConst, Sum, Sym,
    eval_expr_interval, check_symbolic_equivalence, parse_latex_equation, parse_mathml_equation, scan_latex_equations,
)
from ..arxiv_tex_math import _NUMBER, _NAME, _context, _inline_value, _poison_binding, _read_bindings
from ...text_guards import display_half_ulp, equation_local_context, paragraph_index

def _ground_const(expr):
    """Use the same outward bounds for assignments and subsequent checks."""
    pending = [expr]
    while pending:
        node = pending.pop()
        if isinstance(node, (Sym, Sum)): return None
        pending.extend(v for v in vars(node).values() if isinstance(v, Expr))
    return eval_expr_interval(expr, {})[0]

_GREEK_CONSTANTS = frozenset("alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega varepsilon vartheta varpi varrho varsigma varphi".split())
def _fractional(expr):
    return isinstance(expr, Div) or (isinstance(expr, RatConst) and (expr.value.denominator != 1 or "." in expr.raw)) or any(_fractional(v) for v in vars(expr).values() if isinstance(v, Expr))

class _Document:
    """Collect definitions before checking equations, so later sweeps count too."""

    def __init__(self, path, raw, fmt):
        self.path, self.raw, self.fmt = path, raw, fmt
        self.sha = sha256(raw).hexdigest()
        self.slots, self.bindings = [], {}

    def bind(self, scope, name, number):
        if self.fmt != "latex" and (not scope or not isinstance(scope[-1], tuple) or scope[-1][0] != "p"):
            if (p := paragraph_index(self.raw, name=name, value=getattr(number, "raw", ""))) is not None:
                scope = (*scope, ("p", p))
        bindings = self.bindings.setdefault(scope, {})
        # Prose and table readers supply literals. Equation slots supply bounds.
        bounds = eval_expr_interval(number, {})[0] if isinstance(number, RatConst) else number
        if bounds is None:
            bindings[name] = None
        elif (values := bindings.setdefault(name, set())) is not None:
            values.add(bounds)
        if scope and isinstance(scope[-1], tuple) and scope[-1][0] != "p" and name.casefold() not in _GREEK_CONSTANTS: self.bind(scope[:-1], name, number)

    def record(self, scope, parsed, anchor, line, coord, skip=""):
        loc = SourceLocator(self.path, self.path, self.sha, "tex_line_v1", coord=coord,
                            series_key=f"equation-{len(self.slots)+1}", raw_token=anchor)
        if self.fmt != "latex" and (p := paragraph_index(self.raw, loc.coord)) is not None and (not scope or not isinstance(scope[-1], tuple) or scope[-1][0] != "p"): scope = (*scope, ("p", p))
        counterexample, _ = equation_local_context(self.raw, loc.coord)
        if counterexample: skip = "reductio_context"
        assignment = False
        if parsed is None:
            skip = skip or "invalid_equation"
        elif isinstance(parsed, EquationAbstention):
            skip = parsed.reason
        elif parsed.relation in ("~=", "+/-"):
            skip = "approximate_relation"
        elif parsed.relation == "=" and any(isinstance(t, Sym) for t in (parsed.lhs, parsed.rhs)):
            sym, other = (parsed.lhs, parsed.rhs) if isinstance(parsed.lhs, Sym) else (parsed.rhs, parsed.lhs)
            bounds = _ground_const(other)
            assignment = bounds is not None or isinstance(other, Sym)
            if skip == "unit_context" or (bounds is not None and not skip):
                self.bind(scope, sym.name, None if skip else bounds)
        entry = (EquationAbstention(self.sha, loc, anchor, skip, self.fmt, line) if skip else
                 EquationObligation(self.sha, loc, anchor, parsed, self.fmt, line))
        self.slots.append((scope, entry, assignment))

    def _environment(self, scope):
        env = {}
        base = [(), *(scope[:i] for i in range(1, len(scope)+1))]
        local = bool(scope and isinstance(scope[-1], tuple) and scope[-1][0] == "p")
        paragraphs = [] if local else [k for k in self.bindings if k and isinstance(k[-1], tuple) and k[-1][0] == "p" and k[:-1] in base]
        ambiguous = {n for k in paragraphs for n, v in self.bindings[k].items() if any(v != self.bindings[other].get(n, v) for other in paragraphs)}
        keys = base if local else paragraphs + base
        for key in keys:
            for name, values in self.bindings.get(key, {}).items():
                if not values or len(values) != 1 or name in ambiguous:
                    env.pop(name, None)
                else:
                    env[name], = values
        return env

    def result(self):
        atoms, lowered, skipped, scopes = [], [], [], {}
        for scope, entry, assignment in self.slots:
            if isinstance(entry, EquationAbstention):
                skipped.append(entry)
                continue
            lowered.append(entry)
            eq = entry.ast
            if eq.relation != "=" or assignment:
                continue
            if scope not in scopes:
                scopes[scope] = self._environment(scope)
            left, right = (eval_expr_interval(t, scopes[scope])[0] for t in (eq.lhs, eq.rhs))
            _, percentage = equation_local_context(self.raw, entry.locator.coord, self.fmt == "latex")
            if left is None or right is None: continue
            if percentage: left = (100 * left[0], 100 * left[1])
            rhs_raw = eq.rhs.raw if isinstance(eq.rhs, RatConst) else ""
            if right[0] == right[1] and rhs_raw and _fractional(eq.lhs) and (half := display_half_ulp(rhs_raw)):
                right = (right[0] - half, right[1] + half)
            if not (left[1] < right[0] or right[1] < left[0]):
                continue
            if check_symbolic_equivalence(eq.lhs, eq.rhs)[0] is True:
                continue
            loc = entry.locator
            if extract_token(self.raw, loc) != loc.raw_token:
                raise ValueError("equation_locator_mismatch")
            identity = sha256(f"{self.path}:{self.sha}:{loc.series_key}".encode()).hexdigest()
            atoms.append(EvidenceAtom(identity, "EQUATION_CONSISTENCY_MISMATCH",
                                      ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, (loc,),
                                      metrics={"lhs_interval": list(map(str, left)), "rhs_interval": list(map(str, right))},
                                      basis="fact", payload={"format": self.fmt, "line": entry.line_no}))
        return EquationScanResult(tuple(atoms), tuple(lowered), tuple(skipped), len(self.slots), len(lowered), len(skipped))

def _merge_equations(base, scans, *, analyzed=False):
    meta = dict(base.metadata)
    for key in ("equations_detected", "equations_lowered", "equations_abstained"):
        meta[key] = sum(getattr(scan, key) for scan in scans)
    extra = tuple(atom for scan in scans for atom in scan.atoms)
    if extra:
        meta["tier"] = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
        meta["finding_count"] = len(base.atoms) + len(extra)
    elif (analyzed or meta["equations_detected"]) and meta["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value:
        meta["tier"] = ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    return replace(base, atoms=base.atoms + extra, metadata=meta)

def _span(text, a, b, offsets=None):
    """Single-line spans use columns, multi-line spans use the inclusive line range."""
    offsets = offsets or _offsets(text)
    first, last = bisect_right(offsets, a), bisect_right(offsets, b-1)
    start = offsets[first-1]
    if first == last:
        return text[a:b], first, f"L{first}@{a-start}:{b-start}"
    anchor = "\n".join(text[start:offsets[last] if last < len(offsets) else None].splitlines()).strip()
    return anchor, first, f"L{first}-L{last}"

def _offsets(text): return [0, *(m.end() for m in re.finditer(r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]", text))]

_VOID = set("area base br col embed hr img input link meta param source track wbr".split())

class _Markup(HTMLParser):
    """Build one tree for both readers, tracking tag positions without reserializing XML."""

    def __init__(self, text, html):
        super().__init__()
        self.text, self.lines = text, _offsets(text)
        self.tree = ET.TreeBuilder()
        self.root = self.tree.start("document", {})
        self.stack, self.spans, self.skipped = [], {}, set()
        if html:
            self.html_lines = [0, *(m.end() for m in re.finditer("\n", text))]
            self.feed(text)
            self.close()
        else:
            parser = expat.ParserCreate(namespace_separator="}")
            raw = text.encode()
            offset = index = 0

            def position():
                nonlocal offset, index
                at = parser.CurrentByteIndex
                offset += len(raw[index:at].decode())
                index = at
                return offset

            def end(tag):
                pos = position()
                empty = not len(self.stack[-1]) and text[pos-2:pos] == "/>"
                self._close(pos if empty else text.index(">", pos) + 1)

            def skipped_entity(name, is_parameter_entity):
                if not is_parameter_entity:
                    self.skipped.update(self.stack)
                    self.tree.data("\ufffd")

            parser.StartElementHandler = lambda tag, attrs: self._open(tag.rsplit("}", 1)[-1], attrs, position())
            parser.EndElementHandler = end
            parser.CharacterDataHandler = self.tree.data
            parser.SkippedEntityHandler = skipped_entity
            parser.Parse(raw, True)
        while self.stack:
            self._close(len(text))
        self.tree.end("document")

    def _open(self, tag, attrs, pos):
        node = self.tree.start(tag, attrs)
        self.stack.append(node)
        self.spans[node] = pos, None

    def _close(self, pos):
        node = self.stack.pop()
        self.tree.end(node.tag)
        self.spans[node] = self.spans[node][0], pos

    def _pos(self):
        line, col = self.getpos()
        return self.html_lines[line-1] + col

    def handle_starttag(self, tag, attrs):
        self._open(tag.split(":")[-1], dict(attrs), self._pos())
        if tag in _VOID:
            self._close(self._pos() + len(self.get_starttag_text()))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self._close(self._pos() + len(self.get_starttag_text()))

    def handle_endtag(self, tag):
        tag = tag.split(":")[-1]
        if any(node.tag == tag for node in reversed(self.stack)):
            while self.stack[-1].tag != tag:
                self._close(self._pos())
            self._close(self.text.index(">", self._pos()) + 1)

    def handle_data(self, data):
        self.tree.data(data)

def _content(node): return "".join(node.itertext()).strip()

_METADATA = {"label", "caption", "title", "attrib", "object-id", "alt-text"}

def _formula_parts(node):
    """Retain mixed content in order, including the tail after each omitted subtree."""
    parts, pending = [], [node]
    math = tex = None
    while pending:
        child = pending.pop()
        if isinstance(child, str):
            parts.append(child)
            continue
        if child is not node and child.tail:
            pending.append(child.tail)
        if child.tag in _METADATA:
            continue
        if child.tag == "math" and math is None:
            math = child
        if child.tag == "tex-math" and tex is None:
            tex = child
        parts.append(child.text or "")
        pending.extend(reversed(child))
    return "".join(parts).strip(), math, tex

def _formula(node, parts=None):
    text, math, tex = parts or _formula_parts(node)
    if math is not None:
        parsed = parse_mathml_equation(math)
        if isinstance(parsed, EquationAST):
            return parsed
        # A representation gap may have a usable alternative. Never erase
        # an operator or a chained relation by taking a simpler annotation.
        if parsed.reason.startswith(("unsupported_", "ambiguous_", "adjacent_numbers", "chained_relation")) or re.search(
                r"[∫∂∇∞]|\\(?:int|partial|nabla|lim)\b|\b(?:sin|cos|log|ln|exp)\b", _content(math)):
            return parsed
        if alt := math.get("alttext"):
            return parse_latex_equation(alt)
        if tex is None or node.find(".//alternatives") is None:
            return parsed
    return parse_latex_equation(_content(tex) if tex is not None else text)

def _table(doc, scope, table):
    rows = [[_content(c) for c in row if c.tag in ("th", "td", "cell")]
            for row in table.iter() if row.tag in ("tr", "row")]
    for i, row in enumerate(rows):
        pairs = [row] if len(row) == 2 else []
        if i and len(row) == len(rows[0]):
            pairs.extend(zip(rows[0], row))
        for key, value in pairs:
            if not re.fullmatch(_NAME, key):
                continue
            if "\ufffd" in value:
                _poison_binding(doc, scope, key)
            elif re.fullmatch(rf"[+-]?{_NUMBER}(?:\s*[a-zA-Z%]+)?", value):
                _read_bindings(doc, scope, key + "=" + value)

def _scan(path, raw, fmt):
    doc = _Document(path, raw, fmt)
    try:
        data = _Markup(raw.decode(), fmt == "ar5iv")
    except (ValueError, expat.ExpatError, LookupError, AssertionError):
        # Count recognizable containers in damaged markup, without evaluating fragments.
        text = raw.decode(errors="replace")
        if fmt == "xml":
            doc.fmt = "tei" if re.search(r"<(?:\w+:)?TEI\b", text, re.I) else "jats"
        names = {"tei": "formula", "ar5iv": "math", "jats": "disp-formula|inline-formula"}[doc.fmt]
        offsets = _offsets(text)
        for tag in re.finditer(rf"<(?:\w+:)?(?:{names})(?=[\s/>])", text, re.I):
            doc.record((), None, *_span(text, *tag.span(), offsets), "invalid_markup")
        return doc.result()
    root = next(iter(data.root), None)
    if root is None or root.tag.lower() == "wwpdb-validation-information":
        return doc.result()
    if fmt == "xml":
        fmt = doc.fmt = "tei" if root.tag.lower() in ("tei", "teicorpus") else "jats"
    slots = {"tei": {"formula"}, "jats": {"disp-formula", "inline-formula"}, "ar5iv": {"math"}}[fmt]
    stack = [(data.root, ())]
    while stack:
        node, scope = stack.pop()
        if node.tag in slots:
            start, end = data.spans[node]
            if node in data.skipped:
                doc.record(scope, None, *_span(data.text, start, end, data.lines), "unresolved_xml_entity")
                continue
            parts = _formula_parts(node)
            parsed = _formula(node, parts)
            skip = _context(data.text, start, end, node.get("alttext") or parts[0])
            doc.record(scope, parsed, *_span(data.text, start, end, data.lines), skip)
            continue
        if node.tag in ("script", "style", "annotation", "annotation-xml"):
            continue
        if node.tag in ("sec", "section") or (fmt == "tei" and node.tag == "div"):
            scope = (*scope, data.spans[node][0])
        if node.tag == "table":
            _table(doc, scope, node)
        if node.tag == "p" or (fmt == "tei" and node.tag == "div"):
            scope = (*scope, ("p", data.spans[node][0]))
            pieces = [node.text or ""]
            for child in node:
                if child.tag in slots:
                    pieces.append("\ufffd" if child in data.skipped else
                                  _inline_value(child.get("alttext") or _formula_parts(child)[0]))
                elif child.tag in ("b", "i", "italic", "bold", "span", "hi"):
                    pieces.append(_content(child))
                else:
                    pieces.append(" ")
                pieces.append(child.tail or "")
            _read_bindings(doc, scope, "".join(pieces))
        stack.extend((child, scope) for child in reversed(node))
    return doc.result()

def scan_jats_xml_equations(rel_path: str, raw_bytes: bytes) -> EquationScanResult: return _scan(rel_path, raw_bytes, "jats")

def scan_tei_xml_equations(rel_path: str, raw_bytes: bytes) -> EquationScanResult: return _scan(rel_path, raw_bytes, "tei")

def scan_ar5iv_html_equations(rel_path: str, raw_bytes: bytes) -> EquationScanResult: return _scan(rel_path, raw_bytes, "ar5iv")

def scan_document_equations(rel_path: str, raw_bytes: bytes) -> EquationScanResult:
    name = rel_path.lower()
    if name.endswith(".tex"): return scan_latex_equations(rel_path, raw_bytes)
    if name.endswith((".html", ".htm")): return scan_ar5iv_html_equations(rel_path, raw_bytes)
    return _scan(rel_path, raw_bytes, "xml")
