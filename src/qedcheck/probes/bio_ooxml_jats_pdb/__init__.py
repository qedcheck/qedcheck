from fractions import Fraction
from functools import reduce
from hashlib import sha256
import re
from xml.etree import ElementTree as ET

from ...equation_ast import (
    RELATIONS, Add, Div, EquationAbstention, Mul, Pow, RatConst, Sqrt, Sub, Sum, Sym, _Parser,
)
from ..arxiv_tex_math import _NUMBER, _OPERATORS, _number, _symbol
from . import policy
from .jats_equations import (_merge_equations, scan_ar5iv_html_equations, scan_document_equations,
                             scan_jats_xml_equations, scan_tei_xml_equations)
from .jats import correction_atoms, cross_check_jats_vs_tables, crossref_revision_atoms, parse_jats_xml
from .ooxml import (ParsedCell, ParsedSheet, ParsedWorkbook, col_to_index, index_to_col,
                    levenshtein, parse_exact_fraction, parse_xlsx_bytes, split_cell_ref)
from .structural import evaluate_structural_observations, parse_emdb_entry_json, parse_wwpdb_validation_xml
from .tabular import (check_grim, check_grimmer, eval_bounded_formula, expand_range,
                      scan_aligned_sparse_diffs, scan_formula_cache_conflicts,
                      scan_formula_linked_duplicates)

__all__ = ["BioOoxmlJatsPdbProbePack", "ParsedCell", "ParsedSheet", "ParsedWorkbook",
           "scan_jats_xml_equations", "scan_tei_xml_equations", "scan_ar5iv_html_equations", "scan_document_equations",
           "parse_xlsx_bytes", "col_to_index", "index_to_col", "split_cell_ref",
           "parse_exact_fraction", "levenshtein", "expand_range", "eval_bounded_formula",
           "scan_formula_cache_conflicts", "scan_formula_linked_duplicates",
           "scan_aligned_sparse_diffs", "check_grim", "check_grimmer",
           "parse_wwpdb_validation_xml", "parse_emdb_entry_json", "evaluate_structural_observations",
           "parse_jats_xml", "correction_atoms", "crossref_revision_atoms", "cross_check_jats_vs_tables"]


def _tag(node):
    return node.tag.rsplit("}", 1)[-1]


def _arity(node, size):
    if len(node) != size:
        raise ValueError("invalid_arity:" + _tag(node))


def _operand(node):
    parser = _Parser(_math_tokens(node))
    expr = parser.expression()
    if parser.tokens:
        raise ValueError("unexpected_relation")
    return expr


def _root(base, degree):
    if isinstance(degree, RatConst) and degree.value == 2:
        return Sqrt(base)
    return Pow(base, Div(_number("1"), degree))


def _subscript(base, index):
    if not isinstance(base, Sym) or not isinstance(index, (Sym, RatConst)):
        raise ValueError("unsupported_subscript")
    return Sym(base.name + "_" + (index.name if isinstance(index, Sym) else str(index.value)))


_CONTENT_REL = dict(eq="=", leq="<=", geq=">=", lt="<", gt=">", approx="~=")


def _apply(node):
    if not len(node):
        raise ValueError("empty_apply")
    op, args = _tag(node[0]), node[1:]
    _arity(node[0], 0)
    if op in _CONTENT_REL:
        _arity(node, 3)
        return [_operand(args[0]), _CONTENT_REL[op], _operand(args[1])]
    if op in ("plus", "times") and args:
        return [reduce(Add if op == "plus" else Mul, map(_operand, args))]
    if op == "minus" and len(args) == 1:
        x = _operand(args[0])
        return [RatConst(-x.value, "-" + x.raw) if isinstance(x, RatConst) else Sub(_number("0"), x)]
    if op in ("divide", "minus", "power"):
        _arity(node, 3)
        return [{"divide": Div, "minus": Sub, "power": Pow}[op](*map(_operand, args))]
    if op == "root":
        if len(args) == 1:
            return [Sqrt(_operand(args[0]))]
        if len(args) == 2 and _tag(args[0]) == "degree":
            _arity(args[0], 1)
            return [_root(_operand(args[1]), _operand(args[0][0]))]
    if op == "sum" and len(args) == 4 and list(map(_tag, args[:3])) == ["bvar", "lowlimit", "uplimit"]:
        for wrapper in args[:3]:
            _arity(wrapper, 1)
        var, low, high = (_operand(w[0]) for w in args[:3])
        if isinstance(var, Sym):
            return [Sum(var.name, low, high, _operand(args[3]))]
    raise ValueError("unsupported_operator:" + op)


def _math_tokens(node):
    """Preserve structured operands while sharing precedence with the TeX reader."""
    tag, text = _tag(node), (node.text or "").strip()
    if tag == "semantics":
        primary = [c for c in node if _tag(c) not in ("annotation", "annotation-xml")]
        if len(primary) != 1:
            raise ValueError("invalid_semantics")
        return _math_tokens(primary[0])
    if tag in ("mi", "ci"):
        _arity(node, 0)
        return [_symbol(text)]
    if tag in ("mn", "cn"):
        text = text.replace("−", "-")
        if node.get("type") == "rational":
            _arity(node, 1)
            if _tag(node[0]) != "sep":
                raise ValueError("invalid_rational")
            denominator = (node[0].tail or "").strip()
            if not all(re.fullmatch(r"[+-]?\d{1,256}", s) for s in (text, denominator)):
                raise ValueError("invalid_rational")
            return [RatConst(Fraction(int(text), int(denominator)), f"{text}/{denominator}")]
        _arity(node, 0)
        if node.get("type", "real") not in ("integer", "real") or not re.fullmatch("[+-]?" + _NUMBER, text):
            raise ValueError("invalid_number")
        return [_number(text)]
    if tag == "mo":
        _arity(node, 0)
        op = _OPERATORS.get(text, text)
        if op in RELATIONS or op in ("+", "-", "*", "/", "^", "(", ")", "[", "]", "{", "}"):
            return [op]
        raise ValueError("unsupported_operator:" + text)
    if text or any((c.tail or "").strip() for c in node):
        raise ValueError("unexpected_text:" + tag)
    if tag == "apply":
        return _apply(node)
    if tag in ("math", "mrow", "mstyle", "mpadded", "mfenced"):
        if tag == "mfenced" and len(node) > 1 and node.get("separators", ",") != "":
            raise ValueError("unsupported_mfenced_tuple")
        if tag == "mfenced" and (node.get("open", "("), node.get("close", ")")) not in (
                ("(", ")"), ("[", "]"), ("{", "}")):
            raise ValueError("unsupported_fence")
        tokens = [token for child in node for token in _math_tokens(child)]
        if not tokens:
            raise ValueError("empty_math")
        if tag in ("mrow", "mfenced") and not any(t in RELATIONS for t in tokens):
            return ["(", *tokens, ")"]
        return tokens
    if tag == "msqrt" and len(node):
        parser = _Parser(t for c in node for t in _math_tokens(c))
        arg = parser.expression()
        if parser.tokens:
            raise ValueError("invalid_radicand")
        return [Sqrt(arg)]
    if tag in ("mfrac", "msup", "msub", "msubsup", "mroot"):
        _arity(node, 3 if tag == "msubsup" else 2)
        base, second, *rest = map(_operand, node)
        if tag == "msubsup":
            return [Pow(_subscript(base, second), rest[0])]
        return [{"mfrac": Div, "msup": Pow, "msub": _subscript, "mroot": _root}[tag](base, second)]
    if tag == "munderover":
        _arity(node, 3)
        if _tag(node[0]) != "mo" or (node[0].text or "").strip() != "∑":
            raise ValueError("unsupported_operator:munderover")
        low = _Parser(_math_tokens(node[1])).equation("mathml")
        if low.relation != "=" or not isinstance(low.lhs, Sym):
            raise ValueError("invalid_sum_index")
        return ["sum", "_", "{", low.lhs, "=", low.rhs, "}", "^", _operand(node[2])]
    raise ValueError("unsupported_element:" + tag)


def _parse_mathml(elem_or_xml):
    raw = elem_or_xml
    try:
        node = raw if ET.iselement(raw) else ET.fromstring(raw)
        return _Parser(_math_tokens(node)).equation("mathml")
    except (ValueError, ET.ParseError, ArithmeticError, RecursionError, LookupError) as exc:
        if ET.iselement(raw):
            try:
                raw = ET.tostring(raw, encoding="unicode")
            except RecursionError:
                raw = ""
        if isinstance(raw, bytes):
            raw = raw.decode(errors="replace")
        return EquationAbstention(sha256(raw.encode()).hexdigest(), "", raw, str(exc), "mathml")


class BioOoxmlJatsPdbProbePack(policy.BioOoxmlJatsPdbProbePack):
    def probe(self, corpus):
        base = super().probe(corpus)
        scans = [scan_document_equations(path, raw) for path, raw in sorted(corpus.artifacts.items())
                 if path.lower().endswith((".xml", ".nxml", ".jats"))]
        return _merge_equations(base, scans)
