"""Equation syntax, bounded rational arithmetic and source-backed evidence."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import importlib
from math import isqrt
from operator import add, sub, mul, truediv, pow

from .core.schema import EvidenceAtom, SourceLocator

@dataclass(frozen=True)
class RatConst:
    value: Fraction
    raw: str = ""

@dataclass(frozen=True)
class Sym:
    name: str

@dataclass(frozen=True)
class _Binary:
    left: Expr
    right: Expr

@dataclass(frozen=True)
class Add(_Binary): pass
@dataclass(frozen=True)
class Sub(_Binary): pass
@dataclass(frozen=True)
class Mul(_Binary): pass
@dataclass(frozen=True)
class Div(_Binary): pass

@dataclass(frozen=True)
class Pow:
    base: Expr
    exp: Expr

@dataclass(frozen=True)
class Sqrt:
    arg: Expr

@dataclass(frozen=True)
class Sum:
    var: str
    lower: Expr
    upper: Expr
    body: Expr

Expr = RatConst | Sym | Add | Sub | Mul | Div | Pow | Sqrt | Sum
RELATIONS = ("=", "<=", ">=", "<", ">", "~=", "+/-")

@dataclass(frozen=True)
class EquationAST:
    relation: str
    lhs: Expr
    rhs: Expr
    source_format: str

    def __post_init__(self):
        if self.relation not in RELATIONS:
            raise ValueError("unsupported_relation")

@dataclass(frozen=True)
class EquationObligation:
    source_sha256: str
    locator: SourceLocator | str
    verbatim_anchor: str
    ast: EquationAST
    format_name: str
    line_no: int = 0

@dataclass(frozen=True)
class EquationAbstention:
    source_sha256: str
    locator: SourceLocator | str
    verbatim_anchor: str
    reason: str
    format_name: str
    line_no: int = 0

@dataclass(frozen=True)
class EquationScanResult:
    atoms: tuple[EvidenceAtom, ...]
    obligations: tuple[EquationObligation, ...]
    abstentions: tuple[EquationAbstention, ...]
    equations_detected: int
    equations_lowered: int
    equations_abstained: int

    def __post_init__(self):
        if (self.equations_detected != self.equations_lowered + self.equations_abstained
                or (len(self.obligations), len(self.abstentions)) != (self.equations_lowered, self.equations_abstained)):
            raise ValueError("equation_count_mismatch")

_PAIRS = {"(": ")", "[": "]", "{": "}"}

def _factors(expr):
    return _factors(expr.left) + _factors(expr.right) if isinstance(expr, Mul) else [expr]

def _has_differential(expr):
    """Recognize a differential quotient anywhere in either side of a relation."""
    if isinstance(expr, Div):
        d = Sym("d")
        den = expr.right.base if isinstance(expr.right, Pow) else expr.right
        factors = _factors(den)
        if d in factors:
            factors.remove(d)
            if any(isinstance(f, (Sym, Pow)) for f in factors) and any(
                    (f.base if isinstance(f, Pow) else f) == d for f in _factors(expr.left)):
                return True
    return any(_has_differential(v) for v in vars(expr).values() if isinstance(v, Expr))

class _Parser:
    """Recursive descent over typed leaves and operators from either notation."""

    def __init__(self, tokens):
        self.tokens = list(tokens)
        if len(self.tokens) > 512:
            raise ValueError("token_limit")
        self.tokens.reverse()

    @property
    def peek(self):
        return self.tokens[-1] if self.tokens else None

    def take(self, expected=None):
        if not self.tokens or (expected and self.peek != expected):
            raise ValueError(f"expected:{expected or 'operand'}")
        return self.tokens.pop()

    def equation(self, source):
        left, op = self.expression(), self.take()
        if op not in RELATIONS:
            raise ValueError("missing_relation")
        right = self.expression()
        if self.tokens:
            raise ValueError("chained_relation" if self.peek in RELATIONS else "trailing_tokens")
        if _has_differential(left) or _has_differential(right):
            raise ValueError("unsupported_calculus_differential")
        return EquationAST(op, left, right, source)

    def expression(self):
        x = self.product()
        while self.peek in ("+", "-"):
            x = (Add if self.take() == "+" else Sub)(x, self.product())
        return x

    def product(self):
        x = self.factor()
        after_slash = False
        while self.peek not in (None, "+", "-", ")", "]", "}", *RELATIONS):
            if self.peek in ("*", "/"):
                after_slash = self.take() == "/"
                x = (Div if after_slash else Mul)(x, self.factor())
            elif isinstance(self.peek, RatConst):
                raise ValueError("adjacent_numbers" if isinstance(x, RatConst) else "ambiguous_symbol_digit_adjacency")
            elif after_slash:
                raise ValueError("ambiguous_slash_implicit_mul")
            else:
                x = Mul(x, self.factor())
        return x

    def factor(self):
        if self.peek in ("+", "-"):
            sign = self.take()
            x = self.factor()
            if sign == "+":
                return x
            if isinstance(x, RatConst):
                return RatConst(-x.value, x.raw.removeprefix("-") if x.raw.startswith("-") else "-" + x.raw)
            return Sub(RatConst(Fraction(0)), x)
        was_grouped = self.peek in _PAIRS
        x, scripts = self.primary(), {}
        while self.peek in ("_", "^") and self.peek not in scripts:
            key = self.take()
            scripts[key] = self.primary()
        if sub := scripts.get("_"):
            if not isinstance(x, Sym) or not isinstance(sub, (Sym, RatConst)):
                raise ValueError("unsupported_subscript")
            x = Sym(x.name + "_" + (sub.name if isinstance(sub, Sym) else str(sub.value)))
        if not was_grouped and isinstance(x, Sym) and self.peek == "(":
            raise ValueError("ambiguous_function_call")
        return Pow(x, scripts["^"]) if "^" in scripts else x

    def primary(self):
        t = self.take()
        if isinstance(t, Expr):
            return t
        if t in _PAIRS:
            x = self.expression()
            self.take(_PAIRS[t])
            return x
        if t in ("wrap", "sqrt", "frac"):
            if self.peek != "{":
                raise ValueError("expected_group")
            x = self.primary()
            if t == "frac":
                if self.peek != "{":
                    raise ValueError("expected_denominator_group")
                return Div(x, self.primary())
            return Sqrt(x) if t == "sqrt" else x
        if t == "sum":
            self.take("_")
            self.take("{")
            var = self.take()
            if not isinstance(var, Sym):
                raise ValueError("sum_index")
            self.take("=")
            low = self.expression()
            self.take("}")
            self.take("^")
            return Sum(var.name, low, self.primary(), self.product())
        raise ValueError("unexpected_operator")

def parse_latex_equation(raw_tex: str) -> EquationAST | EquationAbstention:
    from .probes.arxiv_tex_math import _tex_tokens
    try:
        return _Parser(_tex_tokens(raw_tex)).equation("latex")
    except (ValueError, RecursionError) as exc:
        return EquationAbstention(sha256(raw_tex.encode()).hexdigest(), "", raw_tex, str(exc), "latex")

def parse_mathml_equation(elem_or_xml) -> EquationAST | EquationAbstention:
    from .probes.bio_ooxml_jats_pdb import _parse_mathml
    return _parse_mathml(elem_or_xml)

def scan_latex_equations(rel_path: str, raw_bytes: bytes) -> EquationScanResult:
    from .probes.arxiv_tex_math import _scan_tex
    return _scan_tex(rel_path, raw_bytes)

def _half_ulp(raw):
    mantissa, _, exp = raw.lower().partition("e")
    if "." not in mantissa and not exp:
        return Fraction(0)
    return Fraction(10) ** (int(exp or 0) - len(mantissa.partition(".")[2])) / 2

def _root(x, exact, upper):
    if x < 0:
        raise ValueError("negative_root")
    r = Fraction(isqrt(x.numerator), isqrt(x.denominator))
    if r*r == x:
        return r
    if exact:
        raise ValueError("irrational_root")
    # Outward rational bounds, including for non-square interval endpoints.
    scale = 10**24
    return Fraction(isqrt(x.numerator * scale**2 // x.denominator) + upper, scale)

def _integer(bounds):
    a, b = bounds
    if a != b or a.denominator != 1:
        raise ValueError("integer_required")
    return int(a)

_OPS = {Add: add, Sub: sub, Mul: mul, Div: truediv, Pow: pow}
Interval = tuple[Fraction, Fraction]

def _evaluate(expr, env, exact):
    remaining = 16384

    def visit(x, scope):
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise ValueError("evaluation_limit")
        if isinstance(x, RatConst):
            delta = 0 if exact else _half_ulp(x.raw)
            return x.value - delta, x.value + delta
        if isinstance(x, Sym):
            if x.name not in scope:
                raise ValueError("unbound_symbol")
            v = scope[x.name]
            return (v, v) if exact else v
        if isinstance(x, Sum):
            lo, hi = (_integer(visit(t, scope)) for t in (x.lower, x.upper))
            if hi - lo >= 256:
                raise ValueError("sum_limit")
            a = b = Fraction(0)
            for i in range(lo, hi + 1):
                v = Fraction(i)
                l, h = visit(x.body, {**scope, x.var: v if exact else (v, v)})
                a, b = a + l, b + h
            return a, b
        if isinstance(x, (Pow, Sqrt)):
            a, b = visit(x.arg if isinstance(x, Sqrt) else x.base, scope)
            exp = None if isinstance(x, Sqrt) else visit(x.exp, scope)
            if exp is None or exp == (Fraction(1, 2),) * 2:
                return _root(a, exact, False), _root(b, exact, True)
            n = _integer(exp)
            if abs(n) > 64:
                raise ValueError("exponent_limit")
            if n < 0 and a <= 0 <= b:
                raise ValueError("zero_denominator")
            if any(max(t.numerator.bit_length(), t.denominator.bit_length()) * abs(n) > 12000 for t in (a, b)):
                raise ValueError("power_size_limit")
            values = [a**n, b**n]
            if n > 0 and a <= 0 <= b:
                values.append(Fraction(0))
        else:
            left, right = visit(x.left, scope), visit(x.right, scope)
            if isinstance(x, Div) and right[0] <= 0 <= right[1]:
                raise ValueError("zero_denominator")
            values = [_OPS[type(x)](a, b) for a in left for b in right]
        return min(values), max(values)

    try:
        interval = visit(expr, env)
        if any(max(t.numerator.bit_length(), t.denominator.bit_length()) > 14000 for t in interval):
            raise ValueError("result_size_limit")
        return (interval[0] if exact else interval), ""
    except (ValueError, ArithmeticError, RecursionError) as exc:
        return None, str(exc)

def eval_expr_exact(expr: Expr, env: Mapping[str, Fraction]) -> tuple[Fraction | None, str]:
    return _evaluate(expr, env, True)

def eval_expr_interval(expr: Expr, env: Mapping[str, Interval]) -> tuple[Interval | None, str]:
    return _evaluate(expr, env, False)

def check_symbolic_equivalence(lhs, rhs, *, allow_sympy: bool = True) -> tuple[bool | None, str]:
    if not allow_sympy:
        return None, "sympy_disabled"
    try:
        sp = importlib.import_module("sympy")
    except ImportError:
        return None, "sympy_unavailable"

    def convert(x):
        if isinstance(x, RatConst):
            return sp.Rational(x.value.numerator, x.value.denominator)
        if isinstance(x, Sym):
            return sp.Symbol(x.name)
        if isinstance(x, Sqrt):
            return sp.sqrt(convert(x.arg))
        if isinstance(x, Sum):
            return sp.Sum(convert(x.body), (sp.Symbol(x.var), convert(x.lower), convert(x.upper)))
        if isinstance(x, Pow):
            return convert(x.base) ** convert(x.exp)
        return _OPS[type(x)](convert(x.left), convert(x.right))

    try:
        difference = sp.simplify(convert(lhs) - convert(rhs))
        return difference.is_zero, "sympy"
    except (ArithmeticError, ValueError, TypeError, NotImplementedError, RecursionError):
        return None, "sympy_inconclusive"
