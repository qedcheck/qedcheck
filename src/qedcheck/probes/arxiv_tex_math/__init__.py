from fractions import Fraction
from pathlib import PurePosixPath
import re

from ...api import _ARXIV_EXTS
from ...equation_ast import (
    RELATIONS, RatConst, Sym, _Parser,
    EquationAST, EquationAbstention, EquationObligation, EquationScanResult, check_symbolic_equivalence,
    eval_expr_exact, eval_expr_interval, parse_latex_equation, parse_mathml_equation, scan_latex_equations,
)
from . import policy
from .citation_checks import fetch_citation_metadata, parse_bibtex_entries, scan_citations
from .regression_grimmer_checks import (
    is_grimmer_possible,
    scan_grimmer_inconsistencies,
    scan_regression_and_grimmer,
    scan_regression_consistency,
)
from .table_stats_checks import (
    chi2_pvalue,
    f_pvalue,
    scan_grim_inconsistencies,
    scan_statcheck_intervals,
    scan_table_and_stats,
    scan_table_arithmetic,
    t_pvalue,
)
from .tex_checks import (
    scan_dbm_addition_discrepancy,
    scan_divergent_hyp2f1,
    scan_duplicate_vector_files,
    scan_empty_interval_bounds,
    scan_literal_zero_denominator,
    scan_claims_json,
)

__all__ = [
    "EquationAST", "EquationAbstention", "EquationObligation", "EquationScanResult",
    "parse_latex_equation", "parse_mathml_equation", "eval_expr_exact", "eval_expr_interval",
    "check_symbolic_equivalence", "scan_latex_equations",
    "ArxivTexMathProbePack",
    "chi2_pvalue",
    "f_pvalue",
    "fetch_citation_metadata",
    "is_grimmer_possible",
    "parse_bibtex_entries",
    "scan_citations",
    "scan_dbm_addition_discrepancy",
    "scan_divergent_hyp2f1",
    "scan_duplicate_vector_files",
    "scan_empty_interval_bounds",
    "scan_grim_inconsistencies",
    "scan_grimmer_inconsistencies",
    "scan_literal_zero_denominator",
    "scan_claims_json",
    "scan_regression_and_grimmer",
    "scan_regression_consistency",
    "scan_statcheck_intervals",
    "scan_table_and_stats",
    "scan_table_arithmetic",
    "t_pvalue",
]


_GREEK = dict(zip("αβγδεζηθικλμνξοπρστυφχψω", (
    "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega"
).split()))
_GREEK.update({k.upper(): v.title() for k, v in _GREEK.items()})
_GREEK.update(zip("ϵϑϖϱςϕ", "varepsilon vartheta varpi varrho varsigma varphi".split()))
_BLOCKED = set(("int iint iiint oint partial nabla lim limsup liminf prod infty to rightarrow mapsto dot ddot "
                "sin cos tan exp ln log lg det tr min max sup inf arg Pr mathbb").split())
_OPERATORS = dict(zip("−×·⋅⁢≤≥≈±∑", ("-", "*", "*", "*", "*", "<=", ">=", "~=", "+/-", "sum")))
_COMMANDS = dict(le="<=", leq="<=", leqslant="<=", ge=">=", geq=">=", geqslant=">=", approx="~=",
                 pm="+/-", times="*", cdot="*", div="/", frac="frac", dfrac="frac", tfrac="frac",
                 sqrt="sqrt", sum="sum")
_NUMBER = r"(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
_TOKEN = re.compile(rf"\\(?:[a-zA-Z]+|.)|{_NUMBER}|[a-zA-Z]+|[<>~]=|\+/-|\S")


def _number(s):
    if len(s) > 256 or abs(int(s.lower().partition("e")[2] or 0)) > 256:
        raise ValueError("numeric_limit")
    return RatConst(Fraction(s), s)


def _symbol(s):
    if s in _BLOCKED or not re.fullmatch(r"[^\W\d_]\w*", s):
        raise ValueError(f"unsupported_symbol:{s}")
    return Sym(_GREEK.get(s, s))


def _lex(text):
    text = re.sub(r"\\(?:label|tag)\*?\s*\{[^{}]*\}", " ", text)
    for t in _TOKEN.findall(text):
        if t.startswith("\\"):
            name = t[1:]
            if name in ("left", "right", "displaystyle", "quad", "qquad", ",", ";", "!", " ", ":"):
                continue
            if name in ("mathrm", "text", "textrm", "mathbf", "mathit", "operatorname"):
                yield "wrap"
            elif name in _GREEK.values():
                yield Sym(name)
            elif name in _COMMANDS:
                yield _COMMANDS[name]
            else:
                raise ValueError(f"unsupported_command:{name}")
        elif t.isalpha():
            yield _symbol(t)
        elif re.fullmatch(_NUMBER, t):
            yield _number(t)
        elif t in _OPERATORS or t in RELATIONS or t in "+-*/^_()[]{}":
            yield _OPERATORS.get(t, t)
        elif t != "~":
            raise ValueError(f"unsupported_token:{t}")


def _tex_tokens(raw):
    text = raw.strip()
    if len(text) > 16384:
        raise ValueError("formula_size_limit")
    for a, b in (("$$", "$$"), ("$", "$"), (r"\[", r"\]"), (r"\(", r"\)")):
        if text.startswith(a) and text.endswith(b):
            text = text[len(a):-len(b)]
            break
    if env := re.fullmatch(r"\\begin\{(equation\*?)\}(.*?)\\end\{\1\}", text, re.S):
        text = env[2]
    if unsupported := re.search(r"\\begin\{([^}]+)\}", text):
        raise ValueError("unsupported_environment:" + unsupported[1])
    tokens = list(_lex(text))
    if len(tokens) > 512:
        raise ValueError("token_limit")
    # Some publishers wrap the entire relation in a display-style group.
    while tokens and tokens[0] == "{" and tokens[-1] == "}":
        depth = 0
        for i, part in enumerate(tokens):
            depth += (part == "{") - (part == "}")
            if not depth:
                break
        if i != len(tokens)-1 or depth:
            break
        tokens = tokens[1:-1]
    for i, t in enumerate(tokens):
        if (isinstance(t, Sym) and len(t.name) == 2 and t.name not in _GREEK.values()
                and not any(op in ("_", "wrap") for op in tokens[max(0, i-2):i])):
            yield from map(Sym, t.name)
        else:
            yield t


_UNIT = re.compile(r"(?:\s|~|\\[,;!]|\\(?:mathrm|text|textrm)\s*\{)*"
                   r"(?:\\?%|(?:dBm?|[kMG]?Hz|[mkuµ]?W|[munµ]?V|[munµ]?A|[kcmµ]?m|[muµ]?s|kg|g|K|Pa|J|eV|°C)\b)")
_REDUCTIO = re.compile(r"contradict|impossible|absurd|reductio", re.I)
_NAME = r"(?:\\?[^\W\d_][^\W_]*)(?:_(?:\{(?:\\\w+\{)?\w+\}\}?|\w+))?"
_BIND = re.compile(rf"(?<![\w\\])({_NAME})\s*(?:=|&)\s*([+-]?{_NUMBER})(?!\d|\.\d)")


def _context(source, a, b, formula):
    left, right = source[max(0, a-300):a], source[b:b+300]
    before = re.split(r"[.!?]\s+|\n\s*\n|</?p\b[^>]*>", left)[-1]
    after = re.split(r"[.!?](?:\s|$)|\n\s*\n|</?p\b[^>]*>", right)[0]
    if _REDUCTIO.search(before + " " + after):
        return "reductio_context"
    if _UNIT.match(after) or any(_UNIT.match(formula, m.end()) for m in re.finditer(r"\d+", formula)):
        return "unit_context"
    return ""


def _read_bindings(doc, scope, text):
    for m in _BIND.finditer(text):
        reason = _context(text, *m.span(), m[0])
        if reason == "reductio_context" or re.search(r"[+*/^=<>-]\s*$", text[max(0, m.start()-40):m.start()]):
            continue
        suffix = text[m.end():m.end()+40]
        if not reason and re.match(r"\w|\s*(?:[+*/^=<>±-]|\\(?:times|cdot|pm))|,\d", suffix):
            continue
        eq = parse_latex_equation(m[1] + "=" + m[2])
        if isinstance(eq, EquationAST) and isinstance(eq.lhs, Sym) and isinstance(eq.rhs, RatConst):
            doc.bind(scope, eq.lhs.name, None if reason else eq.rhs)


def _inline_value(text):
    """Keep a math-wrapped table key or value, never a fragment of an equation."""
    text = text.strip()
    return text if re.fullmatch(rf"{_NAME}|[+-]?{_NUMBER}", text) else " "


_IGNORE = re.compile(r"(?<!\\)%[^\n]*|\\begin\{(comment|verbatim|lstlisting)\}.*?(?:\\end\{\1\}|\Z)", re.S)
_MATH = re.compile(r"\\begin\{((?:equation|align|gather)\*?)\}(.*?)\\end\{\1\}|"
                   r"\\\[(.*?)\\\]|(?<!\\)\$\$(.*?)\$\$|(?<!\\)\$(.*?)(?<!\\)\$", re.S)


def _scan_tex(path, raw):
    from ..bio_ooxml_jats_pdb.jats_equations import _Document, _offsets, _span
    doc = _Document(path, raw, "latex")
    try:
        text, invalid = raw.decode(), False
    except UnicodeDecodeError:
        text, invalid = raw.decode(errors="replace"), True
    lines = _offsets(text)

    def mask(m):
        blank = re.sub(r"[^\r\n]", " ", m[0])
        if m[0].startswith("%") and m.start() and text[m.start()-1].isdigit():
            return "%" + blank[1:]
        return blank

    source = _IGNORE.sub(mask, text)
    scope, end, prose = (), 0, []
    for m in re.finditer(r"\\(?:sub)*section\*?\{[^{}]*\}|" + _MATH.pattern, source, re.S):
        prose.append(source[end:m.start()])
        end = m.end()
        if m.lastindex is None:
            _read_bindings(doc, scope, "".join(prose))
            depth = m[0].split("{")[0].count("sub")
            scope, prose = (*scope[:depth], end), []
            continue
        body = m[m.lastindex]
        prose.append(_inline_value(body) if m[0].startswith("$") and not m[0].startswith("$$") else " ")
        split = m[1] and m[1].startswith(("align", "gather")) and r"\begin" not in body
        spans = []
        if split:
            start = m.start(m.lastindex)
            for sep in re.finditer(r"\\\\(?:\[[^\]]*\])?|\Z", body):
                stop = m.start(m.lastindex) + sep.start()
                if source[start:stop].strip():
                    spans.append((start, stop))
                start = m.start(m.lastindex) + sep.end()
        for a, b in spans or [m.span()]:
            row = source[a:b] if spans else body
            formula = re.sub(r"(?<!\\)%", " ", row)
            if split:
                formula = formula.replace("&", " ")
            skip = "invalid_encoding" if invalid else _context(source, a, b, formula)
            doc.record(scope, parse_latex_equation(formula), *_span(text, a, b, lines), skip)
    _read_bindings(doc, scope, "".join(prose) + source[end:])
    return doc.result()


class ArxivTexMathProbePack(policy.ArxivTexMathProbePack):
    def supports_corpus(self, corpus):
        for path, data in corpus.artifacts.items():
            n = PurePosixPath(path).name.casefold()
            if (n.endswith(_ARXIV_EXTS) or n == "claims.json"
                    or n.endswith(("_claims.json", "citations_metadata.json", "openalex.json"))
                    or (n.endswith((".html", ".htm")) and b"<math" in data.lower())):
                return True
        return False

    def probe(self, corpus):
        from ..bio_ooxml_jats_pdb.jats_equations import _merge_equations, scan_ar5iv_html_equations
        base = super().probe(corpus)
        scans = []
        for path, raw in sorted(corpus.artifacts.items()):
            if path.lower().endswith(".tex"):
                scans.append(scan_latex_equations(path, raw))
            elif path.lower().endswith((".html", ".htm")) and b"<math" in raw.lower():
                scans.append(scan_ar5iv_html_equations(path, raw))
        return _merge_equations(base, scans, analyzed=bool(scans))
