from fractions import Fraction
from pathlib import PurePosixPath
import re

from ...api import _ARXIV_EXTS
from ...assertion_polarity import (
    _TEX_ROLE, check_measurement_modality_grounding, detect_discourse_role_in_source, is_excluded_section_title,
)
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
            if name in ("mathrm", "textrm", "operatorname"):
                yield "upright"
            elif name in ("text", "mathbf", "mathit"):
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
    if env := re.fullmatch(r"\\begin\{((?:equation|displaymath|math)\*?)\}(.*?)\\end\{\1\}", text, re.S):
        text = env[2]
    if unsupported := re.search(r"\\begin\{([^}]+)\}", text):
        raise ValueError("unsupported_environment:" + unsupported[1])
    # Named operators are rejected by the lexer before the parser can see the call.
    if re.search(r"\\(?:sin|cos|tan|exp|ln|log|lg)\s*(?:\^\s*(?:\{[^{}]*\}|\d+)\s*)?(?:\\left\s*)?\(", text):
        raise ValueError("ambiguous_function_call")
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
        if t == "upright":
            if i+4 < len(tokens) and tokens[i+1:i+4] == ["{", Sym("d"), "}"]:
                following = tokens[i+4]
                if isinstance(following, Sym) or following in ("^", "upright", "wrap"):
                    raise ValueError("unsupported_calculus_differential")
            tokens[i] = t = "wrap"
        if (isinstance(t, Sym) and len(t.name) == 2 and t.name not in _GREEK.values()
                and not any(op in ("_", "wrap") for op in tokens[max(0, i-2):i])):
            yield from map(Sym, t.name)
        else:
            yield t


_UNIT = re.compile(r"(?:\s|~|\\[,;!]|\\(?:mathrm|text|textrm)\s*\{)*"
                   r"(?:\\?%|(?:dBm?|[kMG]?Hz|[mkuµ]?W|[munµ]?V|[munµ]?A|[kcmµ]?m|[muµ]?s|kg|g|K|Pa|J|eV|°C)\b)")
_REDUCTIO = re.compile(r"contradict|impossible|absurd|reductio", re.I)
_NAME = r"(?:\\?[^\W\d_][^\W_]*)(?:_(?:\{(?:\\\w+\{)?\w+\}\}?|\w+))?"
_BIND = re.compile(rf"(?<![\w\\])({_NAME})\s*(?:=|&)\s*([+-]?(?:\ufffd|{_NUMBER}(?!\d|\.\d)))")
_SPACE = r"(?:\s|~|\\[,;:! ]|\\(?:quad|qquad)(?![a-zA-Z]))*"
_DECLARATION = re.compile(
    rf"(?<![\w\\])({_NAME}){_SPACE}(?:\([^()$]*\){_SPACE})?"
    r"(?::=|\\(?:in|coloneqq|defeq|colon)(?![a-zA-Z]))"
)


def _context(source, a, b, formula):
    if detect_discourse_role_in_source(source, a):
        return "ABSTAIN_REFERENCE_ROLE"
    left, right = source[max(0, a-300):a], source[b:b+300]
    boundary = (r"\n\s*\n|</?(?:[\w.-]+:)?(?:p|sec|div|section|back|ref-list|listbibl|biblstruct|bibl)\b[^>]*>|"
                r"\\(?:chapter|(?:sub)*section)\*?\s*\{[^{}]*\}|\\(?:begin|end)\{(?:thebibliography|references)\}")
    sentence = re.compile(r"[.!?](?=\s|<|$)|" + boundary, re.I)
    before, after = sentence.split(left)[-1], sentence.split(right, 1)[0]
    if not before.strip():
        lead = left.rstrip()
        while tag := re.search(r"</?(?:[\w.-]+:)?p\b[^>]*>$", lead, re.I):
            lead = lead[:tag.start()].rstrip()
        if lead.endswith(":"):
            before = sentence.split(lead)[-1]
    if _REDUCTIO.search(before + " " + after):
        return "reductio_context"
    modality = check_measurement_modality_grounding(before + " " + after)
    if modality.should_abstain:
        return modality.disposition
    if _UNIT.match(after) or any(_UNIT.match(formula, m.end()) for m in re.finditer(r"\d+", formula)):
        return "unit_context"
    return ""


def _poison_binding(doc, scope, key):
    """Invalidate a normalized symbol even when its formula cannot be lowered."""
    try:
        parser = _Parser(_tex_tokens(key))
        symbol = parser.expression()
    except (ValueError, RecursionError):
        return
    if isinstance(symbol, Sym) and not parser.tokens:
        doc.bind(scope, symbol.name, None)


def _read_declarations(doc, scope, text):
    for match in _DECLARATION.finditer(text):
        _poison_binding(doc, scope, match[1])


def _read_bindings(doc, scope, text):
    if doc.fmt == "latex":
        _read_declarations(doc, scope, text)
    for m in _BIND.finditer(text):
        reason = _context(text, *m.span(), m[0])
        if reason in ("reductio_context", "ABSTAIN_REFERENCE_ROLE", "ABSTAIN_UNMEASURED", "HYPOTHETICAL"):
            continue
        suffix = text[m.end():m.end()+40]
        if "\ufffd" in m[2] or suffix.lstrip().startswith("\ufffd"):
            _poison_binding(doc, scope, m[1])
            continue
        if re.search(r"[+*/^=<>-]\s*$", text[max(0, m.start()-40):m.start()]):
            continue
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
_MATH = re.compile(r"\\begin\{((?:equation|align|gather|multline|eqnarray|flalign|alignat|displaymath|math)\*?)\}"
                   r"(.*?)\\end\{\1\}|(?<!\\)\\\((.*?)(?<!\\)\\\)|"
                   r"\\\[(.*?)\\\]|(?<!\\)\$\$(.*?)\$\$|(?<!\\)\$(.*?)(?<!\\)\$", re.S)
_ROW_BREAK = r"\\\\(?:\[[^\]]*\])?"


def _tex_rows(match, body):
    """Split aligned rows without changing their coordinates in the source."""
    env = (match[1] or "").rstrip("*")
    if env == "multline":
        body = re.sub(_ROW_BREAK, " ", body).replace("&", " ")
    elif env in ("align", "gather", "eqnarray", "flalign", "alignat") and r"\begin" not in body:
        offset, start = match.start(match.lastindex), 0
        if env == "alignat" and (cols := re.match(r"\s*\{\s*\d+\s*\}", body)):
            start = cols.end()
        for sep in re.finditer(_ROW_BREAK + r"|\Z", body):
            row = body[start:sep.start()]
            if row.strip():
                yield offset + start, offset + sep.start(), row.replace("&", " ")
            start = sep.end()
        return
    yield match.start(), match.end(), body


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
    scope, end, prose, sections, bibliography = (), 0, [], {}, []
    excluded = False
    for m in re.finditer(_MATH.pattern + "|" + _TEX_ROLE, source, re.S):
        if not excluded:
            prose.append(source[end:m.start()])
        end = m.end()
        if m.lastindex > _MATH.groups:
            if prose:
                _read_bindings(doc, scope, "".join(prose))
                prose.clear()
            command, title, action, env = m.groups()[_MATH.groups:]
            if action == "begin":
                bibliography.append(env)
            elif action == "end":
                if env in bibliography:
                    bibliography.remove(env)
            elif not bibliography:
                depth = 0 if command == "chapter" else 1 + command.count("sub")
                sections = {k: v for k, v in sections.items() if k < depth}
                sections[depth] = (end, is_excluded_section_title(title))
                scope = tuple(pos for pos, _ in sections.values())
            excluded = bool(bibliography) or any(flag for _, flag in sections.values())
            continue
        body = m[m.lastindex]
        inline = m[0].startswith(r"\(") or (m[0].startswith("$") and not m[0].startswith("$$"))
        if not excluded:
            prose.append(_inline_value(body) if inline else " ")
        for a, b, row in _tex_rows(m, body):
            formula = re.sub(r"(?<!\\)%", " ", row)
            if not excluded:
                _read_declarations(doc, scope, formula)
            skip = ("invalid_encoding" if invalid else "ABSTAIN_REFERENCE_ROLE" if excluded else
                    _context(source, a, b, formula))
            parsed = parse_latex_equation(formula) if skip in ("", "unit_context") else None
            doc.record(scope, parsed, *_span(text, a, b, lines), skip)
    if not excluded:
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
        from ..bio_ooxml_jats_pdb import _merge_equations, scan_ar5iv_html_equations
        base = super().probe(corpus)
        scans = []
        for path, raw in sorted(corpus.artifacts.items()):
            if path.lower().endswith(".tex"):
                scans.append(scan_latex_equations(path, raw))
            elif path.lower().endswith((".html", ".htm")) and b"<math" in raw.lower():
                scans.append(scan_ar5iv_html_equations(path, raw))
        return _merge_equations(base, scans, analyzed=bool(scans))
