from __future__ import annotations
from fractions import Fraction
import re
import unicodedata
from typing import Any, Sequence

__all__ = [
    "mask_tex_verbatim_lines",
    "is_reductio_clause",
    "is_singularity_clause",
    "is_zero_log_denominator",
    "find_template_leaks",
    "is_literal_bracket_q",
]

_BEGIN_ENV_RE = re.compile(r"\\begin\{((?:verbatim|lstlisting|comment)\*?)\}")
_END_ENV_RES = {
    e: re.compile(r"\\end\{" + re.escape(e) + r"\}")
    for e in ("verbatim", "verbatim*", "lstlisting", "lstlisting*", "comment", "comment*")
}
_VERB_RE = re.compile(r"\\verb\*?(?![A-Za-z])")
_CLAUSE_BOUND_RE = re.compile(r"\.(?!\d)|\x3b|\\\\|\n|\b(?:whereas|while|however|but|although|though)\b", re.I)
_ABBR_DOT_RE = re.compile(r"\b(?:Fig|Tab|Sec|Eq|Ref|al|cf|vs|Dr|No|e\.g|i\.e)\.$", re.I)
_REDUCTIO_WORD_RE = re.compile(r"\b(?:contradict\w*|impossible|absurd\w*|reductio|infeasible|infeasibility|unsatisfiable|vacuous(?:ly)?)\b", re.I)
_REDUCTIO_PHRASE_RE = re.compile(r"\bno\s+such\b|\bcannot\s+(?:exist|hold|be\s+satisfied)\b|\bdoes\s+not\s+exist\b|\bno\s+(?:valid\s+|real\s+)?solution\s+exists\b", re.I)
_REDUCTIO_NEG_RE = re.compile(r"\b(?:not|no|never|without|neither|nor|non-?)\s+(?:a\s+|an\s+|any\s+|necessarily\s+|at\s+all\s+)?$", re.I)
_SING_CUE_RE = re.compile(r"\b(?:poles?|singularit(?:y|ies)|singular\s+point|undefined|diverg(?:e|es|ed|ing|ent)|blows?\s+up|blew\s+up|division\s+by\s+zero|divide[ds]?\s+by\s+zero|dividing\s+by\s+zero|vanish(?:es|ing)?\s+denominator|denominator\s+vanish(?:es|ing)?)\b", re.I)
_SING_NEG_RE = re.compile(r"\b(?:not|no|never|without|free\s+of|avoids?|avoiding|removes?|removing|removed|cancels?|canceling|cancelled|eliminates?|eliminating|eliminated|resolves?|resolving|resolved|no\s+longer)\s+(?:a\s+|an\s+|the\s+|any\s+|all\s+)?$", re.I)
_FINITE_EQ_RE = re.compile(r"^\s*(?:=|\\approx|\\simeq|\\equiv|\bequals?\b)\s*[+-]?\d", re.I)
_ZERO_LOG_RE = re.compile(r"\\(?:ln|log|lg)(?:_(?:\{\s*[0-9]+\s*\}|[0-9]+))?\s*(?:\(\s*1\s*\)|\{\s*1\s*\}|\s+1(?![0-9.A-Za-z])(?!\s*[+\-*/^_]))")
_MULT_PAREN_CMDS = frozenset({"\\cdot", "\\times", "\\ast", "\\left", "\\big", "\\Big", "\\bigg", "\\Bigg", "\\bigl", "\\Bigl", "\\biggl", "\\Biggl"})
_TRANSPARENT_BRACE_CMDS = _MULT_PAREN_CMDS | {"\\displaystyle", "\\textstyle", "\\scriptstyle"}
_FUNC_PRE_RE = re.compile(r"(?:[\^_]|\\(?:exp|sin|cos|tan|sec|csc|cot|sinh|cosh|tanh|det|dim|max|min|sup|inf|lim|Pr|arg)(?![A-Za-z]))\s*$")
_ZERO_AFTER_RE = re.compile(r"^\s*\^\s*(?:\{\s*0\s*\}|0(?![0-9.])|\{\s*-|-\s*\d)")
_CMD_TAIL_RE = re.compile(r"\\[A-Za-z]+$")
_ALPHA_TAIL_RE = re.compile(r"[A-Za-z]$")
_CAPTION_RE = re.compile(r"(?i:PLEASE FILL IN CAPTION HERE)")
_AUTHOR_CI_RE = re.compile(r"(?i:Ambitious AI Researcher)")
_AUTHOR_CS_RE = re.compile(r"Ambitious AI Researcher")
_INCLUDE_RE = re.compile(r"\\includegraphics\s*(?:\[[^\]]*\])?\s*\{([^{}]*)\}")
_MASK_RE = re.compile(r"(?<![A-Za-z0-9_])MASK\d+(?![A-Za-z0-9_])")
_MASK_ASSET_RE = re.compile(r"(?<![A-Za-z0-9_])(MASK\d+)\.(?i:png|jpe?g|pdf|eps|svg)\b")
_MASK_CALL_RE = re.compile(r"\btry_pack\s*\(\s*(MASK\d+)\s*\)")
_MASK_LABEL_RE = re.compile(r"(?i:\b(?:placeholder|template)\s*[:=]?\s*)(MASK\d+)\b")
_USAGE_HDR_RE = re.compile(r"^\s*(?i:usage|synopsis)\s*:")
_USAGE_SENT_BOUND_RE = re.compile(r"[.\x3b!?](?:\s|$)")
_USAGE_PROSE_RE = re.compile(r"\b(?:described|shown|reported|cited|prior|work|paper|study|method|baseline|et\s+al\.?|see\s+also|in\s+ref)\b", re.I)
_USAGE_INTRO_RE = re.compile(r"\b(?:in|by|from|see|work|paper|study)\s+$", re.I)
_Q_PRE_RE = re.compile(r"(?i:\b(?:help|question[- ]mark|info)\s+(?:icon|button|key|badge|symbol))\s*$")
_Q_POST_RE = re.compile(r"^\s*(?i:(?:help\s+)?(?:icon|button|key|badge|tooltip)\b)")
_CLICK_PRE_RE = re.compile(r"(?i:\b(?:click|press|tap)(?:ing)?\s+(?:the\s+)?)$")
_CLICK_POST_RE = re.compile(r"^\s*(?i:(?:icon|button|key|for\s+help\b))")
_DOI_TITLE_TOKEN = re.compile(r"[^\s.,\x3b:!?\"'()\[\]_\-\u2010\u2011\u2012\u2013\u2014\u2212]+", re.UNICODE)
_TITLE_VARIANT_STOP = frozenset({"a", "an", "and", "based", "for", "from", "in", "of", "on", "the", "to", "via", "with"})
_EQUATION_COUNTEREXAMPLE_RE = re.compile(r"\b(?:discrepanc\w*|contradiction|counterexample|inconsistent|bug)\b|\bfails?\s+to\s+hold\b|\bfalse\s+(?:identity|equality|equation)\b|\byields?\s+(?:the\s+)?false\b", re.I)
_POST_EQUATION_REDUCTIO_RE = re.compile(r"(?:\b(?:which|this|that)\s+is\s+false\b|,\s*is\s+false\b)(?!\s+(?:positive|negative|alarm|discovery)\b)", re.I)
_EQUATION_PERCENTAGE_RE = re.compile(r"\s*(?:\\?%|percent(?:age\s+points?)?\b)", re.I)
_TEX_PERCENTAGE_RE = re.compile(r"\s*(?:\\%|percent(?:age\s+points?)?\b)", re.I)
_RETROSPECTIVE_RE = re.compile(r"^\s*(?:This|The|Such)\s+(?:discrepancy|contradiction|mismatch|conflict)\b")
_PARAGRAPH_RE = re.compile(r"<(?:[\w.-]+:)?p\b[^>]*>.*?</(?:[\w.-]+:)?p\s*>", re.I | re.S)
_SENTENCE_END_RE = re.compile(r"\.\s|\n\n")
_SOURCE_CACHE = None

def _canonical_title_tokens(text: Any) -> tuple[str, ...]:
    text = re.sub(r"<[^>]*>|\\[A-Za-z]+[*]?", " ", str(text or ""))
    raw = str(text or "").replace(r"\&", "&").replace(r"\_", "_").replace(r"\%", "%").replace("~", " ")
    norm = unicodedata.normalize("NFC", re.sub(r"[{}$]", "", raw)).casefold()
    tokens, prev_end = [], None
    for m in _DOI_TITLE_TOKEN.finditer(norm):
        tok, sep = m.group(0), (norm[prev_end:m.start()] if prev_end is not None else "")
        if (tokens and sep in (",", ".") and tokens[-1] and tokens[-1][-1] in "0123456789"
                and all(c in "0123456789,." for c in tokens[-1]) and tok.isascii() and tok.isdigit()): tokens[-1] = f"{tokens[-1]}{sep}{tok}"
        else: tokens.append(tok)
        prev_end = m.end()
    return tuple(tokens)

def _same_title_variant(a: tuple[str, ...], b: tuple[str, ...], a_authors=frozenset(), a_year=None, b_authors=frozenset(), b_year=None) -> bool:
    if a_authors and b_authors and a_year is not None and b_year is not None and a_year != b_year and a_authors.isdisjoint(b_authors): return False
    sa, sb = set(a) - _TITLE_VARIANT_STOP, set(b) - _TITLE_VARIANT_STOP
    common = len(sa & sb)
    return bool(sa and sb and common >= 3 and 5 * common >= 3 * min(len(sa), len(sb)))

def _source(raw: bytes):
    global _SOURCE_CACHE
    if _SOURCE_CACHE is None or _SOURCE_CACHE[0] is not raw:
        text = raw.decode(errors="replace")
        offsets = [0, *(m.end() for m in re.finditer(r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]", text))]
        paragraphs = [m.span() for m in _PARAGRAPH_RE.finditer(text)]
        _SOURCE_CACHE = (raw, text, offsets, paragraphs)
    return _SOURCE_CACHE[1:]

def _position(raw: bytes, coord: str):
    m = re.fullmatch(r"L([0-9]+)@([0-9]+):([0-9]+)", coord)
    if not m: return None
    _, offsets, _ = _source(raw)
    line_no, a, b = map(int, m.groups())
    if line_no > len(offsets): return None
    return offsets[line_no - 1] + a, offsets[line_no - 1] + b

def _equation_local_context(raw: bytes, coord: str, tex: bool = False) -> tuple[bool, bool]:
    if (pos := _position(raw, coord)) is None: return False, False
    text, _, _ = _source(raw)
    a, b = pos
    lo = max(a - 160, text.rfind(". ", 0, a) + 2, text.rfind("\n\n", 0, a) + 2)
    tail = text[b:b + 240]
    end = _SENTENCE_END_RE.search(tail)
    window = text[lo:b + (end.start() + 1 if end else len(tail))]
    post = tail[:end.start() + 1] if end else tail
    return bool(_EQUATION_COUNTEREXAMPLE_RE.search(window) or _POST_EQUATION_REDUCTIO_RE.search(post) or (end and _RETROSPECTIVE_RE.match(tail[end.end():]))), bool((_TEX_PERCENTAGE_RE if tex else _EQUATION_PERCENTAGE_RE).match(tail))

def _paragraph_index(raw: bytes, coord: str = "", name: str = "", value: str = ""):
    text, _, paragraphs = _source(raw)
    if coord:
        if (pos := _position(raw, coord)) is None: return None
        return next((i for i, (a, b) in enumerate(paragraphs) if a <= pos[0] < b), None)
    if name:
        pattern = rf"\\?{re.escape(name.lstrip(chr(92)))}\s*=\s*" + (re.escape(value) if value else r"[^\s<]+")
        return next((i for i, (a, b) in enumerate(paragraphs) if re.search(pattern, text[a:b])), None)
    return None

def _display_half_ulp(raw: str) -> Fraction:
    return Fraction(1, 2) if re.fullmatch(r"[+-]?\d+", raw) else Fraction(0)

canonical_title_tokens = _canonical_title_tokens
same_title_variant = _same_title_variant
equation_local_context = _equation_local_context
paragraph_index = _paragraph_index
display_half_ulp = _display_half_ulp

def _matching_close(s: str, pos: int) -> int:
    open_ch = s[pos]
    close_ch = "}" if open_ch == "{" else ")" if open_ch == "(" else "]"
    depth, i = 0, pos
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == open_ch:
            depth += 1
        elif s[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1

def mask_tex_verbatim_lines(lines: Sequence[str]) -> list[str]:
    out: list[str] = []
    active: str | None = None
    for line in lines:
        chars, n, i = list(line), len(line), 0
        while i < n:
            if active is not None:
                m = _END_ENV_RES[active].search(line, i)
                if m is None:
                    chars[i:] = " " * (n - i)
                    i = n
                else:
                    chars[i:m.end()] = " " * (m.end() - i)
                    active = None
                    i = m.end()
                continue
            if line[i] == "%":
                chars[i:] = " " * (n - i)
                break
            if line[i] == "\\":
                bm = _BEGIN_ENV_RE.match(line, i)
                if bm:
                    end_b, env_name = bm.end(), bm.group(1)
                    if env_name.startswith("lstlisting"):
                        p = end_b
                        while p < n and line[p].isspace():
                            p += 1
                        if p < n and line[p] == "[" and (q := line.find("]", p + 1)) != -1:
                            end_b = q + 1
                    chars[i:end_b] = " " * (end_b - i)
                    active = env_name
                    i = end_b
                    continue
                vm = _VERB_RE.match(line, i)
                if vm and vm.end() < n and not line[vm.end()].isspace():
                    close = line.find(line[vm.end()], vm.end() + 1)
                    end_v = close + 1 if close != -1 else n
                    chars[i:end_v] = " " * (end_v - i)
                    i = end_v
                    continue
                i += 2
                continue
            i += 1
        out.append("".join(chars))
    return out

def _clause_span(text: str, start: int, end: int) -> tuple[int, int]:
    lo, hi = 0, len(text)
    for m in _CLAUSE_BOUND_RE.finditer(text):
        if m.group(0) == "." and _ABBR_DOT_RE.search(text[:m.end()]):
            continue
        if m.end() <= start:
            lo = max(lo, m.end())
        elif m.start() >= end:
            return lo, m.start()
    return lo, hi

def is_reductio_clause(text: str, start: int, end: int) -> bool:
    lo, hi = _clause_span(text, start, end)
    seg = text[lo:hi]
    if _REDUCTIO_PHRASE_RE.search(seg):
        return True
    return any(not _REDUCTIO_NEG_RE.search(seg[:m.start()]) for m in _REDUCTIO_WORD_RE.finditer(seg))

def is_singularity_clause(text: str, start: int, end: int) -> bool:
    lo, hi = _clause_span(text, start, end)
    after = re.sub(r"^(?:\s|\$|\\\))+", "", text[end:hi])
    if _FINITE_EQ_RE.match(after):
        return False
    seg = text[lo:hi]
    return any(not _SING_NEG_RE.search(seg[:m.start()]) for m in _SING_CUE_RE.finditer(seg))

def _unwrap_outer(s: str) -> str:
    while True:
        s = s.strip()
        while s and s[0] in "+-":
            s = s[1:].lstrip()
        if len(s) >= 2 and s[0] in "({" and _matching_close(s, 0) == len(s) - 1:
            s = s[1:-1]
        else:
            return s

def _is_binary_sign(s: str, i: int) -> bool:
    j = i - 1
    while j >= 0 and s[j].isspace():
        j -= 1
    if j < 0 or s[j] in "({[*^/_":
        return False
    return not re.search(r"\\(?:cdot|times)$", s[:j + 1])

def _top_add_sub(s: str) -> bool:
    depth, i = 0, 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in "+-" and _is_binary_sign(s, i):
            return True
        i += 1
    return False

def _frames_before(s: str, pos: int) -> list[list[object]]:
    stack: list[list[object]] = []
    i = 0
    while i < pos:
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch in "({[":
            before = s[:i].rstrip()
            cm = _CMD_TAIL_RE.search(before)
            if ch == "(":
                opaque = (cm is not None and cm.group(0) not in _MULT_PAREN_CMDS) or (cm is None and bool(_ALPHA_TAIL_RE.search(before)))
            elif ch == "{":
                opaque = bool(before) and (before[-1] in "^_" or (cm is not None and cm.group(0) not in _TRANSPARENT_BRACE_CMDS))
            else:
                opaque = True
            stack.append([ch, opaque, False, i])
        elif ch in ")}]":
            if stack:
                stack.pop()
        elif ch in "+-" and _is_binary_sign(s, i) and stack:
            stack[-1][2] = True
        i += 1
    return stack

def is_zero_log_denominator(den: str) -> bool:
    s = re.sub(r"\\left\s*\(", "(", den)
    s = re.sub(r"\\right\s*\)", ")", s)
    s = _unwrap_outer(s)
    if _top_add_sub(s):
        return False
    for m in _ZERO_LOG_RE.finditer(s):
        stack = _frames_before(s, m.start())
        if any(bool(f[1]) for f in stack):
            continue
        bad_group = False
        for f in stack:
            open_pos = int(f[3])
            close_pos = _matching_close(s, open_pos)
            if close_pos != -1 and _top_add_sub(s[open_pos + 1:close_pos]):
                bad_group = True
                break
        if bad_group or _FUNC_PRE_RE.search(s[:m.start()]):
            continue
        after_positions = [m.end()]
        if len(stack) == 1:
            close_pos = _matching_close(s, int(stack[0][3]))
            if close_pos != -1:
                after_positions.append(close_pos + 1)
        if not any(_ZERO_AFTER_RE.match(s[p:]) for p in after_positions):
            return True
    return False

def find_template_leaks(line: str, *, case_insensitive_author: bool = False) -> list[tuple[int, int, str]]:
    spans: dict[tuple[int, int], str] = {}
    author_pat = _AUTHOR_CI_RE if case_insensitive_author else _AUTHOR_CS_RE
    for pat in (_CAPTION_RE, author_pat):
        for m in pat.finditer(line):
            spans[(m.start(), m.end())] = m.group(0)
    for im in _INCLUDE_RE.finditer(line):
        base = im.start(1)
        for mm in _MASK_RE.finditer(im.group(1)):
            spans[(base + mm.start(), base + mm.end())] = mm.group(0)
    for pat in (_MASK_ASSET_RE, _MASK_CALL_RE, _MASK_LABEL_RE):
        for m in pat.finditer(line):
            spans[(m.start(1), m.end(1))] = m.group(1)
    return [(s, e, spans[(s, e)]) for s, e in sorted(spans)]

def is_literal_bracket_q(line: str, start: int, end: int) -> bool:
    if line[start:end] != "[?]":
        return False
    hm = _USAGE_HDR_RE.match(line)
    if hm and hm.end() <= start:
        between = line[hm.end():start]
        if not _USAGE_SENT_BOUND_RE.search(between) and not _USAGE_PROSE_RE.search(between) and not _USAGE_INTRO_RE.search(between):
            return True
    pre, post = line[:start], line[end:]
    if any(pre.endswith(q) and post.startswith(q) for q in ("`", '"', "'", "/")):
        return True
    for delim in ("`", "/"):
        a, b = pre.rfind(delim), post.find(delim)
        if a != -1 and b != -1 and not any(c.isspace() for c in pre[a + 1:] + post[:b]):
            return True
    return bool(_Q_PRE_RE.search(pre) or _Q_POST_RE.match(post) or (_CLICK_PRE_RE.search(pre) and _CLICK_POST_RE.match(post)))
