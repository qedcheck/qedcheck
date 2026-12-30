"""One-sided context checks and exact verification of reported facts."""
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from functools import lru_cache
import math
import re
from typing import Any
from xml.etree import ElementTree as ET

__all__ = ["ModalityGroundingResult", "StatisticalAssertionResult", "ReportProjectionViolation", "ReportProjectionResult",
           "is_excluded_section_title", "detect_discourse_role_in_source", "is_excluded_xml_node", "verify_report_projection",
           "check_measurement_modality_grounding", "extract_disclosed_limitations", "classify_statistical_assertion", "normalize_chemical_formula"]
_TEX_ROLE = (r"\\(?:(chapter|(?:sub)*section)\*?\s*\{([^{}]*)\}|"
             r"(begin|end)\{(thebibliography|references)\})")
_SECTIONS = {"sec", "section", "div"}
_HEADINGS = {"head", "title", *("h"+str(i) for i in range(1, 7))}
_REF_ATTR = re.compile(r"\b(?:refs?|references?|bibliography|bibl(?:io)?|related work|prior (?:art|work))\b")

def is_excluded_section_title(title: str) -> bool:
    words = re.sub(r"[\W_]+", " ", title.casefold()).strip()
    return bool(re.fullmatch(r"(?:(?:\d+|[a-z]) )*(?:references|bibliography|works cited|related work|prior work|"
                             r"prior art|literature review|background (?:and )?related work|comparative baseline(?: ?s)?|"
                             r"comparison with prior work)", words))

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1].lower()

def is_excluded_xml_node(node: ET.Element) -> bool:
    tag = _local(node.tag)
    if tag not in _SECTIONS:
        return tag in {"ref-list", "back", "listbibl", "biblstruct", "bibl"}
    return any(_REF_ATTR.search(re.sub(r"[\W_]+", " ", (v or "").lower())) or is_excluded_section_title(v or "")
               for k, v in node.items() if _local(k) in {"sec-type", "type", "class", "id"}) or any(
        _local(c.tag) in _HEADINGS and is_excluded_section_title("".join(c.itertext())) for c in node)

@lru_cache(maxsize=4)
def _role_changes(source: str) -> tuple[int, ...]:
    """Index transitions once for all equation offsets in the same source."""
    changes, stack, levels, bib = [], [], {}, Counter()
    for m in re.finditer(_TEX_ROLE + r'|<!--.*?-->|<(/?)([a-zA-Z][\w:.-]*)([^<>]*)>', source, re.S):
        start = m.start()
        if m[1] and not any(bib.values()):
            depth = 0 if m[1] == "chapter" else 1 + m[1].count("sub")
            levels = {k: v for k, v in levels.items() if k < depth}
            levels[depth] = is_excluded_section_title(m[2])
        elif m[3]:
            bib[m[4]] = max(0, bib[m[4]] + (1 if m[3] == "begin" else -1))
        elif m[6]:
            tag = _local(m[6])
            if m[5]:
                for i in range(len(stack)-1, -1, -1):
                    if stack[i][0] == tag:
                        del stack[i:]
                        break
            elif not m[7].endswith("/") and tag not in ("br", "hr", "img", "link", "meta", "input"):
                if tag in _HEADINGS and stack and stack[-1][0] in _SECTIONS:
                    end = re.compile(r"</" + re.escape(m[6]) + r"\s*>", re.I).search(source, m.end())
                    if end and is_excluded_section_title(re.sub("<[^>]+>", "", source[m.end():end.start()])):
                        # The title qualifies the entire parent, including preceding labels.
                        start = stack[-1][2]
                        del changes[bisect_right(changes, start):]
                        stack[-1] = stack[-1][0], True, start
                attrs = {k: x or y or z for k, x, y, z in re.findall(
                    r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s]+))""", m[7])}
                stack.append((tag, is_excluded_xml_node(ET.Element(tag, attrs)), m.start()))
        active = any(levels.values()) or any(bib.values()) or any(x[1] for x in stack)
        if active != bool(len(changes) % 2):
            changes.append(start)
    return tuple(changes)

def detect_discourse_role_in_source(source: str, offset: int) -> str:
    if "<" not in source and "\\" not in source:
        return ""
    return "ABSTAIN_REFERENCE_ROLE" if bisect_right(_role_changes(source), offset) % 2 else ""

@dataclass(frozen=True)
class ModalityGroundingResult:
    disposition: str
    matched_cues: tuple[str, ...] = ()
    missing_modality_tokens: tuple[str, ...] = ()
    @property
    def should_abstain(self) -> bool:
        return self.disposition != "GROUNDED"

_UNMEASURED = (r"(?:not|never) (?:(?:directly|empirically|experimentally) )?(?:analy[sz]ed|measured|assayed|tested)|"
               r"neither\b[^.!?]*?\b(?:measured|analy[sz]ed)|unmeasured|without direct measurement|no experimental measurements?")
_HYPOTHETICAL = (r"hypothetical(?:ly)?|(?:simulated|simulation|in silico) only|if (?:it were )?measured|"
                 r"would (?:yield|give|produce|result in|equal)|counterfactual(?:ly)?|had we (?:measured|observed)")

def check_measurement_modality_grounding(text_context: str, required_modality_tokens: Sequence[str] = ()) -> ModalityGroundingResult:
    text = re.sub(r"[\s‐‑–-]+", " ", re.sub(r"</?[\w:.-]+[^>]*>", " ", text_context)).casefold()
    neg = tuple(re.findall(rf"\b(?:{_UNMEASURED})\b", text))
    hyp = tuple(re.findall(rf"\b(?:{_HYPOTHETICAL})\b", text))
    missing = tuple(t for t in required_modality_tokens if not re.search(
        r"(?<!\w)" + re.escape(re.sub(r"[\s‐‑–-]+", " ", t.strip().casefold())) + r"(?!\w)", text))
    return ModalityGroundingResult("ABSTAIN_UNMEASURED" if neg or missing else "HYPOTHETICAL" if hyp else "GROUNDED",
                                   neg + hyp, missing)

def extract_disclosed_limitations(text: str) -> tuple[str, ...]:
    tags = "single-run unblinded unreplicated preliminary exploratory pilot underpowered post-hoc unadjusted"
    return tuple(t for t in tags.split() if re.search(r"\b" + t.replace("-", r"[-\s]?") + r"\b", text, re.I))

@dataclass(frozen=True)
class StatisticalAssertionResult:
    polarity: str
    verdict: str
    crosses_alpha: bool
    alpha: float
    p_interval: tuple[float, float] | None
    disclosed_limitations: tuple[str, ...] = ()
    matched_cues: tuple[str, ...] = ()
    alert_kind: str | None = None

_NUM = r"(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
_P = r"p\s*{}\s*0?\.050*(?!\d)"
_NULL = (r"inconclusive|(?:not|no) (?:evidence of )?(?:a )?(?:statistically )?significant(?:ly)?|(?:non[- ]?|in)significant|"
         r"(?:failed to|did not) reach (?:\w+ ){0,4}significance|"
         r"consistent with (?:the )?null|within (?:measurement )?noise|(?<=[(,])\s*n\.?s\.?|"
         + _P.format(r"(?:>=?|≥)") + r"|not\s*\(?\s*" + _P.format(r"(?:<=?|≤)"))
_BOUND = r"negligible|(?:far|much) smaller than|much less than|orders of magnitude (?:below|smaller than)|(?:well|strictly) below"
_AFFIRM = (r"statistically significant|significantly (?:higher|lower|greater|larger|smaller|increased|decreased|reduced|improved)|"
           r"significant (?:difference|effect|increase|decrease)|" + _P.format(r"(?:<=?|≤)"))
_Scalar = Fraction | float | str

def classify_statistical_assertion(sentence: str, *, p_interval: tuple[float, float] | None = None, alpha: float = 0.05,
                                   value_interval: tuple[_Scalar, _Scalar] | None = None, err_kind: str | None = None,
                                   reference_threshold: _Scalar | None = None) -> StatisticalAssertionResult:
    text = " ".join(sentence.lower().split())
    if m := re.search(rf"([+-]?{_NUM})\s*(?:±|\\pm|\+/-)\s*({_NUM})", text):
        exps = [Decimal(x).as_tuple().exponent for x in m.groups() if len(x) <= 128 and len(x.partition("e")[2]) <= 4]
        if len(exps) == 2 and all(isinstance(exp, int) and abs(exp) <= 64 for exp in exps):
            mean, err = (abs(Fraction(x)) for x in m.groups())
            dm, de = (Fraction(10) ** exp / 2 for exp in exps)
            value_interval = value_interval or (max(0, mean-dm), mean + dm + err + de)
            local = text[max(0, m.start() - 24):m.end() + 32]
            is_se = (err_kind or "").strip().casefold() in {"se", "sem", "standard_error", "standard error"} or (
                re.search(r"\b(?:standard error|sem|s\.e(?:\.m)?)\b|\(\s*se\s*\)|(?:,|(?:±|\\pm|\+/-)\s*[\d.]+)\s*se\b", local) and
                not re.search(r"\b(?:s\.?d\.?|standard deviation|c\.?i\.?|confidence interval|iqr|interquartile|mad|range)\b", local))
            if p_interval is None and is_se:
                p_interval = (math.erfc(float((mean+dm)/(err-de))/math.sqrt(2)) if err > de else 0.0,
                              math.erfc(float(max(0, mean-dm)/(err+de))/math.sqrt(2)))
    crosses = p_interval is not None and p_interval[0] < alpha <= p_interval[1]
    verdict, alert, cues = "CONSISTENT", None, ()
    for polarity, pattern in (("NULL_OR_INCONCLUSIVE", _NULL), ("MAGNITUDE_BOUND_CLAIM", _BOUND),
                              ("AFFIRMED_SIGNIFICANT", _AFFIRM)):
        if cues := tuple(re.findall(rf"(?<!\w)(?:{pattern})(?!\w)", text)):
            break
    else:
        polarity = "UNSPECIFIED_POLARITY"
    if polarity == "AFFIRMED_SIGNIFICANT" and check_measurement_modality_grounding(text).should_abstain:
        polarity = "UNSPECIFIED_POLARITY"
    if polarity == "MAGNITUDE_BOUND_CLAIM":
        if reference_threshold is None and (t := re.search(rf"\b(?:below|than|under)\s+([+-]?{_NUM})", text)):
            reference_threshold = t[1]
        if reference_threshold is not None and (not value_interval or Fraction(str(value_interval[1])) >= Fraction(str(reference_threshold))):
            verdict = "NEUTRAL_ROUNDING_OBSERVATION"
    elif crosses and polarity == "AFFIRMED_SIGNIFICANT":
        verdict = alert = "ROUNDING_SIGNIFICANCE_DRIFT"
    elif crosses and polarity == "UNSPECIFIED_POLARITY":
        verdict = "NEUTRAL_ROUNDING_OBSERVATION"
    return StatisticalAssertionResult(polarity, verdict, crosses, alpha, p_interval, extract_disclosed_limitations(sentence), cues, alert)

@dataclass(frozen=True)
class ReportProjectionViolation:
    code: str
    detail: str
    span_text: str = ""

@dataclass(frozen=True)
class ReportProjectionResult:
    passed: bool
    violations: tuple[ReportProjectionViolation, ...] = ()
    selected_ids: tuple[str, ...] = ()
    reported_ids: tuple[str, ...] = ()
    ungrounded_numbers: tuple[str, ...] = ()
    checked_aliases: tuple[tuple[str, str], ...] = ()

_ELEMENTS = set(("H He Li Be B C N O F Ne Na Mg Al Si P S Cl Ar K Ca Sc Ti V Cr Mn Fe Co Ni Cu Zn Ga Ge As Se Br Kr "
                 "Rb Sr Y Zr Nb Mo Tc Ru Rh Pd Ag Cd In Sn Sb Te I Xe Cs Ba La Ce Pr Nd Pm Sm Eu Gd Tb Dy Ho Er Tm "
                 "Yb Lu Hf Ta W Re Os Ir Pt Au Hg Tl Pb Bi Po At Rn Fr Ra Ac Th Pa U Np Pu Am Cm Bk Cf Es Fm Md No "
                 "Lr Rf Db Sg Bh Hs Mt Ds Rg Cn Nh Fl Mc Lv Ts Og").split())

def normalize_chemical_formula(formula: str) -> tuple[tuple[str, int], ...] | None:
    stack = [Counter()]
    for symbol, digits in re.findall(r"([A-Z][a-z]?|.)([0-9]*)", formula.strip(), re.S):
        if digits.startswith("0") or len(digits) > 9:
            return None
        count = int(digits or 1)
        if symbol == "(" and not digits:
            stack.append(Counter())
        elif symbol == ")" and len(stack) > 1 and stack[-1]:
            for element, n in stack.pop().items():
                stack[-1][element] += count * n
        elif symbol in _ELEMENTS:
            stack[-1][symbol] += count
        else:
            return None
    return tuple(sorted(stack[0].items())) if len(stack) == 1 and stack[0] else None

_Record = Mapping[str, Any]
_IDS = ("id", "record_id", "claim_id", "atom_id", "case_id")
_NAMES = ("name", "entity", "compound", "alias")
_FORMULAS = ("formula", "chemical_formula")
_VALUE = rf"[+-]?(?:\d+/\d+|{_NUM})"
_COUNT = r"\b(?:(?:total (?:findings|records)|selected|count)\s*[:=]\s*(\d+)|(\d+)\s+(?:findings|records))\b"

def _matches(value: Any, expected: Any) -> bool:
    if not isinstance(expected, Mapping):
        return value == expected
    return all(value != v if k == "$ne" else k == "$in" and value in v for k, v in expected.items())

def _grounded(records: Sequence[_Record]) -> set[Fraction]:
    numbers, counts, sums = {Fraction(len(records))}, Counter(), Counter()
    for row in records:
        groups = [(k, v) for k, v in row.items() if isinstance(v, str) and k not in _IDS and not re.fullmatch(_VALUE, v)]
        counts.update(groups)
        for key, value in row.items():
            if not re.fullmatch(_VALUE, str(value)) or re.search(r"/0+$", str(value)):
                continue
            n = Fraction(str(value))
            numbers.add(n)
            for group in [None, *groups]:
                sums[group, key] += n
    return numbers.union(map(Fraction, counts.values()), sums.values())

def _entities(records: Sequence[_Record], aliases: Mapping[str, str | _Record]):
    entities, formulas = defaultdict(set), set()
    for row in records:
        if known := {f for key in _FORMULAS if (f := normalize_chemical_formula(str(row.get(key, ""))))}:
            formulas.update(known)
            for name in filter(None, map(row.get, _NAMES)):
                entities[str(name).casefold()].update(known)
    for name, target in aliases.items():
        canonical, formula = (target, target) if isinstance(target, str) else (target.get("canonical", ""), target.get("formula", ""))
        known = entities.get(canonical.casefold(), set())
        if f := normalize_chemical_formula(formula):
            known = {f} if not known or f in known else set()
        if known:
            formulas.update(known)
            entities[name.casefold()].update(known)
    return entities, formulas

def verify_report_projection(report_markdown: str, canonical_records: Sequence[_Record], *,
                             selection_predicate: Callable[[_Record], bool] | Mapping[str, Any] | None = None,
                             authorized_aliases: Mapping[str, str | _Record] | None = None) -> ReportProjectionResult:
    def record_ids(rows: Sequence[_Record]) -> tuple[str, ...]:
        values = (next((r[k] for k in _IDS if r.get(k) not in (None, "")), None) for r in rows)
        return tuple(str(v) for v in values if v is not None)
    selected = [r for r in canonical_records if (selection_predicate(r) if callable(selection_predicate) else
                all(_matches(r.get(k), v) for k, v in (selection_predicate or {}).items()))]
    ids, all_ids = record_ids(selected), record_ids(canonical_records)
    violations, checked, bad = [], [], []
    text = re.sub(r"\b10\.\d{4,9}/[-.\w()/;:]+", " ", report_markdown).replace("*", "").replace("`", "")
    text = re.sub(r"(?<!\d)\d{1,3}(?:,\d{3})+(?:\.\d+)?(?!\d)", lambda m: m[0].replace(",", ""), text)
    for m in re.finditer(_COUNT, text, re.I):
        if int(m[1] or m[2]) != len(selected):
            violations.append(ReportProjectionViolation("E_REPORT_SELECTION_MISMATCH", "Wrong selection count", m[0]))
    lines, can_start = text.splitlines(keepends=True), True
    for i, line in enumerate(lines):
        marker = r"\d+" if can_start else "1"
        lines[i], in_list = re.subn(rf"^[ \t]*{marker}\.(?=\s)", "", line)
        can_start = bool(in_list) or not line.strip() or line.lstrip().startswith("#")
    text = re.sub(r"(?m)^#{1,6}[ \t]+[1-9]\d*(?:(?:\.\d+)*\.|(?:\.[1-9]\d*){2,})(?=\s)", "", "".join(lines))
    reported = ()
    if all_ids:
        pattern = r"(?<![\w-])(?:" + "|".join(map(re.escape, sorted(all_ids, key=len, reverse=True))) + r")(?![\w-])"
        reported = tuple(dict.fromkeys(re.findall(pattern, text)))
        text = re.sub(pattern, " ", text)
    if reported and set(reported) != set(ids):
        violations.append(ReportProjectionViolation("E_REPORT_SELECTION_MISMATCH", "Record set differs from selection"))
    entities, formulas = _entities(selected, authorized_aliases or {})
    def check_pair(name: str, token: str) -> None:
        checked.append((name, token))
        if normalize_chemical_formula(token) not in entities.get(name.casefold(), ()):
            violations.append(ReportProjectionViolation("E_REPORT_ALIAS_MISMATCH", name, token))
    columns = None
    for line in text.splitlines():
        if "|" not in line:
            columns = None
            continue
        cells = [s.strip() for s in line.strip().strip("|").split("|")]
        labels = {s.lower().replace(" ", "_"): i for i, s in enumerate(cells)}
        if labels.keys() & set(_NAMES) and labels.keys() & set(_FORMULAS):
            columns = tuple(next(labels[k] for k in keys if k in labels) for keys in (_NAMES, _FORMULAS))
        elif columns and max(columns) < len(cells) and not re.fullmatch("[:-]+", cells[columns[1]]):
            check_pair(cells[columns[0]], cells[columns[1]])
        elif not columns and len(cells) == 2 and cells[0] and normalize_chemical_formula(cells[1]):
            check_pair(*cells)
    def mask_formula(m: re.Match) -> str:
        token, prefix = m[0], text[max(0, m.start()-256):m.start()].rstrip()
        f = normalize_chemical_formula(token)
        if not f and token.endswith(")"):
            alias, token = token[:-1].split("(", 1)
            prefix, f = alias + "(", normalize_chemical_formula(token)
        specific = f and token != "IDs" and (re.search(r"[\d()]", token) or (not token.isupper() and sum(n for _, n in f) >= 2))
        if prefix.endswith("(") and (m[0].endswith(")") or text[m.end():].lstrip().startswith(")")):
            name = max((n for n in entities if re.search(r"(?<!\w)" + re.escape(n) + r"\s*\($", prefix, re.I)), key=len, default="")
            if (specific or name and (f is not None or re.search(r"\d", token))) and (word := re.search(r"([\w.-]+)\s*\($", prefix)):
                check_pair(prefix[:-1].rstrip()[-len(name):] if name else word[1], token)
                return " "
        if formulas and specific and f not in formulas and token.casefold() not in entities:
            violations.append(ReportProjectionViolation("E_REPORT_ALIAS_MISMATCH", "Unknown formula", token))
        return " " if formulas and (specific or f in formulas) else m[0]
    text = re.sub(r"\b[A-Za-z][A-Za-z0-9]*(?:\([A-Za-z0-9]+\)[A-Za-z0-9]*)*(?!\w)", mask_formula, text)
    grounded = _grounded(selected)
    def number(s: str) -> Fraction | None:
        try:
            return Fraction(s)
        except (ValueError, ZeroDivisionError):
            return None
    def equation(m: re.Match) -> str:
        parts = re.findall(rf"([+-]?)\s*({_VALUE})", m[1])
        parts[0] = ("", "".join(parts[0]))
        unknown = [s for _, s in parts if number(s) not in grounded]
        if unknown:
            bad.extend(unknown)
        elif sum((-1 if op == "-" else 1) * Fraction(s) for op, s in parts) != number(m[2]):
            bad.append(m[2])
        else:
            grounded.add(Fraction(m[2]))
        return " "
    text = re.sub(rf"(?<!\w)({_VALUE}(?:\s*[+-]\s*{_VALUE})+)\s*=\s*({_VALUE})(?!\w)", equation, text)
    bad.extend(x for x in re.findall(rf"(?<!\w){_VALUE}(?!\w)", text) if number(x) not in grounded)
    for x in dict.fromkeys(bad):
        violations.append(ReportProjectionViolation("E_REPORT_UNGROUNDED_NUMBER", "Unverified value or expression", x))
    return ReportProjectionResult(not violations, tuple(violations), ids, reported, tuple(dict.fromkeys(bad)), tuple(checked))
