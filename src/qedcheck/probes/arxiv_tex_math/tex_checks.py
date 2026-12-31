from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import json, math, re
from typing import Any, Mapping
from ...core.extractors import extract_token
from ...core.obligations import compute_decimal_scale
from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, SourceLocator
from .citation_checks import _safe_text

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_DBM_RE = re.compile(r"(?<![A-Za-z0-9_.\-])(?P<num>\d+(?:\.\d+)?)(?:[\s~$}{]|\\[,;! ]|\\(?:text|mathrm|textrm|mathbf|mbox|rm|quad|qquad)(?![A-Za-z]))*(?:dBm|dbm)\b")
_TOTAL_CTX_RE = re.compile(r"(?<![A-Za-z])(?:total|tot|budget|sum)(?![A-Za-z])", re.IGNORECASE)
_LE_OP, _GE_OP, _NUM = r"(?:\\leqslant|\\leq|\\le(?![A-Za-z])|<=|<)", r"(?:\\geqslant|\\geq|\\ge(?![A-Za-z])|>=|>)", r"-?\d+(?:\.\d+)?"
_LE_IV_RE = re.compile(rf"(?<![A-Za-z0-9_.^\\+\-*/])(?P<a>{_NUM})\s*(?P<op1>{_LE_OP})\s*(?P<var>[^<>=$,;%]+?)\s*(?P<op2>{_LE_OP})\s*(?P<b>{_NUM})")
_GE_IV_RE = re.compile(rf"(?<![A-Za-z0-9_.^\\+\-*/])(?P<a>{_NUM})\s*(?P<op1>{_GE_OP})\s*(?P<var>[^<>=$,;%]+?)\s*(?P<op2>{_GE_OP})\s*(?P<b>{_NUM})")
_FRAC_RE = re.compile(r"\\(?:[dt]?frac)(?![A-Za-z])")
_ZERO_LOG_RE = re.compile(r"\\(?:ln|log|lg)(?:_(?:\{\s*[0-9]+\s*\}|[0-9]+))?(?:\s*(?:\(\s*1\s*\)|\\left\s*\(\s*1\s*\\right\s*\)|\{\s*1\s*\})|\s+1(?![0-9.A-Za-z])(?!\s*[+\-*/^_]))")
_HYP2F1_RE = re.compile(r"(?<![_0-9A-Za-z])(?:(?:\{\s*\})?\s*_(?:\{\s*2\s*\}|2)\s*(?:\\[,;! ]\s*)?)?F_(?:\{\s*1\s*\}|1)\s*(?:\\[,;! ]\s*)?(?:\\left\s*)?\(\s*([^,;()]+?)\s*,\s*([^;()]+?)\s*;\s*([^;()]+?)\s*;\s*1\s*(?:\\right\s*)?\)")
_BAD_VAR_RE = re.compile(r"\\\\|\\(?:le|leq|leqslant|ge|geq|geqslant|ne|neq|eq)(?![A-Za-z])")
_BAD_RHS_RE = re.compile(r"^(?:[._^/0-9A-Za-z]|(?:\s*[+\-*/^_])|(?:\s*\\(?:times|cdot|div|pm|mp)\b))")


@dataclass(frozen=True)
class _DbmMatch:
    line_no: int; start: int; end: int; token: str; val: Fraction; is_total: bool

def _atom_hash(*parts: Any) -> str:
    return sha256("\0".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:20]

def _strip_tex_comment(line: str) -> str:
    i = 0
    while i < len(line):
        if line[i] == "\\": i += 2; continue
        if line[i] == "%": return line[:i]
        i += 1
    return line

def _tex_locator(rel_path: str, raw_bytes: bytes, coord: str, raw_token: str, series_key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, sha256(raw_bytes).hexdigest(), "tex_line_v1", coord=coord, series_key=series_key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token:
        raise ValueError("E_TEX_LOCATOR_TOKEN_MISMATCH")
    return loc

def _make_tex_locator(rel_path: str, raw_bytes: bytes, line_no: int, start_col: int, end_col: int, raw_token: str, series_key: str) -> SourceLocator:
    return _tex_locator(rel_path, raw_bytes, f"L{line_no}@{start_col}:{end_col}", raw_token, series_key)
def _claim_pair(
    claim_id: str, family: str, atom_kind: str, series: str,
    src_locs: tuple[SourceLocator, ...], dst_locs: tuple[SourceLocator, ...],
    eps_str: str, bounds: Any, metrics: dict[str, Any], payload: dict[str, Any],
) -> tuple[EvidenceAtom, FormalObligation]:
    x_toks, y_toks = tuple(l.raw_token for l in src_locs), tuple(l.raw_token for l in dst_locs)
    return (EvidenceAtom(claim_id, atom_kind, _T5, src_locs, dst_locs, metrics=metrics, basis="fact", payload={"claim_id": claim_id, "family": family, **payload}),
            FormalObligation(f"{claim_id}:{family}", family, series, src_locs, dst_locs, x_toks, y_toks, eps_str=eps_str, bounds=bounds, claim_id=claim_id, comparability_status="ESTABLISHED"))


def scan_dbm_addition_discrepancy(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    lines, entries = raw_bytes.decode("utf-8", errors="strict").splitlines(), []
    for line_no, raw_line in enumerate(lines, 1):
        stripped, prev_end = _strip_tex_comment(raw_line), 0
        for m in _DBM_RE.finditer(stripped):
            clause = re.split(r"[,;]|\\\\", stripped[prev_end:m.start("num")][-100:])[-1]
            prev_end, tok = m.end(), m.group("num")
            entries.append(_DbmMatch(line_no, m.start("num"), m.end("num"), tok, Fraction(tok), bool(_TOTAL_CTX_RE.search(clause))))
    atoms, obligations, seen_z = [], [], set()
    for zi, z in enumerate(entries):
        if not z.is_total or (z.line_no, z.start) in seen_z: continue
        best = None
        for xi, x in enumerate(entries):
            if xi == zi or x.is_total or x.val <= 0 or abs(x.line_no - z.line_no) > 40: continue
            for yi in range(xi + 1, len(entries)):
                y = entries[yi]
                if yi == zi or y.is_total or y.val <= 0 or abs(y.line_no - z.line_no) > 40 or x.val + y.val != z.val: continue
                max_e = x if x.val >= y.val else y
                if z.val - max_e.val <= Fraction("6.2"): continue
                cand = (abs(x.line_no - z.line_no) + abs(y.line_no - z.line_no), -(z.val - max_e.val), xi, yi, x, y, max_e)
                if best is None or cand[:4] < best[:4]: best = cand
        if best is None: continue
        seen_z.add((z.line_no, z.start))
        _, _, _, _, x, y, max_e = best
        atom_id, skey = "dbm-" + _atom_hash(rel_path, z.line_no, z.start, max_e.line_no, max_e.start), f"{rel_path}:L{z.line_no}:dbm"
        atom, ob = _claim_pair(
            claim_id=atom_id, family="bound_gap", atom_kind="DBM_ADDITION_DISCREPANCY", series=skey,
            src_locs=(_make_tex_locator(rel_path, raw_bytes, z.line_no, z.start, z.end, z.token, skey),),
            dst_locs=(_make_tex_locator(rel_path, raw_bytes, max_e.line_no, max_e.start, max_e.end, max_e.token, skey),),
            eps_str="3.1", bounds=(),
            metrics={"z_dbm": z.token, "x_dbm": x.token, "y_dbm": y.token, "max_component_dbm": max_e.token, "z_line": z.line_no, "x_line": x.line_no, "y_line": y.line_no},
            payload={"rel_path": rel_path, "z_token": z.token, "max_token": max_e.token, "x_token": x.token, "y_token": y.token})
        atoms.append(atom); obligations.append(ob)
    return atoms, obligations

_REDUCTIO_RE = re.compile(r"\b(?:contradict\w*|impossible|absurd\w*|reductio)\b", re.I)

def _valid_interval_ends(stripped: str, m: re.Match[str]) -> bool:
    a_tok, var = m.group("a"), m.group("var").strip()
    if not var or len(var) > 40 or _BAD_VAR_RE.search(var) or _BAD_RHS_RE.match(stripped[m.end("b"):]): return False
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", var) or _REDUCTIO_RE.search(stripped): return False
    if stripped[:m.start("op1")].rstrip().endswith(r"\not") or stripped[:m.start("op2")].rstrip().endswith(r"\not"): return False
    prefix = stripped[:m.start("a")].rstrip()
    if prefix and (prefix[-1] in "+-*/^_" or re.search(r"\\(?:times|cdot|div|pm|mp)$", prefix)): return False
    if a_tok.startswith("-") and prefix and prefix[-1] not in r"$([{,=;&:" and not re.search(r"[A-Za-z]{2,}$", prefix): return False
    return True

def scan_empty_interval_bounds(rel_path: str, raw_bytes: bytes) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    lines, atoms, obligations = raw_bytes.decode("utf-8", errors="strict").splitlines(), [], []
    for line_no, raw_line in enumerate(lines, 1):
        stripped = _strip_tex_comment(raw_line)
        for pattern, is_le in ((_LE_IV_RE, True), (_GE_IV_RE, False)):
            for m in pattern.finditer(stripped):
                if not _valid_interval_ends(stripped, m): continue
                va, vb = Fraction(m.group("a")), Fraction(m.group("b"))
                if not (va > vb if is_le else va < vb): continue
                lo_g, hi_g = ("a", "b") if is_le else ("b", "a")
                lo_tok, hi_tok, var_txt = m.group(lo_g), m.group(hi_g), m.group("var").strip()
                atom_id, skey = "ivgap-" + _atom_hash(rel_path, line_no, m.start(lo_g), m.start(hi_g)), f"{rel_path}:L{line_no}:interval"
                atom, ob = _claim_pair(
                    atom_id, "bound_gap", "EMPTY_INTERVAL_CONSTRAINT", skey,
                    (_make_tex_locator(rel_path, raw_bytes, line_no, m.start(lo_g), m.end(lo_g), lo_tok, skey),),
                    (_make_tex_locator(rel_path, raw_bytes, line_no, m.start(hi_g), m.end(hi_g), hi_tok, skey),), "0", (),
                    {"lo": lo_tok, "hi": hi_tok, "var": var_txt, "line": line_no},
                    {"rel_path": rel_path, "lo_token": lo_tok, "hi_token": hi_tok, "var": var_txt})
                atoms.append(atom); obligations.append(ob)
    return atoms, obligations

def _extract_brace_arg(text: str, pos: int) -> tuple[str, int] | None:
    while pos < len(text) and text[pos].isspace(): pos += 1
    if pos >= len(text): return None
    if text[pos] == "{":
        depth, start, pos = 1, pos + 1, pos + 1
        while pos < len(text) and depth > 0:
            if text[pos] == "\\" and pos + 1 < len(text): pos += 2; continue
            depth += 1 if text[pos] == "{" else -1 if text[pos] == "}" else 0
            pos += 1
        return (text[start:pos - 1], pos) if depth == 0 else None
    if text[pos] == "\\":
        m = re.match(r"\\[A-Za-z]+|\\.", text[pos:])
        return (m.group(0), pos + len(m.group(0))) if m else None
    return text[pos], pos + 1

def _has_top_level_add_sub(expr: str) -> bool:
    depth = 0
    for i, ch in enumerate(expr.strip()):
        if ch in "{(": depth += 1
        elif ch in "})": depth = max(0, depth - 1)
        elif depth == 0 and ch in "+-" and i > 0: return True
    return False

def scan_literal_zero_denominator(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    lines, atoms = raw_bytes.decode("utf-8", errors="strict").splitlines(), []
    for line_no, raw_line in enumerate(lines, 1):
        stripped = _strip_tex_comment(raw_line)
        for m in _FRAC_RE.finditer(stripped):
            num_res = _extract_brace_arg(stripped, m.end())
            den_res = _extract_brace_arg(stripped, num_res[1]) if num_res else None
            if den_res and _ZERO_LOG_RE.search(den_res[0]) and not _has_top_level_add_sub(den_res[0]):
                atom_id, den = "zden-" + _atom_hash(rel_path, line_no), den_res[0].strip()
                loc = _tex_locator(rel_path, raw_bytes, f"L{line_no}", raw_line.strip(), f"{rel_path}:L{line_no}:zden")
                atoms.append(EvidenceAtom(atom_id, "ZERO_DENOMINATOR_EXPRESSION", _T5, (loc,),
                    metrics={"line": line_no, "denominator": den}, basis="fact",
                    payload={"claim_id": atom_id, "rel_path": rel_path, "line": line_no, "denominator": den}))
                break
    return atoms

def _parse_tex_rational(tok: str) -> Fraction | None:
    s = tok.strip()
    while len(s) >= 2 and s[0] == "{" and s[-1] == "}": s = s[1:-1].strip()
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", s): return Fraction(s)
    if m := re.fullmatch(r"([+-]?\d+)\s*/\s*(\d+)", s):
        return Fraction(int(m.group(1)), int(m.group(2))) if int(m.group(2)) != 0 else None
    if m := re.fullmatch(r"([+-]?)\s*\\(?:[dt]?frac)\{\s*([+-]?\d+)\s*\}\{\s*(\d+)\s*\}", s):
        if int(m.group(3)) == 0: return None
        val = Fraction(int(m.group(2)), int(m.group(3)))
        return -val if m.group(1) == "-" else val
    return None

def scan_divergent_hyp2f1(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    lines, atoms = raw_bytes.decode("utf-8", errors="strict").splitlines(), []
    for line_no, raw_line in enumerate(lines, 1):
        for m in _HYP2F1_RE.finditer(_strip_tex_comment(raw_line)):
            a, b, c = (_parse_tex_rational(m.group(i)) for i in (1, 2, 3))
            if a is None or b is None or c is None: continue
            s_params = [p for p in (a, b) if p.denominator == 1 and p <= 0]
            if s_params:
                c_nonpos_int = c.denominator == 1 and c <= 0
                if not c_nonpos_int or c <= max(s_params): continue
            elif not (c <= a + b): continue
            atom_id = "hyp2f1-" + _atom_hash(rel_path, line_no, m.start())
            loc = _make_tex_locator(rel_path, raw_bytes, line_no, m.start(), m.end(), m.group(0), f"{rel_path}:L{line_no}:hyp2f1")
            atoms.append(EvidenceAtom(atom_id, "DIVERGENT_HYPERGEOMETRIC_AT_UNITY", _T5, (loc,),
                metrics={"a": str(a), "b": str(b), "c": str(c), "line": line_no}, basis="fact",
                payload={"claim_id": atom_id, "rel_path": rel_path, "expr": m.group(0), "a": str(a), "b": str(b), "c": str(c)}))
    return atoms

_CODE_LINE_EXTS = (
    ".py", ".cu", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".js", ".ts",
    ".java", ".m", ".r", ".jl", ".sh", ".md", ".txt", ".yaml", ".yml", ".toml",
)


def _default_claim_extractor(rel_path: str) -> str:
    low = rel_path.casefold()
    if low.endswith((".tex", ".bib")):
        return "tex_line_v1"
    if low.endswith(".csv"):
        return "csv_rc_v1"
    if low.endswith((".json", ".ipynb")):
        return "json_pointer_v1"
    if low.endswith((".xml", ".jats")):
        return "xml_attr_v1"
    if low.endswith(_CODE_LINE_EXTS):
        return "code_line_v1"
    return "ooxml_cell_v1"


def _verify_claim_locator(raw_loc: Any, artifacts: Mapping[str, bytes], default_series: str) -> SourceLocator:
    if not isinstance(raw_loc, Mapping):
        raise ValueError("locator_not_mapping")
    if (rel_path := str(raw_loc.get("rel_path") or "")) not in artifacts:
        raise ValueError(f"missing_artifact:{rel_path}")
    raw_bytes = artifacts[rel_path]
    actual_sha = sha256(raw_bytes).hexdigest()
    if raw_loc.get("sha256") and str(raw_loc["sha256"]).lower() != actual_sha:
        raise ValueError(f"sha256_mismatch:{rel_path}")
    ext_id = str(raw_loc.get("extractor_id") or _default_claim_extractor(rel_path))
    try: token = extract_token(raw_bytes, {**raw_loc, "extractor_id": ext_id})
    except (ValueError, KeyError, TypeError) as exc: raise ValueError(f"bad_coordinate:{rel_path}:{exc}") from exc
    if "raw_token" in raw_loc and raw_loc["raw_token"] is not None and str(raw_loc["raw_token"]) != token:
        raise ValueError(f"token_mismatch:{rel_path}")
    return SourceLocator(str(raw_loc.get("artifact_id") or rel_path), rel_path, actual_sha, ext_id,
                         str(raw_loc.get("member") or ""), str(raw_loc.get("member_sha256") or ""),
                         str(raw_loc.get("coord") or ""), str(raw_loc.get("series_key") or default_series), token)

def _claim_bound_gap(item: Mapping[str, Any], artifacts: Mapping[str, bytes], json_rel_path: str, claim_id: str) -> tuple[EvidenceAtom, FormalObligation] | None:
    if isinstance(item.get("eps_str"), bool): raise ValueError("invalid_eps_str")
    eps_str = str(item.get("eps_str", "0"))
    lo_loc, hi_loc = _verify_claim_locator(item.get("lo_locator"), artifacts, claim_id), _verify_claim_locator(item.get("hi_locator"), artifacts, claim_id)
    lo_val, hi_val, eps_val = Fraction(lo_loc.raw_token), Fraction(hi_loc.raw_token), Fraction(eps_str)
    compute_decimal_scale([lo_loc.raw_token, hi_loc.raw_token, eps_str])
    if eps_val < 0: raise ValueError("negative_eps")
    if not (hi_val + eps_val < lo_val - eps_val): return None
    meta = {"source_json": json_rel_path, "lo_token": lo_loc.raw_token, "hi_token": hi_loc.raw_token, "eps_str": eps_str}
    return _claim_pair(claim_id, "bound_gap", "CLAIM_BOUND_GAP_DISCREPANCY", lo_loc.series_key or claim_id, (lo_loc,), (hi_loc,), eps_str, (), meta, meta)

def _claim_grim(item: Mapping[str, Any], artifacts: Mapping[str, bytes], json_rel_path: str, claim_id: str) -> tuple[EvidenceAtom, FormalObligation] | None:
    eps_raw = item.get("eps_str")
    if isinstance(eps_raw, bool): raise ValueError("invalid_eps_str")
    n_loc, mean_loc = _verify_claim_locator(item.get("n_locator"), artifacts, claim_id), _verify_claim_locator(item.get("mean_locator"), artifacts, claim_id)
    mean_tok = mean_loc.raw_token.strip()
    n_frac, mean_val = Fraction(n_loc.raw_token), Fraction(mean_tok)
    if n_frac.denominator != 1 or n_frac < 2: raise ValueError("invalid_grim_n")
    n_val = int(n_frac)
    if eps_raw is None:
        if not re.fullmatch(r"[+-]?\d+(?:\.\d+)?", mean_tok): raise ValueError("invalid_grim_mean")
        half_ulp = Fraction(1, 2 * 10**(len(mean_tok.split(".", 1)[1]) if "." in mean_tok else 0))
        eps_str = str(half_ulp)
    else: eps_str, half_ulp = str(eps_raw), Fraction(str(eps_raw))
    if half_ulp < 0: raise ValueError("negative_eps")
    compute_decimal_scale([n_loc.raw_token, mean_loc.raw_token, eps_str])
    lo, hi = n_val * (mean_val - half_ulp), n_val * (mean_val + half_ulp); s0 = math.floor(lo)
    if not (s0 < lo and hi < s0 + 1): return None
    return _claim_pair(claim_id, "grim", "CLAIM_GRIM_INCONSISTENCY", mean_loc.series_key or n_loc.series_key or claim_id, (n_loc,), (mean_loc,), eps_str, (),
                       {"source_json": json_rel_path, "n": n_val, "mean_token": mean_loc.raw_token, "eps_str": eps_str, "s0": s0},
                       {"source_json": json_rel_path, "n_token": n_loc.raw_token, "mean_token": mean_loc.raw_token, "eps_str": eps_str})

def _claim_linear_sum(item: Mapping[str, Any], artifacts: Mapping[str, bytes], json_rel_path: str, claim_id: str) -> tuple[EvidenceAtom, FormalObligation] | None:
    raw_locs, raw_coeffs, eps_raw = item.get("locators"), item.get("coeffs"), item.get("eps_str")
    if not isinstance(raw_locs, list) or not isinstance(raw_coeffs, list) or not raw_locs or len(raw_locs) != len(raw_coeffs) or isinstance(eps_raw, bool):
        raise ValueError("invalid_linear_sum_schema")
    if any(isinstance(c, bool) or c is None for c in raw_coeffs): raise ValueError("invalid_linear_sum_coeff")
    src_locs = tuple(_verify_claim_locator(rl, artifacts, claim_id) for rl in raw_locs)
    coeffs, eps_str = [str(c) for c in raw_coeffs], ("0" if eps_raw is None else str(eps_raw))
    raw_tgt, raw_const = item.get("target_locator"), item.get("const_target")
    if (eps_val := Fraction(eps_str)) < 0: raise ValueError("negative_eps")
    if raw_tgt is not None:
        if isinstance(item.get("target_coeff"), bool): raise ValueError("invalid_target_coeff")
        tgt_loc = _verify_claim_locator(raw_tgt, artifacts, claim_id)
        tc_str = "1" if item.get("target_coeff") is None else str(item["target_coeff"])
        param_strs = [*coeffs, tc_str, eps_str]
    elif raw_const is not None and not isinstance(raw_const, bool):
        tgt_loc, const_str = None, str(raw_const)
        param_strs = [*coeffs, const_str, eps_str]
    else: raise ValueError("missing_linear_sum_target")
    try: compute_decimal_scale(param_strs)
    except ValueError:
        lcm_den = math.lcm(*(Fraction(s).denominator for s in param_strs))
        if lcm_den > 1:
            coeffs = [str(Fraction(c) * lcm_den) for c in coeffs]
            eps_val *= lcm_den; eps_str = str(eps_val)
            if tgt_loc is not None: tc_str = str(Fraction(tc_str) * lcm_den)
            else: const_str = str(Fraction(const_str) * lcm_den)
    if tgt_loc is not None:
        dst_locs, target_val, bounds = (tgt_loc,), Fraction(tc_str) * Fraction(tgt_loc.raw_token), {"coeffs": coeffs, "target_coeff": tc_str}
        scale_vals = [*(l.raw_token for l in src_locs), tgt_loc.raw_token, eps_str, *coeffs, tc_str]
    else:
        dst_locs, target_val, bounds = (), Fraction(const_str), {"coeffs": coeffs, "const_target": const_str}
        scale_vals = [*(l.raw_token for l in src_locs), eps_str, *coeffs, const_str]
    compute_decimal_scale(scale_vals)
    actual_sum = sum((Fraction(c) * Fraction(l.raw_token) for c, l in zip(coeffs, src_locs)), Fraction(0))
    if not (abs(actual_sum - target_val) > eps_val): return None
    series = (dst_locs[0].series_key if dst_locs else src_locs[0].series_key) or claim_id
    return _claim_pair(claim_id, "linear_sum", "CLAIM_LINEAR_SUM_DISCREPANCY", series, src_locs, dst_locs, eps_str, bounds,
                       {"source_json": json_rel_path, "count": len(src_locs), "actual_sum": str(actual_sum), "target_value": str(target_val), "eps_str": eps_str},
                       {"source_json": json_rel_path, "coeffs": coeffs, "eps_str": eps_str})

_CLAIM_HANDLERS = {
    "bound_gap": _claim_bound_gap, "interval_gap": _claim_bound_gap, "int_ineq_refutation": _claim_bound_gap,
    "grim": _claim_grim, "grim_inconsistency": _claim_grim,
    "linear_sum": _claim_linear_sum, "marginal_sum": _claim_linear_sum, "farkas_sum": _claim_linear_sum,
}

def _claim_invalid(json_rel_path: str, idx: int, claim_id: str, family: str, reason: str) -> EvidenceAtom:
    aid = "clminv-" + _atom_hash(json_rel_path, idx, claim_id, reason)
    return EvidenceAtom(
        aid, "CLAIM_SPEC_INVALID", ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE,
        metrics={"source_json": json_rel_path, "claim_index": idx, "claim_id": _safe_text(claim_id), "family": _safe_text(family), "reason": _safe_text(reason)},
        basis="fact", payload={"claim_id": aid, "source_json": json_rel_path, "reason": _safe_text(reason)},
    )

def scan_claims_json(json_rel_path: str, artifacts: Mapping[str, bytes]) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    data = json.loads(artifacts[json_rel_path].decode("utf-8"))
    if not isinstance(data, Mapping) or not isinstance(data.get("claims"), list): raise ValueError("E_INVALID_CLAIMS_JSON")
    atoms, obligations = [], []
    for idx, item in enumerate(data["claims"]):
        if not isinstance(item, Mapping):
            atoms.append(_claim_invalid(json_rel_path, idx, f"{json_rel_path}:{idx}", "", "claim_not_mapping"))
            continue
        claim_id, fam = str(item.get("claim_id") or f"{json_rel_path}:{idx}"), str(item.get("family") or "")
        if (handler := _CLAIM_HANDLERS.get(fam.lower())) is None:
            atoms.append(_claim_invalid(json_rel_path, idx, claim_id, fam, f"unknown_family:{fam}"))
            continue
        try:
            if pair := handler(item, artifacts, json_rel_path, claim_id):
                atoms.append(pair[0]); obligations.append(pair[1])
        except (ValueError, ZeroDivisionError, KeyError, TypeError) as exc:
            atoms.append(_claim_invalid(json_rel_path, idx, claim_id, fam, str(exc) or type(exc).__name__))
    return atoms, obligations

def scan_duplicate_vector_files(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    by_digest: dict[str, list[str]] = {}
    for rel_path in sorted(artifacts):
        if rel_path.casefold().endswith((".eps", ".pdf")): by_digest.setdefault(sha256(artifacts[rel_path]).hexdigest(), []).append(rel_path)
    return [EvidenceAtom("vecdup-" + d[:16], "DUPLICATE_VECTOR_ARTIFACT", _T5,
                         metrics={"sha256": d, "paths": ps, "count": len(ps)}, basis="fact",
                         payload={"claim_id": "vecdup-" + d[:16], "paths": ps, "sha256": d})
            for d, ps in sorted(by_digest.items()) if len(ps) >= 2]
