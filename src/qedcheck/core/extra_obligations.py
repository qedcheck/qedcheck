from fractions import Fraction
from typing import Any, Callable, Sequence

EXTRA_FAMILIES = {
    "bound_gap": "bound_gap", "interval_gap": "bound_gap", "int_ineq_refutation": "bound_gap",
    "grim": "grim", "grim_inconsistency": "grim",
    "linear_sum": "linear_sum", "marginal_sum": "linear_sum", "farkas_sum": "linear_sum",
}
EXTRA_CORE_THEOREMS = ("bound_gap_impossible", "grim_sum_impossible", "weighted_sum_gap_impossible")


def _smt_int(value: int) -> str: return f"(- {-value})" if value < 0 else str(value)
def _lean_int(value: int) -> str: return f"({value})" if value < 0 else str(value)
def _exact_int(value: Fraction) -> int:
    if value.denominator != 1: raise ValueError("E_LOSSY_INTEGER_SCALING")
    return int(value)


def _dec_scale(tokens: Sequence[Any]) -> int:
    power = 0
    for token in tokens:
        den, exps = Fraction(token).denominator, []
        for prime in (2, 5):
            exp = 0
            while den % prime == 0: den //= prime; exp += 1
            exps.append(exp)
        if den != 1: raise ValueError("E_NONTERMINATING_DECIMAL_UNSUPPORTED")
        power = max(power, *exps)
    return 10 ** power


def compile_extra_obligation(
    obligation: Any, family: str, emit: Callable[..., str],
    scale_int_fn: Callable[[Any, int], str], q_fn: Callable[[Any], str],
    smt_fn: Callable[[Sequence[str], Sequence[str]], str], ob_power: int, ob_scale: int,
) -> str | None:
    eps = Fraction(obligation.eps_str)
    if family == "bound_gap":
        if len(obligation.x_tokens) != 1 or len(obligation.y_tokens) != 1:
            raise ValueError("E_BOUND_GAP_SINGLE_PAIR_REQUIRED")
        lo, hi = Fraction(obligation.x_tokens[0]), Fraction(obligation.y_tokens[0])
        if not (hi + eps < lo - eps): return None
        lo_i, hi_i, eps_i = (scale_int_fn(v, ob_scale) for v in (lo, hi, eps))
        proof = lambda n, lo_i=lo_i, hi_i=hi_i, e=eps_i: (
            f"theorem {n} : ¬ ∃ (x : Int), ({lo_i} : Int) - {e} ≤ x ∧ x ≤ ({hi_i} : Int) + {e} := by\n"
            f"  exact bound_gap_impossible {lo_i} {hi_i} {e} (by decide)\n")
        return emit(obligation, "bound_gap",
                    smt_fn(("x",), [f"(<= (- {q_fn(lo)} {q_fn(eps)}) x)", f"(<= x (+ {q_fn(hi)} {q_fn(eps)}))"]),
                    "unsat", proof, ob_power, ob_scale)
    if family == "grim":
        if len(obligation.x_tokens) != 1 or len(obligation.y_tokens) != 1:
            raise ValueError("E_GRIM_SINGLE_PAIR_REQUIRED")
        n_frac = Fraction(obligation.x_tokens[0])
        if n_frac.denominator != 1 or n_frac <= 0: raise ValueError("E_GRIM_POSITIVE_INT_N_REQUIRED")
        n_int = int(n_frac)
        mean_s, h_s = _exact_int(Fraction(obligation.y_tokens[0]) * ob_scale), _exact_int(eps * ob_scale)
        s0 = (n_int * (mean_s - h_s)) // ob_scale
        if not (s0 * ob_scale < n_int * (mean_s - h_s) and n_int * (mean_s + h_s) < (s0 + 1) * ob_scale): return None
        smt_src = "\n".join([
            "(set-logic QF_LIA)", "(declare-const s Int)",
            f"(assert (<= (* {_smt_int(n_int)} (- {_smt_int(mean_s)} {_smt_int(h_s)})) (* s {_smt_int(ob_scale)})))",
            f"(assert (<= (* s {_smt_int(ob_scale)}) (* {_smt_int(n_int)} (+ {_smt_int(mean_s)} {_smt_int(h_s)}))))",
            "(check-sat)", ""])
        n_l, m_l, h_l, s0_l = _lean_int(n_int), _lean_int(mean_s), _lean_int(h_s), _lean_int(s0)
        proof = lambda n, n_l=n_l, m_l=m_l, sc=ob_scale, h_l=h_l, s0_l=s0_l: (
            f"theorem {n} : ¬ ∃ (s : Int), {n_l} * ({m_l} - {h_l}) ≤ s * {sc} ∧ s * {sc} ≤ {n_l} * ({m_l} + {h_l}) := by\n"
            f"  exact grim_sum_impossible {n_l} {m_l} {sc} {h_l} {s0_l} (by decide) (by decide) (by decide)\n")
        return emit(obligation, "grim", smt_src, "unsat", proof, ob_power, ob_scale, {"s0": str(s0)})
    if family == "linear_sum":
        b = obligation.bounds
        if not isinstance(b, dict) or not isinstance(b.get("coeffs"), (list, tuple)) or not b["coeffs"] or len(b["coeffs"]) != len(obligation.x_tokens):
            raise ValueError("E_LINEAR_SUM_COEFFS_REQUIRED")
        coeffs, tc_str = list(b["coeffs"]), str(b.get("target_coeff", "1"))
        if len(obligation.y_tokens) == 1:
            target_val, const_target, c_tokens = Fraction(tc_str) * Fraction(obligation.y_tokens[0]), None, [*coeffs, tc_str]
        elif len(obligation.y_tokens) == 0 and b.get("const_target") is not None:
            const_target = str(b["const_target"])
            target_val, c_tokens = Fraction(const_target), list(coeffs)
        else: raise ValueError("E_LINEAR_SUM_TARGET_REQUIRED")
        if abs(sum((Fraction(c) * Fraction(v) for c, v in zip(coeffs, obligation.x_tokens)), Fraction(0)) - target_val) <= eps:
            return None
        c_scale = 1 if all(Fraction(c).denominator == 1 for c in c_tokens) else _dec_scale(c_tokens)
        tot_scale = c_scale * ob_scale
        c_ints = [_exact_int(Fraction(c) * c_scale) for c in coeffs]
        v_ints = [_exact_int(Fraction(v) * ob_scale) for v in obligation.x_tokens]
        t_int, e_int = _exact_int(target_val * tot_scale), _exact_int(eps * tot_scale)
        terms = [f"(* {q_fn(Fraction(c))} {q_fn(Fraction(v))})" for c, v in zip(coeffs, obligation.x_tokens)]
        lhs_expr = terms[0] if len(terms) == 1 else "(+ " + " ".join(terms) + ")"
        smt_src = smt_fn(("delta",), [f"(= delta (- {lhs_expr} {q_fn(target_val)}))", f"(<= {q_fn(-eps)} delta)", f"(<= delta {q_fn(eps)})"])
        c_list, v_list = "[" + ", ".join(_lean_int(c) for c in c_ints) + "]", "[" + ", ".join(_lean_int(v) for v in v_ints) + "]"
        t_l, e_l = _lean_int(t_int), _lean_int(e_int)
        proof = lambda n, cl=c_list, vl=v_list, t_l=t_l, e_l=e_l: (
            f"theorem {n} : ¬ (-{e_l} ≤ (List.zipWith (· * ·) ({cl} : List Int) ({vl} : List Int)).sum - {t_l} ∧ "
            f"(List.zipWith (· * ·) ({cl} : List Int) ({vl} : List Int)).sum - {t_l} ≤ {e_l}) := by\n"
            f"  exact weighted_sum_gap_impossible {cl} {vl} {t_l} {e_l} (by decide)\n")
        resolved = {"coeffs": [str(c) for c in coeffs], "target_coeff": tc_str, "const_target": const_target, "coeff_scale": str(c_scale)}
        return emit(obligation, "linear_sum", smt_src, "unsat", proof, ob_power, ob_scale, resolved)
    raise ValueError("E_UNKNOWN_EXTRA_OBLIGATION_FAMILY:" + family)


STANDALONE_EXTRA_VERIFY_SOURCE = '''
from fractions import Fraction
import re
def _ev_norm(text): return re.sub(r"\\s+", " ", text).strip()
def _ev_req(cond, msg):
    if not cond: raise ValueError(msg)
def _ev_int(value): return f"({value})" if value < 0 else str(value)
def _ev_exact_int(value):
    _ev_req(value.denominator == 1, "Obligation scaling is not exact"); return int(value)
def _ev_dec_scale(tokens):
    power = 0
    for token in tokens:
        den, exps = Fraction(token).denominator, []
        for prime in (2, 5):
            exp = 0
            while den % prime == 0: den //= prime; exp += 1
            exps.append(exp)
        _ev_req(den == 1, "Nonterminating decimal in extra obligation"); power = max(power, *exps)
    return 10 ** power
def verify_extra_obligation(ob, src_tokens, dst_tokens, prop, body, scale):
    family, eps = ob["family"], Fraction(ob["eps_str"])
    if family == "bound_gap":
        _ev_req(len(src_tokens) == 1 and len(dst_tokens) == 1, "bound_gap requires single lo/hi token pair")
        lo, hi = Fraction(src_tokens[0]), Fraction(dst_tokens[0])
        _ev_req(hi + eps < lo - eps, "Invalid bound_gap witness")
        lo_i, hi_i, e_i = _ev_int(_ev_exact_int(lo * scale)), _ev_int(_ev_exact_int(hi * scale)), _ev_int(_ev_exact_int(eps * scale))
        expected = f"¬ ∃ (x : Int), ({lo_i} : Int) - {e_i} ≤ x ∧ x ≤ ({hi_i} : Int) + {e_i}"
        _ev_req(body == f"exact bound_gap_impossible {lo_i} {hi_i} {e_i} (by decide)", "bound_gap theorem arguments mismatch")
    elif family == "grim":
        _ev_req(len(src_tokens) == 1 and len(dst_tokens) == 1, "grim requires single n/mean token pair")
        n_f = Fraction(src_tokens[0]); _ev_req(n_f.denominator == 1 and n_f > 0, "E_GRIM_POSITIVE_INT_N_REQUIRED")
        n_i, mean_s, h_s = int(n_f), _ev_exact_int(Fraction(dst_tokens[0]) * scale), _ev_exact_int(eps * scale)
        s0 = (n_i * (mean_s - h_s)) // scale
        _ev_req(s0 * scale < n_i * (mean_s - h_s) and n_i * (mean_s + h_s) < (s0 + 1) * scale, "Invalid grim witness")
        b = ob.get("bounds"); _ev_req(not (isinstance(b, dict) and b.get("s0") is not None and str(b["s0"]) != str(s0)), "Grim s0 mismatch")
        n_l, m_l, h_l, s0_l = _ev_int(n_i), _ev_int(mean_s), _ev_int(h_s), _ev_int(s0)
        expected = f"¬ ∃ (s : Int), {n_l} * ({m_l} - {h_l}) ≤ s * {scale} ∧ s * {scale} ≤ {n_l} * ({m_l} + {h_l})"
        _ev_req(body == f"exact grim_sum_impossible {n_l} {m_l} {scale} {h_l} {s0_l} (by decide) (by decide) (by decide)", "grim theorem arguments mismatch")
    elif family == "linear_sum":
        b = ob.get("bounds")
        _ev_req(isinstance(b, dict) and isinstance(b.get("coeffs"), list) and len(b["coeffs"]) == len(src_tokens) > 0, "Invalid linear_sum coeffs")
        coeffs, tc_str = b["coeffs"], str(b.get("target_coeff", "1"))
        if len(dst_tokens) == 1: target_val, c_toks = Fraction(tc_str) * Fraction(dst_tokens[0]), [*coeffs, tc_str]
        elif len(dst_tokens) == 0 and b.get("const_target") is not None: target_val, c_toks = Fraction(b["const_target"]), list(coeffs)
        else: raise ValueError("Invalid linear_sum target")
        _ev_req(abs(sum((Fraction(c) * Fraction(v) for c, v in zip(coeffs, src_tokens)), Fraction(0)) - target_val) > eps, "Invalid linear_sum witness")
        c_scale = 1 if all(Fraction(c).denominator == 1 for c in c_toks) else _ev_dec_scale(c_toks)
        _ev_req(b.get("coeff_scale") is None or str(b["coeff_scale"]) == str(c_scale), "linear_sum coeff_scale mismatch")
        tot_scale = c_scale * scale
        c_l, v_l = "[" + ", ".join(_ev_int(_ev_exact_int(Fraction(c) * c_scale)) for c in coeffs) + "]", "[" + ", ".join(_ev_int(_ev_exact_int(Fraction(v) * scale)) for v in src_tokens) + "]"
        t_l, e_l = _ev_int(_ev_exact_int(target_val * tot_scale)), _ev_int(_ev_exact_int(eps * tot_scale))
        expected = f"¬ (-{e_l} ≤ (List.zipWith (· * ·) ({c_l} : List Int) ({v_l} : List Int)).sum - {t_l} ∧ (List.zipWith (· * ·) ({c_l} : List Int) ({v_l} : List Int)).sum - {t_l} ≤ {e_l})"
        _ev_req(body == f"exact weighted_sum_gap_impossible {c_l} {v_l} {t_l} {e_l} (by decide)", "linear_sum theorem arguments mismatch")
    else: raise ValueError("Unsupported extra obligation family: " + family)
    _ev_req(_ev_norm(prop) == _ev_norm(expected), f"{family} theorem proposition mismatch")
    return expected
'''
