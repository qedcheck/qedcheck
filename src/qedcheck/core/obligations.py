from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from typing import Any, Sequence

from .extra_obligations import EXTRA_CORE_THEOREMS, EXTRA_FAMILIES, compile_extra_obligation
from .schema import CompiledFormalPackage, EvidenceAtom, FarkasCertificate, FormalObligation, SolverReceipt, SolverState
from .witnesses import extract_affine_helly3_witness, extract_monotone_witness, extract_upper_clip_witness

LEAN_TOOLCHAIN = "leanprover/lean4:v4.14.0"
MAX_FORMAL_OBLIGATIONS = 128
_FAMILIES = {
    "affine": "affine", "affine_helly3": "affine", "helly3_affine": "affine",
    "monotone": "monotone", "monotone_inversion": "monotone",
    "clip": "clip", "contiguous_upper_clip": "clip",
    "duplicate": "duplicate", "duplicate_vector": "duplicate",
    "benign": "benign", "benign_identity": "benign",
    **EXTRA_FAMILIES,
}


@dataclass(frozen=True)
class _CompiledPackage(CompiledFormalPackage):
    compiled_obligations: tuple[dict[str, Any], ...] = ()


def _numeric_tokens(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, dict):
        return [token for item in value.values() for token in _numeric_tokens(item)]
    if isinstance(value, (tuple, list)):
        return [token for item in value for token in _numeric_tokens(item)]
    return [value]


def compute_decimal_scale(tokens: Sequence[Any], min_power: int = 6) -> tuple[int, int]:
    if not isinstance(min_power, int) or isinstance(min_power, bool) or min_power < 0:
        raise ValueError("min_power must be a nonnegative integer")
    power = min_power
    for token in tokens:
        denominator = Fraction(token).denominator
        exponents = []
        for prime in (2, 5):
            exponent = 0
            while denominator % prime == 0:
                denominator //= prime
                exponent += 1
            exponents.append(exponent)
        if denominator != 1:
            raise ValueError("E_NONTERMINATING_DECIMAL_UNSUPPORTED")
        power = max(power, *exponents)
    return power, 10 ** power


def verify_farkas_certificate(cert: FarkasCertificate) -> bool:
    try:
        x1, x2, x3 = map(Fraction, cert.x_tokens)
        y1, y2, y3 = map(Fraction, cert.y_tokens)
        l1, l2, l3 = map(Fraction, (cert.lambda_1, cert.lambda_2, cert.lambda_3))
        eps, gap, margin = map(Fraction, (cert.eps, cert.gap, cert.margin))
        actual = y2 - l1 * y1 - l3 * y3
        actual = actual if cert.side == "upper" else -actual
        return (cert.side in {"upper", "lower"} and x1 < x2 < x3
                and l1 > 0 and l2 == 1 and l3 > 0 and eps >= 0
                and l1 * x1 - l2 * x2 + l3 * x3 == 0 and l1 - l2 + l3 == 0
                and gap == actual and gap > 2 * eps and margin == gap - 2 * eps)
    except (ValueError, ZeroDivisionError, TypeError):
        return False


def validate_solver_receipt(receipt: SolverReceipt) -> SolverReceipt:
    if not isinstance(receipt, SolverReceipt) or not receipt.solver or receipt.state not in set(SolverState):
        raise ValueError("E_STRUCTURED_SOLVER_RECEIPT_REQUIRED")
    if receipt.state in {SolverState.SAT, SolverState.UNSAT}:
        if receipt.expected.lower() not in {"sat", "unsat"}:
            raise ValueError("E_STRUCTURED_SOLVER_RECEIPT_REQUIRED")
        if receipt.state.value.lower() != receipt.expected.lower():
            raise ValueError("E_SOLVER_VERDICT_MISMATCH")
    return receipt


def obligations_from_atoms(atoms: Sequence[EvidenceAtom]) -> tuple[FormalObligation, ...]:
    result = []
    for atom in atoms:
        payload = atom.payload
        family = _FAMILIES.get(str(payload.get("family", atom.atom_kind)).lower())
        if family is None:
            continue
        comp_status = str(payload.get("comparability_status") or atom.metrics.get("comparability_status") or "ESTABLISHED")
        if comp_status != "ESTABLISHED":
            continue
        src, dst = atom.locators, atom.dst_locators
        x = tuple(payload.get("x_tokens", tuple(loc.raw_token for loc in src)))
        y = tuple(payload.get("y_tokens", tuple(loc.raw_token for loc in dst)))
        series = str(payload.get("series_key", "")) or next((l.series_key for l in (*src, *dst) if l.series_key), atom.atom_id)
        result.append(FormalObligation(
            obligation_id=str(payload.get("obligation_id", atom.atom_id)), family=family,
            series_key=series, src_locators=src, dst_locators=dst, x_tokens=x, y_tokens=y,
            eps_str=str(payload.get("eps_str", "1/1000")), bounds=payload.get("bounds", ()),
            metadata=dict(payload.get("metadata", {})), axis_locators=tuple(payload.get("axis_locators", ())),
            claim_id=str(payload.get("claim_id", atom.atom_id)), comparability_status=comp_status,
            model_origin=str(payload.get("model_origin", "AUDIT_PREREGISTERED"))))
    return tuple(result)


def _q(value: Any) -> str:
    value = Fraction(value)
    term = str(abs(value.numerator)) + (f"/{value.denominator}" if False else "")
    if value.denominator != 1:
        term = f"(/ {term} {value.denominator})"
    return f"(- {term})" if value < 0 else term


def _bounds(expression: str, target: Any, eps: Fraction) -> list[str]:
    delta = f"(- {expression} {_q(target)})"
    return [f"(<= {_q(-eps)} {delta})", f"(<= {delta} {_q(eps)})"]


def _smt(variables: Sequence[str], assertions: Sequence[str]) -> str:
    return "\n".join(["(set-logic QF_LRA)", *[f"(declare-const {v} Real)" for v in variables],
                      *[f"(assert {a})" for a in assertions], "(check-sat)", ""])


def _affine(points: Sequence[tuple[Fraction, Fraction]], eps: Fraction) -> str:
    return _smt(("a", "b"), [c for x, y in points for c in _bounds(f"(+ (* a {_q(x)}) b)", y, eps)])


def _monotone(points: Sequence[tuple[Fraction, Fraction]], eps: Fraction) -> str:
    (x1, y1), (x2, y2) = points
    return _smt(("f1", "f2"), ["(= f1 f2)" if x1 == x2 else "(<= f1 f2)",
                                *_bounds("f1", y1, eps), *_bounds("f2", y2, eps)])


def _family(obligation: FormalObligation) -> str:
    family = _FAMILIES.get(obligation.family.lower())
    if family is None:
        raise ValueError("E_UNKNOWN_OBLIGATION_FAMILY:" + obligation.family)
    return family


def _points(obligation: FormalObligation) -> list[tuple[Fraction, Fraction]]:
    if len(obligation.x_tokens) != len(obligation.y_tokens) or not obligation.x_tokens:
        raise ValueError("E_OBLIGATION_TOKEN_PARITY")
    return [(Fraction(x), Fraction(y)) for x, y in zip(obligation.x_tokens, obligation.y_tokens)]


def _clip_values(obligation: FormalObligation) -> tuple[tuple[str, ...], Fraction]:
    bounds = obligation.bounds
    if isinstance(bounds, dict):
        extra, anchor = tuple(bounds.get("v_tokens", ())), bounds.get("anchor")
    else:
        bounds = tuple(bounds)
        extra = tuple(obligation.metadata.get("v_tokens", bounds[1:]))
        anchor = obligation.metadata.get("anchor", bounds[0] if bounds else None)
    if anchor is None or len(extra) != len(obligation.x_tokens):
        raise ValueError("E_CLIP_BOUNDS_REQUIRED")
    return extra, Fraction(anchor)


def _scale_int(value: Any, scale: int) -> str:
    scaled = Fraction(value) * scale
    if scaled.denominator != 1:
        raise ValueError("E_LOSSY_INTEGER_SCALING")
    return f"({scaled.numerator})" if scaled < 0 else str(scaled.numerator)


def compile_formal_obligations(
    obligations: Sequence[FormalObligation] = (), *, max_obligations: int = MAX_FORMAL_OBLIGATIONS,
) -> CompiledFormalPackage:
    if not isinstance(max_obligations, int) or isinstance(max_obligations, bool) or max_obligations < 0:
        raise ValueError("max_obligations must be a nonnegative integer")
    if max_obligations > MAX_FORMAL_OBLIGATIONS:
        raise ValueError("E_FORMAL_BUDGET_EXCEEDS_HARD_CAP")
    non_benign, benign = [], []
    for obligation in obligations:
        if Fraction(obligation.eps_str) < 0:
            raise ValueError("E_NEGATIVE_TOLERANCE")
        (benign if _family(obligation) == "benign" else non_benign).append(obligation)
    ordered = [*non_benign, *benign]
    selected, deferred_ids = ordered[:max_obligations], tuple(ob.obligation_id for ob in ordered[max_obligations:])
    budget_exceeded = len(ordered) > max_obligations
    smt, expected, certs, proofs, names, records, obligation_scales = {}, {}, [], [], [], [], {}

    def emit(obligation: FormalObligation, kind: str, source: str | None, verdict: str,
             proof: Any, ob_power: int, ob_scale: int, resolved_bounds: Any = None) -> str:
        name = "thm_" + kind + "_" + sha256((obligation.obligation_id + ":" + obligation.series_key + ":" + kind).encode("utf-8")).hexdigest()[:16]
        if name in names:
            raise ValueError("E_DUPLICATE_OBLIGATION_IDENTITY")
        names.append(name)
        proof_text = proof(name)
        heading, delimiter = f"theorem {name} : ", " := by\n"
        if not proof_text.startswith(heading) or delimiter not in proof_text:
            raise ValueError("E_INVALID_GENERATED_THEOREM")
        proofs.append(proof_text)
        records.append({
            "obligation_id": obligation.obligation_id, "family": _family(obligation),
            "theorem_name": name, "expected_prop": proof_text[len(heading):].split(delimiter, 1)[0],
            "src_locators": [loc.to_dict() for loc in obligation.src_locators],
            "dst_locators": [loc.to_dict() for loc in obligation.dst_locators],
            "axis_locators": [loc.to_dict() for loc in obligation.axis_locators],
            "x_tokens": list(obligation.x_tokens), "y_tokens": list(obligation.y_tokens),
            "eps_str": obligation.eps_str,
            "bounds": obligation.bounds if resolved_bounds is None else resolved_bounds,
            "scale_power": ob_power, "scale_int": str(ob_scale),
            "claim_id": obligation.claim_id, "comparability_status": obligation.comparability_status,
            "model_origin": obligation.model_origin,
        })
        if source is not None:
            smt[name + ".smt2"], expected[name + ".smt2"] = source, verdict
        return name

    for obligation in selected:
        family, eps = _family(obligation), Fraction(obligation.eps_str)
        points = () if family == "linear_sum" else _points(obligation)
        b = obligation.bounds
        b_tokens = ([*_numeric_tokens(b.get("coeffs")), *_numeric_tokens(b.get("target_coeff")), *_numeric_tokens(b.get("const_target"))]
                    if family == "linear_sum" and isinstance(b, dict)
                    else _numeric_tokens({k: v for k, v in b.items() if k not in {"s0", "coeff_scale"}} if isinstance(b, dict) else b))
        values: list[Any] = [*obligation.x_tokens, *obligation.y_tokens, obligation.eps_str, *b_tokens]
        if family == "clip":
            extra, anchor = _clip_values(obligation)
            values.extend((*extra, anchor))
        ob_power, ob_scale = compute_decimal_scale(values)
        obligation_scales[obligation.obligation_id] = ob_power
        if family == "affine":
            witness = extract_affine_helly3_witness(list(zip(obligation.x_tokens, obligation.y_tokens)), eps)
            if witness is None or witness.kind != "affine_triple":
                continue
            indices = witness.indices
            triple = tuple(points[i] for i in indices)
            side, l1, l3, gap = witness.side, witness.lambda_1, witness.lambda_3, witness.gap
            xy = [(_scale_int(x, ob_scale), _scale_int(y, ob_scale)) for x, y in triple]
            epsilon = _scale_int(eps, ob_scale)
            bounds = [c for x, y in xy for c in (
                f"-(D * {epsilon}) ≤ D * {y} - (A * {x} + B * {ob_scale})",
                f"D * {y} - (A * {x} + B * {ob_scale}) ≤ D * {epsilon}")]
            args = " ".join(value for pair in xy for value in pair)
            proof = lambda n, s=side, sc=ob_scale, a=args, e=epsilon, b=bounds: (
                f"theorem {n} : ¬ ∃ (A B D : Int), 0 < D ∧ " + " ∧ ".join(b)
                + f" := by\n  rintro ⟨A, B, D, hD, h1, h2, h3, h4, h5, h6⟩\n"
                + f"  exact affine_three_point_farkas_{s} {sc} {a} {e} A B D hD (by decide) (by decide) h1 h2 h3 h4 h5 h6 (by decide)\n")
            name = emit(obligation, "affine_" + side, _affine(triple, eps), "unsat", proof, ob_power, ob_scale)
            if len(obligation.src_locators) != len(points) or len(obligation.dst_locators) != len(points):
                raise ValueError("E_AFFINE_LOCATOR_PARITY")
            certs.append(FarkasCertificate(
                cert_id=name, atom_id=obligation.obligation_id, side=side,
                locators=tuple(obligation.src_locators[i] for i in indices),
                dst_locators=tuple(obligation.dst_locators[i] for i in indices),
                x_tokens=tuple(obligation.x_tokens[i] for i in indices),
                y_tokens=tuple(obligation.y_tokens[i] for i in indices),
                lambda_1=str(l1), lambda_2="1", lambda_3=str(l3), eps=str(eps),
                gap=str(gap), margin=str(witness.margin)))
            smt["vacuity_" + name + ".smt2"] = _affine([(x, x) for x, _ in triple], eps)
            expected["vacuity_" + name + ".smt2"] = "sat"
        elif family == "monotone":
            witness = extract_monotone_witness(list(zip(obligation.x_tokens, obligation.y_tokens)), eps)
            if witness is None:
                continue
            p, q = points[witness.indices[0]], points[witness.indices[1]]
            x1, y1, x2, y2, eps_i = (_scale_int(val, ob_scale) for val in (*p, *q, eps))
            proof = lambda n, a=f"{x1} {y1} {x2} {y2} {eps_i}", x1=x1, y1=y1, x2=x2, y2=y2, e=eps_i: (
                f"theorem {n} : ¬ ∃ (f : Int → Int), (∀ u v, u ≤ v → f u ≤ f v) ∧ "
                f"-{e} ≤ f {x1} - {y1} ∧ f {x1} - {y1} ≤ {e} ∧ -{e} ≤ f {x2} - {y2} ∧ f {x2} - {y2} ≤ {e} := by\n"
                f"  exact monotone_inversion_impossible {a} (by decide) (by decide)\n")
            emit(obligation, "monotone", _monotone((p, q), eps), "unsat", proof, ob_power, ob_scale)
        elif family == "clip":
            extra, anchor = _clip_values(obligation)
            witness = extract_upper_clip_witness(
                [(v, xt, yt) for v, xt, yt in zip(extra, obligation.x_tokens, obligation.y_tokens)], eps, anchor=anchor)
            if witness is None:
                continue
            i, j = witness.indices
            p, q = (Fraction(extra[i]), points[i][0], points[i][1]), (Fraction(extra[j]), points[j][0], points[j][1])
            assertions, constraints = [], []
            for v, x, y in (p, q):
                for relation, target in ((">=", anchor), ("<", x)):
                    assertions.extend(f"(=> ({relation} {_q(v)} cut) {b})" for b in _bounds(_q(y), target, eps))
                vi, xi, yi, si, ei = (_scale_int(val, ob_scale) for val in (v, x, y, anchor, eps))
                constraints.append(f"(({vi} ≥ cut → -{ei} ≤ ({yi} : Int) - {si} ∧ ({yi} : Int) - {si} ≤ {ei}) ∧ "
                                   f"({vi} < cut → -{ei} ≤ ({yi} : Int) - {xi} ∧ ({yi} : Int) - {xi} ≤ {ei}))")
            args = " ".join(_scale_int(val, ob_scale) for val in (anchor, *p, *q, eps))
            emit(obligation, "clip", _smt(("cut",), assertions), "unsat", lambda n, a=args, c=constraints: (
                f"theorem {n} : ¬ ∃ (cut : Int), {' ∧ '.join(c)} := by\n"
                f"  exact contiguous_upper_clip_impossible {a} (by decide) (by decide) (by decide)\n"),
                ob_power, ob_scale, {"anchor": str(anchor), "v_tokens": list(extra)})
        elif family in {"duplicate", "benign"}:
            if any(x != y for x, y in points):
                raise ValueError("E_EXACT_EQUALITY_REQUIRED")
            left = "[" + ", ".join(_scale_int(x, ob_scale) for x, _ in points) + "]"
            right = "[" + ", ".join(_scale_int(y, ob_scale) for _, y in points) + "]"
            if family == "duplicate":
                decls = [f"{side}{i}" for i in range(len(points)) for side in ("a", "b")]
                assertions = [f"(= {side}{i} {_q(pt[idx])})" for side, idx in (("a", 0), ("b", 1))
                              for i, pt in enumerate(points)]
                assertions.append("(or " + " ".join(f"(distinct a{i} b{i})" for i in range(len(points))) + ")")
                proof = lambda n, a=left, b=right: (
                    f"theorem {n} : ∀ (prefixCols restCols : List (List Int)), ¬ List.Pairwise (· ≠ ·) "
                    + f"(prefixCols ++ {a} :: {b} :: restCols) := by\n  exact duplicate_vectors_not_pairwise_distinct {a} {b} (by decide)\n")
                emit(obligation, "duplicate", _smt(decls, assertions), "unsat", proof, ob_power, ob_scale)
            else:
                assertions = ["(= a 1)", "(= b 0)", *[f"(= (+ (* a {_q(x)}) b) {_q(y)})" for x, y in points]]
                proof = lambda n, a=left, b=right: (
                    f"theorem {n} : ∃ (a b : Int), a = 1 ∧ b = 0 ∧ ({a} : List Int).map "
                    + f"(fun x => a * x + b) = {b} := by\n  exact benign_identity_witness {a} {b} (by decide)\n")
                emit(obligation, "benign", _smt(("a", "b"), assertions), "sat", proof, ob_power, ob_scale)
        elif family in {"bound_gap", "grim", "linear_sum"}:
            compile_extra_obligation(obligation, family, emit, _scale_int, _q, _smt, ob_power, ob_scale)

    max_power = max(obligation_scales.values(), default=6)
    header = "import QEDCheckCore\nopen QEDCheckCore\nset_option maxRecDepth 100000\nset_option maxHeartbeats 0\n"
    audited = [*names, *("QEDCheckCore." + n for n in (
        "affine_three_point_farkas_upper", "affine_three_point_farkas_lower", "monotone_inversion_impossible",
        "contiguous_upper_clip_impossible", "duplicate_vectors_not_pairwise_distinct",
        "benign_identity_witness", "all_pairs_closer_to_anchor", *EXTRA_CORE_THEOREMS))]
    return _CompiledPackage(
        scale_power=max_power, scale_int=str(10 ** max_power), smt_files=smt, smt_expected=expected,
        farkas_certificates=tuple(certs), lean_toolchain=LEAN_TOOLCHAIN + "\n",
        lakefile_source="import Lake\nopen Lake DSL\npackage qedcheck\n@[default_target]\nlean_lib QEDCheckCore\n@[default_target]\nlean_lib Instances\n",
        lean_core_source=Path(__file__).with_name("QEDCheckCore.lean").read_text(encoding="utf-8"),
        lean_instances_source=header + "\n".join(proofs),
        lean_check_axioms_source="import Instances\n" + "\n".join(
            [f"example : {r['expected_prop']} := {r['theorem_name']}" for r in records] + ["#print axioms " + n for n in audited]) + "\n",
        lean_expected_theorems=tuple(audited),
        lean_mutation_source=header + "theorem negative_mutation : (0 : Int) = 1 := by decide\n",
        lean_mutation_note="A false integer equality must be rejected by kernel reduction.",
        obligation_scales=obligation_scales, formal_budget_exceeded=budget_exceeded,
        deferred_obligation_ids=deferred_ids, compiled_obligations=tuple(records))
