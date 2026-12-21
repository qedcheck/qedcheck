from dataclasses import asdict
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any, Sequence

from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation
from ...core.witnesses import (extract_affine_helly3_witness, extract_duplicate_witness,
                                 extract_monotone_witness, extract_upper_clip_witness)


def _token_decimals(token: Any) -> int:
    try:
        dec = Decimal(str(token).strip())
        if dec.is_finite():
            return max(0, -int(dec.as_tuple().exponent))
    except (InvalidOperation, ValueError, TypeError):
        pass
    try:
        den = Fraction(str(token).strip()).denominator
    except (ValueError, ZeroDivisionError, TypeError):
        return 0
    p2 = p5 = 0
    while den % 2 == 0:
        den //= 2
        p2 += 1
    while den % 5 == 0:
        den //= 5
        p5 += 1
    return max(p2, p5) if den == 1 else 0


def _side_ulp(diff_tokens: Sequence[str], all_tokens: Sequence[str], other_has_nz: bool) -> Fraction:
    diff_nz = [d for tok in diff_tokens if (d := _token_decimals(tok)) > 0]
    if diff_nz:
        return Fraction(10) ** (-min(diff_nz))
    all_nz = [d for tok in all_tokens if (d := _token_decimals(tok)) > 0]
    if all_nz:
        return Fraction(10) ** (-min(all_nz))
    return Fraction(1) if other_has_nz else Fraction(0)


def _series_ulp_eps(values: Sequence[Any], base_eps: Fraction) -> Fraction:
    src_all = [p.src.locator.raw_token for p in values]
    dst_all = [p.dst.locator.raw_token for p in values]
    src_has_nz = any(_token_decimals(t) > 0 for t in src_all)
    dst_has_nz = any(_token_decimals(t) > 0 for t in dst_all)
    if not src_has_nz and not dst_has_nz:
        return base_eps
    diffs = [p for p in values if p.src.locator.raw_token != p.dst.locator.raw_token]
    ulp_src = _side_ulp([p.src.locator.raw_token for p in diffs], src_all, dst_has_nz)
    ulp_dst = _side_ulp([p.dst.locator.raw_token for p in diffs], dst_all, src_has_nz)
    return max(base_eps, (ulp_src + ulp_dst) / 2)


def _fmt_frac(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}" if value.denominator != 1 else str(value.numerator)


def evidence_from_tabular(sparse=(), duplicates=(), conflicts=()):
    atoms = []
    for item in sparse:
        comp_dict = item.comparability.to_dict() if item.comparability is not None else None
        comp_status = item.comparability.status if item.comparability is not None else "ESTABLISHED"
        payload = {**asdict(item), "comparability": comp_dict, "comparability_status": comp_status,
                   "claim_id": item.atom_id}
        atoms.append(EvidenceAtom(
            item.atom_id, "aligned_sparse_diff", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
            tuple(pair.src.locator for pair in item.diff_pairs),
            tuple(pair.dst.locator for pair in item.diff_pairs),
            metrics={"paired_count": item.paired_count, "exact_count": item.exact_count,
                     "diff_count": item.diff_count, "closer_count": item.closer_count,
                     "low_lev_count": item.low_lev_count, "missing_one_count": item.missing_one_count,
                     "comparability_status": comp_status},
            basis="fact", untested_models=item.untested_models, payload=payload))
    for item in duplicates:
        payload = {**asdict(item), "claim_id": item.atom_id, "comparability_status": "ESTABLISHED"}
        atoms.append(EvidenceAtom(
            item.atom_id, "formula_linked_duplicate", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
            tuple(value.locator for value in item.values_a),
            tuple(value.locator for value in item.values_b),
            metrics={"col_a": item.col_a, "col_b": item.col_b, "shared_rows": len(item.shared_rows),
                     "missing_mask_diff_rows": item.missing_mask_diff_rows,
                     "consuming_formulas": item.consuming_formulas},
            basis="fact", payload=payload))
    for item in conflicts:
        atoms.append(EvidenceAtom(
            item.atom_id, "formula_cache_conflict", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
            (item.locator,), metrics={"formula": item.formula, "cached_token": item.cached_token,
            "recomputed_value": item.recomputed_value, "relative_error": item.relative_error},
            basis="fact", payload={"claim_id": item.atom_id, "comparability_status": "ESTABLISHED"}))
    return tuple(atoms)


def lower_sparse(atom):
    comp_status = atom.comparability.status if atom.comparability is not None else "ESTABLISHED"
    if comp_status != "ESTABLISHED":
        return ()
    groups: dict[str, list[Any]] = {}
    for pair in atom.all_aligned_pairs:
        groups.setdefault(pair.src.locator.series_key, []).append(pair)
    comp_meta = {"comparability": atom.comparability.to_dict()} if atom.comparability is not None else {}
    obligations = []
    for series, values in sorted(groups.items()):
        eps_ma = _series_ulp_eps(values, Fraction(1, 1000))
        eps_clip = _series_ulp_eps(values, Fraction(1, 10000))
        base = atom.atom_id + ":" + series
        mono = extract_monotone_witness(values, eps_ma)
        if mono is not None:
            obligations.append(FormalObligation(
                base + ":monotone", "monotone_inversion", series,
                tuple(p.src.locator for p in mono.pairs), tuple(p.dst.locator for p in mono.pairs),
                mono.x_tokens, mono.y_tokens, eps_str=_fmt_frac(eps_ma),
                metadata=dict(comp_meta), claim_id=atom.atom_id, comparability_status=comp_status))
        aff = extract_affine_helly3_witness(values, eps_ma)
        if aff is not None and aff.kind == "affine_triple":
            obligations.append(FormalObligation(
                base + ":affine", "affine_helly3", series,
                tuple(p.src.locator for p in aff.pairs), tuple(p.dst.locator for p in aff.pairs),
                aff.x_tokens, aff.y_tokens, eps_str=_fmt_frac(eps_ma),
                metadata=dict(comp_meta), claim_id=atom.atom_id, comparability_status=comp_status))
        clip_cands = [p for p in values if p.x_token is not None]
        if clip_cands:
            clip_w = extract_upper_clip_witness(clip_cands, eps_clip, anchor=atom.anchor_value)
            if clip_w is not None:
                obligations.append(FormalObligation(
                    base + ":clip", "contiguous_upper_clip", series,
                    tuple(p.src.locator for p in clip_w.pairs), tuple(p.dst.locator for p in clip_w.pairs),
                    clip_w.x_tokens, clip_w.y_tokens, eps_str=_fmt_frac(eps_clip),
                    bounds={"anchor": atom.anchor_value, "v_tokens": clip_w.v_tokens},
                    metadata=dict(comp_meta), axis_locators=clip_w.axis_locators,
                    claim_id=atom.atom_id, comparability_status=comp_status))
    return tuple(obligations)


def lower_duplicate(atom):
    if not atom.values_a:
        raise ValueError("E_DUPLICATE_EMPTY_VECTOR")
    for left, right in zip(atom.values_a, atom.values_b):
        if left.locator.raw_token != right.locator.raw_token:
            raise ValueError("E_DUPLICATE_EXACT_EQUALITY_REQUIRED")
    witness = extract_duplicate_witness(atom.values_a, atom.values_b)
    if witness is None:
        raise ValueError("E_DUPLICATE_EXACT_EQUALITY_REQUIRED")
    return FormalObligation(
        atom.atom_id + ":duplicate", "duplicate_vector", atom.col_a,
        witness.src_locators, witness.dst_locators, witness.x_tokens, witness.y_tokens,
        metadata={"col_b": atom.col_b, "shared_rows": atom.shared_rows, "exact_digest": witness.exact_digest},
        claim_id=atom.atom_id, comparability_status="ESTABLISHED")


def lower_obligations(sparse=(), duplicates=(), clearances=()):
    del clearances
    result = []
    for atom in sparse:
        result.extend(lower_sparse(atom))
    result.extend(lower_duplicate(atom) for atom in duplicates)
    return tuple(result)
