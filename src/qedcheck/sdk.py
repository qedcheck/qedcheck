from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Any

from .api import _base_tier, certify_and_verify, ingest
from .core.extractors import extract_token
from .core.neutrality import check_lexical_neutrality
from .core.obligations import _FAMILIES
from .core.schema import (EvidenceAtom, ForensicTier, FormalObligation, JsonRecord, ProbeResult,
                          SealedCorpus, SourceLocator, canonical_json)

_PACK_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_T5_T6 = frozenset({ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T6_DECLARED_MODELS_REFUTED})


def _safe_text(value: Any) -> str:
    text = str(value)
    return text if not check_lexical_neutrality(text) else f"[redacted:{sha256(text.encode('utf-8')).hexdigest()[:12]}]"


def _safe_error(prefix: str, exc: Exception) -> str:
    detail = _safe_text(str(exc))
    return f"{prefix}: {type(exc).__name__}: {detail}" if detail else f"{prefix}: {type(exc).__name__}"


def _require_neutral(obj: Any) -> None:
    if violations := check_lexical_neutrality(canonical_json(obj)):
        raise ValueError(f"E_LEXICAL_NEUTRALITY:{len(violations)}")


def make_line_locator(rel_path: str, raw_bytes: bytes, line_no: int, *, start_col: int | None = None,
                      end_col: int | None = None, extractor_id: str = "code_line_v1",
                      series_key: str = "") -> SourceLocator:
    """Construct and round-trip verify a line or span SourceLocator against raw_bytes."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("E_ARTIFACT_BYTES_REQUIRED")
    if isinstance(line_no, bool) or not isinstance(line_no, int):
        raise ValueError("E_TEX_COORD_INVALID")
    if (start_col is None) != (end_col is None):
        raise ValueError("E_LINE_COL_PAIR_REQUIRED")
    if start_col is not None and any(isinstance(v, bool) or not isinstance(v, int) for v in (start_col, end_col)):
        raise ValueError("E_TEX_COORD_INVALID")
    coord = f"L{line_no}" if start_col is None else f"L{line_no}@{start_col}:{end_col}"
    digest = sha256(raw_bytes).hexdigest()
    probe_loc = SourceLocator(rel_path, rel_path, digest, extractor_id, coord=coord, series_key=series_key)
    raw_token = extract_token(raw_bytes, probe_loc)
    locator = SourceLocator(rel_path, rel_path, digest, extractor_id, coord=coord, series_key=series_key, raw_token=raw_token)
    if extract_token(raw_bytes, locator) != raw_token:
        raise ValueError("E_LOCATOR_ROUNDTRIP_MISMATCH")
    return locator


def make_atom(atom_id: str, atom_kind: str, *, tier: ForensicTier = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
              locators: Sequence[SourceLocator] = (), dst_locators: Sequence[SourceLocator] = (),
              metrics: Mapping[str, Any] | None = None, payload: Mapping[str, Any] | None = None,
              basis: str = "fact") -> EvidenceAtom:
    """Create a lexically neutral EvidenceAtom with claim_id populated in payload."""
    payload_dict = dict(payload or {})
    if not payload_dict.get("claim_id"):
        payload_dict["claim_id"] = atom_id
    atom = EvidenceAtom(atom_id=atom_id, atom_kind=atom_kind, tier=tier, locators=tuple(locators),
                        dst_locators=tuple(dst_locators), metrics=dict(metrics or {}), basis=basis, payload=payload_dict)
    _require_neutral(atom)
    return atom


def make_obligation(obligation_id: str, family: str, series_key: str, *, src_locators: Sequence[SourceLocator] = (),
                    dst_locators: Sequence[SourceLocator] = (), x_tokens: Sequence[str] | None = None,
                    y_tokens: Sequence[str] | None = None, eps_str: str = "0", bounds: Any = (),
                    claim_id: str = "", metadata: Mapping[str, Any] | None = None,
                    axis_locators: Sequence[SourceLocator] = (), comparability_status: str = "ESTABLISHED",
                    model_origin: str = "AUDIT_PREREGISTERED") -> FormalObligation:
    """Create a FormalObligation targeting one of the built-in Lean 4 + SMT families."""
    norm_family = _FAMILIES.get(str(family).lower())
    if norm_family is None:
        raise ValueError("E_UNKNOWN_OBLIGATION_FAMILY:" + str(family))
    src, dst = tuple(src_locators), tuple(dst_locators)
    xs = tuple(str(x) for x in x_tokens) if x_tokens is not None else tuple(loc.raw_token for loc in src)
    ys = tuple(str(y) for y in y_tokens) if y_tokens is not None else tuple(loc.raw_token for loc in dst)
    obligation = FormalObligation(
        obligation_id=obligation_id, family=norm_family, series_key=series_key, src_locators=src, dst_locators=dst,
        x_tokens=xs, y_tokens=ys, eps_str=str(eps_str), bounds=bounds, metadata=dict(metadata or {}),
        axis_locators=tuple(axis_locators), claim_id=claim_id or obligation_id,
        comparability_status=comparability_status, model_origin=model_origin)
    _require_neutral(obligation)
    return obligation


@dataclass(frozen=True)
class ComplianceReport(JsonRecord):
    """Machine-verifiable L1-L4 compliance report for a community ProbePack."""
    pack_id: str
    passed: bool
    checks: dict[str, bool]
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"pack_id": self.pack_id, "passed": self.passed, "checks": dict(self.checks), "errors": list(self.errors)}


def _check_locator(loc: Any, corpus: SealedCorpus, label: str, errors: list[str]) -> bool:
    if not isinstance(loc, SourceLocator):
        errors.append(f"locators_verified ({label}): expected SourceLocator, got {type(loc).__name__}")
        return False
    if loc.rel_path not in corpus.artifacts:
        errors.append(f"locators_verified ({label}): missing artifact {_safe_text(loc.rel_path)}")
        return False
    raw = corpus.artifacts[loc.rel_path]
    if loc.sha256 != sha256(raw).hexdigest():
        errors.append(f"locators_verified ({label}): sha256 mismatch for {_safe_text(loc.rel_path)}")
        return False
    try:
        actual = extract_token(raw, loc)
    except Exception as exc:
        errors.append(_safe_error(f"locators_verified ({label})", exc))
        return False
    if actual != loc.raw_token:
        errors.append(f"locators_verified ({label}): raw_token mismatch at {_safe_text(loc.coord)}")
        return False
    return True


def verify_probe_pack_compliance(pack: Any, *, positive_corpus: SealedCorpus | None = None,
                                 negative_corpus: SealedCorpus | None = None) -> ComplianceReport:
    """Verify L1-L4 compliance invariants for a ProbePack without raising on failures."""
    raw_pid, probe_fn = getattr(pack, "pack_id", ""), getattr(pack, "probe", None)
    pack_id = raw_pid if isinstance(raw_pid, str) else ""
    valid_interface = isinstance(raw_pid, str) and bool(_PACK_ID_RE.fullmatch(raw_pid)) and callable(probe_fn)
    errors: list[str] = []
    if not valid_interface:
        errors.append("valid_interface: pack_id must match ^[a-z][a-z0-9_]{1,63}$ and probe(corpus) must be callable")
    empty_corpus = ingest({})
    targets = [("empty", empty_corpus)]
    if positive_corpus is not None:
        targets.append(("positive", positive_corpus))
    if negative_corpus is not None:
        targets.append(("negative", negative_corpus))
    results: dict[str, ProbeResult] = {}
    det_ok = callable(probe_fn)
    if not callable(probe_fn):
        errors.append("deterministic: probe method is not callable")
    else:
        for label, corpus in targets:
            try:
                r1, r2 = probe_fn(corpus), probe_fn(corpus)
                if not isinstance(r1, ProbeResult) or not isinstance(r2, ProbeResult):
                    det_ok = False
                    errors.append(f"deterministic ({label}): probe did not return ProbeResult")
                    continue
                if canonical_json(r1) != canonical_json(r2):
                    det_ok = False
                    errors.append(f"deterministic ({label}): non-identical canonical_json across repeated runs")
                results[label] = r1
            except Exception as exc:
                det_ok = False
                errors.append(_safe_error(f"deterministic ({label})", exc))
    if (empty_res := results.get("empty")) is None:
        empty_ok = False
        errors.append("empty_corpus_t0: probe failed on empty corpus")
    else:
        tier_val = empty_res.metadata.get("tier") if isinstance(empty_res.metadata, Mapping) else None
        tier_ok = (tier_val == ForensicTier.T0_NO_DATA_OR_EMPTY.value if tier_val is not None
                   else _base_tier(empty_corpus, empty_res) == ForensicTier.T0_NO_DATA_OR_EMPTY)
        atoms_t0 = all(getattr(a, "tier", None) == ForensicTier.T0_NO_DATA_OR_EMPTY for a in empty_res.atoms)
        empty_ok = atoms_t0 and empty_res.obligations == () and tier_ok
        if not empty_ok:
            errors.append("empty_corpus_t0: empty corpus must emit no non-T0 atoms/obligations and T0 tier")
    locs_ok = neutral_ok = True
    for label, corpus in targets:
        if (res := results.get(label)) is None:
            locs_ok = neutral_ok = False
            errors.append(f"locators_verified ({label}): no ProbeResult available")
            continue
        try:
            for atom in res.atoms:
                for loc in (*atom.locators, *atom.dst_locators):
                    if not _check_locator(loc, corpus, f"{label}:{getattr(atom, 'atom_id', '')}", errors):
                        locs_ok = False
            for ob in res.obligations:
                for loc in (*ob.src_locators, *ob.dst_locators, *ob.axis_locators):
                    if not _check_locator(loc, corpus, f"{label}:{getattr(ob, 'obligation_id', '')}", errors):
                        locs_ok = False
        except Exception as exc:
            locs_ok = False
            errors.append(_safe_error(f"locators_verified ({label})", exc))
        try:
            if bad := check_lexical_neutrality(canonical_json(res)):
                neutral_ok = False
                errors.append(f"lexical_neutrality ({label}): {len(bad)} prohibited intent term(s) detected")
        except Exception as exc:
            neutral_ok = False
            errors.append(_safe_error(f"lexical_neutrality ({label})", exc))
    if negative_corpus is None:
        neg_ok = True
    elif (neg_res := results.get("negative")) is None:
        neg_ok = False
        errors.append("negative_control_clean: probe failed on negative_corpus")
    else:
        bad_atoms = [a for a in (neg_res.atoms or ()) if getattr(a, "tier", None) in _T5_T6]
        neg_ok = not bad_atoms
        if not neg_ok:
            errors.append(f"negative_control_clean: emitted {len(bad_atoms)} T5/T6 atom(s) on negative_corpus")
    if positive_corpus is None:
        bundle_ok = True
    elif (pos_res := results.get("positive")) is None:
        bundle_ok = False
        errors.append("bundle_integrity: probe failed on positive_corpus")
    else:
        try:
            bundle_ok = bool(certify_and_verify(positive_corpus, pos_res, mode="integrity").integrity_passed)
            if not bundle_ok:
                errors.append("bundle_integrity: certify_and_verify returned integrity_passed=False")
        except Exception as exc:
            bundle_ok = False
            errors.append(_safe_error("bundle_integrity", exc))
    checks = {"valid_interface": valid_interface, "empty_corpus_t0": empty_ok, "deterministic": det_ok,
              "locators_verified": locs_ok, "lexical_neutrality": neutral_ok,
              "negative_control_clean": neg_ok, "bundle_integrity": bundle_ok}
    return ComplianceReport(pack_id=_safe_text(pack_id), passed=all(checks.values()) and not errors,
                            checks=checks, errors=tuple(errors))
