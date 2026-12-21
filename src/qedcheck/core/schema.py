from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
import json
from typing import Any


class ForensicTier(str, Enum):
    T0_NO_DATA_OR_EMPTY = "T0_NO_DATA_OR_EMPTY"
    T1_NO_OBSERVABLE_ANOMALY = "T1_NO_OBSERVABLE_ANOMALY"
    T2_OFFICIAL_REVISION_OR_ERRATUM = "T2_OFFICIAL_REVISION_OR_ERRATUM"
    T3_EXPLAINED_BENIGN_PATTERN = "T3_EXPLAINED_BENIGN_PATTERN"
    T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE = "T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE"
    T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY = "T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY"
    T6_DECLARED_MODELS_REFUTED = "T6_DECLARED_MODELS_REFUTED"


class SolverState(str, Enum):
    SAT = "SAT"
    UNSAT = "UNSAT"
    UNKNOWN = "UNKNOWN"
    ENVIRONMENT_OBSTACLE = "ENVIRONMENT_OBSTACLE"
    NOT_RUN = "NOT_RUN"


class RevisionStatus(str, Enum):
    NONE = "NONE"
    CORRECTED = "CORRECTED"
    EOC = "EOC"
    RETRACTED = "RETRACTED"
    OTHER = "OTHER"


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if is_dataclass(value):
        return {item.name: _jsonable(getattr(value, item.name)) for item in fields(value)}
    return value


class JsonRecord:
    def to_dict(self) -> dict[str, Any]:
        return _jsonable(self)


def canonical_json(obj: Any) -> str:
    value = obj.to_dict() if isinstance(obj, JsonRecord) else _jsonable(obj)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)


@dataclass(frozen=True)
class SourceLocator(JsonRecord):
    artifact_id: str
    rel_path: str
    sha256: str
    extractor_id: str = "ooxml_cell_v1"
    member: str = ""
    member_sha256: str = ""
    coord: str = ""
    series_key: str = ""
    raw_token: str = ""
    locator_extra: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class EvidenceAtom(JsonRecord):
    atom_id: str
    atom_kind: str
    tier: ForensicTier = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    locators: tuple[SourceLocator, ...] = ()
    dst_locators: tuple[SourceLocator, ...] = ()
    metrics: dict[str, Any] = field(default_factory=dict)
    basis: str = "unknown"
    untested_models: tuple[str, ...] = ()
    payload: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.basis not in {"fact", "inference", "unknown"}:
            raise ValueError("E_INVALID_EVIDENCE_BASIS")


@dataclass(frozen=True)
class BenignClearance(JsonRecord):
    clearance_id: str
    mechanism: str
    src_locators: tuple[SourceLocator, ...] = ()
    dst_locators: tuple[SourceLocator, ...] = ()
    sample_pairs: tuple[Any, ...] = ()
    evidence_note: str = ""


@dataclass(frozen=True)
class ModelSpec(JsonRecord):
    model_id: str
    family: str
    declaration: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FormalObligation(JsonRecord):
    obligation_id: str
    family: str
    series_key: str
    src_locators: tuple[SourceLocator, ...] = ()
    dst_locators: tuple[SourceLocator, ...] = ()
    x_tokens: tuple[str, ...] = ()
    y_tokens: tuple[str, ...] = ()
    eps_str: str = "1/1000"
    bounds: Any = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    axis_locators: tuple[SourceLocator, ...] = ()
    claim_id: str = ""
    comparability_status: str = "ESTABLISHED"
    model_origin: str = "AUDIT_PREREGISTERED"


@dataclass(frozen=True)
class SealedCorpus(JsonRecord):
    artifacts: dict[str, bytes]
    manifest: dict[str, Any] = field(default_factory=dict)
    manifest_bytes: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        from hashlib import sha256
        return {
            "artifacts": {
                name: {"sha256": sha256(raw).hexdigest(), "size": len(raw)}
                for name, raw in sorted(self.artifacts.items())
            },
            "manifest": _jsonable(self.manifest),
        }


@dataclass(frozen=True)
class SolverReceipt(JsonRecord):
    solver: str
    state: SolverState
    obligation_id: str = ""
    expected: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.state, SolverState):
            object.__setattr__(self, "state", SolverState(str(self.state).upper()))


@dataclass(frozen=True)
class ProbeResult(JsonRecord):
    pack_id: str
    atoms: tuple[EvidenceAtom, ...] = ()
    obligations: tuple[FormalObligation, ...] = ()
    solver_receipts: tuple[SolverReceipt, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FarkasCertificate(JsonRecord):
    cert_id: str
    atom_id: str
    side: str
    locators: tuple[SourceLocator, SourceLocator, SourceLocator]
    dst_locators: tuple[SourceLocator, SourceLocator, SourceLocator]
    x_tokens: tuple[str, str, str]
    y_tokens: tuple[str, str, str]
    lambda_1: str
    lambda_2: str
    lambda_3: str
    eps: str
    gap: str
    margin: str


@dataclass(frozen=True)
class ClaimOutcome(JsonRecord):
    claim_id: str
    atom_id: str
    atom_kind: str
    tier: ForensicTier
    comparability_status: str = "ESTABLISHED"
    formal_status: str = "NOT_REQUIRED"
    obligation_ids: tuple[str, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.tier, ForensicTier):
            object.__setattr__(self, "tier", ForensicTier(self.tier))


@dataclass(frozen=True)
class CompiledFormalPackage(JsonRecord):
    scale_power: int
    scale_int: str
    smt_files: dict[str, str]
    smt_expected: dict[str, str]
    farkas_certificates: tuple[FarkasCertificate, ...]
    lean_toolchain: str
    lakefile_source: str
    lean_core_source: str
    lean_instances_source: str
    lean_check_axioms_source: str
    lean_expected_theorems: tuple[str, ...]
    lean_mutation_source: str | None
    lean_mutation_note: str
    obligation_scales: dict[str, int] = field(default_factory=dict)
    formal_budget_exceeded: bool = False
    deferred_obligation_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class CertificationResult(JsonRecord):
    tier: ForensicTier
    integrity_passed: bool
    formal_verified: bool = False
    solver_receipts: tuple[SolverReceipt, ...] = ()
    bundle_dir: str = ""
    details: dict[str, Any] = field(default_factory=dict)
