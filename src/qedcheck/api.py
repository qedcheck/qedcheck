import importlib
from importlib import metadata
import json
import os
from pathlib import Path, PurePosixPath
import tempfile
from typing import Any, Mapping, Protocol, Sequence

from .core.bundle import build_zero_trust_bundle, run_bundle_verifier, write_bundle
from .core.manifest import parse_and_validate_manifest
from .core.obligations import (MAX_FORMAL_OBLIGATIONS, compile_formal_obligations,
                               obligations_from_atoms, validate_solver_receipt)
from .core.schema import (CertificationResult, ClaimOutcome, ForensicTier, ProbeResult,
                          RevisionStatus, SealedCorpus, SolverReceipt, SolverState)

_REV_ORDER = (RevisionStatus.RETRACTED, RevisionStatus.EOC, RevisionStatus.CORRECTED, RevisionStatus.OTHER)
MODEL_REFUTATION_FAMILIES = frozenset({
    "affine", "affine_helly3", "helly3_affine", "monotone", "monotone_inversion",
    "clip", "contiguous_upper_clip", "bound_gap", "interval_gap", "int_ineq_refutation",
    "grim", "grim_inconsistency", "linear_sum", "marginal_sum", "farkas_sum",
})
_DUPLICATE_FAMILIES = frozenset({"duplicate", "duplicate_vector"})


class ProbePack(Protocol):
    pack_id: str
    def probe(self, corpus: SealedCorpus) -> ProbeResult: ...


_PROBE_PACKS: dict[str, ProbePack] = {}


def register_probe_pack(pack: ProbePack, *, replace: bool = False) -> None:
    pack_id = getattr(pack, "pack_id", "")
    if not pack_id or not callable(getattr(pack, "probe", None)):
        raise ValueError("E_INVALID_PROBE_PACK")
    if pack_id in _PROBE_PACKS and not replace:
        raise ValueError("E_PROBE_PACK_ALREADY_REGISTERED:" + pack_id)
    _PROBE_PACKS[pack_id] = pack


_BUILTIN_PACKS = (("bio_ooxml_jats_pdb", "qedcheck.probes.bio_ooxml_jats_pdb", "BioOoxmlJatsPdbProbePack"),
                  ("arxiv_tex_math", "qedcheck.probes.arxiv_tex_math", "ArxivTexMathProbePack"),
                  ("pdf_forensics", "qedcheck.probes.pdf_forensics", "PdfForensicsProbePack"))
_BIO_EXTS = (".xlsx", ".xlsm", ".docx", ".xml", ".xml.gz", ".nxml", ".jats", ".cif", ".pdb")
_ARXIV_EXTS = (".tex", ".bib", ".csv", ".eps", ".pdf")
_PDF_EXTS = (".pdf", ".pdf_pages.txt", ".pdf_vectors.json")


def _discover_pack_entries() -> dict[str, tuple[ProbePack, str]]:
    discovered: dict[str, tuple[ProbePack, str]] = {pid: (p, "registered") for pid, p in _PROBE_PACKS.items()}
    eps = metadata.entry_points()
    for entry in (eps.select(group="qedcheck.probes") if hasattr(eps, "select") else eps.get("qedcheck.probes", ())):
        if entry.name not in discovered:
            obj = entry.load()
            pack = obj() if isinstance(obj, type) or (callable(obj) and not hasattr(obj, "probe")) else obj
            builtin = any(entry.name == pid and type(pack).__name__ == cls and type(pack).__module__.startswith(mod)
                          for pid, mod, cls in _BUILTIN_PACKS)
            discovered[entry.name] = (pack, "builtin" if builtin else "entrypoint")
    for pack_id, mod_name, cls_name in _BUILTIN_PACKS:
        if pack_id not in discovered:
            try:
                module = importlib.import_module(mod_name)
            except ModuleNotFoundError as exc:
                if exc.name not in {"qedcheck.probes", mod_name}:
                    raise
            else:
                pack = getattr(module, cls_name)()
                discovered[pack.pack_id] = (pack, "builtin")
    return discovered

def discover_probe_packs() -> dict[str, ProbePack]:
    return {pid: pack for pid, (pack, _) in _discover_pack_entries().items()}

def list_probe_packs() -> list[dict[str, str]]:
    return [{"pack_id": pid, "class": type(pack).__name__, "module": type(pack).__module__, "origin": origin}
            for pid, (pack, origin) in sorted(_discover_pack_entries().items())]

def select_probe_packs(corpus: SealedCorpus, *, pack_selector: str | Sequence[str] = "auto") -> tuple[str, ...]:
    packs = discover_probe_packs()
    raw = ([p.strip() for p in pack_selector.split(",") if p.strip()] or [""]
           if isinstance(pack_selector, str) else [str(x).strip() for x in pack_selector])
    if raw == ["all"]:
        return tuple(sorted(packs))
    if raw == ["auto"]:
        names = [PurePosixPath(p).name.casefold() for p in corpus.artifacts]
        has_rel = bool((corpus.manifest or {}).get("relations"))
        fallback = ("arxiv_tex_math",) if "arxiv_tex_math" in packs else ((sorted(packs)[0],) if packs else ())
        if not names and not has_rel:
            return fallback
        arx = any(n.endswith(_ARXIV_EXTS) or n == "claims.json" or n.endswith(("_claims.json", "citations_metadata.json", "openalex.json")) for n in names)
        picked = [pid for pid in sorted(packs) if (
            arx if pid == "arxiv_tex_math" and not callable(getattr(packs[pid], "supports_corpus", None))
            else (not callable(sup := getattr(packs[pid], "supports_corpus", None)) or bool(sup(corpus))))]
        return tuple(picked) if picked else fallback
    for name in raw:
        if name not in packs: raise ValueError("E_UNKNOWN_PROBE_PACK:" + name)
    return tuple(dict.fromkeys(raw))


def ingest(artifacts: Mapping[str, bytes], *, manifest_bytes: bytes | None = None) -> SealedCorpus:
    sealed = dict(artifacts)
    for name, raw in sealed.items():
        path = PurePosixPath(name)
        if (not path.parts or path.is_absolute() or path.as_posix() != name
                or ".." in path.parts or "\\" in name or ":" in name):
            raise ValueError("E_UNSAFE_ARTIFACT_PATH")
        if not isinstance(raw, bytes):
            raise TypeError("E_ARTIFACT_BYTES_REQUIRED")
    manifest: dict[str, Any] = {}
    raw_manifest_bytes: bytes | None = None
    if manifest_bytes is not None:
        normalized, manifest_sha256 = parse_and_validate_manifest(manifest_bytes, sealed)
        manifest = {**normalized, "manifest_sha256": manifest_sha256}
        raw_manifest_bytes = bytes(manifest_bytes)
    return SealedCorpus(artifacts=sealed, manifest=manifest, manifest_bytes=raw_manifest_bytes)


def _aggregate_revisions(atoms: tuple[Any, ...], packs: list[ProbeResult],
                         top_meta: Mapping[str, Any] | None = None) -> tuple[RevisionStatus, list[dict[str, Any]]]:
    statuses, events, seen = set(), [], set()
    for meta in [*(p.metadata for p in packs), *([top_meta] if isinstance(top_meta, Mapping) else ())]:
        if not isinstance(meta, Mapping):
            continue
        if raw_rev := meta.get("revision_status"):
            try:
                rev = RevisionStatus(str(raw_rev).upper())
                if rev != RevisionStatus.NONE:
                    statuses.add(rev)
            except ValueError:
                pass
        for ev in meta.get("official_events") or ():
            if (key := json.dumps(ev, sort_keys=True)) not in seen:
                seen.add(key)
                events.append(dict(ev))
    for atom in atoms:
        if atom.tier != ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM:
            continue
        ev_type = ("CORRECTION" if atom.atom_kind == "COORDINATE_REVISION"
                   else str(atom.metrics.get("event_type") or atom.payload.get("event_type") or "").upper())
        rev = {"RETRACTION": RevisionStatus.RETRACTED, "EOC": RevisionStatus.EOC,
               "CORRECTION": RevisionStatus.CORRECTED, "OTHER": RevisionStatus.OTHER}.get(ev_type)
        if rev is None:
            txt = f"{ev_type} {atom.metrics.get('relation', '')} {atom.metrics.get('type', '')}".casefold()
            rev = (RevisionStatus.RETRACTED if "retract" in txt or "withdraw" in txt
                   else RevisionStatus.EOC if "concern" in txt or "eoc" in txt
                   else RevisionStatus.CORRECTED if any(k in txt for k in ("correct", "errat", "corrigend", "addend"))
                   else RevisionStatus.OTHER)
        statuses.add(rev)
        if not any(e.get("atom_id") == atom.atom_id for e in events):
            events.append({"atom_id": atom.atom_id, "atom_kind": atom.atom_kind,
                           "event_type": ev_type or "OTHER", "source": atom.metrics.get("source", "")})
    return next((s for s in _REV_ORDER if s in statuses), RevisionStatus.NONE), events


def probe(corpus: SealedCorpus, *, probe_packs: str | Sequence[str] = ("bio_ooxml_jats_pdb",),
          extra_packs: Sequence[ProbePack] = ()) -> ProbeResult:
    packs = discover_probe_packs()
    pack_ids = (select_probe_packs(corpus, pack_selector=probe_packs)
                if isinstance(probe_packs, str) or tuple(probe_packs) in {("auto",), ("all",)} else tuple(probe_packs))
    selected = []
    for pack_id in pack_ids:
        if pack_id not in packs:
            raise ValueError("E_UNKNOWN_PROBE_PACK:" + pack_id)
        selected.append(packs[pack_id])
    selected.extend(extra_packs)
    results = []
    for pack in selected:
        result = pack.probe(corpus)
        if not isinstance(result, ProbeResult):
            raise ValueError("E_STRUCTURED_PROBE_RESULT_REQUIRED")
        results.append(result)
    atoms = tuple(atom for result in results for atom in result.atoms)
    rev_status, official_events = _aggregate_revisions(atoms, results)
    clearances = [c for res in results if isinstance(res.metadata, Mapping)
                  for c in (res.metadata.get("benign_clearances") or ())]
    return ProbeResult(
        pack_id="+".join(result.pack_id for result in results), atoms=atoms,
        obligations=tuple(item for result in results for item in result.obligations),
        solver_receipts=tuple(item for result in results for item in result.solver_receipts),
        metadata={"packs": [result.to_dict() for result in results], "benign_clearances": clearances,
                  "revision_status": rev_status.value, "official_events": official_events})


def _tier_candidates(metadata: Any) -> set[ForensicTier]:
    found: set[ForensicTier] = set()
    if not isinstance(metadata, Mapping):
        return found
    for raw in (metadata.get("tier"), *((metadata.get("modality_tiers") or {}).values()
                                          if isinstance(metadata.get("modality_tiers"), Mapping) else ())):
        if raw is not None:
            try: found.add(ForensicTier(raw))
            except (TypeError, ValueError): pass
    return found

def _base_tier(corpus: SealedCorpus, result: ProbeResult) -> ForensicTier:
    if not corpus.artifacts and not result.atoms:
        return ForensicTier.T0_NO_DATA_OR_EMPTY
    candidates = {atom.tier for atom in result.atoms} | _tier_candidates(result.metadata)
    if isinstance(result.metadata, Mapping):
        for pack in result.metadata.get("packs") or ():
            if isinstance(pack, Mapping): candidates |= _tier_candidates(pack.get("metadata"))
    for tier in (ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE,
                 ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM, ForensicTier.T3_EXPLAINED_BENIGN_PATTERN,
                 ForensicTier.T1_NO_OBSERVABLE_ANOMALY, ForensicTier.T0_NO_DATA_OR_EMPTY):
        if tier in candidates: return tier
    return ForensicTier.T1_NO_OBSERVABLE_ANOMALY


def _evaluate_claim_outcomes(probe_result: ProbeResult, obligations: tuple[Any, ...], compiled: Any,
                             *, mode: str, integrity_ok: bool, formal_pass: bool,
                             solvers: Mapping[str, Any]) -> list[ClaimOutcome]:
    deferred = set(compiled.deferred_obligation_ids)
    compiled_obs = list(getattr(compiled, "compiled_obligations", ()))
    t5_ids = {a.atom_id for a in probe_result.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY}

    def owner(ob_claim_id: str, ob_id: str) -> str:
        if ob_claim_id:
            return ob_claim_id
        if ob_id in t5_ids:
            return ob_id
        prefix = ob_id.split(":", 1)[0]
        return prefix if prefix in t5_ids else ob_id

    outcomes: list[ClaimOutcome] = []
    for atom in probe_result.atoms:
        if atom.tier != ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY:
            continue
        cid = str(atom.payload.get("claim_id") or atom.atom_id)
        atom_comp = str(atom.payload.get("comparability_status") or atom.metrics.get("comparability_status")
                        or (atom.payload.get("comparability") or {}).get("status") or "ESTABLISHED").upper()
        obs = [ob for ob in obligations if owner(ob.claim_id, ob.obligation_id) == cid]
        comp_states = {atom_comp} | {str(getattr(ob, "comparability_status", "ESTABLISHED") or "ESTABLISHED").upper() for ob in obs}
        comp = ("REFUSED" if "REFUSED" in comp_states else "CONTESTED" if "CONTESTED" in comp_states
                else atom_comp if atom_comp != "ESTABLISHED"
                else next((s for s in sorted(comp_states) if s != "ESTABLISHED"), "ESTABLISHED"))
        comp_obs = [r for r in compiled_obs if owner(str(r.get("claim_id") or ""), str(r.get("obligation_id") or "")) == cid]
        refs = [r for r in comp_obs if compiled.smt_expected.get(r["theorem_name"] + ".smt2") == "unsat"]
        model_refs = [r for r in refs if str(r.get("family") or "").lower() in MODEL_REFUTATION_FAMILIES]
        dup_refs = [r for r in refs if str(r.get("family") or "").lower() in _DUPLICATE_FAMILIES]
        if comp != "ESTABLISHED":
            fstatus, ctier = "BLOCKED_COMPARABILITY", atom.tier
        elif any(ob.obligation_id in deferred for ob in obs):
            fstatus, ctier = "FORMAL_BUDGET_EXCEEDED", atom.tier
        elif not refs:
            fstatus, ctier = ("NOT_REQUIRED" if not obs else "NO_REFUTATION_WITNESS"), atom.tier
        elif mode != "docker_formal":
            fstatus, ctier = "NOT_RUN", atom.tier
        elif not (integrity_ok and formal_pass and all(
                solvers.get(r["theorem_name"] + ".smt2", {}).get("z3") == "unsat"
                and solvers.get(r["theorem_name"] + ".smt2", {}).get("cvc5") == "unsat" for r in refs)):
            fstatus, ctier = "FAILED", atom.tier
        elif model_refs:
            fstatus, ctier = "REFUTED", ForensicTier.T6_DECLARED_MODELS_REFUTED
        elif dup_refs:
            fstatus, ctier = "DUPLICATE_EQUALITY_PROVED", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
        else:
            fstatus, ctier = "VERIFIED_NON_MODEL", atom.tier
        outcomes.append(ClaimOutcome(
            claim_id=cid, atom_id=atom.atom_id, atom_kind=atom.atom_kind, tier=ctier, comparability_status=comp,
            formal_status=fstatus, obligation_ids=tuple(ob.obligation_id for ob in obs),
            detail=f"comparability={comp}; formal_status={fstatus}"))
    return outcomes


def certify_and_verify(corpus: SealedCorpus, probe_result: ProbeResult, *,
                       mode: str = "integrity", out_dir: str | os.PathLike[str] | None = None,
                       docker_image: str = "qedcheck-lean:v1",
                       max_obligations: int = MAX_FORMAL_OBLIGATIONS) -> CertificationResult:
    if mode not in {"integrity", "docker_formal"}:
        raise ValueError("E_UNKNOWN_CERTIFICATION_MODE:" + mode)
    if not isinstance(max_obligations, int) or isinstance(max_obligations, bool) or max_obligations < 0:
        raise ValueError("max_obligations must be a nonnegative integer")
    if max_obligations > MAX_FORMAL_OBLIGATIONS:
        raise ValueError("E_FORMAL_BUDGET_EXCEEDS_HARD_CAP")
    for receipt in probe_result.solver_receipts:
        validate_solver_receipt(receipt)
    obligations = tuple(probe_result.obligations or obligations_from_atoms(probe_result.atoms))
    compiled = compile_formal_obligations(obligations, max_obligations=max_obligations)
    rev_status, official_events = _aggregate_revisions(probe_result.atoms, [], probe_result.metadata)
    m_sha = str((corpus.manifest or {}).get("manifest_sha256") or "")
    pre_outcomes = _evaluate_claim_outcomes(probe_result, obligations, compiled,
                                            mode="integrity", integrity_ok=False, formal_pass=False, solvers={})
    bundle = build_zero_trust_bundle(corpus, probe_result, compiled, docker_image=docker_image,
                                     claim_outcomes=pre_outcomes, revision_status=rev_status.value,
                                     official_events=official_events, manifest_sha256=m_sha)
    if not m_sha and "MANIFEST.json" in bundle:
        m_sha = str(json.loads(bundle["MANIFEST.json"].decode("utf-8"))["manifest_sha256"])
    temporary = tempfile.TemporaryDirectory(prefix="qedcheck-") if out_dir is None else None
    root = Path(temporary.name) if temporary is not None else Path(out_dir)
    try:
        write_bundle(bundle, root)
        integrity = run_bundle_verifier(root)
        formal = run_bundle_verifier(root, docker=True) if mode == "docker_formal" and integrity.returncode == 0 else None
        formal_pass, solvers, mutation, formal_replay = False, {}, "", ""
        if formal is not None and formal.returncode == 0:
            summary = json.loads(formal.stdout.strip().splitlines()[-1])
            solvers, mutation, formal_replay = summary.get("solvers", {}), summary.get("mutation", ""), summary.get("formal_replay", "")
            formal_pass = (formal_replay == "PASS" and mutation == "REJECTED" and set(solvers) == set(compiled.smt_expected)
                           and all(solvers[n].get("z3") == e and solvers[n].get("cvc5") == e for n, e in compiled.smt_expected.items()))
        base_tier = _base_tier(corpus, probe_result)
        final_outcomes = _evaluate_claim_outcomes(
            probe_result, obligations, compiled, mode=mode,
            integrity_ok=(integrity.returncode == 0), formal_pass=formal_pass, solvers=solvers)
        tier = (ForensicTier.T6_DECLARED_MODELS_REFUTED
                if base_tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
                and any(co.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED for co in final_outcomes) else base_tier)
        receipts = list(probe_result.solver_receipts)
        for oid, verdicts in solvers.items():
            for solver in ("z3", "cvc5"):
                verdict = str(verdicts.get(solver, "NOT_RUN"))
                receipts.append(SolverReceipt(solver=solver, state=SolverState(verdict.upper()), obligation_id=oid, expected=verdict))
        compliance_summary = (
            f"Under declared check families, {len(final_outcomes)} independently verifiable mathematical or citation "
            f"discrepancy claim(s) were evaluated (formal_verified={formal_pass}; reproducible via offline verify.py bundle); "
            "no determination of author motive is asserted."
        )
        shared_meta = {
            "revision_status": rev_status.value, "official_events": official_events,
            "claim_outcomes": [co.to_dict() for co in final_outcomes],
            "formal_budget_exceeded": compiled.formal_budget_exceeded,
            "deferred_obligation_ids": list(compiled.deferred_obligation_ids),
            "manifest_sha256": m_sha, "formal_replay": formal_replay, "mutation": mutation,
            "compliance_summary": compliance_summary,
        }
        cert_result_path = ""
        if out_dir is not None:
            resolved_root = root.resolve()
            cert_path = resolved_root.parent / f"{resolved_root.name}.certification_result.json"
            cert_result_path = str(cert_path)
            cert_payload = {"schema": "QEDCHECK_CERTIFICATION_RESULT_V1", "bundle_dir": str(root),
                            "mode": mode, "tier": tier.value, "integrity_passed": integrity.returncode == 0,
                            "formal_verified": formal_pass, **shared_meta}
            cert_path.write_bytes((json.dumps(cert_payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8"))
        return CertificationResult(
            tier=tier, integrity_passed=integrity.returncode == 0, formal_verified=formal_pass,
            solver_receipts=tuple(receipts), bundle_dir=str(root) if out_dir is not None else "",
            details={"mode": mode, "integrity_stdout": integrity.stdout, "integrity_stderr": integrity.stderr,
                     "formal_stdout": formal.stdout if formal else "", "formal_stderr": formal.stderr if formal else "",
                     "certification_result_path": cert_result_path, "obligation_scales": dict(compiled.obligation_scales), **shared_meta})
    finally:
        if temporary is not None:
            temporary.cleanup()
