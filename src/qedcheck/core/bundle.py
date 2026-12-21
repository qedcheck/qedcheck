from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from typing import Any, Sequence

from .extractors import EXTRACTORS, index_artifact_members
from .manifest import build_corpus_manifest
from .neutrality import check_lexical_neutrality
from .obligations import verify_farkas_certificate
from .schema import (ClaimOutcome, CompiledFormalPackage, ForensicTier, ProbeResult,
                     SealedCorpus, canonical_json)
from .verify_template import build_verify_template


def _json(value: Any) -> bytes:
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def _safe_path(name: str) -> str:
    path = PurePosixPath(name)
    if (not path.parts or path.is_absolute() or path.as_posix() != name
            or any(part in {".", ".."} for part in path.parts)
            or "\\" in name or ":" in name):
        raise ValueError("E_UNSAFE_BUNDLE_PATH")
    return name


def _collect_clearances(probe_result: ProbeResult) -> list[dict[str, Any]]:
    raw_items: list[dict[str, Any]] = []
    seen: set[str] = set()
    meta = probe_result.metadata if isinstance(probe_result.metadata, dict) else {}
    sources = [meta.get("benign_clearances") or ()]
    for pack in meta.get("packs") or ():
        if isinstance(pack, dict):
            sources.append((pack.get("metadata") or {}).get("benign_clearances") or ())
    for group in sources:
        for item in group:
            rec = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            src_locs = list(rec.get("src_locators", ()))
            dst_locs = list(rec.get("dst_locators", ()))
            samples = list(rec.get("sample_pairs", ()))
            digest = sha256(canonical_json({"src": src_locs, "dst": dst_locs}).encode("utf-8")).hexdigest()
            entry = {
                "clearance_id": str(rec.get("clearance_id") or digest[:16]),
                "mechanism": str(rec.get("mechanism") or ""),
                "src_locators": src_locs,
                "dst_locators": dst_locs,
                "sample_pairs": samples,
                "evidence_note": str(rec.get("evidence_note") or ""),
                "src_count": len(src_locs),
                "dst_count": len(dst_locs),
                "pair_count": len(samples),
                "locator_digest": digest,
            }
            cid = entry["clearance_id"]
            if cid not in seen:
                seen.add(cid)
                raw_items.append(entry)
    return raw_items


def _collect_comparability(probe_result: ProbeResult, obligations: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    witnesses: list[dict[str, Any]] = []
    seen: set[str] = set()
    candidates: list[Any] = []
    meta = probe_result.metadata if isinstance(probe_result.metadata, dict) else {}
    candidates.extend(meta.get("comparability_witnesses") or ())
    for atom in probe_result.atoms:
        if isinstance(atom.payload, dict) and atom.payload.get("comparability"):
            candidates.append(atom.payload["comparability"])
    for ob in probe_result.obligations:
        if isinstance(ob.metadata, dict) and ob.metadata.get("comparability"):
            candidates.append(ob.metadata["comparability"])
    for item in candidates:
        rec = item.to_dict() if hasattr(item, "to_dict") else dict(item)
        key = canonical_json(rec)
        if key not in seen:
            seen.add(key)
            witnesses.append(rec)
    return witnesses


def _default_claim_outcomes(probe_result: ProbeResult, compiled: CompiledFormalPackage) -> list[dict[str, Any]]:
    deferred = set(compiled.deferred_obligation_ids)
    compiled_obs = list(getattr(compiled, "compiled_obligations", ()))
    all_obs = probe_result.obligations
    t5_ids = {a.atom_id for a in probe_result.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY}

    def owner(ob_claim_id: str, ob_id: str) -> str:
        if ob_claim_id:
            return ob_claim_id
        if ob_id in t5_ids:
            return ob_id
        prefix = ob_id.split(":", 1)[0]
        return prefix if prefix in t5_ids else ob_id

    outcomes: list[dict[str, Any]] = []
    for atom in probe_result.atoms:
        if atom.tier != ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY:
            continue
        cid = str(atom.payload.get("claim_id") or atom.atom_id)
        atom_comp = str(atom.payload.get("comparability_status") or atom.metrics.get("comparability_status")
                        or (atom.payload.get("comparability") or {}).get("status") or "ESTABLISHED").upper()
        obs = [ob for ob in all_obs if owner(ob.claim_id, ob.obligation_id) == cid]
        comp_states = {atom_comp} | {str(getattr(ob, "comparability_status", "ESTABLISHED") or "ESTABLISHED").upper() for ob in obs}
        comp = ("REFUSED" if "REFUSED" in comp_states else "CONTESTED" if "CONTESTED" in comp_states
                else atom_comp if atom_comp != "ESTABLISHED"
                else next((s for s in sorted(comp_states) if s != "ESTABLISHED"), "ESTABLISHED"))
        comp_obs = [r for r in compiled_obs if owner(str(r.get("claim_id") or ""), str(r.get("obligation_id") or "")) == cid]
        status = ("BLOCKED_COMPARABILITY" if comp != "ESTABLISHED"
                  else "FORMAL_BUDGET_EXCEEDED" if any(ob.obligation_id in deferred for ob in obs)
                  else "PENDING_VERIFICATION" if comp_obs
                  else "NOT_REQUIRED")
        outcomes.append(ClaimOutcome(
            claim_id=cid, atom_id=atom.atom_id, atom_kind=atom.atom_kind,
            tier=atom.tier, comparability_status=comp, formal_status=status,
            obligation_ids=tuple(ob.obligation_id for ob in obs),
            detail=f"claim_status={status}",
        ).to_dict())
    return outcomes


def render_neutral_report(manifest: dict[str, Any]) -> bytes:
    view = {**manifest, "files": {key: value for key, value in manifest.get("files", {}).items()
                                  if key != "REPORT.md"}}
    claims = (view.get("claim_outcomes") or {}).get("claims") or []
    rows = "".join(f"| `{c.get('claim_id', '')}` | `{c.get('atom_kind', '')}` | `{c.get('formal_status', '')}` |\n" for c in claims)
    tbl = ("\n| Claim | Rule | Formal Status |\n| --- | --- | --- |\n" + rows) if claims else ""
    report = (
        f"# QEDCheck Report\n\n- **Files sealed**: {len(view.get('raw_files') or {})}\n"
        f"- **Evaluated discrepancies**: {len(claims)}\n- **Compiled proof obligations**: {len(view.get('smt_expected') or {})}\n"
        + tbl + "\n<details>\n<summary>Pre-replay manifest JSON (report digest excluded)</summary>\n\n```json\n"
        + _json(view).decode("utf-8") + "```\n</details>\n"
    )
    if check_lexical_neutrality(report):
        raise ValueError("E_LEXICAL_NEUTRALITY")
    return report.encode("utf-8")


def build_zero_trust_bundle(
    corpus: SealedCorpus, probe_result: ProbeResult, compiled: CompiledFormalPackage, *,
    docker_image: str = "qedcheck-lean:v1", claim_outcomes: Sequence[Any] | None = None,
    revision_status: str | None = None, official_events: Sequence[Any] | None = None,
    manifest_sha256: str | None = None,
) -> dict[str, bytes]:
    if set(compiled.smt_files) != set(compiled.smt_expected):
        raise ValueError("E_SMT_INVENTORY_MISMATCH")
    if not all(verify_farkas_certificate(cert) for cert in compiled.farkas_certificates):
        raise ValueError("E_INVALID_FARKAS_CERTIFICATE")
    result: dict[str, bytes] = {}
    raw_records = {}
    for name, raw in sorted(corpus.artifacts.items()):
        _safe_path(name)
        if not isinstance(raw, bytes):
            raise TypeError("E_ARTIFACT_BYTES_REQUIRED")
        result["raw_files/" + name] = raw
        raw_records[name] = {
            "sha256": sha256(raw).hexdigest(),
            "xml_members": {member: digest for member, digest in
                            index_artifact_members(raw, "ooxml_cell_v1").items() if member},
        }
    for name, source in compiled.smt_files.items():
        if not name.endswith(".smt2"):
            raise ValueError("E_SMT_SUFFIX_REQUIRED")
        result["smt2/" + _safe_path(name)] = source.encode("utf-8")
    certs = [cert.to_dict() for cert in compiled.farkas_certificates]
    obligations = list(getattr(compiled, "compiled_obligations", ()))
    clearances = _collect_clearances(probe_result)
    outcomes_list = ([item.to_dict() if hasattr(item, "to_dict") else dict(item) for item in claim_outcomes]
                     if claim_outcomes is not None else _default_claim_outcomes(probe_result, compiled))
    outcomes_payload = {"stage": "pre_formal_snapshot", "claims": outcomes_list}
    comparability = _collect_comparability(probe_result, obligations)
    meta = probe_result.metadata if isinstance(probe_result.metadata, dict) else {}
    rev_status = str(revision_status if revision_status is not None else (meta.get("revision_status") or "NONE"))
    events = list(official_events if official_events is not None else (meta.get("official_events") or ()))
    corpus_dict = corpus.to_dict()
    if corpus.manifest or corpus.manifest_bytes is not None:
        raw_manifest = (
            corpus.manifest_bytes if corpus.manifest_bytes is not None
            else canonical_json({k: v for k, v in corpus.manifest.items() if k != "manifest_sha256"}).encode("utf-8")
        )
    else:
        synth_manifest = build_corpus_manifest(corpus.artifacts)
        raw_manifest = canonical_json(synth_manifest).encode("utf-8")
    result["corpus_manifest.json"] = raw_manifest
    actual_m_sha = sha256(raw_manifest).hexdigest()
    if manifest_sha256 and str(manifest_sha256).lower() != actual_m_sha:
        raise ValueError("E_MANIFEST_SHA256_MISMATCH")
    m_sha = actual_m_sha
    if not corpus.manifest and corpus.manifest_bytes is None:
        corpus_dict["manifest"] = {**synth_manifest, "manifest_sha256": m_sha}

    result["farkas_certificates.json"] = _json(certs)
    result["obligations.json"] = _json(obligations)
    result["clearances.json"] = _json(clearances)
    result["claim_outcomes.json"] = _json(outcomes_payload)
    for name, source in (("lean-toolchain", compiled.lean_toolchain),
                         ("lakefile.lean", compiled.lakefile_source),
                         ("QEDCheckCore.lean", compiled.lean_core_source),
                         ("Instances.lean", compiled.lean_instances_source),
                         ("CheckAxioms.lean", compiled.lean_check_axioms_source)):
        result["lean_proof/" + name] = source.encode("utf-8")
    if compiled.lean_mutation_source is None:
        raise ValueError("E_NEGATIVE_MUTATION_REQUIRED")
    result["lean_proof_mutation/MutatedInstances.lean"] = compiled.lean_mutation_source.encode("utf-8")
    verifier = build_verify_template(docker_image=docker_image).encode("utf-8")
    result["verify.py"] = verifier
    manifest = {
        "schema": "QEDCHECK_ZERO_TRUST_BUNDLE_V1",
        "corpus": corpus_dict, "probe_result": probe_result.to_dict(),
        "raw_files": raw_records, "smt_expected": compiled.smt_expected,
        "scale_power": compiled.scale_power, "scale_int": compiled.scale_int,
        "obligation_scales": dict(compiled.obligation_scales),
        "formal_budget_exceeded": bool(compiled.formal_budget_exceeded),
        "deferred_obligation_ids": list(compiled.deferred_obligation_ids),
        "farkas_certificates": certs, "obligations": obligations,
        "clearances": clearances, "claim_outcomes_stage": "pre_formal_snapshot",
        "claim_outcomes": outcomes_payload,
        "comparability_witnesses": comparability,
        "revision_status": rev_status, "official_events": events,
        "manifest_sha256": m_sha,
        "lean_expected_theorems": list(compiled.lean_expected_theorems),
        "lean_mutation_note": compiled.lean_mutation_note,
        "verifier_sha256": sha256(verifier).hexdigest(),
        "extractor_schemes": sorted(EXTRACTORS),
        "lean_toolchain": compiled.lean_toolchain.strip(), "docker_image": docker_image,
        "hash_contract": "Exact hashes exclude MANIFEST.json itself; integrity is not source authenticity or formal replay.",
    }
    manifest["files"] = {name: sha256(raw).hexdigest() for name, raw in sorted(result.items())}
    manifest = json.loads(_json(manifest))
    result["REPORT.md"] = render_neutral_report(manifest)
    manifest["files"]["REPORT.md"] = sha256(result["REPORT.md"]).hexdigest()
    result["MANIFEST.json"] = _json(manifest)
    generated = {
        "MANIFEST.json", "REPORT.md", "farkas_certificates.json", "obligations.json",
        "clearances.json", "claim_outcomes.json",
        "lean_proof/QEDCheckCore.lean", "lean_proof/Instances.lean",
        "lean_proof/CheckAxioms.lean", "lean_proof_mutation/MutatedInstances.lean",
    }
    for name in generated:
        if check_lexical_neutrality(result[name].decode("utf-8")):
            raise ValueError("E_LEXICAL_NEUTRALITY:" + name)
    return result


def write_bundle(bundle_bytes: dict[str, bytes], out_dir: str | os.PathLike[str]) -> Path:
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    for name, raw in bundle_bytes.items():
        destination = root / _safe_path(name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
    return root


def run_bundle_verifier(out_dir: str | os.PathLike[str], *, docker: bool = False,
                        timeout_s: int = 180) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(Path(out_dir).resolve() / "verify.py")]
    if docker:
        command.append("--docker")
    env = dict(os.environ)
    env["PYTHONPATH"] = ""
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout_s, env=env, check=False)
