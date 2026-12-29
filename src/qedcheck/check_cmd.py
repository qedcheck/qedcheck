from __future__ import annotations

import http.client, json, os, time
from fractions import Fraction
from pathlib import Path, PurePosixPath
from typing import Any

from . import api
from .check_support import (build_check_coverage, collect_sealed_metadata_dois,
                            enrich_artifacts_online, extract_corpus_citation_targets)
from .core.manifest import build_corpus_manifest
from .core.schema import ForensicTier

SAFE_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", ".tox",
    ".agents", "audit-bundle", "qedcheck-bundle",
})
SAFE_EXCLUDED_FILES = frozenset({".env", ".DS_Store", "Thumbs.db"})
MAX_COLLECT_FILES = 2000
MAX_COLLECT_BYTES = 64 * 1024 * 1024


def _safe_rel(name: str) -> str:
    path = PurePosixPath(name)
    if path.is_absolute() or path.as_posix() != name or any(p in {".", ".."} for p in path.parts):
        raise ValueError("E_UNSAFE_ARTIFACT_PATH")
    return name


def collect_safe_dir_files(
    root: Path,
    *,
    max_files: int = MAX_COLLECT_FILES,
    max_bytes: int = MAX_COLLECT_BYTES,
) -> tuple[dict[str, bytes], list[str]]:
    resolved_root = root.resolve()
    artifacts: dict[str, bytes] = {}
    skipped: list[str] = []
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SAFE_EXCLUDED_DIRS and not d.endswith(".bundle"))
        for fname in sorted(filenames):
            if fname in SAFE_EXCLUDED_FILES or fname.startswith(".env.") or fname.endswith(".certification_result.json"):
                skipped.append(fname)
                continue
            full = Path(dirpath) / fname
            if full.is_symlink():
                skipped.append(f"symlink:{fname}")
                continue
            try:
                rel = _safe_rel(full.resolve().relative_to(resolved_root).as_posix())
            except (OSError, ValueError):
                skipped.append(f"outside:{fname}")
                continue
            size = full.stat().st_size
            if len(artifacts) >= max_files or total_bytes + size > max_bytes:
                skipped.append(f"limit:{rel}")
                continue
            artifacts[rel] = full.read_bytes()
            total_bytes += size
    return artifacts, skipped


def _format_atom_location(atom: Any) -> str:
    locs = getattr(atom, "locators", ()) or getattr(atom, "dst_locators", ())
    if locs:
        loc = locs[0]
        return f"{loc.rel_path}:{loc.coord}"
    payload = getattr(atom, "payload", {}) or {}
    if payload.get("rel_path"):
        line = payload.get("line")
        return f"{payload['rel_path']}:L{line}" if line else str(payload["rel_path"])
    metrics = getattr(atom, "metrics", {}) or {}
    if metrics.get("artifact"):
        return str(metrics["artifact"])
    return "(corpus)"


def _fmt_frac(f: Fraction) -> str:
    return str(f.numerator) if f.denominator == 1 else f"{float(f):.4g}"


def _format_atom_message(atom: Any) -> str:
    kind = atom.atom_kind
    m = atom.metrics or {}
    if kind == "GRIM_RATE_INCONSISTENCY":
        return (
            f"Reported {m.get('pct')}% with declared N={m.get('n')} has no integer numerator "
            f"(nearest: {m.get('nearest_low_k')}/{m.get('n')}={m.get('nearest_low_pct')}%, "
            f"{m.get('nearest_high_k')}/{m.get('n')}={m.get('nearest_high_pct')}%)"
        )
    if kind == "GRIM_MEAN_INCONSISTENCY":
        return f"Mean {m.get('mean')} has no integer sum for N={m.get('n')} (tolerance +/-{m.get('half_ulp')})"
    if kind == "STATCHECK_PVALUE_INCONSISTENCY":
        pmin, pmax = m.get("computed_p_min"), m.get("computed_p_max")
        rng = f"[{pmin:.4g}, {pmax:.4g}]" if isinstance(pmin, float) and isinstance(pmax, float) else ""
        return f"{m.get('stat_kind')}({m.get('df')})={m.get('stat_value')}, p {m.get('reported_op')} {m.get('reported_p')} conflicts with recomputed p in {rng}"
    if kind == "TABLE_AVERAGE_DISCREPANCY" and (cnt := int(m.get("count") or 0)) > 0:
        rec_s = _fmt_frac(Fraction(str(m["actual_sum"])) / cnt)
        rep_s = _fmt_frac(Fraction(str(m["expected_value"])) / cnt)
        tol = Fraction(str(m["eps"])) / cnt
        return f"Recomputed average {rec_s} (sum {m.get('actual_sum')}/{cnt}) differs from reported {rep_s} (tol +/-{tol})"
    if kind in {"TABLE_MARGINAL_SUM_DISCREPANCY", "TABLE_PERCENTAGE_SUM_DISCREPANCY"}:
        return f"Recomputed sum {m.get('actual_sum')} differs from reported {m.get('expected_value')} (tol +/-{m.get('eps')})"
    if kind == "RETRACTED_CITATION_REFERENCE":
        return f"Cited DOI {m.get('doi')} is marked retracted"
    if kind == "UNRESOLVED_DOI_404":
        return f"Cited DOI {m.get('doi')} returned 404 (not found in authoritative registry)"
    if kind == "CITATION_METADATA_MISMATCH":
        axes = ", ".join(str(x) for x in (m.get("mismatch_axes") or ()))
        return f"Citation metadata mismatch for DOI {m.get('doi')} ({axes})" if axes else f"Citation metadata mismatch for DOI {m.get('doi')}"
    if kind == "INVALID_OR_PLACEHOLDER_DOI":
        return f"Invalid or placeholder DOI {m.get('raw_doi')!r} ({m.get('reason')})"
    if kind == "UNRESOLVED_COMPILED_CITATION_MARKER":
        return f"Unresolved compiled citation marker {m.get('marker')!r}"
    if kind == "INVALID_OR_UNRESOLVED_ARXIV_ID":
        return f"Invalid arXiv identifier {m.get('arxiv_id')} ({m.get('reason')})"
    if kind == "ANACHRONISTIC_PREPRINT_VENUE":
        return f"Anachronistic arXiv citation year {m.get('year')} (pre-1991)"
    if kind == "DUPLICATE_BIBTEX_KEY":
        return f"Duplicate BibTeX key {m.get('bib_key') or m.get('key')!r}"
    if kind == "CODE_METRIC_DEFAULT_SUCCESS_BIAS":
        return f"Missing outcome key {m.get('key')!r} defaults to True via .{m.get('method', 'get')}() (verify missing-record handling)"
    if kind == "CODE_SEM_DIVIDED_BY_N":
        return "Standard deviation divided by N instead of sqrt(N) (verify standard error formula)"
    if kind == "VECTOR_MARKER_CURVE_ZERO_RESIDUAL":
        return "Simulation markers match analytical curve with near-zero residual"
    if kind == "PROBE_ENVIRONMENT_OBSTACLE":
        return f"Could not inspect {m.get('artifact')}: {m.get('error')}"
    pairs = [f"{k}={v}" for k, v in list(m.items())[:4]]
    return ", ".join(pairs) if pairs else kind


def _try_extract_pdfs(artifacts: dict[str, bytes], mode: str) -> tuple[dict[str, bytes], list[str]]:
    raw_pdfs = [p for p in sorted(artifacts) if p.casefold().endswith(".pdf")]
    pending = {p: artifacts[p] for p in raw_pdfs if f"{p}_pages.txt" not in artifacts and f"{p}_vectors.json" not in artifacts}
    if not pending:
        return artifacts, []
    if mode == "false":
        return artifacts, [f"PDF text extraction disabled for: {', '.join(pending)}"]
    try:
        from .probes.pdf_forensics.extract import prepare_pdf_artifacts
        extracted = prepare_pdf_artifacts(pending)
        return {**artifacts, **extracted}, []
    except (ImportError, RuntimeError) as exc:
        if mode == "true":
            raise RuntimeError(f"PDF extraction requires optional extra: pip install \"qedcheck[pdf]\" ({exc})") from exc
        return artifacts, [
            f"PDF text extraction skipped for {', '.join(pending)} (install optional extra: pip install \"qedcheck[pdf]\")"
        ]


def _analyzed_pack_ids(probe_result: Any, *, injected_meta_name: str = "") -> list[str]:
    analyzed: list[str] = []
    for pack in (probe_result.metadata or {}).get("packs") or ():
        meta = pack.get("metadata") or {}
        pid = str(pack.get("pack_id") or "")
        tier = str(meta.get("tier") or "")
        if pid == "pdf_forensics" and not meta.get("scanned_page_files") and not meta.get("scanned_vector_files"):
            continue
        if (
            pid == "arxiv_tex_math" and injected_meta_name and meta.get("scanned_meta_files") == [injected_meta_name]
            and not any(meta.get(k) for k in ("scanned_tex_files", "scanned_claim_files", "scanned_bib_files", "scanned_csv_files", "scanned_py_files"))
            and int(meta.get("vector_file_count", 0) or 0) < 2
        ):
            continue
        if tier and tier != ForensicTier.T0_NO_DATA_OR_EMPTY.value:
            analyzed.append(pid)
    return analyzed


def _tool_error(msg: str, version: str, target: str) -> tuple[dict[str, Any], int]:
    return {"version": version, "target": target, "status": "TOOL_ERROR", "error": msg, "exit_code": 2}, 2


def run_check_command(args: Any, version: str, *, citation_opener: Any = None) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    target = Path(args.target)
    online = bool(getattr(args, "online", False))
    mailto = str(getattr(args, "mailto", "") or "")
    if args.docker and not args.bundle:
        return _tool_error("--docker requires --bundle <dir>", version, str(target))
    if not target.exists():
        return _tool_error(f"Input path not found: {target}", version, str(target))

    skipped: list[str] = []
    online_stats: dict[str, Any] = {}
    try:
        if target.is_file():
            if target.is_symlink():
                return _tool_error(f"Refusing symlink input: {target}", version, str(target))
            raw_artifacts = {target.name: target.read_bytes()}
        else:
            raw_artifacts, skipped = collect_safe_dir_files(target)
        artifacts, warnings = _try_extract_pdfs(raw_artifacts, getattr(args, "extract_pdf", "auto"))
        packs_arg = getattr(args, "packs", "auto")
        targets = extract_corpus_citation_targets(artifacts, packs=packs_arg)
        pre_covered = collect_sealed_metadata_dois(artifacts)
        has_sealed_meta_input = bool(pre_covered)
        uncovered_count = len(set(targets) - pre_covered)
        if online:
            artifacts, online_stats, online_warnings = enrich_artifacts_online(
                artifacts, mailto=mailto, opener=citation_opener, packs=packs_arg,
            )
            warnings.extend(online_warnings)
            dois_detected = int(online_stats.get("dois_detected", len(targets)))
        else:
            dois_detected = len(targets)
        injected_meta_name = str(online_stats.get("injected_artifact") or "")
        manifest_bytes = json.dumps(build_corpus_manifest(artifacts), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        corpus = api.ingest(artifacts, manifest_bytes=manifest_bytes)
        probe_res = api.probe(corpus, probe_packs=packs_arg)
    except (OSError, ValueError, RuntimeError, http.client.HTTPException) as exc:
        return _tool_error(str(exc), version, str(target))

    coverage = build_check_coverage(
        artifacts, probe_res, dois_detected=dois_detected, online=online,
        online_stats=online_stats, has_sealed_meta_input=has_sealed_meta_input,
        dois_unverified=(0 if online else uncovered_count),
    )

    analyzed_packs = _analyzed_pack_ids(probe_res, injected_meta_name=injected_meta_name)
    discrepancies = [a for a in probe_res.atoms if a.tier in {ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, ForensicTier.T6_DECLARED_MODELS_REFUTED}]
    obstacles = [a for a in probe_res.atoms if a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE]

    bundle_dir = ""
    integrity_passed: bool | None = None
    formal_verified = False
    compiled_count = 0
    verified_refutations = 0
    if args.bundle:
        cert = api.certify_and_verify(
            corpus, probe_res,
            mode="docker_formal" if args.docker else "integrity",
            out_dir=args.bundle,
        )
        bundle_dir = cert.bundle_dir
        integrity_passed = cert.integrity_passed
        formal_verified = cert.formal_verified
        outcomes = cert.details.get("claim_outcomes") or []
        compiled_count = sum(1 for o in outcomes if o.get("formal_status") not in {"NOT_REQUIRED", "BLOCKED_COMPARABILITY", "FORMAL_BUDGET_EXCEEDED"})
        verified_refutations = sum(1 for o in outcomes if o.get("formal_status") == "REFUTED")

    if integrity_passed is False or (args.docker and not formal_verified):
        status, exit_code = "TOOL_ERROR", 2
    elif discrepancies:
        status, exit_code = "DISCREPANCY", (0 if args.exit_zero else 1)
    elif not analyzed_packs:
        status, exit_code = "NOT_ANALYZED", 2
    elif obstacles:
        status, exit_code = "TOOL_ERROR", 2
    else:
        status, exit_code = "PASS", 0

    limit_skips = [s for s in skipped if s.startswith("limit:")]
    if limit_skips:
        warnings.append(f"Directory collection limit reached; {len(limit_skips)} file(s) skipped")
    elapsed = round(time.perf_counter() - t0, 3)
    findings = [
        {"location": _format_atom_location(a), "rule": a.atom_kind, "tier": a.tier.value, "message": _format_atom_message(a)}
        for a in (*discrepancies, *obstacles)
    ]
    payload: dict[str, Any] = {
        "version": version,
        "target": target.name if target.is_file() else str(target),
        "status": status,
        "exit_code": exit_code,
        "elapsed_s": elapsed,
        "files_sealed": len(artifacts),
        "analyzed_packs": analyzed_packs,
        "discrepancy_count": len(discrepancies),
        "obstacle_count": len(obstacles),
        "generated_obligations": len(probe_res.obligations),
        "compiled_obligations": compiled_count,
        "formal_replay_executed": bool(args.bundle and args.docker),
        "verified_refutations": verified_refutations,
        "warnings": warnings,
        "skipped_count": len(skipped),
        "coverage": coverage,
        "findings": findings,
    }
    if bundle_dir:
        payload["bundle_dir"] = bundle_dir
    return payload, exit_code


def register_check_subparser(sub: Any) -> None:
    chk = sub.add_parser("check", help="Check a manuscript file or directory for arithmetic and citation discrepancies")
    chk.add_argument("target", help="File or directory to inspect")
    chk.add_argument("--packs", default="auto")
    chk.add_argument("--extract-pdf", choices=("auto", "true", "false"), default="auto")
    chk.add_argument("--online", action="store_true", help="Query Crossref/DataCite/OpenAlex for DOIs and arXiv IDs found in input (default: offline)")
    chk.add_argument("--mailto", default=os.environ.get("QEDCHECK_MAILTO", ""), help="Contact email for polite Crossref/OpenAlex API pools when --online is set")
    chk.add_argument("--bundle", default="", help="Optional output directory for a standalone verify.py bundle (copies raw files)")
    chk.add_argument("--docker", action="store_true", help="Replay formal Lean 4/SMT proofs inside Docker (requires --bundle)")
    chk.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")
    chk.add_argument("--exit-zero", action="store_true", help="Exit 0 on DISCREPANCY (NOT_ANALYZED and TOOL_ERROR still exit 2)")


def render_check_text(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"error: {payload['error']}"
    lines = [
        f"qedcheck {payload['version']} - {payload['files_sealed']} file(s) inspected "
        f"({', '.join(payload['analyzed_packs']) or 'no supported format'}) in {payload['elapsed_s']:.2f}s"
    ]
    for w in payload.get("warnings") or ():
        lines.append(f"  ! {w}")
    if payload["findings"]:
        lines.append("")
        for f in payload["findings"]:
            mark = "x" if f["tier"].startswith(("T5_", "T6_")) else "!"
            lines.append(f"  {mark} {f['location']}  [{f['rule']}]  {f['message']}")
    lines.append("")
    formal_note = (
        f"verified ({payload['verified_refutations']} refuted)"
        if payload.get("formal_replay_executed") and payload["status"] != "TOOL_ERROR"
        else ("failed" if payload.get("formal_replay_executed") else "not run")
    )
    lines.append(
        f"Status: {payload['status']} "
        f"({payload['discrepancy_count']} discrepancy(s), {payload['generated_obligations']} obligation(s), formal replay: {formal_note})"
    )
    cov = payload.get("coverage") or {}
    if cov:
        parts = [
            f"{cov[k]} {lbl}"
            for k, lbl in (
                ("pdf_pages", "PDF page(s)"), ("pdf_vector_files", "vector file(s)"),
                ("tables_extracted", "table(s)"), ("statcheck_tests", "statcheck test(s)"),
                ("table_n_pct_cells", "n(%) cell(s)"), ("dois_detected", "DOI/arXiv ref(s)"),
                ("code_files", "code file(s)"), ("workbooks", "workbook(s)"),
            )
            if cov.get(k)
        ]
        mode = cov.get("citation_lookup") or "offline"
        if mode == "online" and (cov.get("online_resolved") or cov.get("online_not_found") or cov.get("online_errors")):
            mode_str = f"online: {cov.get('online_resolved', 0)} resolved, {cov.get('online_not_found', 0)} not found, {cov.get('online_errors', 0)} error(s)"
        else:
            mode_str = mode
        lines.append(f"Coverage: {', '.join(parts) if parts else 'none'} (citation lookup: {mode_str})")
        unverified = cov.get("unverified_surfaces") or ()
        if "online_citation_lookup" in unverified:
            lines.append(f"  Note: offline mode skipped online retraction/404 lookup for {cov.get('dois_unverified', cov.get('dois_detected', 0))} DOI/arXiv ref(s); pass --online to query Crossref/DataCite/OpenAlex.")
        if "cross_artifact_code_and_source_data" in unverified:
            lines.append("  Note: standalone manuscript only (no source code, logs, or .xlsx Source Data provided; cross-artifact checks not applicable).")
    if payload.get("bundle_dir"):
        lines.append(f"Bundle: {payload['bundle_dir']} (contains raw input copies; verify offline: python {payload['bundle_dir']}/verify.py)")
    return "\n".join(lines)
