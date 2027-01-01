from __future__ import annotations

import argparse
import gzip
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import urllib.error
import urllib.request

from qedcheck import certify_and_verify, ingest, probe
from qedcheck.core.neutrality import check_lexical_neutrality

_BENCH_UA = "qedcheck-benchmark/0.1.7 (+https://github.com/qedcheck/qedcheck)"
_FETCH_EXTS = (".tex", ".bib", ".csv", ".eps", ".pdf")
_MAX_FETCH_BYTES = 25 * 1024 * 1024
_MAX_TAR_MEMBERS = 500


def assert_neutral_text(text: str) -> str:
    if hits := check_lexical_neutrality(text):
        raise ValueError("E_LEXICAL_NEUTRALITY:" + ",".join(hits))
    return text


def _loc_span(rel_path: str, text: str, token: str) -> dict[str, str]:
    digest = sha256(text.encode("utf-8")).hexdigest()
    for line_no, line in enumerate(text.splitlines(), 1):
        if (idx := line.find(token)) >= 0:
            ext = "tex_line_v1" if rel_path.endswith((".tex", ".bib")) else "code_line_v1"
            return {"rel_path": rel_path, "sha256": digest, "extractor_id": ext,
                    "coord": f"L{line_no}@{idx}:{idx + len(token)}", "raw_token": token}
    raise ValueError(f"Token {token!r} not found in {rel_path}")


def _case_01_positive() -> dict[str, bytes]:
    tex = (
        "\\documentclass{article}\n\\begin{document}\n\\section{Evaluation}\n"
        "Following~\\cite{smith2024clean}, we evaluate bound lo = 0.80 and hi = 0.84.\n"
        "Among N = 47 completers, 91.49\\% achieved response (43/47).\n"
        "\\begin{tabular}{lccc}\n\\toprule\nSplit & Run1 & Run2 & Avg \\\\\n\\midrule\n"
        "Validation & 80.0 & 84.0 & 82.0 \\\\\n\\bottomrule\n\\end{tabular}\n\\end{document}\n"
    )
    bib = (
        "@article{smith2024clean,\n  title = {Deterministic Verification of Scientific Artifacts},\n"
        "  author = {Alice Smith and Bob Jones},\n  year = {2024},\n  doi = {10.1000/verified-2024}\n}\n"
    )
    meta = json.dumps({"10.1000/verified-2024": {
        "status": "found", "authoritative": True, "source": "crossref",
        "title": "Deterministic Verification of Scientific Artifacts",
        "authors": ["Alice Smith", "Bob Jones"], "year": 2024, "retracted": False,
    }}) + "\n"
    nb = json.dumps({
        "nbformat": 4, "nbformat_minor": 5, "metadata": {},
        "cells": [{"cell_type": "code", "source": ["run1, run2, avg = 80.0, 84.0, 82.0\n"],
                   "outputs": [{"data": {"run1": 80.0, "run2": 84.0, "avg": 82.0}}]}],
    }) + "\n"
    claims = json.dumps({"claims": [
        {"claim_id": "ctrl-bound-ok", "family": "bound_gap",
         "lo_locator": _loc_span("paper.tex", tex, "0.80"),
         "hi_locator": _loc_span("paper.tex", tex, "0.84"), "eps_str": "0"},
        {"claim_id": "ctrl-avg-ok", "family": "linear_sum",
         "locators": [{"rel_path": "metrics.ipynb", "coord": "/cells/0/outputs/0/data/run1", "raw_token": "80.0"},
                      {"rel_path": "metrics.ipynb", "coord": "/cells/0/outputs/0/data/run2", "raw_token": "84.0"}],
         "coeffs": ["0.5", "0.5"], "target_locator": _loc_span("paper.tex", tex, "82.0"),
         "target_coeff": "1", "eps_str": "0"},
    ]}) + "\n"
    return {"paper.tex": tex.encode(), "refs.bib": bib.encode(), "citations_metadata.json": meta.encode(),
            "metrics.ipynb": nb.encode(), "claims.json": claims.encode()}


def _case_02_cross_artifact() -> dict[str, bytes]:
    tex = (
        "\\documentclass{article}\n\\begin{document}\n"
        "Abstract: The proposed model reaches accuracy 89.4 using learning rate 0.001.\n"
        "\\begin{tabular}{lccc}\n\\toprule\nModel & SplitA & SplitB & Avg \\\\\n\\midrule\n"
        "Proposed & 81.0 & 83.0 & 84.5 \\\\\n\\bottomrule\n\\end{tabular}\n\\end{document}\n"
    )
    train_py = "LEARNING_RATE = 0.0001\nEPOCHS = 100\n"
    claims = json.dumps({"claims": [
        {"claim_id": "abstract-vs-booktabs", "family": "farkas_sum",
         "locators": [_loc_span("paper.tex", tex, "89.4")], "coeffs": ["1"],
         "target_locator": _loc_span("paper.tex", tex, "84.5"), "target_coeff": "1", "eps_str": "0"},
        {"claim_id": "tex-vs-code-lr", "family": "farkas_sum",
         "locators": [_loc_span("paper.tex", tex, "0.001")], "coeffs": ["1"],
         "target_locator": _loc_span("train.py", train_py, "0.0001"), "target_coeff": "1", "eps_str": "0"},
    ]}) + "\n"
    return {"paper.tex": tex.encode(), "train.py": train_py.encode(), "claims.json": claims.encode()}


def _case_03_citation_hygiene() -> dict[str, bytes]:
    tex = (
        "\\documentclass{article}\n\\begin{document}\n"
        "Refs~\\cite{dup_key, old_arxiv, overflow_arxiv, retracted_ref, missing_key} and arXiv:2405.99999.\n"
        "\\end{document}\n"
    )
    pages = (
        "# source_pdf=compiled.pdf sha256=" + ("0" * 64) + "\n%% PAGE 1\n"
        "Prior baseline (?) cited pre-1991 note (arXiv, 1987; arXiv:2301.00001) and arXiv:2405.99999.\n"
        "Retracted entry doi: 10.1000/retracted-demo.\n"
    )
    bib = (
        "@article{dup_key, title={First Record}, author={A. Alpha}, year={2022}}\n"
        "@article{dup_key, title={Duplicate Record}, author={B. Beta}, year={2022}}\n"
        "@article{old_arxiv, title={Pre-1991 Note}, author={C. Gamma}, journal={arXiv}, year={1987}, eprint={2301.00001}, archivePrefix={arXiv}}\n"
        "@article{overflow_arxiv, title={Sequence Overflow}, author={D. Delta}, year={2024}, eprint={2405.99999}, archivePrefix={arXiv}}\n"
        "@article{retracted_ref, title={Empirical Baseline}, author={E. Epsilon}, year={2021}, doi={10.1000/retracted-demo}}\n"
    )
    meta = json.dumps({"10.1000/retracted-demo": {
        "status": "found", "authoritative": True, "source": "crossref",
        "title": "Empirical Baseline", "authors": ["E. Epsilon"], "year": 2021,
        "retracted": True, "retraction_notice": "10.1000/retraction-notice",
    }}) + "\n"
    return {"paper.tex": tex.encode(), "refs.bib": bib.encode(),
            "compiled.pdf_pages.txt": pages.encode(), "citations_metadata.json": meta.encode()}


def _case_04_grim_statcheck_pm() -> dict[str, bytes]:
    tex = (
        "\\documentclass{article}\n\\begin{document}\n"
        "In the enrolled cohort (N = 52), response reached 91.49\\%.\n"
        "Sample group A (N = 12, Mean = 3.45) showed t(18) = 2.10, p = 0.001 across runs.\n"
        "\\begin{tabular}{lc}\n\\toprule\nBucket & Count \\\\\n\\midrule\n"
        "Cohort A & $10.0 \\pm 0.5$ \\\\\nCohort B & $20.0 \\pm 0.5$ \\\\\n"
        "Total & $35.0 \\pm 0.7$ \\\\\n\\bottomrule\n\\end{tabular}\n\\end{document}\n"
    )
    return {"stats.tex": tex.encode()}


def _case_05_vector_plot() -> dict[str, bytes]:
    pdf_bytes = b"%PDF-1.4\n% Synthetic vector benchmark placeholder\n%%EOF\n"
    vec = json.dumps({
        "schema": "QEDCHECK_PDF_VECTORS_V1", "source_pdf": "figure.pdf",
        "source_pdf_sha256": sha256(pdf_bytes).hexdigest(),
        "pages": [{
            "page": 1, "has_sim_vs_anal_labels": True, "labels": ["Analytical", "Simulation"],
            "curves": [{"color": "0.000,0.000,1.000", "label": "Analytical",
                        "points": [[10.0, 20.0], [20.0, 40.0], [30.0, 60.0], [40.0, 80.0], [50.0, 100.0]]}],
            "markers": [{"color": "1.000,0.000,0.000", "label": "Simulation",
                         "x": float(10 + 4 * i), "y": float(2 * (10 + 4 * i))} for i in range(10)],
        }],
    }) + "\n"
    return {"figure.pdf": pdf_bytes, "figure.pdf_vectors.json": vec.encode()}


def _evaluate_case(
    case_id: str, artifacts: dict[str, bytes], out_root: Path, *,
    docker: bool, keep_path: bool, detection_mode: str = "automatic",
    expect_discrepancy: bool | None = None, required_kinds: tuple[str, ...] = (),
) -> dict[str, Any]:
    corpus = ingest(artifacts)
    probe_res = probe(corpus, probe_packs="auto")
    bundle_dir = out_root / case_id
    cert = certify_and_verify(corpus, probe_res, mode="docker_formal" if docker else "integrity", out_dir=bundle_dir)
    proc = subprocess.run(
        [sys.executable, str(bundle_dir / "verify.py"), *(["--docker"] if docker else [])],
        capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONPATH": ""}, timeout=120, check=False,
    )
    discrepancy_atoms = [a for a in probe_res.atoms if a.tier.value.startswith(("T5_", "T6_"))]
    atom_kinds = sorted({a.atom_kind for a in probe_res.atoms})
    expectation_ok = True
    if expect_discrepancy is not None:
        expectation_ok &= (len(discrepancy_atoms) > 0) == expect_discrepancy
    if required_kinds:
        expectation_ok &= set(required_kinds) <= set(atom_kinds)
    row: dict[str, Any] = {
        "case_id": case_id, "detection_mode": detection_mode, "tier": cert.tier.value,
        "discrepancies": len(discrepancy_atoms), "obligations": len(probe_res.obligations),
        "atom_kinds": atom_kinds, "obligation_families": sorted({ob.family for ob in probe_res.obligations}),
        "integrity_passed": cert.integrity_passed, "formal_verified": cert.formal_verified,
        "expectation_ok": expectation_ok, "ok": (proc.returncode == 0 and expectation_ok),
    }
    if keep_path:
        row["bundle_dir"] = str(bundle_dir)
    return row


def _fetch_arxiv_artifacts(arxiv_id: str) -> dict[str, bytes]:
    clean_id = re.sub(r"^(?:arXiv:|https?://arxiv\.org/(?:abs|pdf|e-print)/)|\.pdf$", "", arxiv_id.strip(), flags=re.I)
    for url, fallback_pdf in ((f"https://arxiv.org/e-print/{clean_id}", False), (f"https://arxiv.org/pdf/{clean_id}.pdf", True)):
        req = urllib.request.Request(url, headers={"User-Agent": _BENCH_UA})
        try:
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                raw = resp.read(_MAX_FETCH_BYTES + 1)
                if len(raw) > _MAX_FETCH_BYTES:
                    raise RuntimeError("Downloaded artifact exceeds 25 MiB safety cap")
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and not fallback_pdf:
                continue
            raise
        if raw.startswith(b"%PDF-"):
            return {f"{clean_id.replace('/', '_')}.pdf": raw}
        if raw.startswith(b"\x1f\x8b"):
            try:
                with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as tf:
                    arts: dict[str, bytes] = {}
                    total = 0
                    for idx, m in enumerate(tf.getmembers()):
                        if idx >= _MAX_TAR_MEMBERS:
                            break
                        if (not m.isfile() or m.name.startswith("/") or "\\" in m.name or ":" in m.name
                                or ".." in PurePosixPath(m.name.lstrip("./")).parts or not m.name.lower().endswith(_FETCH_EXTS)):
                            continue
                        if (fh := tf.extractfile(m)) is None:
                            continue
                        chunk = fh.read(_MAX_FETCH_BYTES + 1)
                        if total + len(chunk) > _MAX_FETCH_BYTES:
                            raise RuntimeError("Extracted archive exceeds 25 MiB safety cap")
                        total += len(chunk)
                        arts[PurePosixPath(m.name.lstrip("./")).as_posix()] = chunk
                    if arts:
                        return arts
            except tarfile.TarError:
                dec = gzip.decompress(raw)
                if len(dec) > _MAX_FETCH_BYTES:
                    raise RuntimeError("Decompressed source exceeds 25 MiB safety cap")
                return {f"{clean_id.replace('/', '_')}.tex": dec}
        return {f"{clean_id.replace('/', '_')}.tex": raw}
    raise RuntimeError(f"No public artifacts retrieved for arXiv:{clean_id}")


def _format_markdown(rows: list[dict[str, Any]]) -> str:
    lines = ["| Case | Detection | Discrepancies | Obligations | Verified | Key Findings |",
             "| --- | --- | ---: | ---: | --- | --- |"]
    for r in rows:
        kinds = ", ".join(r["atom_kinds"]) if r["atom_kinds"] else "(clean)"
        lines.append(f"| {r['case_id']} | {r['detection_mode']} | {r['discrepancies']} | {r['obligations']} | {r['ok']} | {kinds} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproduce qedcheck public benchmark")
    parser.add_argument("--mode", choices=("offline", "fetch-public"), default="offline")
    parser.add_argument("--arxiv-id", default="")
    parser.add_argument("--docker", action="store_true")
    parser.add_argument("--out", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.mode == "fetch-public" and not args.arxiv_id.strip():
        parser.error("--arxiv-id is required with --mode fetch-public")

    tmp = tempfile.TemporaryDirectory(prefix="sf-bench-") if not args.out else None
    out_root = Path(tmp.name) if tmp is not None else Path(args.out)
    out_root.mkdir(parents=True, exist_ok=True)
    try:
        if args.mode == "offline":
            cases = [
                ("01_positive_verified_control", _case_01_positive(), "automatic+user-declared", False, ()),
                ("02_cross_artifact_table_and_code_drift", _case_02_cross_artifact(), "user-declared", True, ("CLAIM_LINEAR_SUM_DISCREPANCY",)),
                ("03_citation_and_arxiv_hygiene", _case_03_citation_hygiene(), "automatic", True, ("RETRACTED_CITATION_REFERENCE",)),
                ("04_grim_statcheck_and_pm_table", _case_04_grim_statcheck_pm(), "automatic", True, ("GRIM_RATE_INCONSISTENCY", "GRIM_MEAN_INCONSISTENCY", "STATCHECK_PVALUE_INCONSISTENCY")),
                ("05_vector_plot_zero_residual", _case_05_vector_plot(), "automatic", True, ("VECTOR_MARKER_CURVE_ZERO_RESIDUAL",)),
            ]
            rows = [_evaluate_case(cid, arts, out_root, docker=args.docker, keep_path=bool(args.out),
                                   detection_mode=dmode, expect_discrepancy=exp, required_kinds=req)
                    for cid, arts, dmode, exp, req in cases]
            payload: dict[str, Any] = {"mode": "offline", "cases": rows, "all_verify_ok": all(r["ok"] for r in rows)}
        else:
            try:
                arts = _fetch_arxiv_artifacts(args.arxiv_id)
            except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
                err = {"mode": "fetch-public", "status": "network_unavailable", "arxiv_id": args.arxiv_id, "error": str(exc)}
                print(assert_neutral_text(json.dumps(err, indent=2) if args.json else f"Fetch unavailable for {args.arxiv_id}: {exc}"))
                return 1
            cid = "arxiv_" + re.sub(r"[^A-Za-z0-9_.-]+", "_", args.arxiv_id)
            rows = [_evaluate_case(cid, arts, out_root, docker=args.docker, keep_path=bool(args.out))]
            payload = {"mode": "fetch-public", "status": "ok", "arxiv_id": args.arxiv_id, "cases": rows, "all_verify_ok": all(r["ok"] for r in rows)}
        print(assert_neutral_text(json.dumps(payload, indent=2) if args.json else _format_markdown(rows)))
        return 0 if payload["all_verify_ok"] else 1
    finally:
        if tmp is not None:
            tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
