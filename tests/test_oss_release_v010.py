from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from qedcheck.core.neutrality import check_lexical_neutrality

ROOT = Path(__file__).resolve().parents[1]
BENCH_SCRIPT = ROOT / "examples" / "reproduce_public_benchmark.py"
_ABS_LOCAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9_.-]+/|/home/[A-Za-z0-9_.-]+/)")


def _load_assert_neutral():
    spec = importlib.util.spec_from_file_location("reproduce_public_benchmark", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.assert_neutral_text


def test_oss_release_files_lf_neutrality_and_privacy():
    assert_neutral_text = _load_assert_neutral()
    required = [
        ROOT / "LICENSE", ROOT / ".gitignore", ROOT / "MANIFEST.in", ROOT / "pyproject.toml",
        ROOT / "README.md", ROOT / "CITATION.cff", ROOT / "CHANGELOG.md",
        ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md", ROOT / "examples" / "demo" / "stats.tex",
        ROOT / "action.yml", ROOT / ".github" / "workflows" / "ci.yml",
        ROOT / ".github" / "workflows" / "release.yml",
        ROOT / "examples" / "github-workflows" / "paper-preflight.yml", BENCH_SCRIPT, Path(__file__).resolve(),
        ROOT / "tests" / "test_v013_precision_and_pdf_regressions.py",
    ]
    for path in required:
        assert path.is_file(), path
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        text = raw.decode("utf-8")
        if path != Path(__file__).resolve():
            assert _ABS_LOCAL_PATH_RE.search(text) is None, path

    assert "MIT License" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Copyright (c) 2026 qedcheck contributors" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert 'license = "MIT"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    gitignore_txt = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert all(p in gitignore_txt for p in (".agents/", ".env", "*.bundle/", "benchmark_out/"))

    for doc_path in (ROOT / "README.md", ROOT / "LICENSE", ROOT / "CITATION.cff", ROOT / "CHANGELOG.md",
                     ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md",
                     ROOT / "action.yml", ROOT / ".github" / "workflows" / "ci.yml",
                     ROOT / "examples" / "github-workflows" / "paper-preflight.yml"):
        txt = doc_path.read_text(encoding="utf-8")
        assert check_lexical_neutrality(txt) == [], doc_path
        assert_neutral_text(txt)


def test_public_benchmark_offline_all_cases_and_standalone_verify(tmp_path):
    assert_neutral_text = _load_assert_neutral()
    no_out = subprocess.run([sys.executable, str(BENCH_SCRIPT), "--mode", "offline", "--json"],
                            capture_output=True, text=True, encoding="utf-8", check=False)
    assert no_out.returncode == 0, no_out.stdout + no_out.stderr
    assert_neutral_text(no_out.stdout)

    out_dir = tmp_path / "bench"
    proc = subprocess.run([sys.executable, str(BENCH_SCRIPT), "--mode", "offline", "--json", "--out", str(out_dir)],
                          capture_output=True, text=True, encoding="utf-8", check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert_neutral_text(proc.stdout)

    payload = json.loads(proc.stdout)
    assert payload["mode"] == "offline" and payload["all_verify_ok"] is True
    cases = {row["case_id"]: row for row in payload["cases"]}
    assert len(cases) == 5

    c1 = cases["01_positive_verified_control"]
    assert c1["discrepancies"] == 0 and c1["obligations"] == 0 and c1["tier"] == "T1_NO_OBSERVABLE_ANOMALY"

    c2 = cases["02_cross_artifact_table_and_code_drift"]
    assert c2["detection_mode"] == "user-declared"
    assert c2["discrepancies"] >= 2 and c2["obligations"] >= 2
    assert "CLAIM_LINEAR_SUM_DISCREPANCY" in c2["atom_kinds"] and "linear_sum" in c2["obligation_families"]

    c3 = cases["03_citation_and_arxiv_hygiene"]
    assert {"UNRESOLVED_COMPILED_CITATION_MARKER", "INVALID_OR_UNRESOLVED_ARXIV_ID", "ANACHRONISTIC_PREPRINT_VENUE",
            "DUPLICATE_BIBTEX_KEY", "RETRACTED_CITATION_REFERENCE"} <= set(c3["atom_kinds"])

    c4 = cases["04_grim_statcheck_and_pm_table"]
    assert {"GRIM_RATE_INCONSISTENCY", "GRIM_MEAN_INCONSISTENCY", "TABLE_MARGINAL_SUM_DISCREPANCY",
            "STATCHECK_PVALUE_INCONSISTENCY"} <= set(c4["atom_kinds"])
    assert {"grim", "linear_sum"} <= set(c4["obligation_families"])

    assert "VECTOR_MARKER_CURVE_ZERO_RESIDUAL" in cases["05_vector_plot_zero_residual"]["atom_kinds"]

    clean_env = {**os.environ, "PYTHONPATH": ""}
    for row in payload["cases"]:
        assert row["ok"] is True and row["integrity_passed"] is True
        v_proc = subprocess.run([sys.executable, str(Path(row["bundle_dir"]) / "verify.py")],
                                capture_output=True, text=True, encoding="utf-8", env=clean_env, check=False)
        assert v_proc.returncode == 0, v_proc.stdout + v_proc.stderr


def test_check_cli_outcomes_rate_grim_and_safe_exclusions(tmp_path):
    # 1. Rate-GRIM discrepancy: N=52, 91.49% -> DISCREPANCY (exit 1)
    bad_tex = tmp_path / "bad.tex"
    bad_tex.write_text("\\documentclass{article}\n\\begin{document}\nEnrolled cohort (N = 52) reached 91.49\\%.\n\\end{document}\n", encoding="utf-8")
    r_bad = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(bad_tex), "--json"],
                           capture_output=True, text=True, encoding="utf-8", check=False)
    assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["status"] == "DISCREPANCY" and d_bad["verified_refutations"] == 0 and d_bad["compiled_obligations"] == 0
    assert any(f["rule"] == "GRIM_RATE_INCONSISTENCY" for f in d_bad["findings"])

    # 2. Clean follow-up denominator: N=47, 91.49% (43/47) -> PASS (exit 0), .env/.git excluded
    ok_dir = tmp_path / "clean_paper"
    ok_dir.mkdir()
    (ok_dir / "paper.tex").write_text("\\documentclass{article}\n\\begin{document}\nCompleters (N = 47) reached 91.49\\%.\n\\end{document}\n", encoding="utf-8")
    (ok_dir / ".env").write_text("SECRET=do_not_seal\n", encoding="utf-8")
    (ok_dir / ".git").mkdir()
    (ok_dir / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    r_ok = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(ok_dir), "--json"],
                          capture_output=True, text=True, encoding="utf-8", check=False)
    assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["status"] == "PASS" and d_ok["files_sealed"] == 1

    # 3. Unsupported file -> NOT_ANALYZED (exit 2 even with --exit-zero!)
    raw_bin = tmp_path / "notes.bin"
    raw_bin.write_bytes(b"\x00\x01\x02")
    r_na = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(raw_bin), "--json", "--exit-zero"],
                          capture_output=True, text=True, encoding="utf-8", check=False)
    assert r_na.returncode == 2, r_na.stdout + r_na.stderr
    assert json.loads(r_na.stdout)["status"] == "NOT_ANALYZED"

    # 4. --docker without --bundle -> TOOL_ERROR (exit 2) with clear message
    r_doc = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(bad_tex), "--docker", "--json"],
                           capture_output=True, text=True, encoding="utf-8", check=False)
    assert r_doc.returncode == 2
    assert json.loads(r_doc.stdout)["status"] == "TOOL_ERROR"

    # 5. Raw PDF with --extract-pdf false -> NOT_ANALYZED (exit 2), never false PASS
    raw_pdf = tmp_path / "empty.pdf"
    raw_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    r_pdf = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(raw_pdf), "--extract-pdf", "false", "--json"],
                           capture_output=True, text=True, encoding="utf-8", check=False)
    assert r_pdf.returncode == 2, r_pdf.stdout + r_pdf.stderr
    assert json.loads(r_pdf.stdout)["status"] == "NOT_ANALYZED"

    # 6. cp437 Windows console encoding must never crash
    r_cp = subprocess.run([sys.executable, "-m", "qedcheck.cli", "check", str(ROOT / "examples" / "demo" / "stats.tex"), "--exit-zero"],
                          capture_output=True, text=True, encoding="cp437",
                          env={**os.environ, "PYTHONIOENCODING": "cp437"}, check=False)
    assert r_cp.returncode == 0, r_cp.stdout + r_cp.stderr
    assert "GRIM_RATE_INCONSISTENCY" in r_cp.stdout


def test_python_eval_ast_checks_and_bundle_verify(tmp_path):
    bad_py = tmp_path / "eval_metrics.py"
    bad_py.write_text(
        "import math\n"
        "def summarize(records, scores):\n"
        "    hits = [r.get('is_harmful', True) for r in records]\n"
        "    n = len(scores)\n"
        "    sem = std(scores) / n\n"
        "    sem2 = np.std(scores) / len(scores)\n"
        "    return sum(hits), sem, sem2\n",
        encoding="utf-8",
    )
    bundle_dir = tmp_path / "ast_bundle"
    r_bad = subprocess.run(
        [sys.executable, "-m", "qedcheck.cli", "check", str(bad_py), "--bundle", str(bundle_dir), "--json"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr
    d_bad = json.loads(r_bad.stdout)
    rules = [f["rule"] for f in d_bad["findings"]]
    assert rules.count("CODE_METRIC_DEFAULT_SUCCESS_BIAS") == 1
    assert rules.count("CODE_SEM_DIVIDED_BY_N") == 2
    v = subprocess.run(
        [sys.executable, str(bundle_dir / "verify.py")],
        capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONPATH": ""}, check=False,
    )
    assert v.returncode == 0, v.stdout + v.stderr

    good_py = tmp_path / "clean_eval.py"
    good_py.write_text(
        "import math\n"
        "def summarize(cfg, records, scores):\n"
        "    use_cache = cfg.get('use_cache', True)\n"
        "    hits = [r.get('is_harmful', False) for r in records]\n"
        "    mean = sum(scores) / len(scores)\n"
        "    sem = np.std(scores) / math.sqrt(len(scores))\n"
        "    return use_cache, mean, sem, hits\n",
        encoding="utf-8",
    )
    r_ok = subprocess.run(
        [sys.executable, "-m", "qedcheck.cli", "check", str(good_py), "--json"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
    assert json.loads(r_ok.stdout)["status"] == "PASS"


def test_v012_static_precision_calibration_controls(tmp_path):
    """Verify v0.1.2 eliminates 6 empirical FP classes while retaining real TP detection."""
    clean_tex = (
        "\\documentclass{article}\n\\begin{document}\n"
        "Offline sample $N=5\\,000$ ($4.5\\%$) and subgroup ($n=246$, 17.6\\%) with bootstrap cutoff exceeds 2.5\\% at $n=100$.\n"
        "Model A ($n=40$) vs.\\ Model B ($46.8\\%$ (\\texttt{73/156})) spans 14.5\\%--43.5\\%.\n"
        "Achieving the lower endpoint would require forcing $3<2<1$, which contradicts $1<3$.\n"
        "\\begin{tabular}{lcccc}\n\\toprule\n"
        "Row & A & B & Mean & Est [95\\% CI] \\\\\n\\midrule\n"
        "S1 & +1.39 & 0.3 & 0.85 & +6.7e-03 [-0.03, +0.05] \\\\\n"
        "S2 & $-$0.06 & 0.5 & 0.22 & -0.090 [-0.109, -0.071] \\\\\n"
        "Mean & +0.67 & 0.40 & 0.53 & 0.000 [-0.01, +0.01] \\\\\n"
        "\\bottomrule\n\\end{tabular}\n"
        "\\begin{tabular}{lcccccccc}\n\\toprule\n"
        "& \\multicolumn{4}{c}{Metric A} & \\multicolumn{4}{c}{Metric B} \\\\\n"
        "Method & g & m & f & Mean & g & m & f & Mean \\\\\n\\midrule\n"
        "M1 & 0.3 & 0.3 & 0.0 & 0.20 & 0.5 & 0.5 & 0.7 & 0.57 \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{document}\n"
    )
    clean_csv = "Group,N (mean),CR Mean,CR Std\nPure WM,21,0.879,0.210\n"
    clean_dir = tmp_path / "v012_clean"
    clean_dir.mkdir()
    (clean_dir / "paper.tex").write_text(clean_tex, encoding="utf-8")
    (clean_dir / "cr.csv").write_text(clean_csv, encoding="utf-8")
    r_clean = subprocess.run(
        [sys.executable, "-m", "qedcheck.cli", "check", str(clean_dir), "--json"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert r_clean.returncode == 0, r_clean.stdout + r_clean.stderr
    assert json.loads(r_clean.stdout)["status"] == "PASS"

    # Positive control: genuine negative-row average error & genuine rate-GRIM still fire!
    bad_tex = (
        "\\documentclass{article}\n\\begin{document}\n"
        "Enrolled cohort (N = 52) reached 91.49\\%.\n"
        "\\begin{tabular}{lc}\n\\toprule\nRow & Delta \\\\\n\\midrule\n"
        "S1 & +2.00 \\\\\nS2 & $-$1.00 \\\\\nMean & +1.50 \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{document}\n"
    )
    bad_p = tmp_path / "v012_bad.tex"
    bad_p.write_text(bad_tex, encoding="utf-8")
    r_bad = subprocess.run(
        [sys.executable, "-m", "qedcheck.cli", "check", str(bad_p), "--json"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr
    rules = {f["rule"] for f in json.loads(r_bad.stdout)["findings"]}
    assert {"GRIM_RATE_INCONSISTENCY", "TABLE_AVERAGE_DISCREPANCY"} <= rules
