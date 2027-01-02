# QEDCheck

**Check the arithmetic, statistics, tables, and citations behind scientific papers — locally, deterministically, with zero LLM calls.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![arXiv:2612.38572](https://img.shields.io/badge/arXiv-2612.38572-b31b1b.svg)](https://arxiv.org/abs/2612.38572)

> **Try Live in Browser (0 install, 0 bytes stored):** [https://qed.signalpassai.com](https://qed.signalpassai.com) — paste any `arXiv ID` or `GitHub repo` (`owner/repo`), or view a [1-click live evaluation-harness bug demo (`OpenPhysics-Bench`)](https://qed.signalpassai.com/?scan=OpenRSI-Foundation%2Fopenphysics-bench).
> **Paper & 31 Signed Z3 + Lean 4.37.1 Dossiers:** [`arXiv:2612.38572`](https://arxiv.org/abs/2612.38572) · [`qedcheck/ai-scientist-audit-2026`](https://github.com/qedcheck/ai-scientist-audit-2026)
> *Note: `Lean 4.37.1` refers to the external paper dossier repository (`ai-scientist-audit-2026`), whereas this repository's `obligations.py` pins `leanprover/lean4:v4.14.0` and does not ship a `Dockerfile`.*

Formal theorem provers verify that conclusions follow from premises. **`QEDCheck` checks whether the empirical numbers in your manuscript actually match its tables, denominators, formulas, and citations.**

- Pure-Python stdlib core (`pip install .` runs with zero third-party dependencies).
- Local-only by default for all verification commands (network access occurs only when you explicitly pass `--online` to `check`, or run `fetch` / `fetch-citations`; zero telemetry).
- Emits standalone, content-addressed verification bundles (`verify.py`) with optional offline `Lean 4 + Z3 + cvc5` proof replay.

---

## 30-Second Quickstart

```bash
pip install qedcheck
qedcheck check paper_dir/
```

Or run on the bundled demo manuscript directly from source:

```bash
git clone https://github.com/qedcheck/qedcheck.git
cd qedcheck
pip install .
qedcheck check examples/demo/stats.tex
```

Example terminal output on `examples/demo/stats.tex` (containing a denominator mismatch `91.49%` under `N = 52`, a mean GRIM mismatch, a Statcheck p-value conflict, and a table total mismatch):

```text
qedcheck 0.1.7 - 1 file(s) inspected (arxiv_tex_math) in 0.01s

  x stats.tex:L4@20:22  [GRIM_MEAN_INCONSISTENCY]  Mean 3.45 has no integer sum for N=12 (tolerance +/-1/200)
  x stats.tex:L9@12:16  [TABLE_MARGINAL_SUM_DISCREPANCY]  Recomputed sum 30 differs from reported 35 (tol +/-3/20)
  x stats.tex:L4@44:67  [STATCHECK_PVALUE_INCONSISTENCY]  t(18.0)=2.1, p = 0.001 conflicts with recomputed p in [0.0496, 0.05058]
  x stats.tex:L3@28:30  [GRIM_RATE_INCONSISTENCY]  Reported 91.49% with declared N=52 has no integer numerator (nearest: 47/52=90.38%, 48/52=92.31%)

Status: DISCREPANCY (4 discrepancy(s), 2 obligation(s), formal replay: not run)
```

Change `N = 52` to `N = 47` (`43 / 47 = 91.49%`), and the rate-GRIM finding disappears immediately.

### Reproduce the Built-in Public Benchmark

```bash
python examples/reproduce_public_benchmark.py --mode offline
```

| Case | Detection | Discrepancies | Obligations | Key Coverage |
| --- | --- | ---: | ---: | --- |
| `01_positive_verified_control` | `automatic+user-declared` | 0 | 0 | Clean `.tex` (`N=47, 91.49%`), `.bib`, `.ipynb`, `claims.json` |
| `02_cross_artifact_table_and_code_drift` | `user-declared` | 3 | 3 | Abstract vs `booktabs` table and `.tex` vs `.py` drift via `claims.json` |
| `03_citation_and_arxiv_hygiene` | `automatic` | 10 | 0 | Unresolved `(?)`, arXiv sequence overflow, pre-1991 arXiv, duplicate `.bib`, retracted DOI |
| `04_grim_statcheck_and_pm_table` | `automatic` | 4 | 2 | Rate-GRIM (`N=52, 91.49%`), mean GRIM (`N=12, 3.45`), `mean +/- sd` table sum, Statcheck |
| `05_vector_plot_zero_residual` | `automatic` | 1 | 0 | Simulation scatter markers vs analytical curve zero-residual check |

---

## Exit Codes & Outcomes

`qedcheck check` separates four explicit outcomes so uninspected files are never reported as passing:

| Status | Exit Code | Meaning |
| --- | :---: | --- |
| `PASS` | `0` | Supported files inspected with zero discrepancies |
| `DISCREPANCY` | `1` | One or more arithmetic, statistical, or citation discrepancies found (`--exit-zero` forces `0`) |
| `NOT_ANALYZED` | `2` | No supported artifact found (e.g., raw `.pdf` without `qedcheck[pdf]` installed; always exits `2`) |
| `TOOL_ERROR` | `2` | Missing input, invalid arguments, unsafe path, or integrity failure (always exits `2`) |

---

## What It Checks

- **LaTeX, CSV, Citations & Python Evaluation AST (`arxiv_tex_math`, pure stdlib)**
  - **Automatic**: Percentage rate-GRIM (`k/N = pct%`), mean GRIM, integer-parity GRIMMER SD, Statcheck (`t`, `F`, `chi2`), table marginal sums / averages / percentage totals, regression `beta/SE = t` & 95% CI bounds, DOI syntax / 404 / retraction checks, BibTeX duplicates & unresolved cites, arXiv ID overflow & pre-1991 anachronisms, dBm addition, empty intervals, literal zero denominators, divergent `2F1(..., 1)`, Python evaluation AST checks (`CODE_METRIC_DEFAULT_SUCCESS_BIAS` for `.get("is_harmful", True)`-style fail-open defaults; `CODE_SEM_DIVIDED_BY_N` for `std / N` vs `std / sqrt(N)`), deterministic LaTeX/MathML equation AST lowering with coverage denominators (`equations_detected == equations_lowered + equations_abstained`), discourse-role/modality/SE-polarity guards, and closed-world report projection verification (`verify_report_projection`).
  - **User-declared (`claims.json`)**: Cross-file numeric relations (`.tex` vs `.py` vs `.ipynb` vs `.csv`) verified against exact file SHA-256 byte locators.
- **PDF Forensics (`pdf_forensics`, optional `[pdf]` extra: `pip install ".[pdf]"`)**
  - Extracts PDF text and tables, runs citation, arXiv, GRIM, rate-GRIM, GRIMMER, regression/CI, and Statcheck rules, plus vector-plot marker-vs-curve zero-residual checks.
- **Supplementary Workbooks, JATS & Structural Biology (`bio_ooxml_jats_pdb`, optional `[bio]` extra: `pip install ".[bio]"`)**
  - `.xlsx` formula-cache conflicts, aligned sparse differences, and formula-linked duplicates; PMC JATS XML cross-checks; NISO JATS-XML, GROBID TEI-XML, and ar5iv HTML5+MathML equation AST lowering with coverage denominators and table operating-condition/value-role compatibility guards (`INCOMPATIBLE_CONDITION_OR_VALUE_ROLE`); Crossref revision/erratum metadata; RCSB PDB/EMDB/wwPDB validation checks.
- **Optional Standalone Evidence Bundles (`--bundle ./audit.bundle`)**
  - Copies inspected source files into `raw_files/` alongside `REPORT.md`, `MANIFEST.json`, SMT2 obligations, Lean 4 proof sources, and `verify.py` (do not upload bundles containing unpublished drafts to public CI artifacts). Running `python ./audit.bundle/verify.py` verifies SHA-256 bindings and Farkas certificates locally; `--docker` runs `Lean 4 + Z3 + cvc5` replay when a formal solver image is available.

*Scope note: Findings report verifiable discrepancies under declared check rules and available evidence. They require human review, do not determine author intent, and a passing check does not establish scientific correctness.*

---

## GitHub Actions (Read-Only Summary by Default)

Point `input-path` at your manuscript folder (avoid passing the full repository root if it contains unrelated files):

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v4
  - uses: qedcheck/qedcheck@v0.1.7
    with:
      input-path: "paper"
      extract-pdf: "auto"
      fail-on-discrepancy: "false"
```

Set `fail-on-discrepancy: "true"` once you have verified the summary output on your repository.

---

## CLI Reference

```bash
qedcheck --version
qedcheck check <file-or-dir> [--online] [--json] [--bundle out.bundle] [--extract-pdf auto|true|false] [--exit-zero]
qedcheck list-packs
qedcheck fetch-citations --bib refs.bib --out citations_metadata.json
qedcheck extract-pdf --input paper.pdf --out sealed_dir/
qedcheck ingest --input paper_dir/ --out sealed_dir/ [--extract-pdf]
qedcheck probe --corpus sealed_dir/ --packs auto|all|<id> [--out probe.json]
qedcheck certify --corpus sealed_dir/ --packs auto|all|<id> --out bundle_dir/ [--docker]
qedcheck check-pack --pack module:Class
```

---

## Extend & Contribute

- Use QEDCheck from AI coding assistants (Claude Code, Codex, Cursor, Antigravity): [SKILL.md](SKILL.md)
- Write a domain `ProbePack` in plain Python (no Lean 4 or SMT2 required): [examples/minimal_community_pack/pack.py](examples/minimal_community_pack/pack.py)
- Contributing & false-positive reports: [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)

## License

MIT License — see [LICENSE](LICENSE).
