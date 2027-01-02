---
name: qedcheck
description: Deterministic, offline pre-flight verification of scientific manuscripts (LaTeX, BibTeX, CSV, PDF), supplementary workbooks (.xlsx/.xlsm), JATS/wwPDB XML, and Python evaluation code (.py) using the local `qedcheck` CLI with zero LLM calls. Use when auditing empirical numbers, tables, GRIM/GRIMMER/Statcheck statistics, citations, Excel Source Data formulas, evaluation scripts, or interpreting `qedcheck check --json` and offline verification bundles.
---

# QEDCheck — Deterministic Scientific Pre-flight Verification

`qedcheck` checks whether the empirical numbers, tables, statistical tests, citations, spreadsheets, and evaluation scripts in a scientific paper are mutually consistent — locally, deterministically, and with zero LLM calls.

## Installation

Core installation (pure Python >=3.10 stdlib, zero third-party dependencies):

```bash
pip install qedcheck
```

Install optional extras when inspecting PDFs, Excel workbooks, or running formal solvers:

```bash
pip install "qedcheck[pdf]"       # pdfplumber>=0.11 for .pdf text/table/vector extraction
pip install "qedcheck[bio]"       # openpyxl>=3.1 for .xlsx/.xlsm OOXML workbooks
pip install "qedcheck[pdf,bio]"   # both PDF and Excel/bio extras
pip install "qedcheck[fetch]"     # certifi>=2023.7 for TLS certificates on online lookups
pip install "qedcheck[formal]"    # z3-solver>=4.12
```

From a local source checkout:

```bash
pip install .
# or with extras:
pip install ".[pdf,bio]"
```

### Installing This Skill in AI Coding Assistants

Copy or symlink `SKILL.md` from the repository root into your assistant's skills directory (for example `.claude/skills/qedcheck/SKILL.md`, `.agents/skills/qedcheck/SKILL.md`, or `.cursor/skills/qedcheck/SKILL.md`), or reference `SKILL.md` directly in the workspace.

## Quick Verification

Verify installation and available probe packs:

```bash
qedcheck --version
qedcheck list-packs
```

Run on the bundled demo manuscript (from a source checkout):

```bash
qedcheck check examples/demo/stats.tex
qedcheck check examples/demo/stats.tex --json
```

## Supported File Types & Built-in Probe Packs

| Pack ID | Dependencies | Supported Inputs | Key Checks |
| --- | --- | --- | --- |
| `arxiv_tex_math` | Pure stdlib | `.tex`, `.bib`, `.csv`, `.py`, `claims.json` / `*_claims.json`, `citations_metadata.json` / `*_citations_metadata.json`, duplicate `.eps`/`.pdf` vectors (>=2) | Rate-GRIM (`k/N = pct%`), mean GRIM, integer-parity GRIMMER SD, Statcheck (`t`, `F`, `chi2`), table marginal sums / averages / percentage totals, regression `beta/SE = t` & 95% CI bounds, DOI syntax / 404 / retraction, BibTeX duplicates & unresolved cites, arXiv ID overflow & pre-1991 anachronisms, dBm addition, empty intervals, zero denominators, divergent `2F1(..., 1)`, Python evaluation AST (`CODE_METRIC_DEFAULT_SUCCESS_BIAS`, `CODE_SEM_DIVIDED_BY_N`), user-declared cross-file `claims.json` (`.tex` / `.py` / `.ipynb` / `.csv`) |
| `pdf_forensics` | `qedcheck[pdf]` | `.pdf` (auto-extracted to `.pdf_pages.txt` and `.pdf_vectors.json`), pre-extracted `.pdf_pages.txt`, `.pdf_vectors.json` | Text/table extraction, citation/DOI/arXiv hygiene, GRIM, rate-GRIM, GRIMMER, regression/CI, Statcheck, vector-plot marker-vs-curve zero-residual checks |
| `bio_ooxml_jats_pdb` | `qedcheck[bio]` (for `.xlsx`/`.xlsm`) | `.xlsx`, `.xlsm`, `.docx`, `.xml`, `.xml.gz`, `.nxml`, `.jats`, `.cif`, `.pdb` | `.xlsx`/`.xlsm` formula-cache conflicts, aligned sparse differences, formula-linked duplicates; PMC JATS XML cross-checks; Crossref revision/erratum metadata; RCSB PDB/EMDB/wwPDB validation checks |

Directory collection (`qedcheck check <dir>`) automatically skips symlinks, `.git`, `.hg`, `.svn`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, `build`, `.tox`, `.agents`, `audit-bundle`, `qedcheck-bundle`, `*.bundle`, `.env`, `.env.*`, `.DS_Store`, `Thumbs.db`, and `*.certification_result.json` (caps: 2000 files, 64 MiB).

## Common Agent Workflows

### 1. Manuscript Pre-flight Check (`.tex`, `.bib`, `.csv`, `.pdf`)

Run offline first and request JSON for structured parsing:

```bash
qedcheck check paper_dir/ --json
```

- Always point `qedcheck check` at the manuscript folder or file rather than an unrelated repository root.
- If `status` is `NOT_ANALYZED` on a `.pdf`, check `warnings`: install `pip install "qedcheck[pdf]"` and ensure `--extract-pdf` is not `false`.
- If `coverage.unverified_surfaces` contains `"online_citation_lookup"` and the user explicitly wants live DOI/arXiv 404 and retraction checks, re-run with `--online` (optionally setting `--mailto` or `QEDCHECK_MAILTO` for polite Crossref/OpenAlex pools):

```bash
qedcheck check paper_dir/ --online --json
```

- For repeatable offline citation checks, pre-fetch metadata once into the manuscript directory:

```bash
qedcheck fetch-citations --bib paper_dir/refs.bib --out paper_dir/citations_metadata.json
qedcheck check paper_dir/ --json
```

### 2. Excel Source Data Check (`.xlsx` / `.xlsm`)

Ensure `qedcheck[bio]` is installed, then inspect the workbook or supplementary data directory:

```bash
qedcheck check source_data.xlsx --json
# or target only the OOXML/JATS/PDB pack on a directory:
qedcheck check supp_data_dir/ --packs bio_ooxml_jats_pdb --json
```

Inspect findings for formula-cache conflicts, aligned sparse differences, and formula-linked duplicates. Verify `coverage.workbooks > 0` to confirm workbooks were parsed.

### 3. Evaluation Code AST Check (`.py`)

Works with the pure-stdlib core installation (no optional extras required):

```bash
qedcheck check eval_harness.py --json
# or on an evaluation directory:
qedcheck check eval_dir/ --packs arxiv_tex_math --json
```

Checks Python AST for:
- `CODE_METRIC_DEFAULT_SUCCESS_BIAS`: missing outcome keys defaulting to `True` via `.get()` / `.setdefault()` (e.g., `row.get("is_harmful", True)`).
- `CODE_SEM_DIVIDED_BY_N`: standard deviation divided by `N` instead of `sqrt(N)` in standard error (`SEM`) computations.

Verify `coverage.code_files > 0` in the JSON output. To check cross-file numeric consistency between a manuscript and code/notebooks/tables (`.tex` vs `.py` vs `.ipynb` vs `.csv`), include a `claims.json` file in the inspected directory.

### 4. CI / JSON Output Interpretation & Offline Evidence Bundles

#### Exit Codes (`qedcheck check`)

| Status | Exit Code | Meaning |
| --- | :---: | --- |
| `PASS` | `0` | Supported files inspected with zero discrepancies |
| `DISCREPANCY` | `1` | One or more arithmetic, statistical, citation, workbook, or code discrepancies found (`--exit-zero` forces exit code `0`) |
| `NOT_ANALYZED` | `2` | No supported artifact inspected (e.g., raw `.pdf` without `qedcheck[pdf]`); always exits `2` even with `--exit-zero` |
| `TOOL_ERROR` | `2` | Missing path, symlink input, invalid flags (e.g., `--docker` without `--bundle`), integrity failure, or probe obstacle; always exits `2` |

Other subcommand exit codes: `check-pack` exits `1` when `passed` is false; `certify` and `audit` exit `2` when `integrity_passed` is false (or `formal_verified` is false with `--docker`).

#### Key JSON Fields (`qedcheck check --json`)

- `status`, `exit_code`, `version`, `target`, `elapsed_s`
- `files_sealed`, `analyzed_packs`, `skipped_count`, `warnings`
- `discrepancy_count`, `obstacle_count`, `generated_obligations`, `compiled_obligations`, `formal_replay_executed`, `verified_refutations`
- `findings`: list of `{location, rule, tier, message}` entries:
  - `T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY` / `T6_DECLARED_MODELS_REFUTED`: discrepancies
  - `T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE`: parse/environment obstacles
- `coverage`: counts of evaluated surfaces (`pdf_pages`, `pdf_vector_files`, `tables_extracted`, `statcheck_tests`, `table_n_pct_cells`, `dois_detected`, `dois_unverified`, `citation_lookup`, `code_files`, `workbooks`, `equations_detected`, `equations_lowered`, `equations_abstained`) and `unverified_surfaces` (explicitly listing unchecked surfaces such as `online_citation_lookup` or `cross_artifact_code_and_source_data`).
- `bundle_dir`: present when `--bundle <dir>` is passed.

#### Standalone Offline Verification Bundles

Generate a content-addressed bundle and replay it completely offline:

```bash
qedcheck check paper_dir/ --bundle ./audit.bundle
python ./audit.bundle/verify.py
```

- `verify.py` checks SHA-256 file bindings and Farkas certificates locally with pure Python.
- Pass `--docker` (with `--bundle`) to replay `Lean 4 + Z3 + cvc5` obligations when a formal solver image is available.
- **Privacy warning**: `--bundle` copies raw inspected files into `raw_files/`. Do not upload bundles containing unpublished manuscripts to public CI artifacts.

Reproduce the built-in 5-case offline benchmark from a source checkout:

```bash
python examples/reproduce_public_benchmark.py --mode offline
```

## Complete CLI Reference

```bash
qedcheck --version
qedcheck check <target> [--packs auto|all|<ids>] [--extract-pdf auto|true|false] [--online] [--mailto EMAIL] [--bundle DIR] [--docker] [--json] [--exit-zero]
qedcheck list-packs
qedcheck fetch (--dois DOIS | --orcid ORCID) --out DIR [--controls-per-target N] [--seed SEED]
qedcheck fetch-citations (--dois DOIS | --bib FILE) --out FILE [--mailto EMAIL]
qedcheck ingest --input PATH [--cas DIR] --out DIR [--extract-pdf]
qedcheck extract-pdf --input PATH --out DIR
qedcheck probe --corpus DIR [--out FILE] [--packs auto|all|<ids>] [--extract-pdf]
qedcheck certify --corpus DIR --out DIR [--packs auto|all|<ids>] [--extract-pdf] [--docker]
qedcheck audit --manifest FILE --cas DIR --out DIR [--packs auto|all|<ids>] [--docker]
qedcheck check-pack --pack MODULE:CLASS [--positive-corpus DIR] [--negative-corpus DIR]
```

## Strict Boundaries & Agent Reporting Rules

1. **Deterministic & Zero-LLM**: `qedcheck` runs deterministic static, arithmetic, statistical, and Python AST rules only. It makes zero LLM calls and collects zero telemetry.
2. **Offline by Default**: `check`, `list-packs`, `ingest`, `extract-pdf`, `probe`, `certify`, `audit`, and `check-pack` perform no network access unless `--online` is explicitly passed to `check`. Only `fetch`, `fetch-citations`, and `check --online` contact external registries.
3. **Scope Limits**: `qedcheck` does **not** evaluate scientific novelty, experimental design validity, theoretical significance, or author intent/motive.
4. **Neutrality & Human Review**: Report findings strictly as verifiable discrepancies under declared check rules and available inputs, with exact file locations and rule IDs. Every finding requires human review. A `PASS` result means zero discrepancies were triggered under the inspected rules and files; it does not establish overall scientific correctness.
