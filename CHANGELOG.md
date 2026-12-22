# Changelog

All notable changes to `qedcheck` are documented in this file.

## [0.1.1] - 2026-12-22

### Added
- Pure-stdlib Python evaluation script AST checks (`code_ast_checks.py`) integrated into `arxiv_tex_math` and `qedcheck check`:
  - `CODE_METRIC_DEFAULT_SUCCESS_BIAS`: flags `.get(key, True)` / `.setdefault(key, True)` fail-open defaults on explicit evaluation outcome keys (e.g., `is_harmful`, `success`, `passed`, `correct`).
  - `CODE_SEM_DIVIDED_BY_N`: flags standard deviation divided by raw sample size `N` instead of `sqrt(N)` when computing standard errors.
- Cross-platform deterministic ZIP fixture hashing in the test suite (`ZIP_STORED` with pinned metadata).

## [0.1.0] - 2026-12-21

### Added
- One-command `qedcheck check <file|dir>` CLI with human-readable output, `--json`, `--bundle`, and explicit `PASS` / `DISCREPANCY` / `NOT_ANALYZED` / `TOOL_ERROR` outcomes (`0` / `1` / `2` exit codes).
- Pure-stdlib percentage rate-GRIM check (`GRIM_RATE_INCONSISTENCY`) verifying integer-numerator feasibility under declared sample sizes.
- Built-in probe packs: `arxiv_tex_math` (LaTeX/CSV/BibTeX/GRIM/GRIMMER/regression/Statcheck/citations/`claims.json`), `pdf_forensics` (PDF text, tables, vector plots), and `bio_ooxml_jats_pdb` (OOXML, JATS, Crossref, PDB/EMDB).
- Standalone offline verification bundles (`verify.py`) with SHA-256 content addressing, Farkas certificates, and optional `Lean 4 + Z3 + cvc5` formal replay.
- Read-only-by-default GitHub Action (`action.yml`) with safe directory exclusions and symlink protection.
- Plugin SDK (`qedcheck.sdk`) and `CITATION.cff`.
