# Changelog

All notable changes to `qedcheck` are documented in this file.

## [0.1.3] - 2026-12-29

### Fixed
- **Prose GRIM & rate-GRIM precision (Issues #1, #2, #5)**: Expanded `_GRIM_UNIT_RE` with continuous physical/measurement units (excluding count-ambiguous calendar terms) across enclosing clauses without splitting on colons; excluded relative-change constructions (`increased/decreased/reduced by/from`) and non-headcount financial/continuous nouns in `rate_grim_checks.py` while keeping level assertions (`reached`, `increased to`) active; guarded `_N_PAT` against comma-thousands and thin-space thousands truncation (`52,000`, `52, 000`).
- **Statcheck multiplicity, lookahead & line-wrap sync (Issues #6, #12)**: Updated both `val` and `p` lookaheads in `_STAT_RE` and synchronized `_PDF_STAT_RE` from `_STAT_RE`; rejoined line-wrapped test statistics (`t(...)`, `F(...)`, `chi2(...)`) across adjacent lines in both `.tex` and extracted PDF pages while preserving exact first-line source locators; added clause-bounded FWER (`Tukey's HSD`, `Bonferroni`, `Holm`, `Scheffe`, `Dunnett`, `Sidak`, `Games-Howell`, `post-hoc`) and FDR/adjusted-p guards (`STATCHECK_MULTIPLICITY_ADJUSTED`, `T3`) while still flagging impossible downward FWER values and domain errors.
- **PDF extraction, rotated-text layout safety & DOI line-wrap recovery (Issues #7, #8, #9, #10, #11)**: Excluded non-upright/rotated margin words from horizontal row clustering and enforced monotonic non-empty crop bounds in `_extract_page_text` so pages with rotated labels never fail with negative crop heights; stripped terminal zero-space glued `PMID:`/`PMCID:` suffixes before punctuation stripping in `_clean_inline_doi`; replaced substring placeholder matching with delimiter-bounded segments so real journal DOIs like `10.1109/TBDATA.2019.2923243` pass; rejoined EOL `10.`, `doi.org/`, `https://doi.` + `org/...`, and `https://dx.` + `doi.org/...` wraps and classified mid-line bare `10.xxxx/` column-interleaved wraps via embedded page URI headers (`# page_uris=`) or structured-suffix checks (`AMBIGUOUS_COLUMN_INTERLEAVED_DOI`, `T3`); added asymmetric page-1 sidebar gutter detection, character-level subscript `(df)` baseline reassembly, and thin-curve PLOS ONE table rule recovery with `n (%)` cell verification counts.
- **Unified Python AST checks (Issues #3, #4)**: Added camelCase/snake_case identifier tokenization, sqrt/power guards, branch-safe `std`/`len` provenance, and non-SEM ratio suppression (`cv`, `rsd`, `sd_of_means`, distinct operands) for `CODE_SEM_DIVIDED_BY_N`; added statement-ordered and short-circuit (`and`/`or`/ternary) dominating guard tracking with mutation invalidation, expanded outcome key matching (`valid`, `match`, `harmful`, etc.), and hostile-safe UI setting filtering for `CODE_METRIC_DEFAULT_SUCCESS_BIAS`.

### Added
- Paired positive/negative regression suite (`tests/test_v013_precision_and_pdf_regressions.py`) covering Issues #1-#12, table `n (%)` verification, rotated-text PDF extraction, and optional external blind-PDF corpus validation.

## [0.1.2] - 2026-12-22

### Fixed
- **LaTeX math-mode negative cells (`$-$`)**: `table_stats_checks.py` now parses negative cells prefixed with `$-$` or Unicode minus (`\u2212`) accurately instead of dropping negative rows during table averaging and marginal sums.
- **Multi-group and non-additive table headers**: Removed ambiguous bare `All` from additive sum headers, excluded non-additive rate/metric/percentage-point columns from linear summation, and bounded row-wise summary checks to each table's local column group rather than summing across side-by-side metric groups.
- **Averaged sample-size GRIM/GRIMMER guard**: `N (mean)` / `N (avg)` headers are excluded from integer-count GRIM/GRIMMER checks.
- **Scientific-notation confidence intervals**: `regression_grimmer_checks.py` parses full scientific-notation point estimates (e.g., `+6.7e-03 [-0.03, +0.05]`) with exact decimal-scale half-ULP bounds rather than matching the exponent token.
- **Prose rate-GRIM precision hardening**: `rate_grim_checks.py` prevents LaTeX thin-space thousands truncation (`$N=5\,000$`), respects sentence/clause/CI-bracket boundaries, skips multi-arm `vs.` splits, explicit `(k/M)` denominators, percentage ranges, comparison cutoffs (`exceeds 2.5%`), and subgroup-share parentheticals `($n=246$, 17.6\%)`.
- **Empty-interval reductio guard**: `tex_checks.py` skips literal-number chains (`3<2<1`) and explicit reductio-ad-absurdum prose (`contradicts`, `impossible`) while preserving symbolic empty-interval detection.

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
