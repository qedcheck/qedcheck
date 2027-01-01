# Changelog

All notable changes to `qedcheck` are documented in this file.

## [0.1.7] - 2027-01-01

### Fixed
- **LaTeX table syntax, multi-panel & hierarchy hardening** (`tex_table_syntax.py`, `table_stats_checks.py`): fixed `_TEX_WRAP_RE` alternation shadowing on `\textit{...}` and added `\uline`, brace-balanced `\phantom`/`\hphantom`/`\vphantom` padding stripping, math-mode unary minus around `\pm` (`$-12.3$ $\pm$ 3.6`), and trailing footnote markers (`1$^*$`, `51.5$^\dagger$`, `1024$^{a}$`) while protecting symbolic mathematical powers (`$2^k$`); partitioned multi-panel tables across consecutive summary rows with deduplicated percentage checks; added verified `\quad`/`\hspace` parent-child row hierarchy collapse (both counts and percentages) and exact `Fraction` paired-count rounding reconciliation for `99%`/`101%` percentage sums; fixed `_Cell.coord` crash and quadratic CSV locator lookups; added Unicode/LaTeX scientific notation `$p<10^{-k}$`, multi-`n` GRIM pairing, and inline-cell CI pairing.
- **Citations, equations, intervals, prose CI & AST guards**: hardened `INVALID_OR_PLACEHOLDER_DOI`, `CONFLICTING_DOI_BINDING`, braced-thousands intervals (`1{,}500`), paragraph-scoped equation bindings with integer half-ULP and post-equation reductio phrasing (`which is false`), hyphenated/attached model-name digit masking (`GPT-5`) in prose CI containment while retaining unbracketed CI inversions, and config/option fail-closed guards for `CODE_METRIC_DEFAULT_SUCCESS_BIAS`.
- **GitHub Action & online fetch defaults**: auto-installed `[bio]` extras for `.xlsx`/`.xlsm` workbooks in `action.yml`, exposed optional `online` and `mailto` inputs, and removed hardcoded `until_date` and placeholder email defaults in `fetch_official.py` / `fetch_transport.py`.

## [0.1.6] - 2026-12-30

### Added
- **Equation AST lowering & extraction coverage denominators** (`equation_ast.py`, `jats_equations.py`): Deterministic pure-stdlib LaTeX, Presentation/Content MathML, NISO JATS-XML, GROBID TEI-XML, and ar5iv HTML5+MathML equation lowering with explicit coverage counters (`equations_detected == equations_lowered + equations_abstained`) and abstention on ambiguous notation or unresolved XML entities.
- **Discourse-role, experimental-modality, statistical-polarity, table-condition & report parse-back gates** (`assertion_polarity.py`, `table_ir.py`, `verify_report_projection`): Bibliography/prior-art section exclusion, unmeasured/negated experimental modality abstention, explicit `SE`/`SEM` + positive-significance gating for `mean +/- err` dispersion p-intervals, table operating-condition and value-role compatibility checks (`INCOMPATIBLE_CONDITION_OR_VALUE_ROLE`), and closed-world report projection verification (exact `Fraction` sums, IUPAC formula/entity-alias matching, and filter-predicate integrity).

### Fixed
- Propagated half-ULP intervals outward through compound ground constant bindings. Equation checks now abstain on unary or wrapped calls (`ambiguous_function_call`) and isolate the scope of range variables quantified or defined with `\in`, `:=`, or `\colon`. Table marginal-sum checks skip censored inequalities (e.g., `<0.01`) and wall-clock timings.

## [0.1.5] - 2026-12-29

### Fixed
- Kept additive checks active for `Unique`, `Distinct`, and `Non-overlapping` headers. Recognized `Cum.` as cumulative and stopped individual labels such as `Overlapping boxes` from suppressing sum checks across unrelated columns.
- Restored `T5` detection for unanchored `(?)` citation markers in compiled `natbib` output. Historical linguistics, etymology, and taxonomic uncertainty markers such as `sp. (?)` remain excluded.
- Corrected CLI messages for `TABLE_AVERAGE_DISCREPANCY` to show both averages and their tolerance in the original units. `DUPLICATE_BIBTEX_KEY` now shows the key from `bib_key`.

### Changed
- `fetch_citation_metadata` now fetches DOI metadata concurrently with a bounded `ThreadPoolExecutor`. Custom openers still run sequentially by default.

## [0.1.4] - 2026-12-29

### Added
- **Transparent coverage summary in `qedcheck check`**: Added structured `coverage` telemetry to JSON output (`pdf_pages`, `pdf_vector_files`, `tables_extracted`, `statcheck_tests`, `statcheck_unadjusted`, `statcheck_adjusted`, `table_n_pct_cells`, `dois_detected`, `dois_unverified`, `citation_lookup`, `online_resolved`, `online_not_found`, `online_errors`, `code_files`, `workbooks`, `unverified_surfaces`) and concise ASCII/`cp437`-safe `Coverage:` and `Note:` lines in terminal output, making explicit when offline citation lookup was skipped or when standalone manuscripts lack code or `.xlsx` Source Data.
- **Opt-in `--online` citation lookup on `qedcheck check`**: Added `--online` and `--mailto` (offline by default with zero network calls). When enabled, extracts valid DOIs and valid-syntax arXiv IDs matching active probe packs across `.pdf_pages.txt`, `.tex`, and `.bib`, queries Crossref/DataCite/OpenAlex for uncached references only, seals fetched metadata into a non-colliding companion `*_citations_metadata.json` artifact before `api.ingest` so `--bundle` outputs stay self-contained and offline-verifiable, and reports network/API errors as warnings without aborting checks.
- **CSV percentage `rate_grim` parity**: Enabled table-level `GRIM_RATE_INCONSISTENCY` checks on `.csv` percentage cells (including PDF-extracted tables) with exact `csv_rc_v1` locator round-tripping, nearest-preceding `N`-column pairing for multi-arm tables, and exact subgroup-share column detection (`n_r / n_total == pct_r`).

### Fixed
- **Dense PDF vector geometry timeouts & text-probe starvation (Issue #13)**: Replaced quadratic line chaining and crosshair matching with spatial-hash `O(M)` lookups (`vector_extract.py`) with fail-closed budget guards, added `O((H+V) log V)` 2D table-edge grouping, and isolated dense vector pages so manuscript text probes (`statcheck`, DOI, GRIM) always complete.
- **Wrapped & percent-encoded DOI handling (Issues #14, #18, #19, #21)**: Pointed `raw_doi` and locators to next-line malformed DOI tokens after bare `DOI:`; enabled single-pass percent-decoding for `%2F` DOIs with strict syntax full-matching; split short trailing two-column PDF pages and classified interleaved EOL `https://doi.org/` wraps cleanly; rejoined PDF line wraps inside DOI registrant prefixes (`10.114\n5/...`, `DOI:\n10.114\n5/...`, bracketed forms) while rejecting bare fractions and dates.
- **GRIM/GRIMMER, linguistic marker, crossover table & statcheck precision (Issues #15, #16, #17, #22)**: Closed decimal, thousands-separator, and scientific-notation right-boundary truncation across rate-GRIM, mean-GRIM, GRIMMER, and statcheck; suppressed linguistic uncertainty `(?)` markers and downgraded unanchored prose `(?)` to `T3`; applied exact set-union bounds (`max <= Total <= sum`) for overlapping crossover/longitudinal table axes; unified bounded `O(1)` statcheck multiplicity context across coordinated clauses and continuation sentences while stopping at contrast clauses (`, whereas`, `, while`, `, but`), semicolon overrides, explicit `(unadjusted)` annotations, and table/caption boundaries.
- **Citation metadata boundary hardening**: Added dual-registry confirmed-404 semantics, nested TeX `verbatim`/`lstlisting`/`comment` environment exclusion, overlapping PDF DOI span deduplication, `%252F` and versioned arXiv DOI lookup parity, resilient JSON/`HTTPException` handling, and neutral CLI message formatting for `UNRESOLVED_DOI_404`, `CITATION_METADATA_MISMATCH`, and `INVALID_OR_PLACEHOLDER_DOI`.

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
