# Writing a Community ProbePack for `qedcheck`

`qedcheck` separates a thin, pure-stdlib, zero-trust formal core (`src/qedcheck/core/`) from discipline-specific `ProbePack` plugins. Contributors can build domain probes for any field (astronomy, clinical trials, ML benchmarks, materials, economics, source code) **without writing Lean 4 or SMT2**: emit source-bound `EvidenceAtom`s and `FormalObligation`s mapped onto built-in proof families, and the core handles exact scaling, SMT2 compilation, Lean 4 proof generation, axiom auditing, and standalone `verify.py` bundling.

---

## 1. Architecture: Thin Formal Core vs. Domain ProbePacks

| Layer | Responsibility | Dependencies |
| --- | --- | --- |
| **Zero-trust core (`core/`, `sdk.py`, `api.py`, `cli.py`)** | Corpus sealing (`ingest`), exact decimal scaling (`fractions.Fraction`), obligation compilers, Lean 4 + SMT2 emission, lexical neutrality guard, standalone `verify.py` bundles | Pure Python stdlib (`<= 350` lines/file) |
| **Built-in universal probes** | `bio_ooxml_jats_pdb` (OOXML, JATS, Crossref, PDB/EMDB), `arxiv_tex_math` (`.tex`, `.bib`, `.csv`, citations, GRIM, rate-GRIM, integer-parity GRIMMER, Regression/CI `β/SE=t` -> `linear_sum` and CI inversion/containment -> `bound_gap`, tables, Statcheck, `claims.json`), `pdf_forensics` (`.pdf_pages.txt`, `.pdf_vectors.json` vector zero-residual checks, optional `[pdf]` extraction via `extract-pdf` / `--extract-pdf`) | Pure stdlib for `arxiv_tex_math` and `pdf_forensics` runtime; optional `[bio]` / `[pdf]` extras for rich parsing |
| **Community `ProbePack`s** | Domain parsing and anomaly detection; emits `EvidenceAtom` + `FormalObligation` using built-in `TokenExtractor`s and obligation families | Any domain dependencies stay isolated inside your plugin package |

---

## 2. Step-by-Step Packaging & `ProbePack` Interface

### Entry-point registration (`pyproject.toml`)

Expose your pack under the `"qedcheck.probes"` entry-point group:

```toml
[project]
name = "qedcheck-pack-my-domain"
version = "0.1.0"
dependencies = ["qedcheck>=0.1.0"]

[project.entry-points."qedcheck.probes"]
my_domain_pack = "qedcheck_pack_my_domain:MyDomainProbePack"
```

Once installed, `discover_probe_packs()` loads entry points automatically, `list_probe_packs()` summarizes available packs (`pack_id`, `class`, `module`, `origin`), and `select_probe_packs(corpus, pack_selector="auto")` / `cli.py --packs auto|all|<id>` selects which packs run:
- `auto`: filters built-in packs by artifact type and runs third-party packs where `supports_corpus(corpus)` returns `True` (or packs that omit `supports_corpus`).
- `all`: runs every discovered pack.
- Explicit IDs (tuple/sequence or comma-separated string): runs the named packs and fails closed on unknown IDs (`E_UNKNOWN_PROBE_PACK`).

### `ProbePack` protocol & SDK helpers

Every pack implements:

- `pack_id: str` — unique non-empty identifier (lowercase letters/digits/underscores/hyphens).
- `probe(self, corpus: SealedCorpus) -> ProbeResult` — deterministic scan over `corpus.artifacts`.
- `supports_corpus(self, corpus: SealedCorpus) -> bool` *(optional, strongly recommended for `--packs auto`)* — returns `True` only when relevant artifact types are present.

`qedcheck.sdk` provides convenience builders (`make_line_locator`, `make_atom`, `make_obligation`) alongside the core dataclasses in `qedcheck`:

- `make_line_locator` — constructs a `SourceLocator` (`tex_line_v1` or `code_line_v1`) bound to a SHA-256 digest and verified via `extract_token(raw_bytes, locator)`.
- `make_atom` — constructs a lexically neutral `EvidenceAtom` with deterministic `claim_id` and `family` payload fields.
- `make_obligation` — constructs a `FormalObligation` linking `src_locators` / `dst_locators` to exact string tokens and tolerance `eps_str`.

See [`examples/minimal_community_pack/pack.py`](../examples/minimal_community_pack/pack.py) for a complete, runnable `ExampleBoundPack` (`< 80` lines, pure stdlib) that scans `.py`, `.md`, and `.txt` files for inverted bounds (`lower_bound > upper_bound` or `reported_min > reported_max`) and lowers them to `bound_gap`.

---

## 3. Built-in Source-Bound Extractors (Offline in `verify.py`)

Every `SourceLocator` binds an `artifact_id`, `rel_path`, `sha256`, `extractor_id`, `coord`, and exact `raw_token`. All six extractors are pure stdlib and embedded directly into every bundle's standalone `verify.py`:

| `extractor_id` | Target Format | `coord` Syntax | Notes |
| --- | --- | --- | --- |
| `ooxml_cell_v1` | `.xlsx` worksheet XML | `A1`, `B12` | Default when `extractor_id` is omitted; requires `member` + `member_sha256` |
| `json_pointer_v1` | `.json` | `/metrics/0/auc` (`""` for root) | RFC 6901 (`~0` / `~1` escaping); preserves exact JSON numeric lexemes |
| `csv_rc_v1` | `.csv` | `row:col` or `row,col` (0-indexed) | Exact cell string from `csv.reader` |
| `xml_attr_v1` | `.xml` / `.nxml` | `root/child[0]@attr` or `root/child[0]#text` | Local-tag matching across namespaces |
| `tex_line_v1` | `.tex` / `.bib` UTF-8 text | `L12`, `L12-L15`, or `L12@4:9` | 1-indexed line, 0-indexed `[start:end]` character slice |
| `code_line_v1` | `.py` / `.md` / `.txt` / source UTF-8 text | `L12`, `L12-L15`, or `L12@4:9` | 1-indexed line, 0-indexed `[start:end]` character slice; enables paper-vs-code auditing |

Never invent custom extractors inside a plugin without adding them to `core/extractors.py`, because standalone `verify.py` fails closed on unknown `extractor_id`s (`E_UNKNOWN_EXTRACTOR`).

---

## 4. Reusable Formal Obligation Families (Lean 4 + Z3 + cvc5)

Map your domain discrepancy onto any built-in family below. All numeric tokens, `eps_str`, and `bounds` constants must be exact terminating decimals (denominator $2^a 5^b$, checked via `fractions.Fraction`; non-terminating fractions like `1/3` fail closed with `E_NONTERMINATING_DECIMAL_UNSUPPORTED`).

| `family` (and aliases) | What It Proves / Refutes | Required Obligation Fields | Lean 4 Core Theorem & SMT Logic | Refutes Model (`T6`)? |
| --- | --- | --- | --- | --- |
| `affine` (`affine_helly3`, `helly3_affine`) | No affine map `y ≈ a*x + b` fits 3 points within `±eps` | `x_tokens`, `y_tokens` (`len >= 3`), `eps_str` | `affine_three_point_farkas_upper` / `_lower` (`QF_LRA unsat` + vacuity `sat`) | Yes |
| `monotone` (`monotone_inversion`) | `x1 <= x2` with `y2 + eps < y1 - eps` refutes monotone `f` | `x_tokens`, `y_tokens` (`len >= 2`), `eps_str` | `monotone_inversion_impossible` (`QF_LRA unsat`) | Yes |
| `clip` (`contiguous_upper_clip`) | Contiguous upper-clip model contradicts observed `(v, x, y)` | `x_tokens`, `y_tokens`, `bounds={"anchor": ..., "v_tokens": [...]}`, `axis_locators` | `contiguous_upper_clip_impossible` (`QF_LRA unsat`) | Yes |
| `duplicate` (`duplicate_vector`) | Two integer-scaled vectors are elementwise identical | `x_tokens == y_tokens` | `duplicate_vectors_not_pairwise_distinct` (`QF_LRA unsat`) | No (`T5`) |
| `benign` (`benign_identity`) | Positive witness of exact identity map (`a = 1, b = 0`) | `x_tokens == y_tokens` | `benign_identity_witness` (`QF_LRA sat`) | No |
| `bound_gap` (`interval_gap`, `int_ineq_refutation`) | Empty interval `lo - eps <= x <= hi + eps` when `hi + eps < lo - eps` | Single-element `x_tokens=(lo,)`, `y_tokens=(hi,)`, `eps_str` | `bound_gap_impossible` (`QF_LRA unsat`) | Yes |
| `grim` (`grim_inconsistency`) | No integer sum `s` yields rounded `mean` over sample size `n` | Single-element `x_tokens=(n,)`, `y_tokens=(mean,)`, `eps_str=half_ulp` | `grim_sum_impossible` (`QF_LIA unsat`) | Yes |
| `linear_sum` (`marginal_sum`, `farkas_sum`) | Weighted sum `|sum(c_i * x_i) - target| > eps` | `x_tokens`, `bounds={"coeffs": [...], "target_coeff": ...}` + 1 `dst_locator`/`y_token`, **or** `bounds={"coeffs": [...], "const_target": ...}` + empty `dst_locators`/`y_tokens` | `weighted_sum_gap_impossible` (`QF_LRA unsat`) | Yes |

The hard compilation cap per bundle is `MAX_FORMAL_OBLIGATIONS = 128`.

---

## 5. Declarative Cross-File Claims (`claims.json`)

When an author, reviewer, or automated script wants to check a cross-file numeric relation (for example, a hyperparameter or metric stated in a LaTeX paper vs. an implementation file), it does **not** need a custom Python `ProbePack`. Add a `claims.json` (or `*_claims.json`) file to the corpus using `bound_gap`, `grim`, or `linear_sum` claims (when `extractor_id` is omitted, the scanner infers `tex_line_v1` for `.tex`/`.bib`, `code_line_v1` for source/config/markdown/text extensions, `csv_rc_v1` for `.csv`, `json_pointer_v1` for `.json`, and `xml_attr_v1` for `.xml`/`.jats`):

```json
{
  "claims": [
    {
      "claim_id": "paper-vs-code-bound-1",
      "family": "bound_gap",
      "lo_locator": {
        "rel_path": "paper.tex",
        "extractor_id": "tex_line_v1",
        "coord": "L42@22:26",
        "raw_token": "0.95"
      },
      "hi_locator": {
        "rel_path": "train.py",
        "extractor_id": "code_line_v1",
        "coord": "L18@14:18",
        "raw_token": "0.80"
      },
      "eps_str": "0"
    }
  ]
}
```

`arxiv_tex_math` rejects any claim whose file SHA-256 or extracted `raw_token` fails to match the sealed artifact bytes, and only emits `EvidenceAtom` + `FormalObligation` pairs whose arithmetic discrepancy independently passes exact `Fraction` checks and compiles to Lean 4 + Z3/cvc5.

---

## 6. Mandatory 7-Point L1–L4 Compliance Check

Before publishing a `ProbePack`, run the built-in compliance verifier in Python or via the CLI:

```python
from examples.minimal_community_pack.pack import ExampleBoundPack, sample_corpora
from qedcheck.sdk import verify_probe_pack_compliance

pos, neg = sample_corpora()
report = verify_probe_pack_compliance(
    ExampleBoundPack(), positive_corpus=pos, negative_corpus=neg
)
```

```bash
qedcheck check-pack --pack examples.minimal_community_pack.pack:ExampleBoundPack
```

The compliance suite enforces seven L1–L4 invariants:
1. **Valid `pack_id`**: non-empty, well-formed pack identifier.
2. **Empty-corpus `T0`**: `probe(ingest({}))` resolves to `T0_NO_DATA_OR_EMPTY`.
3. **Byte-identical determinism**: repeated `probe()` calls produce identical `canonical_json` output.
4. **Locator round-trip**: every `SourceLocator` resolves against sealed bytes with `extract_token(raw, loc) == loc.raw_token`.
5. **Lexical neutrality**: `check_lexical_neutrality` reports zero hits on emitted atoms, obligations, and bundle metadata.
6. **Clean negative control**: clean control artifacts yield zero `T5` discrepancy atoms (`T1_NO_OBSERVABLE_ANOMALY`).
7. **Bundle integrity**: `certify_and_verify(..., mode="integrity")` produces a valid bundle whose standalone `verify.py` passes.

---

## 7. Defamation-Safe Neutrality Policy

`qedcheck` reports describe **verifiable mathematical, structural, or citation discrepancies under declared check families** — never author motive, intent, or subjective accusations.

- Every generated bundle, `REPORT.md`, `MANIFEST.json`, and `certification_result.json` passes `check_lexical_neutrality()` in [`src/qedcheck/core/neutrality.py`](../src/qedcheck/core/neutrality.py).
- Avoid every token in `FORBIDDEN_INTENT_TOKENS_EN` and `FORBIDDEN_INTENT_TOKENS_ZH` (inspect `src/qedcheck/core/neutrality.py`) across pack IDs, `atom_kind`, metrics, notes, docstrings, and documentation.
- `certify_and_verify()` automatically emits a neutral `compliance_summary` stating the evaluated claim count, formal verification status, offline reproducibility via `verify.py`, and explicit non-assertion of author motive.
