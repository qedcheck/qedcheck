# Contributing to `qedcheck`

Contributions are welcome — especially false-positive fixes, new domain `ProbePack` plugins, and parser edge cases.

## Development Setup

```bash
git clone https://github.com/qedcheck/qedcheck.git
cd qedcheck
python -m pip install -e ".[dev,bio,pdf]"
python -m pytest -q
```

## Guidelines

1. **Pure-stdlib core**: `src/qedcheck/core/`, `api.py`, `cli.py`, `check_cmd.py`, `sdk.py`, and `probes/arxiv_tex_math/` must use only the Python standard library and stay `<= 350` lines per module (`cli.py <= 280`, LF line endings).
2. **Synthetic fixtures only**: Never commit unpublished manuscripts, private user data, or test fixtures naming real authors or real DOIs as synthetic discrepancies or retractions. Use clearly synthetic identifiers (e.g., `10.1000/demo-*`, `A. Smith`).
3. **Neutral reporting**: Findings state verifiable arithmetic, statistical, structural, or citation discrepancies under declared check rules — never author motive or subjective accusations.
4. **New `ProbePack` plugins**: See [docs/WRITING_A_PROBE_PACK.md](docs/WRITING_A_PROBE_PACK.md) and validate with `qedcheck check-pack`.
