# Security & Privacy Policy

## Local-Only Execution & Manuscript Privacy

- `qedcheck check`, `ingest`, `probe`, and `certify` run **100% locally** and make zero network requests or telemetry calls.
- Network requests occur **only** when you explicitly run `fetch` or `fetch-citations` (or `examples/reproduce_public_benchmark.py --mode fetch-public`).
- **Bundle privacy note**: Passing `--bundle <dir>` (or `certify`) copies the inspected source files into `<dir>/raw_files/` so `verify.py` can verify SHA-256 byte locators offline. Do **not** upload bundles containing unpublished manuscripts to public CI artifacts or public repositories.

## Reporting a Vulnerability

Please report security vulnerabilities (such as path traversal, archive decompression issues, or unsafe bundle verification) privately via **GitHub Security Advisories** ("Report a vulnerability" under the Security tab of this repository) rather than opening a public issue.
