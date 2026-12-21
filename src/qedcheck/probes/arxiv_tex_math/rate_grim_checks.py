from __future__ import annotations

from fractions import Fraction
from hashlib import sha256
import math
import re
from typing import Any, Mapping

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from .table_stats_checks import _GRIM_N_HDR_RE, _atom_hash, _dec_places, _parse_tables, _strip_tex_comment

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_EXCL_RE = re.compile(
    r"\b(?:weighted|adjusted|pooled|meta|change|delta|increase|decrease|reduction|improvement|"
    r"drop|gain|ci|confidence|mean|average|avg|std|sd|se|sem|median|iqr|accuracy|f1|auc|bleu|rouge)\b|±|\\pm",
    re.I,
)
_N_PAT = r"(?:\$?\s*(?:\\(?:mathrm|text|textit)\s*\{\s*[Nn]\s*\}|(?<![A-Za-z0-9_\\])[Nn])\s*\$?\s*=\s*(?P<n>\d{1,4})|\bof\s+(?P<n2>\d{1,4})\s+(?:patients|participants|subjects|samples|cases|individuals|respondents|trials|enrolled)\b)"
_PCT_PAT = r"(?P<pct>\d{1,2}\.\d{1,4})\s*(?:\\?%)"
_MID = r"(?P<mid>[^;\n]{0,48}?)"
_RATE_PROSE_RES = (
    re.compile(rf"{_N_PAT}{_MID}{_PCT_PAT}"),
    re.compile(rf"{_PCT_PAT}{_MID}{_N_PAT}"),
)


def check_rate_grim(n_val: int, pct_tok: str) -> dict[str, Any] | None:
    """Return impossibility witness if pct_tok (%) has no integer numerator under declared N."""
    tok = pct_tok.strip()
    d = _dec_places(tok)
    if n_val < 2 or n_val > 500 or d < 1 or n_val >= (10 ** (d + 2)) // 2:
        return None
    pct_f = Fraction(tok)
    if pct_f <= 0 or pct_f >= 100:
        return None
    half_ulp = Fraction(1, 2 * 10**d)
    lo = n_val * (pct_f - half_ulp) / 100
    hi = n_val * (pct_f + half_ulp) / 100
    k_lo = math.floor(lo)
    if not (k_lo < lo and hi < k_lo + 1):
        return None
    k_hi = k_lo + 1
    return {
        "n": n_val,
        "pct": tok,
        "decimals": d,
        "half_ulp_pct": str(half_ulp),
        "k_interval_lo": str(lo),
        "k_interval_hi": str(hi),
        "nearest_low_k": k_lo,
        "nearest_low_pct": f"{100.0 * k_lo / n_val:.{d}f}",
        "nearest_high_k": k_hi,
        "nearest_high_pct": f"{100.0 * k_hi / n_val:.{d}f}",
    }


def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, ext_id: str, line_no: int, start: int, end: int, raw_token: str, key: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, file_sha, ext_id, coord=f"L{line_no}@{start}:{end}", series_key=key, raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token:
        raise ValueError("E_RATE_GRIM_LOCATOR_MISMATCH")
    return loc


def _emit_rate_atom(rel_path: str, loc_n: SourceLocator, loc_p: SourceLocator, witness: dict[str, Any]) -> EvidenceAtom:
    aid = "rgrim-" + _atom_hash(rel_path, loc_n.coord, loc_p.coord, witness["n"], witness["pct"])
    return EvidenceAtom(
        aid,
        "GRIM_RATE_INCONSISTENCY",
        _T5,
        (loc_n,),
        (loc_p,),
        metrics=witness,
        basis="fact",
        payload={
            "claim_id": aid,
            "rel_path": rel_path,
            "assumption": "integer numerator under declared N with standard half-ULP decimal rounding",
            **witness,
        },
    )


def scan_rate_grim_inconsistencies(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    """Scan .tex, .csv, and .txt/.pdf_pages.txt for percentage/sample-size rate-GRIM incompatibilities."""
    low = rel_path.casefold()
    if not low.endswith((".tex", ".csv", ".txt")):
        return []
    atoms: list[EvidenceAtom] = []
    seen: set[tuple[str, str]] = set()
    for tbl in _parse_tables(rel_path, raw_bytes):
        n_cols = [j for j, h in enumerate(tbl.headers) if _GRIM_N_HDR_RE.fullmatch(h.text)]
        if not n_cols:
            continue
        nj = n_cols[0]
        for row in tbl.rows:
            if nj >= len(row) or not row[nj].raw_token or not row[nj].locator or not row[nj].raw_token.strip().isdigit():
                continue
            n_val = int(row[nj].raw_token.strip())
            for pj, cell in enumerate(row):
                if pj == nj or not cell.had_pct or not cell.raw_token or not cell.locator:
                    continue
                hdr = tbl.headers[pj].text if pj < len(tbl.headers) else ""
                if _EXCL_RE.search(hdr):
                    continue
                if witness := check_rate_grim(n_val, cell.raw_token):
                    key = (row[nj].locator.coord, cell.locator.coord)
                    if key not in seen:
                        seen.add(key)
                        atoms.append(_emit_rate_atom(rel_path, row[nj].locator, cell.locator, witness))

    if low.endswith((".tex", ".txt")):
        is_tex = low.endswith(".tex")
        ext_id = "tex_line_v1" if is_tex else "code_line_v1"
        file_sha = sha256(raw_bytes).hexdigest()
        for line_no, raw_line in enumerate(raw_bytes.decode("utf-8", errors="strict").splitlines(), 1):
            if raw_line.startswith(("# source_pdf=", "%% PAGE ")):
                continue
            text = _strip_tex_comment(raw_line) if is_tex else raw_line
            for pat in _RATE_PROSE_RES:
                for m in pat.finditer(text):
                    if _EXCL_RE.search(m.group(0)):
                        continue
                    ng = "n" if m.group("n") is not None else "n2"
                    ntok, ptok = m.group(ng), m.group("pct")
                    if not (witness := check_rate_grim(int(ntok), ptok)):
                        continue
                    loc_n = _line_loc(rel_path, raw_bytes, file_sha, ext_id, line_no, m.start(ng), m.end(ng), ntok, f"{rel_path}:L{line_no}:rgrim_n")
                    loc_p = _line_loc(rel_path, raw_bytes, file_sha, ext_id, line_no, m.start("pct"), m.end("pct"), ptok, f"{rel_path}:L{line_no}:rgrim_p")
                    key = (loc_n.coord, loc_p.coord)
                    if key not in seen:
                        seen.add(key)
                        atoms.append(_emit_rate_atom(rel_path, loc_n, loc_p, witness))
    return atoms


def scan_rate_grim(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    out: list[EvidenceAtom] = []
    for rel_path in sorted(artifacts):
        out.extend(scan_rate_grim_inconsistencies(rel_path, artifacts[rel_path]))
    return out
