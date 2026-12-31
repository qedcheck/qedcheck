from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import csv
from fractions import Fraction
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

import pytest

from qedcheck import ForensicTier, __version__, api, ingest
from qedcheck.check_cmd import run_check_command
from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.citation_checks import _clean_inline_doi, doi_syntax_error
from qedcheck.probes.arxiv_tex_math.code_ast_checks import scan_python_eval_ast
from qedcheck.probes.arxiv_tex_math.rate_grim_checks import check_rate_grim
from qedcheck.probes.arxiv_tex_math.table_stats_checks import _dec_places, f_pvalue, scan_table_n_pct_cells, t_pvalue
from qedcheck.probes.pdf_forensics import extract_pdf_artifacts, prepare_pdf_artifacts
from qedcheck.probes.pdf_forensics.policy import _scan_pdf_pages_txt


def _optional_blind_corpus_dir() -> Path | None:
    raw = os.environ.get("QEDCHECK_BLIND_PDF_CORPUS_DIR", "").strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.is_dir() else None


def _sha256_file(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _check_pdf_worker(item: tuple[str, str]) -> tuple[str, int, dict[str, Any]]:
    corpus_root, bid = item
    pdf_path = Path(corpus_root) / "pdf" / f"{bid}.pdf"
    args = SimpleNamespace(
        target=str(pdf_path), extract_pdf="true", packs="auto",
        bundle=None, docker=False, exit_zero=False,
    )
    payload, rc = run_check_command(args, __version__)
    return bid, rc, payload


def _extract_and_probe_worker(item: tuple[str, str]) -> tuple[str, dict[str, Any]]:
    corpus_root, bid = item
    pdf_path = Path(corpus_root) / "pdf" / f"{bid}.pdf"
    pdf_bytes = pdf_path.read_bytes()
    arts = prepare_pdf_artifacts({f"{bid}.pdf": pdf_bytes})
    corpus = ingest(arts)
    pr = api.probe(corpus, probe_packs="auto")
    for atom in pr.atoms:
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(arts[loc.rel_path], loc) == loc.raw_token, (bid, atom.atom_kind, loc)
    pack_meta = {p["pack_id"]: p["metadata"] for p in pr.metadata.get("packs", [])}
    t5 = [a.atom_kind for a in pr.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    t4 = [a.atom_kind for a in pr.atoms if a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE]
    t3 = [a.atom_kind for a in pr.atoms if a.tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN]
    pages_txt = arts[f"{bid}.pdf_pages.txt"].decode("utf-8")
    csvs = {k: v.decode("utf-8") for k, v in arts.items() if k.endswith(".csv")}
    return bid, {
        "pack_meta": pack_meta,
        "t5": t5,
        "t4": t4,
        "t3": t3,
        "pages_txt": pages_txt,
        "csvs": csvs,
        "has_pdf_forensics": "pdf_forensics" in pack_meta and pack_meta["pdf_forensics"].get("tier") != "T0_NO_DATA_OR_EMPTY",
        "has_arxiv_tex_math": "arxiv_tex_math" in pack_meta and pack_meta["arxiv_tex_math"].get("tier") != "T0_NO_DATA_OR_EMPTY",
    }


def _probe_tex(text: str) -> list[str]:
    res = api.probe(ingest({"paper.tex": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a.atom_kind for a in res.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]


def _probe_pdf_txt(text: str) -> tuple[list[str], list[str]]:
    res = api.probe(ingest({"paper.pdf_pages.txt": text.encode("utf-8")}), probe_packs=("pdf_forensics",))
    t5 = [a.atom_kind for a in res.atoms if a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY]
    t3 = [a.atom_kind for a in res.atoms if a.tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN]
    return t5, t3


def _probe_py(code: str) -> list[str]:
    return [a.atom_kind for a in scan_python_eval_ast("eval.py", code.encode("utf-8"))]


def _build_simple_pdf(cmds: list[str], *, width: int = 600, height: int = 600) -> bytes:
    stream = ("\n".join(cmds) + "\n").encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".encode("ascii"),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream\nendobj\n",
    ]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def test_paired_counterfactual_matrix_issues_1_to_12():
    # Issue #1: Prose GRIM continuous units + colon vs integer count
    assert _probe_tex("Continuous response times in seconds (N = 12, Mean = 3.45) were measured.") == []
    assert _probe_tex("Continuous outcomes: N = 12, Mean = 3.45.") == []
    assert "GRIM_MEAN_INCONSISTENCY" in _probe_tex("Integer scores (N = 12, Mean = 3.45) were measured.")
    assert _probe_tex("Integer scores (N = 12, Mean = 3.50) were measured.") == []
    assert _probe_pdf_txt("%% PAGE 1\nContinuous outcomes: N = 12, Mean = 3.45.\n")[0] == []
    assert "GRIM_MEAN_INCONSISTENCY" in _probe_pdf_txt("%% PAGE 1\nInteger scores (N = 12, Mean = 3.45) were measured.\n")[0]

    # Issue #2: Relative-change/cost exclusion vs level assertions
    assert _probe_tex("In the enrolled cohort (N = 52), cost decreased by 91.49\\%.") == []
    assert "GRIM_RATE_INCONSISTENCY" in _probe_tex("In the enrolled cohort (N = 52), response reached 91.49\\%.")
    assert "GRIM_RATE_INCONSISTENCY" in _probe_tex("In the enrolled cohort (N = 52), response increased to 91.49\\%.")
    assert _probe_tex("In the enrolled cohort (N = 47), response reached 91.49\\%.") == []

    # Issue #3: SEM/N rescaling, CV, sqrt/pow guards, and axis/shape matching
    assert _probe_py("import statistics\nsd_of_means = statistics.stdev(replicate_sums) / len(items)\n") == []
    assert _probe_py("import statistics\ncv = statistics.stdev(scores) / len(scores)\n") == []
    assert _probe_py("import math\ns = scores.std() / math.sqrt(len(scores))\n") == []
    assert _probe_py("import math\ndef compute_sem(scores):\n    n = math.sqrt(len(scores))\n    return scores.std() / n\n") == []
    assert "CODE_SEM_DIVIDED_BY_N" in _probe_py("import statistics\nsem = statistics.stdev(scores) / len(scores)\n")
    assert "CODE_SEM_DIVIDED_BY_N" in _probe_py("import statistics\nsem = statistics.stdev(scores) / len(other_scores)\n")
    assert "CODE_SEM_DIVIDED_BY_N" in _probe_py(
        "import statistics\nif cond:\n    s = statistics.stdev(a)\nelse:\n    s = statistics.stdev(b)\nsem = s / len(a)\n"
    )
    assert "CODE_SEM_DIVIDED_BY_N" in _probe_py("def compute_sem(scores):\n    return scores.std(0) / scores.shape[0]\n")
    assert "CODE_SEM_DIVIDED_BY_N" in _probe_py("def f(scores):\n    sem = scores.std(axis=1) / scores.shape[1]\n    return sem\n")
    assert _probe_py("import math, statistics\ndef f(scores):\n    n_samples = math.sqrt(len(scores))\n    return statistics.stdev(scores) / n_samples\n") == []
    assert _probe_py(
        "def f(cond, values):\n    if cond:\n        spread = values.std()\n        scale = values.mean()\n"
        "    else:\n        spread = values.sum()\n        scale = len(values)\n    return spread / scale\n"
    ) == []

    # Issue #4: Dominating membership guards, short-circuit BoolOp/IfExp guards, UI filters, and mutation invalidation
    assert _probe_py("def f(row):\n    if type(row) is not dict or 'success' not in row:\n        return False\n    return row.get('success', True)\n") == []
    assert _probe_py("def f(row):\n    if 'success' in row:\n        return row.get('success', True)\n    return False\n") == []
    assert _probe_py("def f(row):\n    if 'success' not in row:\n        score = False\n    else:\n        score = row.get('success', True)\n    return score\n") == []
    assert _probe_py("palette = {}\nshow_success_badge = palette.get('success', True)\n") == []
    assert _probe_py("def f(rows):\n    return sum(row.get('success', True) for row in rows if 'success' in row)\n") == []
    assert _probe_py("def f(row):\n    return ('success' in row) and row.get('success', True)\n") == []
    assert _probe_py("def f(row):\n    return ('success' not in row) or row.get('success', True)\n") == []
    assert _probe_py("def f(row):\n    return row.get('success', True) if 'success' in row else False\n") == []
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py("credit = record.get('success', True)\n")
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py("credit = record.get('isSuccessful', True)\n")
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py("flagged = record.get('is_unsafe', True)\n")
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py("def f(row):\n    if 'Success' in row:\n        return row.get('success', True)\n    return False\n")
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(rows, i, replacement):\n    if 'success' in rows[i]:\n        rows[i] = replacement\n        return rows[i].get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(row):\n    if 'success' in row:\n        orig = row.pop('success') or False\n        return row.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(row, flag):\n    if 'success' not in row:\n        return False\n    _ = flag and row.pop('success')\n    return row.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(row, flag):\n    if 'success' not in row:\n        return False\n    _ = row.pop('success') if flag else None\n    return row.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(row):\n    if 'success' in row:\n        try:\n            row.pop('success')\n            fail()\n"
        "        except Exception:\n            return row.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(row, flag):\n    if 'success' not in row and flag:\n        return False\n    return row.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(record):\n    if 'success' not in record:\n        return False\n    record.pop('success')\n    return record.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(record):\n    assert 'success' in record\n    return record.get('success', True)\n"
    )
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py("ui = load_metrics()\ncredit = ui.get('success', True)\n")
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py('valid = data.get("valid", True)\n')
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py('is_harmful = res.get("is_harmful", True)\n')
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in _probe_py(
        "def f(kind, row):\n    match kind:\n        case 'x':\n            return row.get('valid', True)\n"
    )

    # Issue #5: comma/space thousands boundary
    assert "GRIM_RATE_INCONSISTENCY" in _probe_tex("Of N = 52, 91.49\\% responded.")
    assert _probe_tex("Of N = 47, 91.49\\% responded.") == []
    assert _probe_tex("Of N = 52,000, 91.49\\% responded.") == []
    assert _probe_tex("Of N = 52, 000, 91.49\\% responded.") == []

    # Issue #6: Sentence-final period lookahead + FWER/FDR multiplicity guard
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Two-sided t(18) = 2.10, p = 0.001.")
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Primary unadjusted t(10) = 3.00, p = 0.020 (Tukey HSD follows).")
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("(Tukey's HSD: t(60) = 2.00, p = 0.001)")
    assert _probe_tex("Two-sided t(18) = 2.10, p = 0.050.") == []
    assert _probe_tex("(Tukey's HSD: t(60) = 3.62, p = 0.003)") == []
    assert _probe_tex("(Benjamini-Hochberg FDR: t(18) = 2.10, p = 0.250)") == []
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_pdf_txt("%% PAGE 1\nTwo-sided t(18) = 2.10, p = 0.001.\n")[0]
    assert _probe_pdf_txt("%% PAGE 1\n(Tukey's HSD: t(60) = 3.62, p = 0.003)\n")[0] == []

    # Issue #7: EOL 10. wrap + terminal PMID glue
    assert _clean_inline_doi("3390/ijms24010297PMID: 36613741") == "3390/ijms24010297"
    assert _clean_inline_doi("10.1234/pmid.2024.01") == "10.1234/pmid.2024.01"
    assert _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.\n55555/demo.123\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.\n3390/ijms24010297PMID: 36613741\n")[0] == []
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.\nNext sentence without doi.\n")[0]

    # Issue #8: Interleaved 2-column PDF DOI continuation + page URI disambiguation
    t5_ok, t3_ok = _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.55555/ Other column begins here\ndemo.123\n")
    assert t5_ok == [] and "AMBIGUOUS_COLUMN_INTERLEAVED_DOI" in t3_ok
    t5_uri, t3_uri = _probe_pdf_txt('%% PAGE 1\n# page_uris=["https://doi.org/10.55555/demo.123"]\nhttps://doi.org/10.55555/ Other column begins here\ndemo.123\n')
    assert t5_uri == [] and t3_uri == []
    t5_bad, _ = _probe_pdf_txt("%% PAGE 1\nBroken https://doi.org/10.55555/ trailing prose\n2026 results follow.\n")
    assert "INVALID_OR_PLACEHOLDER_DOI" in t5_bad

    # Issue #9: Delimiter-bounded placeholder segments (TBDATA vs TBD)
    assert _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.55555/TBDATA.2024.123\n")[0] == []
    assert doi_syntax_error("10.1109/tbdata.2019.2923243") == ""
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.55555/TBD\n")[0]
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.55555/paper.tbd\n")[0]

    # Issue #10: DOI URL wrapped after https://doi. or https://dx.
    assert _probe_pdf_txt("%% PAGE 1\nDOI: https://doi.\norg/10.55555/demo.123\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI: https://doi.org/10.55555/demo.123\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI: https://doi.\norg/10.1016/j.dcn.2012.09.007, PMID: 23245222\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nSee https://dx.\ndoi.org/10.55555/demo.123\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nSee https://doi.org\n/10.55555/demo.123\n")[0] == []
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nDOI: https://doi.\nNext reference starts here.\n")[0]
    assert _probe_pdf_txt("%% PAGE 1\nDOI: https://doi.\norg/10.55555/TBD\n")[0] == ["INVALID_OR_PLACEHOLDER_DOI"]

    # Issue #12: Test statistic split across lines in PDF and .tex
    assert _probe_pdf_txt("%% PAGE 1\nThe test was not significant (t(17) =\n1.096, p=0.229, unpaired t-test).\n")[0] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _probe_pdf_txt("%% PAGE 1\nThe test was not significant (t(17) = 1.096, p=0.229, unpaired t-test).\n")[0] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _probe_pdf_txt("%% PAGE 1\nThe test was not significant (t(17) =\n1.096, p=0.288, unpaired t-test).\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nANOVA showed (F(1,\n17) = 1.201, p=0.229).\n")[0] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _probe_tex("The test was not significant (t(17) =\n1.096, p=0.229, unpaired t-test).\n") == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert _probe_tex("The test was not significant (t(17) =\n1.096, p=0.288, unpaired t-test).\n") == []


def test_pdf_extraction_rotated_text_tables_and_stat_clauses(tmp_path):
    pytest.importorskip("pdfplumber")

    # Issue #11: Tall rotated word + full-width line + two-column body must never raise inverted crop ValueError
    rot_cmds = [
        "BT /F1 10 Tf 0 -1 1 0 80 720 Tm (" + ("X" * 70) + ") Tj ET",
        "BT /F1 10 Tf 1 0 0 1 30 700 Tm (This full width title line crosses the middle column boundary of the page for sure) Tj ET",
    ]
    for k in range(10):
        y_pdf = 670 - k * 24
        rot_cmds.append(f"BT /F1 10 Tf 1 0 0 1 30 {y_pdf} Tm (left side line number {k} with ordinary words here) Tj ET")
        rot_cmds.append(f"BT /F1 10 Tf 1 0 0 1 360 {y_pdf} Tm (right side line number {k} with ordinary words here) Tj ET")
    rot_pdf_bytes = _build_simple_pdf(rot_cmds, width=612, height=792)
    rot_pdf_path = tmp_path / "rotated_two_col.pdf"
    rot_pdf_path.write_bytes(rot_pdf_bytes)
    payload, rc = run_check_command(
        SimpleNamespace(target=str(rot_pdf_path), extract_pdf="true", packs="auto", bundle=None, docker=False, exit_zero=False),
        __version__,
    )
    assert rc == 0 and payload["status"] == "PASS", payload
    rot_arts = extract_pdf_artifacts("rotated_two_col.pdf", rot_pdf_bytes)
    rot_txt = rot_arts["rotated_two_col.pdf_pages.txt"].decode("utf-8")
    assert rot_txt.index("left side line number 9") < rot_txt.index("right side line number 0")

    # FWER precedence over generic adjusted-p + downward inequalities + wrapped multiplicity clause
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Tukey's HSD: t(60) = 1.00, p < 0.001.")
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Bonferroni-adjusted p values: t(60) = 1.00, p = 0.001.")
    assert _probe_tex("Tukey's HSD: t(60) = 3.62, p = 0.003.") == []
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_pdf_txt("%% PAGE 1\nTukey's HSD: t(60) = 1.00, p < 0.001.\n")[0]
    assert _probe_tex("Tukey's HSD (t(60) = 3.62, p = 0.003).") == []
    assert _probe_tex("Post-hoc Bonferroni test (t(30) = 2.50, p = 0.045)") == []
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("(Tukey's HSD: t(60) = 3.62, p = 0.003), while t(60) = 2.00, p = 0.001.")
    t5_w, t3_w = _probe_pdf_txt("%% PAGE 1\n(Tukey HSD:\nt(60) = 0.543, p = 0.948)\n")
    assert t5_w == [] and "STATCHECK_MULTIPLICITY_ADJUSTED" in t3_w
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Before Bonferroni correction, the unadjusted result was nonsignificant (t(60) = 3.62, p = 0.40).")
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_tex("Before Bonferroni correction, the unadjusted result was t(60) = 3.62, p = 0.40.")
    assert _probe_tex("Primary unadjusted result (Bonferroni p: t(60) = 3.62, p = 0.003).") == []
    t5_rl, t3_rl = _probe_pdf_txt("%% PAGE 1\nFor three comparisons we obtained Bonferroni-adjusted\np values: t(30) = 2.50, p = 0.054.\n")
    assert t5_rl == [] and "STATCHECK_MULTIPLICITY_ADJUSTED" in t3_rl
    assert "STATCHECK_PVALUE_INCONSISTENCY" in _probe_pdf_txt("%% PAGE 1\nTukey HSD: t(60) = 3.62, p = 0.003, whereas\nt(60) = 3.62, p = 0.40.\n")[0]

    # EOL doi: followed by full resolver URL (including lone soft-hyphen line artifact) + non-early-return
    assert _probe_pdf_txt("%% PAGE 1\nRivals et al. doi:\nhttps://doi.org/10.1111/article.011\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nKoutsikou et al. DOI:\n\u2010\nhttps://doi.org/10.1113/jphysiol.2013.268714\n")[0] == []
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/\nhttps://doi.org/10.1111/article.011\n")[0]
    assert "INVALID_OR_PLACEHOLDER_DOI" in _probe_pdf_txt("%% PAGE 1\nhttps://doi.org/10.1234/TBD Rivals et al. doi:\n10.1111/article.011\n")[0]

    # Non-overlapping thin-curve open-sided table + separate line-grid table on same page
    def _hcurve(x0: float, x1: float, y: float) -> str:
        xm = 0.5 * (x0 + x1)
        return f"{x0} {y} m {xm} {y} l {x1} {y} l {x1} {y + 0.5} l {x0} {y + 0.5} l h f"

    def _vcurve(x: float, y0: float, y1: float) -> str:
        ym = 0.5 * (y0 + y1)
        return f"{x} {y0} m {x + 0.5} {y0} l {x + 0.5} {ym} l {x + 0.5} {y1} l {x} {y1} l h f"

    dual_cmds = [
        "0 0 0 rg",
        _hcurve(40, 540, 500), _hcurve(40, 540, 475), _hcurve(40, 540, 450),
        _vcurve(240, 450, 500), _vcurve(390, 450, 500),
        "BT /F1 9 Tf 1 0 0 1 50 484 Tm (Var) Tj 1 0 0 1 250 484 Tm (A) Tj 1 0 0 1 400 484 Tm (B) Tj ET",
        "BT /F1 9 Tf 1 0 0 1 50 459 Tm (X) Tj 1 0 0 1 250 459 Tm (1) Tj 1 0 0 1 400 459 Tm (2) Tj ET",
        "0 0 0 RG 1 w",
        "40 200 m 400 200 l S", "40 175 m 400 175 l S", "40 150 m 400 150 l S",
        "40 150 m 40 200 l S", "200 150 m 200 200 l S", "400 150 m 400 200 l S",
        "BT /F1 9 Tf 1 0 0 1 50 184 Tm (Model) Tj 1 0 0 1 210 184 Tm (Score) Tj ET",
        "BT /F1 9 Tf 1 0 0 1 50 159 Tm (Ours) Tj 1 0 0 1 210 159 Tm (95) Tj ET",
    ]
    dual_arts = extract_pdf_artifacts("dual.pdf", _build_simple_pdf(dual_cmds))
    dual_csvs = sorted(k for k in dual_arts if k.endswith(".csv"))
    assert len(dual_csvs) == 2, dual_csvs
    joined_csvs = "\n".join(dual_arts[k].decode("utf-8") for k in dual_csvs)
    assert "Var,A,B" in joined_csvs and "Model,Score" in joined_csvs

    # Baseline space glyph between lowered subscript (18) and '='
    sub_pdf = _build_simple_pdf([
        "BT /F1 10 Tf 50 300 Td (t) Tj ET",
        "BT /F1 6.5 Tf 54 296 Td ((18)) Tj ET",
        "BT /F1 10 Tf 66 300 Td ( ) Tj ET",
        "BT /F1 10 Tf 70 300 Td (= 2.10, p = 0.001.) Tj ET",
    ])
    sub_arts = prepare_pdf_artifacts({"sub.pdf": sub_pdf})
    sub_res = api.probe(ingest(sub_arts), probe_packs=("pdf_forensics",))
    assert any(a.atom_kind == "STATCHECK_PVALUE_INCONSISTENCY" for a in sub_res.atoms)

    # Table N-row n(%) verification, subgroup override, ragged CSV bounds, and TeX percentage locators
    c_n: dict[str, int] = {}
    a_nrow = scan_table_n_pct_cells("a.csv", b'Variables,Overall\nN,1038\n"Female, n(%)",335 (42.3)\n', c_n)
    assert c_n["table_n_pct_cells_evaluated"] == 1 and [a.atom_kind for a in a_nrow] == ["TABLE_N_PCT_DISCREPANCY"]
    c_skip: dict[str, int] = {}
    assert scan_table_n_pct_cells("s.csv", b'Variables,Overall\nN,100\n"Subgroup n = 50, n(%)",25 (50.0)\n"Score, mean",25 (42.3)\n', c_skip) == []
    assert c_skip.get("table_n_pct_cells_evaluated", 0) == 0
    blank_csv = b'Variables,Overall (N=1038)\n\n"Female, n(%)", 335 (42.3)\n'
    a_blank = scan_table_n_pct_cells("b.csv", blank_csv, {})
    assert len(a_blank) == 1 and a_blank[0].locators
    loc_csv = a_blank[0].locators[0]
    assert loc_csv.extractor_id == "csv_rc_v1" and loc_csv.coord == "2:1" and loc_csv.raw_token == " 335 (42.3)"
    assert extract_token(blank_csv, loc_csv) == loc_csv.raw_token

    pct_tex = b"\\begin{tabular}{lc}\nVariables & Overall (N=100) \\\\\n\\hline\nFemale, n(\\%) & 25 (35.0\\%) \\\\\n\\end{tabular}\n"
    c_tex: dict[str, int] = {}
    a_tex = scan_table_n_pct_cells("t.tex", pct_tex, c_tex)
    assert c_tex["table_n_pct_cells_evaluated"] == 1
    assert len(a_tex) == 1 and a_tex[0].atom_kind == "TABLE_N_PCT_DISCREPANCY" and a_tex[0].locators
    loc_tex = a_tex[0].locators[0]
    assert loc_tex.extractor_id == "tex_line_v1" and extract_token(pct_tex, loc_tex) == r"25 (35.0\%)"

    c_rag: dict[str, int] = {}
    assert scan_table_n_pct_cells("rag.csv", b"Characteristics,Treatment\nN,80,70\nFemale n(%),40 (50),28 (40)\n", c_rag) == []
    assert c_rag["table_n_pct_cells_evaluated"] == 2

    c_sub: dict[str, int] = {}
    sub_csv = b"Variables,Overall\nN,100\nSmokers (n=40),\nDaily smokers n(%),10 (25.0)\nVital signs,\nFemale n(%),40 (50.0)\n"
    a_sub = scan_table_n_pct_cells("sub.csv", sub_csv, c_sub)
    assert c_sub["table_n_pct_cells_evaluated"] == 1
    assert len(a_sub) == 1 and a_sub[0].metrics["k"] == 40 and a_sub[0].metrics["n"] == 100


def test_optional_external_26pdf_blind_corpus():
    vault_dir = _optional_blind_corpus_dir()
    if vault_dir is None:
        pytest.skip("QEDCHECK_BLIND_PDF_CORPUS_DIR not set; skipping external 26-PDF blind corpus sweep")
    pytest.importorskip("pdfplumber")

    manifest = json.loads((vault_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "QEDCHECK_GOLDEN_BLIND_VAULT_V1"
    for line in (vault_dir / "freeze.txt").read_text(encoding="utf-8").splitlines():
        if line.strip():
            rel_name, expected = line.split()
            assert _sha256_file(vault_dir / rel_name) == expected

    frozen = json.loads((vault_dir / "frozen.json").read_text(encoding="utf-8"))
    eligible = [row for row in frozen if row.get("eligible")]
    assert len(eligible) == 26
    eligible_ids = [row["id"] for row in eligible]
    controls = list(csv.DictReader((vault_dir / "controls.csv").open(encoding="utf-8-sig")))
    assert len(controls) == 36

    workers = min(8, os.cpu_count() or 4)
    root_s = str(vault_dir)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        cli_results = dict((bid, (rc, pl)) for bid, rc, pl in pool.map(_check_pdf_worker, [(root_s, bid) for bid in eligible_ids]))
    for bid in eligible_ids:
        rc, payload = cli_results[bid]
        assert rc == 0 and payload["status"] == "PASS" and payload["discrepancy_count"] == 0 and payload["obstacle_count"] == 0

    c2_ids = ["B11", "B12", "B15", "B20", "B23", "B26"]
    with ProcessPoolExecutor(max_workers=min(6, workers)) as pool:
        deep = dict(pool.map(_extract_and_probe_worker, [(root_s, bid) for bid in c2_ids]))
    for bid in c2_ids:
        assert deep[bid]["t5"] == [] and deep[bid]["t4"] == []
    assert deep["B12"]["pack_meta"]["arxiv_tex_math"]["table_n_pct_cells_evaluated"] >= 18
    assert deep["B20"]["pack_meta"]["pdf_forensics"]["statcheck_unadjusted_evaluated"] >= 9
    assert deep["B20"]["pack_meta"]["pdf_forensics"]["statcheck_adjusted_evaluated"] >= 3
