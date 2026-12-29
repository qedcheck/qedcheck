from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

import qedcheck
from qedcheck import ForensicTier, api, ingest
from qedcheck.check_cmd import _format_atom_message
from qedcheck.cli import run_check_command
from qedcheck.probes.arxiv_tex_math.citation_checks import fetch_citation_metadata
from tests.test_v014_dense_pdf_doi_grim import _build_pdf

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def _probe_csv(text: str) -> list[Any]:
    res = api.probe(ingest({"study.csv": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a for a in res.atoms if a.tier == _T5]


def _probe_pdf_txt(text: str) -> tuple[list[Any], list[Any]]:
    arts = {"paper.pdf_pages.txt": text.encode("utf-8")}
    res = api.probe(ingest(arts), probe_packs=("pdf_forensics",))
    return [a for a in res.atoms if a.tier == _T5], list(res.atoms)


def test_issue17_fn_unique_distinct_mutual_exclusion():
    # Counterexample A: column header mentioning Unique MUST still enforce marginal sum
    ce_a = "Region,Unique Patients\nNorth,100\nSouth,200\nTotal,250\n"
    t5_a = _probe_csv(ce_a)
    assert [a.atom_kind for a in t5_a] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]
    assert t5_a[0].metrics.get("column_header") == "Unique Patients"

    # Counterexample B: single row mentioning Distinct MUST NOT poison the whole table
    ce_b = "Cohort,Arm1,Arm2\nDistinct Cohort A,100,50\nCohort B,200,50\nTotal,250,80\n"
    t5_b = _probe_csv(ce_b)
    assert [a.atom_kind for a in t5_b] == ["TABLE_MARGINAL_SUM_DISCREPANCY", "TABLE_MARGINAL_SUM_DISCREPANCY"]
    assert {a.metrics.get("column_header") for a in t5_b} == {"Arm1", "Arm2"}

    # Row-sum variant with Unique/Distinct additive headers
    row_sum = "Method,Unique Cases,Distinct Errors,Total\nM1,100,200,250\n"
    t5_row = _probe_csv(row_sum)
    assert [a.atom_kind for a in t5_row] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]
    assert t5_row[0].metrics.get("axis") == "t0_row0"

    # Positive control: crossover table with corner keyword still passes within union bounds
    assert _probe_csv("Crossover trial,Week 1,Week 2,Total\nUnique participants,20,20,20\n") == []

    # Positive control: cumulative column exempt while sibling additive column still flags
    cum_csv = "Month,Sales,Cumulative Sales\nJan,10,10\nFeb,20,30\nTotal,25,30\n"
    t5_cum = _probe_csv(cum_csv)
    assert [a.atom_kind for a in t5_cum] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]
    assert t5_cum[0].metrics.get("column_header") == "Sales"


@pytest.mark.parametrize("header", ["Cum. Sales", "Cum."])
def test_issue17_abbreviated_cumulative_header(header: str):
    assert _probe_csv(f"Month,Sales,{header}\nJan,10,10\nFeb,20,30\nTotal,30,30\n") == []


@pytest.mark.parametrize("header", ["Non-overlapping Patients", "Non-crossover", "Non overlapping Patients"])
def test_issue17_negative_overlap_prefix_keeps_additive_check(header: str):
    atoms = _probe_csv(f"Region,{header}\nNorth,100\nSouth,200\nTotal,250\n")
    assert [a.atom_kind for a in atoms] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]


def test_issue17_single_overlap_label_keeps_both_column_checks():
    atoms = _probe_csv(
        "Error Type,Model A,Model B\nBoundary miss,100,80\nOverlapping boxes,50,40\n"
        "Wrong class,50,30\nTotal,150,120\n"
    )
    assert [a.atom_kind for a in atoms] == ["TABLE_MARGINAL_SUM_DISCREPANCY"] * 2
    assert {a.metrics["column_header"] for a in atoms} == {"Model A", "Model B"}


def test_average_message_uses_unscaled_values_and_tolerance():
    atom, = _probe_csv("Item,Val\nA,40\nB,50\nAverage,51\n")
    assert atom.atom_kind == "TABLE_AVERAGE_DISCREPANCY"
    assert _format_atom_message(atom) == "Recomputed average 45 (sum 90/2) differs from reported 51 (tol +/-1/2)"


def test_negative_tex_average_message_without_destination_locator():
    tex = rb"""\begin{tabular}{lr}
Item & Val \\
A & $-$1.00 \\
B & $-$4.00 \\
Mean & $-$1.50 \\
\end{tabular}
"""
    result = api.probe(ingest({"table.tex": tex}), probe_packs=("arxiv_tex_math",))
    atom, = (a for a in result.atoms if a.atom_kind == "TABLE_AVERAGE_DISCREPANCY")
    assert atom.dst_locators == ()
    assert _format_atom_message(atom) == "Recomputed average -2.5 (sum -5/2) differs from reported -1.5 (tol +/-1/100)"


def test_duplicate_bibtex_key_message():
    bib = b"@article{smith2020, title={First}}\n@article{smith2020, title={Second}}\n"
    result = api.probe(ingest({"refs.bib": bib}), probe_packs=("arxiv_tex_math",))
    atom, = (a for a in result.atoms if a.atom_kind == "DUPLICATE_BIBTEX_KEY")
    assert _format_atom_message(atom) == "Duplicate BibTeX key 'smith2020'"


def test_issue16_fn_natbib_unresolved_q_and_cli_exit(tmp_path: Path):
    text = (
        "%% PAGE 1\n"
        "Our method outperforms prior baselines (?) on ImageNet.\n"
        "As shown in recent work (?), convergence is guaranteed.\n"
    )
    t5, all_a = _probe_pdf_txt(text)
    assert len(t5) == 2 and len(all_a) == 2
    assert all(a.tier == _T5 and a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER" for a in t5)

    # All Issue #16 linguistics/etymology/taxonomy sp. (?) controls remain suppressed
    for line in (
        "(10) qPIE *tuh2sneh2- 'swelling (?)' > *tusna-.",
        "(3) PIE *h\u2082elno- or *alno- (?) > PC *allo-",
        "(10) qPIE *tuh\u2082sneh\u2082- \u2018swelling (?)\u2019 > *tusn\u0101- > *tunn\u0101-",
        "baro- (?), OIr. barr, W bar, Bret. barr \u2018top\u2019.",
        "\u2018hesitant\u2019 (?).",
        "Specimen Quercus sp. (?) collected in 1920.",
    ):
        t5_l, all_l = _probe_pdf_txt(f"%% PAGE 1\n{line}\n")
        assert t5_l == [] and all_l == [], (line, all_l)

    # Real compiled minimal PDF must make `qedcheck check` exit 1
    pytest.importorskip("pdfplumber")
    pdf_path = tmp_path / "natbib_missing.pdf"
    cmds = [
        "BT /F1 11 Tf 72 720 Td (Our method outperforms prior baselines (?) on ImageNet.) Tj ET",
        "BT /F1 11 Tf 72 700 Td (As shown in recent work (?), convergence is guaranteed.) Tj ET",
    ]
    pdf_path.write_bytes(_build_pdf(cmds, width=612, height=792))
    payload, rc = run_check_command(
        SimpleNamespace(
            target=str(pdf_path), packs="auto", extract_pdf="true",
            bundle="", docker=False, exit_zero=False, online=False, mailto="",
        ),
        qedcheck.__version__,
    )
    assert rc == 1
    assert payload["status"] == "DISCREPANCY"
    assert sum(1 for f in payload["findings"] if f["rule"] == "UNRESOLVED_COMPILED_CITATION_MARKER") == 2


class _FakeResp(BytesIO):
    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _make_payload(url: str) -> bytes:
    if "api.crossref.org/works/" in url:
        doi = url.split("/works/", 1)[1].split("?", 1)[0].replace("%2F", "/").replace("%2f", "/")
        return json.dumps({
            "message": {
                "DOI": doi,
                "title": [f"Title for {doi}"],
                "author": [{"given": "Ada", "family": "Lovelace"}],
                "issued": {"date-parts": [[2024]]},
            }
        }).encode("utf-8")
    doi = url.split("https://doi.org/", 1)[1].split("?", 1)[0].replace("%2F", "/").replace("%2f", "/")
    return json.dumps({
        "doi": f"https://doi.org/{doi}",
        "title": f"Title for {doi}",
        "publication_year": 2024,
        "authorships": [{"author": {"display_name": "Ada Lovelace"}}],
        "is_retracted": False,
    }).encode("utf-8")


def test_fetch_citation_metadata_concurrency_and_parity():
    dois = ["10.1000/alpha", "10.1000/beta", "10.1000/gamma"]

    # Sequential baseline (max_workers=1)
    seq_threads: set[int] = set()
    def seq_opener(req: Any, timeout: float = 15.0) -> _FakeResp:
        seq_threads.add(threading.get_ident())
        return _FakeResp(_make_payload(req.full_url))

    seq_bytes = fetch_citation_metadata(dois, opener=seq_opener, max_workers=1)

    # Concurrent proof: Barrier(3) deadlocks unless 3 DOIs execute in parallel!
    barrier = threading.Barrier(3, timeout=5.0)
    par_threads: set[int] = set()
    t_lock = threading.Lock()
    def par_opener(req: Any, timeout: float = 15.0) -> _FakeResp:
        with t_lock:
            par_threads.add(threading.get_ident())
        if "api.crossref.org/works/" in req.full_url:
            barrier.wait()
        return _FakeResp(_make_payload(req.full_url))

    par_bytes = fetch_citation_metadata(dois, opener=par_opener, max_workers=3)
    assert len(par_threads) == 3
    assert par_bytes == seq_bytes

    # Default behavior with custom opener (max_workers=None) stays single-threaded
    default_threads: set[int] = set()
    def default_opener(req: Any, timeout: float = 15.0) -> _FakeResp:
        default_threads.add(threading.get_ident())
        return _FakeResp(_make_payload(req.full_url))

    default_bytes = fetch_citation_metadata(dois, opener=default_opener)
    assert len(default_threads) == 1
    assert default_bytes == seq_bytes
