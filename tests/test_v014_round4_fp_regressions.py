from __future__ import annotations

import json
from typing import Any

import pytest

from qedcheck import ForensicTier, api, ingest
from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.citation_checks import doi_syntax_error, normalize_doi
from qedcheck.probes.pdf_forensics import prepare_pdf_artifacts
from tests.test_v014_dense_pdf_doi_grim import _build_pdf

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_T3 = ForensicTier.T3_EXPLAINED_BENIGN_PATTERN


def _probe_pdf_txt(text: str, *, meta: dict[str, Any] | None = None) -> tuple[list[Any], list[Any]]:
    raw = text.encode("utf-8")
    arts: dict[str, bytes] = {"paper.pdf_pages.txt": raw}
    if meta is not None:
        arts["citations_metadata.json"] = json.dumps(meta).encode("utf-8")
    res = api.probe(ingest(arts), probe_packs=("pdf_forensics",))
    for a in res.atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(arts[loc.rel_path], loc) == loc.raw_token
    return [a for a in res.atoms if a.tier == _T5], list(res.atoms)


def _probe_csv(text: str) -> list[Any]:
    res = api.probe(ingest({"study.csv": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a for a in res.atoms if a.tier == _T5]


def _probe_tex(text: str) -> list[Any]:
    res = api.probe(ingest({"paper.tex": text.encode("utf-8")}), probe_packs=("arxiv_tex_math",))
    return [a for a in res.atoms if a.tier == _T5]


def test_issue16_linguistic_uncertainty_q_vs_compiled_citations():
    # Real Issue #16 historical linguistics uncertainty markers -> 0 T5, 0 noisy atoms
    for line in (
        "(10) qPIE *tuh2sneh2- 'swelling (?)' > *tusna-.",
        "(3) PIE *h\u2082elno- or *alno- (?) > PC *allo-",
        "(10) qPIE *tuh\u2082sneh\u2082- \u2018swelling (?)\u2019 > *tusn\u0101- > *tunn\u0101-",
        "baro- (?), OIr. barr, W bar, Bret. barr \u2018top\u2019.",
        "\u2018hesitant\u2019 (?).",
        "Specimen Quercus sp. (?) collected in 1920.",
    ):
        t5, all_a = _probe_pdf_txt(f"%% PAGE 1\n{line}\n")
        assert t5 == [] and all_a == [], (line, all_a)

    # Document-level linguistics spillover suppresses un-starred lines in same etymology paper
    doc_ling = (
        "%% PAGE 1\n"
        "(3) PIE *h\u2082elno- or *alno- (?) > PC *allo-\n"
        "(10) qPIE *tuh\u2082sneh\u2082- \u2018swelling (?)\u2019 > *tusn\u0101-\n"
        "Compare OIr. barr (?), W bar.\n"
    )
    t5_doc, all_doc = _probe_pdf_txt(doc_ling)
    assert t5_doc == [] and all_doc == []

    # Unanchored natbib \citep{missing} compiled prose (?) MUST emit T5
    t5_un, all_un = _probe_pdf_txt(
        "%% PAGE 1\nOur method outperforms prior baselines (?) on ImageNet.\n"
        "As shown in recent work (?), convergence is guaranteed.\n"
    )
    assert len(t5_un) == 2 and all(
        a.tier == _T5 and a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER" for a in t5_un
    )
    assert len(all_un) == 2

    # Real compiled citation errors MUST remain T5 (even alongside code pointers, linguistics, or line wraps)
    for broken in (
        "As shown by Smith et al. (?), the bound holds.",
        "int *foo;\nint *bar;\nSmith et al. (?)",
        "int *foo;\nint *bar;\nSee ? (?) for details.",
        "Smith et al.\n(?)",
        "As shown by Smith et\nal. (?), the result holds.",
        "See ? (?) for the exact proof.",
        "Prior work [?] established this result.",
        "Multiple missing refs (?, ?) and [?, ?].",
        "Results are summarized in Table ?? and Figure ??.",
        "(3) PIE *alno- > PC *allo- [?].",
    ):
        t5, _ = _probe_pdf_txt(f"%% PAGE 1\n{broken}\n")
        assert t5 and all(a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER" for a in t5), (broken, t5)

    # Normal parenthetical citation stays clean
    assert _probe_pdf_txt("%% PAGE 1\nPrior work (Smith, 2020) verified this.\n")[1] == []


def test_issue17_crossover_overlapping_period_table_vs_genuine_sum_errors():
    # Issue #17 exact reproduction (phased/crossover trial with typo 'Time parried 1 Control')
    crossover_csv = (
        ",Pilot,Time parried 1 Control,Time Period 2 (control & Intervention),Time Period 3 (Intervention),Total\n"
        "Health Center,2,6,12,6,14\n"
        "Health Post,5,18,36,18,41\n"
        "Women,50,180,360,180,770\n"
    )
    assert _probe_csv(crossover_csv) == []

    # Transposed crossover table (column sum) also passes within union bounds
    transposed_csv = (
        "Stage,Health Center,Health Post,Women\n"
        "Pilot,2,5,50\n"
        "Time Period 1 Control,6,18,180\n"
        "Time Period 2 (control & Intervention),12,36,360\n"
        "Time Period 3 (Intervention),6,18,180\n"
        "Total,14,41,770\n"
    )
    assert _probe_csv(transposed_csv) == []

    # Impossible totals EVEN on a crossover table violate union bounds (Total > sum or Total < max) -> T5!
    over_crossover = (
        ",Pilot,Time Period 1 Control,Time Period 2 (control & Intervention),Time Period 3 (Intervention),Total\n"
        "Health Center,2,6,12,6,14\n"
        "Women,50,180,360,180,870\n"
    )
    assert [a.atom_kind for a in _probe_csv(over_crossover)] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]
    under_max_crossover = (
        ",Pilot,Time Period 1 Control,Time Period 2 (control & Intervention),Time Period 3 (Intervention),Total\n"
        "Health Center,2,6,12,6,5\n"
        "Women,50,180,360,180,770\n"
    )
    assert [a.atom_kind for a in _probe_csv(under_max_crossover)] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]

    # Paired true-positive control from Issue #17 (arXiv:2402.04740v1 Table 1)
    crypto_csv = (
        "Cryptocurrency,Trade-Type,Number of Events,Volume of trade\n"
        "BTC-USD,sell,7512,463.23\n"
        "BTC-USD,buy,9046,734.72\n"
        "ETH-USD,sell,6989,9139.5\n"
        "ETH-USD,buy,6270,8101.3\n"
        "Total,,30388,18438.75\n"
    )
    assert [a.atom_kind for a in _probe_csv(crypto_csv)] == ["TABLE_MARGINAL_SUM_DISCREPANCY"]

    # Crossover / unique-participant header in corner/row label passes within union bounds
    assert _probe_csv("Crossover trial,Week 1,Week 2,Total\nUnique participants,20,20,20\n") == []

    # Additive row tables (quarterly, ML splits, factorial drugs, non-arm conjunctions, Baseline vs Improved) MUST still flag
    for additive_bad in (
        "Unit,Q1,Q2,Q3,Q4,Total\nNorth,10,20,30,40,90\n",
        "Model,Train,Val,Test,Total\nM1,600,200,200,900\n",
        "Org,Research & Development,Sales,Marketing,Total\nA,10,20,30,50\n",
        "Set,Baseline,Improved,Total\nS1,10,20,25\n",
        "Group,Placebo,Aspirin,Warfarin,Aspirin + Warfarin,Total\nPatients,10,20,30,40,90\n",
        "Dept,Data storage,Time tracking,Data and time services,Total\nCost,10,20,30,50\n",
        "Item,Quality control and postprocessing,Shipping,Total\nExpenses (USD),10,20,25\n",
    ):
        assert [a.atom_kind for a in _probe_csv(additive_bad)] == ["TABLE_MARGINAL_SUM_DISCREPANCY"], additive_bad


def test_issue18_percent_encoded_doi_slash_and_edge_cases():
    # Issue #18 exact reproduction (%2F and %2f) in PDF text and LaTeX \url
    assert normalize_doi("https://doi.org/10.1103%2Fphysrevb.104.104101") == "10.1103/physrevb.104.104101"
    assert normalize_doi("https://doi.org/10.1103%2fphysrevb.104.104101") == "10.1103/physrevb.104.104101"
    assert normalize_doi(r"https://doi.org/10.1103\%2Fphysrevb.104.104101") == "10.1103/physrevb.104.104101"
    assert doi_syntax_error("https://doi.org/10.1103%2Fphysrevb.104.104101") == ""
    assert doi_syntax_error("https://doi.org/10.1002%2F%28SICI%291097-0258") == ""

    assert _probe_pdf_txt("%% PAGE 1\nURL https://doi.org/10.1103%2Fphysrevb.104.104101\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nURL https://doi.org/10.1103%2fphysrevb.104.104101\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/\n10.1103%2Fphysrevb.104.104101\n")[0] == []
    assert _probe_tex(r"\url{https://doi.org/10.1103%2Fphysrevb.104.104101} % trailing comment") == []
    assert _probe_tex(r"\url{HTTPS://DOI.ORG/10.1103%2Fphysrevb.104.104101} % uppercase URL") == []
    assert _probe_tex(r"See https://example.org/%added https://doi.org/10.1103/TBD") == []

    # Invalid / malicious percent-encoded DOIs MUST still fail with T5
    for bad in (
        "https://doi.org/not_a_doi",
        "https://doi.org/10.1103%2F",
        "https://doi.org/10.5281%2FTBD",
        "https://doi.org/10.1103%252Fphysrevb.104.104101",
        "https://doi.org/10.1103%2Fphys%20rev",
        "https://doi.org/10.1103%2Fphys%20",
        "https://doi.org/10.1103%2Fabc%0A",
        "https://doi.org/10.1103%2F%00foo",
        "https://doi.org/10.1103%2F%FFfoo",
    ):
        assert doi_syntax_error(bad) != "", bad
        t5, _ = _probe_pdf_txt(f"%% PAGE 1\nURL {bad}\n")
        assert [a.atom_kind for a in t5] == ["INVALID_OR_PLACEHOLDER_DOI"], (bad, t5)

    # Empty %2F suffix before numbered next reference must NOT absorb reference number
    for nxt_ref in ("2. Jones (2021)", "2. van Dijk (2021). Other title."):
        t5_wrap_bad, _ = _probe_pdf_txt(f"%% PAGE 1\nhttps://doi.org/10.1103%2F\n{nxt_ref}\n")
        assert [a.atom_kind for a in t5_wrap_bad] == ["INVALID_OR_PLACEHOLDER_DOI"], nxt_ref

    # Retracted metadata resolves through percent-encoded DOI
    t5_ret, _ = _probe_pdf_txt(
        "%% PAGE 1\nURL https://doi.org/10.1103%2Fphysrevb.104.104101\n",
        meta={"10.1103/physrevb.104.104101": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )
    assert [a.atom_kind for a in t5_ret] == ["RETRACTED_CITATION_REFERENCE"]


def test_issue19_short_two_column_page_and_interleaved_eol_doi():
    # Part 1: Interleaved synthetic .pdf_pages.txt (without and with # page_uris=) -> 0 T5
    interleaved = (
        "%% PAGE 1\n"
        "Proceedings of ACM Trans. Database Syst. 42, 4, Article 25 (Oct. 2017), 41 pages. https://doi.org/\n"
        "MachineLearningResearch),Vol.119.PMLR, 10.1145/3134428\n"
    )
    t5_no_uri, all_no_uri = _probe_pdf_txt(interleaved)
    assert t5_no_uri == []
    assert [a.atom_kind for a in all_no_uri] == ["AMBIGUOUS_COLUMN_INTERLEAVED_DOI"] and all_no_uri[0].tier == _T3

    interleaved_uri = (
        "%% PAGE 1\n"
        '# page_uris=["https://doi.org/10.1145/3134428"]\n'
        "Proceedings of ACM Trans. Database Syst. 42, 4, Article 25 (Oct. 2017), 41 pages. https://doi.org/\n"
        "MachineLearningResearch),Vol.119.PMLR, 10.1145/3134428\n"
    )
    t5_uri, all_uri = _probe_pdf_txt(interleaved_uri)
    assert t5_uri == [] and all_uri == []

    interleaved_semi = (
        "%% PAGE 1\n"
        '# page_uris=["https://doi.org/10.1145/3134428"]\n'
        "Proceedings of ACM Trans. Database Syst. 42, 4, Article 25 (Oct. 2017), 41 pages. https://doi.org/\n"
        "MachineLearningResearch),Vol.119.PMLR, 10.1145/3134428;\n"
    )
    assert _probe_pdf_txt(interleaved_semi)[0] == []

    # Retracted DOI on line 2 MUST still fire T5 even when line 1 is interleaved
    t5_ret, _ = _probe_pdf_txt(
        interleaved_uri,
        meta={"10.1145/3134428": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )
    assert [a.atom_kind for a in t5_ret] == ["RETRACTED_CITATION_REFERENCE"]

    # Genuinely broken / dangling https://doi.org/ MUST still fire T5
    for broken in (
        "%% PAGE 1\nSee https://doi.org/\n",
        "%% PAGE 1\nSee https://doi.org/\nMachineLearningResearch),Vol.119.PMLR, 10.1145/3134428\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\n[2] Author (2020) https://doi.org/10.1145/9999999\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\n(2) Smith (2020). Other title. 10.1145/3134428\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\nNext entry doi: 10.1145/9999999\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\nSmith, J. (2020). Other title. 10.1145/9999999\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\nSmith and Jones (2020). Other title. 10.1145/3134428\n",
        "%% PAGE 1\nProceedings of ACM Trans. Database Syst. 42 (2017), 41 pages. https://doi.org/\nMachineLearningResearch),Vol.119.PMLR, 10.1145/TBD\n",
    ):
        t5, _ = _probe_pdf_txt(broken)
        assert [a.atom_kind for a in t5] == ["INVALID_OR_PLACEHOLDER_DOI"], (broken, t5)

    # Part 2: Real PDF short trailing 2-column page (6 rows, sr=6 < 8, cr=0) splits cleanly
    pytest.importorskip("pdfplumber")
    lbl = lambda x, y, s: f"BT /F1 9 Tf {x} {y} Td ({s}) Tj ET"
    left_lines = [
        "[41] Author A, Author B. 2020. Proceedings of",
        "the 37th International Conference on Machine",
        "Learning Research, Vol. 119. PMLR, 712-721.",
        "[42] Author C, Author D. 2021. Deterministic",
        "verification of numeric tables in scholarly",
        "manuscripts. JMLR 22 (2021), 1-24.",
    ]
    right_lines = [
        "[43] Author E. 2017. ACM Trans. Database Syst.",
        "42, 4, Article 25 (Oct. 2017). https://doi.org/",
        "10.1145/3134428",
        "[44] Author F. 2022. Reproducible benchmark",
        "artifacts for scientific data pipelines. VLDB",
        "Endowment 15, 3 (2022), 400-412.",
    ]
    cmds = [lbl(40, 740 - 14 * i, s) for i, s in enumerate(left_lines)] + [lbl(320, 740 - 14 * i, s) for i, s in enumerate(right_lines)]
    arts = prepare_pdf_artifacts({"short2col.pdf": _build_pdf(cmds, width=612, height=792)})
    t5_pdf = [a for a in api.probe(ingest(arts), probe_packs="auto").atoms if a.tier == _T5]
    assert t5_pdf == []
    txt = arts["short2col.pdf_pages.txt"].decode("utf-8")
    assert txt.index("https://doi.org/") < txt.index("10.1145/3134428")
    assert txt.index("10.1145/3134428") - txt.index("https://doi.org/") < 30

    # Part 3: 4-row 2-column Description: | DOI key-value table MUST NOT be column-split into false DOI errors
    kv_cmds = [
        lbl(40, 754 - 14 * i, f"Supplementary dataset for experiment {i}. DOI:")
        for i in range(1, 5)
    ] + [
        lbl(320, 754 - 14 * i, f"10.1234/experiment.supplementary.data.{i}")
        for i in range(1, 5)
    ]
    kv_arts = prepare_pdf_artifacts({"kv_table.pdf": _build_pdf(kv_cmds, width=612, height=792)})
    kv_t5 = [a for a in api.probe(ingest(kv_arts), probe_packs="auto").atoms if a.tier == _T5]
    assert kv_t5 == []
