from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any

from qedcheck import ForensicTier, __version__, api, ingest
from qedcheck.cli import run_check_command
from qedcheck.core.extractors import extract_token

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


def _probe_tex(text: str) -> tuple[list[Any], list[Any]]:
    raw = text.encode("utf-8")
    arts = {"paper.tex": raw}
    res = api.probe(ingest(arts), probe_packs=("arxiv_tex_math",))
    for a in res.atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(arts[loc.rel_path], loc) == loc.raw_token
    return [a for a in res.atoms if a.tier == _T5], list(res.atoms)


def test_issue21_wrapped_doi_registrant_split(tmp_path):
    # Exact Issue #21 repro + resolver, %2F, post-registrant slash, 3-line DOI:, and page-break variants
    repro = "%% PAGE 1\nACM, 2020. doi:10.114\n5/3372297.3417250.\n"
    for benign in (
        repro,
        "%% PAGE 1\nhttps://doi.org/10.114\n5/3372297.3417250.\n",
        "%% PAGE 1\ndoi:10.114\n5%2F3372297.3417250.\n",
        "%% PAGE 1\nhttps://doi.org/10.1145\n/3372297.3417250\n",
        "%% PAGE 1\nDOI:\nhttps://doi.org/10.114\n5/3372297.3417250.\n",
        "%% PAGE 1\nDOI:\nhttps://doi.org/10.1145\n/3372297.3417250.\n",
        "%% PAGE 1\nACM, 2020. doi:10.114\n%% PAGE 2\n2\n5/3372297.3417250.\n",
    ):
        t5, all_a = _probe_pdf_txt(benign)
        assert t5 == [] and all_a == [], (benign, all_a)

    # CLI check exits PASS (0) on exact repro
    p = tmp_path / "issue21.pdf_pages.txt"
    p.write_text(repro, encoding="utf-8")
    payload, rc = run_check_command(
        SimpleNamespace(target=str(p), extract_pdf="false", packs="auto", bundle=None, docker=False, exit_zero=False),
        __version__,
    )
    assert rc == 0 and payload["status"] == "PASS", payload

    # Metadata lookups run against the rejoined DOI (retracted + authoritative 404)
    t5_ret, _ = _probe_pdf_txt(
        repro,
        meta={"10.1145/3372297.3417250": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )
    assert [a.atom_kind for a in t5_ret] == ["RETRACTED_CITATION_REFERENCE"]
    assert t5_ret[0].metrics["doi"] == "10.1145/3372297.3417250"

    t5_404, _ = _probe_pdf_txt(
        repro,
        meta={"10.1145/3372297.3417250": {"status": "not_found", "authoritative": True}},
    )
    assert [a.atom_kind for a in t5_404] == ["UNRESOLVED_DOI_404"]
    assert t5_404[0].metrics["doi"] == "10.1145/3372297.3417250"

    # Negative controls: standalone truncated prefix, placeholder suffix, next ref, >9 registrant digits
    t5_solo, _ = _probe_pdf_txt("%% PAGE 1\ndoi:10.114\n")
    assert [a.atom_kind for a in t5_solo] == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert t5_solo[0].metrics["raw_doi"] == "10.114"

    t5_tbd, _ = _probe_pdf_txt("%% PAGE 1\ndoi:10.114\n5/TBD\n")
    assert [a.atom_kind for a in t5_tbd] == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert t5_tbd[0].metrics["reason"] == "doi_placeholder"

    t5_3tbd, _ = _probe_pdf_txt("%% PAGE 1\nDOI:\nhttps://doi.org/10.114\n5/TBD\n")
    assert [a.atom_kind for a in t5_3tbd] == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert t5_3tbd[0].metrics["reason"] == "doi_placeholder"

    for bad in (
        "%% PAGE 1\ndoi:10.114\n2. Jones (2021)\n",
        "%% PAGE 1\ndoi:10.114\n5678901/3372297.3417250\n",
        "%% PAGE 1\ndoi:10.114\n5/ \n",
        "%% PAGE 1\nDOI:\nhttps://doi.org/10.114\nNext reference line.\n",
    ):
        t5_bad, _ = _probe_pdf_txt(bad)
        assert [a.atom_kind for a in t5_bad] == ["INVALID_OR_PLACEHOLDER_DOI"], (bad, t5_bad)


def test_issue22_multiplicity_correction_long_sentence_and_continuation(tmp_path):
    # Exact Issue #22 repro (g09.pdf_pages.txt)
    g09_body = (
        "Post hoc pairwise comparisons with a Holm correction indicated that the humorous condition was associated with significantly higher physical activity levels than both the non-humorous\n"
        "condition, t(2178.5)=2.90, p=.016, and the no-intervention condition, t(1931.9)=2.69, p=.018 (Fig 7). Lastly, the non-\n"
        "humorous condition was not linked to significantly higher physical activity levels than the no-intervention condition,\n"
        "t(246.7)=0.36, p=.739.\n"
    )
    t5_pdf, all_pdf = _probe_pdf_txt("%% PAGE 1\n" + g09_body)
    assert t5_pdf == []
    assert [a.atom_kind for a in all_pdf] == ["STATCHECK_MULTIPLICITY_ADJUSTED"] * 3
    assert all(a.tier == _T3 for a in all_pdf)

    # CLI check exits PASS (0) on exact g09 repro
    p = tmp_path / "g09.pdf_pages.txt"
    p.write_text("%% PAGE 1\n" + g09_body, encoding="utf-8")
    payload, rc = run_check_command(
        SimpleNamespace(target=str(p), extract_pdf="false", packs="auto", bundle=None, docker=False, exit_zero=False),
        __version__,
    )
    assert rc == 0 and payload["status"] == "PASS", payload

    # Full .tex parity on the exact same Issue #22 passage
    t5_tex, all_tex = _probe_tex(g09_body)
    assert t5_tex == []
    assert [a.atom_kind for a in all_tex] == ["STATCHECK_MULTIPLICITY_ADJUSTED"] * 3
    assert all(a.tier == _T3 for a in all_tex)

    # Abbreviations (Fig., et al., e.g.) inside a Holm sentence must not break the sentence
    abbr_body = (
        "Post hoc Bonferroni comparisons (see Fig. 2, Smith et al. 2020, e.g. baseline contrast) "
        "revealed significantly higher scores in group A than group B, t(2178.5)=2.90, p=.016. "
        "Furthermore, group A differed from group C, t(1931.9)=2.69, p=.018.\n"
    )
    t5_ab, all_ab = _probe_pdf_txt("%% PAGE 1\n" + abbr_body)
    assert t5_ab == [] and [a.atom_kind for a in all_ab] == ["STATCHECK_MULTIPLICITY_ADJUSTED"] * 2
    t5_ab_t, all_ab_t = _probe_tex(abbr_body)
    assert t5_ab_t == [] and [a.atom_kind for a in all_ab_t] == ["STATCHECK_MULTIPLICITY_ADJUSTED"] * 2

    # Additional discourse continuation cues inherit preceding multiplicity correction
    for cue in ("Finally,", "Similarly,", "Moreover,", "In addition,", "However,", "Second,", "Secondly,"):
        txt = f"Post hoc Holm correction showed t(2178.5)=2.90, p=.016. {cue} group C had t(1931.9)=2.69, p=.018.\n"
        t5_c, all_c = _probe_pdf_txt("%% PAGE 1\n" + txt)
        assert t5_c == [] and len(all_c) == 2, (cue, t5_c, all_c)

    # Positive controls (genuine inconsistencies MUST remain T5 in both PDF and .tex)
    for bad in (
        "The humorous condition was higher, t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. A separate analysis found t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. The control cohort yielded t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.0001.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. Lastly, the contrast yielded t(2178.5)=2.90, p=.0001.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. Lastly, unadjusted comparisons showed t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. Lastly, a separate analysis showed t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016. Lastly, independent tests showed t(2178.5)=2.90, p=.016.\n",
        "Post hoc Holm correction showed t(2178.5)=2.90, p=.016.\n\nLastly, t(2178.5)=2.90, p=.016.\n",
        "Tukey HSD: t(60)=3.62, p=0.003, whereas t(60)=3.62, p=0.40.\n",
    ):
        t5_p, _ = _probe_pdf_txt("%% PAGE 1\n" + bad)
        assert [a.atom_kind for a in t5_p] == ["STATCHECK_PVALUE_INCONSISTENCY"], ("pdf", bad, t5_p)
        t5_t, _ = _probe_tex(bad)
        assert [a.atom_kind for a in t5_t] == ["STATCHECK_PVALUE_INCONSISTENCY"], ("tex", bad, t5_t)

    # Page boundary stops multiplicity inheritance in PDF text
    t5_pg, _ = _probe_pdf_txt("%% PAGE 1\nPost hoc Holm correction showed t(2178.5)=2.90, p=.016.\n%% PAGE 2\nLastly, t(2178.5)=2.90, p=.016.\n")
    assert [a.atom_kind for a in t5_pg] == ["STATCHECK_PVALUE_INCONSISTENCY"]


def test_edge_cases_doi_reg_split_and_statcheck_boundaries():
    # Reject short fraction / date continuations after wrapped incomplete registrant
    for bad in (
        "%% PAGE 1\ndoi:10.114\n5/10 patients recovered.\n",
        "%% PAGE 1\ndoi:10.114\n5/10/2020 was the study start date.\n",
        "%% PAGE 1\nDOI:\n10.114\n5/10 patients recovered.\n",
        "%% PAGE 1\nDOI:\n10.114\n5/10/2020 was the study start date.\n",
    ):
        t5, _ = _probe_pdf_txt(bad)
        assert [a.atom_kind for a in t5] == ["INVALID_OR_PLACEHOLDER_DOI"], (bad, t5)

    # Full registrant after EOL '10.' still rejoins even with a short numeric suffix
    short_10 = "%% PAGE 1\ndoi:10.\n1145/123.\n"
    assert _probe_pdf_txt(short_10)[0] == []
    assert [a.atom_kind for a in _probe_pdf_txt(
        short_10,
        meta={"10.1145/123": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )[0]] == ["RETRACTED_CITATION_REFERENCE"]

    # P1 #2: Bracketed wrapped DOI still resolves retracted & 404 metadata
    br = "%% PAGE 1\n[doi:10.114\n5/3372297.3417250].\n"
    assert _probe_pdf_txt(br)[0] == []
    t5_br_ret, _ = _probe_pdf_txt(
        br,
        meta={"10.1145/3372297.3417250": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )
    assert [a.atom_kind for a in t5_br_ret] == ["RETRACTED_CITATION_REFERENCE"]
    t5_br_404, _ = _probe_pdf_txt(
        br,
        meta={"10.1145/3372297.3417250": {"status": "not_found", "authoritative": True}},
    )
    assert [a.atom_kind for a in t5_br_404] == ["UNRESOLVED_DOI_404"]

    # P1 #3: Prefixed URL and 3-line DOI:\n10.114\n5/... wraps
    assert _probe_pdf_txt("%% PAGE 1\ndoi: https://doi.org/10.114\n5/3372297.3417250.\n")[0] == []
    assert _probe_pdf_txt("%% PAGE 1\nDOI:\n10.114\n5/3372297.3417250.\n")[0] == []
    t5_3l_tbd, _ = _probe_pdf_txt("%% PAGE 1\nDOI:\n10.114\n5/TBD\n")
    assert [a.atom_kind for a in t5_3l_tbd] == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert t5_3l_tbd[0].metrics["reason"] == "doi_placeholder"
    t5_3l_ret, _ = _probe_pdf_txt(
        "%% PAGE 1\nDOI:\n10.114\n5/3372297.3417250.\n",
        meta={"10.1145/3372297.3417250": {"status": "found", "authoritative": True, "retracted": True, "retraction_notice": "Retracted"}},
    )
    assert [a.atom_kind for a in t5_3l_ret] == ["RETRACTED_CITATION_REFERENCE"]

    # P1 #4: O(1) bounded backward scan on 400 consecutive stat lines completes in < 1.0s
    lines_400 = "\n".join(["t(60)=3.62, p=.40."] * 400) + "\n"
    t0 = time.perf_counter()
    t5_400, _ = _probe_pdf_txt("%% PAGE 1\n" + lines_400)
    elapsed_pdf = time.perf_counter() - t0
    assert len(t5_400) == 400 and elapsed_pdf < 1.0, f"PDF 400 lines took {elapsed_pdf:.3f}s"

    t0 = time.perf_counter()
    t5_400_tex, _ = _probe_tex(lines_400)
    elapsed_tex = time.perf_counter() - t0
    assert len(t5_400_tex) == 400 and elapsed_tex < 1.0, f"TeX 400 lines took {elapsed_tex:.3f}s"

    # P1 #5: Contrast clause without prior stat + "without correction" override
    c5 = "Holm applied only to A,\nwhereas B was tested without correction,\nt(2178.5)=2.90, p=.016.\n"
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n" + c5)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(c5)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]

    # P1 #6: Trailing "(unadjusted)" right after the stat overrides inheritance
    c6 = "Holm-adjusted tests: t(2178.5)=2.90, p=.016.\nFinally, t(2178.5)=2.90, p=.016 (unadjusted).\n"
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n" + c6)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(c6)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]

    # P1 #7: Generic "adjusted p" must not mask explicit earlier FWER ("Holm") on impossible downward p
    c7 = "After Holm correction,\nthe adjusted p-value was t(2178.5)=2.90, p<.0001.\n"
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n" + c7)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(c7)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]

    # P1 #8: Structural boundary isolation (PDF captions/headings & TeX \end{table})
    c8_pdf = "%% PAGE 1\nHolm results\nTable 2: Tests without correction\nt(2178.5)=2.90, p=.016.\n"
    assert [a.atom_kind for a in _probe_pdf_txt(c8_pdf)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    c8_pdf_same = "%% PAGE 1\nHolm results\nTable 2: t(2178.5)=2.90, p=.016.\n"
    assert [a.atom_kind for a in _probe_pdf_txt(c8_pdf_same)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    c8_tex = "\\begin{table}\n\\caption{Holm-adjusted comparisons}\n\\end{table} Without correction, t(2178.5)=2.90, p=.016.\n"
    assert [a.atom_kind for a in _probe_tex(c8_tex)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    c8_tex_bare = "\\begin{table}\n\\caption{Holm-adjusted comparisons}\n\\end{table} t(2178.5)=2.90, p=.016.\n"
    assert [a.atom_kind for a in _probe_tex(c8_tex_bare)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    # Inline \caption{Holm-adjusted ...} still keeps Holm inside the caption itself
    c8_tex_in = "\\caption{Holm-adjusted comparisons: t(2178.5)=2.90, p=.016.}\n"
    t5_in, all_in = _probe_tex(c8_tex_in)
    assert t5_in == [] and [a.atom_kind for a in all_in] == ["STATCHECK_MULTIPLICITY_ADJUSTED"]

    # Next-line trailing (unadjusted), semicolon into independent tests, and contrast-clause scoping
    c9 = "Holm-adjusted tests: t(2178.5)=2.90, p=.016.\nFinally, t(1931.9)=2.69, p=.018\n(unadjusted).\n"
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n" + c9)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(c9)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]

    c10 = "Holm applied only to A;\nindependent tests for B yielded t(1931.9)=2.69, p=.018.\n"
    assert [a.atom_kind for a in _probe_pdf_txt("%% PAGE 1\n" + c10)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]
    assert [a.atom_kind for a in _probe_tex(c10)[0]] == ["STATCHECK_PVALUE_INCONSISTENCY"]

    c11 = "Holm-adjusted A: t(2178.5)=2.90, p=.016, whereas B (unadjusted): t(1931.9)=2.69, p=.018.\n"
    t5_p11, all_p11 = _probe_pdf_txt("%% PAGE 1\n" + c11)
    assert [(a.tier, a.atom_kind) for a in all_p11] == [(_T3, "STATCHECK_MULTIPLICITY_ADJUSTED"), (_T5, "STATCHECK_PVALUE_INCONSISTENCY")]
    assert len(t5_p11) == 1
    t5_t11, all_t11 = _probe_tex(c11)
    assert [(a.tier, a.atom_kind) for a in all_t11] == [(_T3, "STATCHECK_MULTIPLICITY_ADJUSTED"), (_T5, "STATCHECK_PVALUE_INCONSISTENCY")]
    assert len(t5_t11) == 1
