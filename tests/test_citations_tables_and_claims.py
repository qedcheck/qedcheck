import ast
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import urllib.error

import pytest

from qedcheck import (
    ForensicTier,
    certify_and_verify,
    ingest,
    probe,
)
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.obligations import compile_formal_obligations
from qedcheck.core.schema import canonical_json
from qedcheck.probes.arxiv_tex_math import (
    fetch_citation_metadata,
    scan_citations,
    scan_grim_inconsistencies,
    scan_claims_json,
    scan_regression_consistency,
    scan_table_arithmetic,
)
from qedcheck.probes.arxiv_tex_math.bib_arxiv_hygiene import scan_bib_and_arxiv_hygiene
from qedcheck.probes.arxiv_tex_math.citation_checks import (
    canonical_first_author_surname,
    canonical_title_tokens,
    doi_syntax_error,
    normalize_doi,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"


class _FakeResp(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()
        return False


def _assert_all_locators_roundtrip(corpus, res) -> None:
    for atom in res.atoms:
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token
    for ob in res.obligations:
        for loc in (*ob.src_locators, *ob.dst_locators, *ob.axis_locators):
            assert extract_token(corpus.artifacts[loc.rel_path], loc) == loc.raw_token


def test_v7_ratchets_arxiv_pack_lf_stdlib_and_line_caps():
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    arx_dir = SRC / "probes" / "arxiv_tex_math"
    assert (arx_dir / "bib_arxiv_hygiene.py").is_file()
    for path in sorted(arx_dir.glob("*.py")):
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        lines = raw.decode("utf-8").splitlines()
        cap = 240 if path.name == "bib_arxiv_hygiene.py" else 350
        assert len(lines) <= cap, (path, len(lines))
        tree = ast.parse(raw.decode("utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (path, name)


def test_bibtex_dois_titles_and_authors_normalization(tmp_path):
    assert normalize_doi(r"10.1000/demo-999-0001\_11") == "10.1000/demo-999-0001_11"
    assert normalize_doi(r"{https://doi.org/10.1000/demo-999-0001\_11}") == "10.1000/demo-999-0001_11"
    assert doi_syntax_error(r"10.1000/demo-999-0001\_11") == ""

    assert canonical_title_tokens("Graph{A}gents") == ("graphagents",)
    assert canonical_title_tokens("Code Optimizer - {A} Look at Compact Programs") == canonical_title_tokens(
        "Code Optimizer: a look at compact programs"
    )
    assert canonical_title_tokens("$(n, m, 6)$") == canonical_title_tokens("(n, m, 6)") == ("n", "m", "6")
    assert canonical_title_tokens("multi-agent") == canonical_title_tokens("Multi\u2010Agent") == ("multi", "agent")
    assert canonical_first_author_surname(["Clara Vance", "David Lin"]) == "vance"

    clean_bib = (
        "@inproceedings{esc_demo,\n"
        "  title = {Evolutionary Synthesis of $(n, m, 6)$ Packings},\n"
        "  author = {Alice Example and Bob Coauthor},\n"
        "  year = {2023},\n"
        "  doi = {10.1000/demo-999-0001\\_11}\n"
        "}\n"
        "@article{vance1987,\n"
        "  title = {Code Optimizer - {A} Look at Compact Programs},\n"
        "  author = {Clara Vance and David Lin},\n"
        "  year = {1987},\n"
        "  doi = {10.1000/demo-opt-1987}\n"
        "}\n"
        "@article{graphagents2024,\n"
        "  title = {Graph{A}gents: Automating scientific discovery through multi-agent intelligent graph reasoning},\n"
        "  author = {Elena Rivera and Frank Cho},\n"
        "  year = {2024},\n"
        "  doi = {10.1000/demo-graph-2024}\n"
        "}\n"
    ).encode("utf-8")
    clean_meta = json.dumps({
        "10.1000/demo-999-0001_11": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "Evolutionary Synthesis of (n, m, 6) Packings",
            "authors": ["Alice Example", "Bob Coauthor"], "year": 2023,
        },
        "10.1000/demo-opt-1987": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "Code Optimizer: a look at compact programs",
            "authors": ["Clara Vance", "David Lin"], "year": 1987,
        },
        "10.1000/demo-graph-2024": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "GraphAgents: Automating Scientific Discovery Through Bioinspired Multi\u2010Agent Intelligent Graph Reasoning",
            "authors": ["Elena Rivera", "Frank Cho"], "year": 2025,
        },
    }).encode("utf-8")
    clean_tex = b"Refs: \\cite{esc_demo, vance1987, graphagents2024}.\n"
    corpus = ingest({"refs.bib": clean_bib, "main.tex": clean_tex, "citations_metadata.json": clean_meta})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    assert res.atoms == ()
    assert res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    assert certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "norm-clean").integrity_passed

    # Real mismatches (conflicting word, <80% overlap, wrong first author) must still be caught
    bad_bib = (
        "@article{conflict_word, title={GraphAgents: Automating scientific discovery through multi-agent intelligent tree reasoning}, "
        "author={Elena Rivera and Frank Cho}, year={2024}, doi={10.1000/conflict}}\n"
        "@article{low_overlap, title={GraphAgents: Automating scientific discovery through graph reasoning}, "
        "author={Elena Rivera and Frank Cho}, year={2024}, doi={10.1000/lowov}}\n"
        "@article{wrong_first_auth, title={Code Optimizer - {A} Look at Compact Programs}, "
        "author={Clara Vance and David Lin}, year={1987}, doi={10.1000/badauth}}\n"
    ).encode("utf-8")
    bad_meta = json.dumps({
        "10.1000/conflict": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "GraphAgents: Automating scientific discovery through multi-agent intelligent graph reasoning",
            "authors": ["Elena Rivera", "Frank Cho"], "year": 2024,
        },
        "10.1000/lowov": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "GraphAgents: Automating scientific discovery through bioinspired multi-agent intelligent graph reasoning",
            "authors": ["Elena Rivera", "Frank Cho"], "year": 2024,
        },
        "10.1000/badauth": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "Code Optimizer: a look at compact programs",
            "authors": ["David Lin"], "year": 1987,
        },
    }).encode("utf-8")
    bad_atoms = scan_citations({"refs.bib": bad_bib, "citations_metadata.json": bad_meta})
    by_doi = {a.metrics["doi"]: a.metrics["mismatch_axes"] for a in bad_atoms}
    assert by_doi["10.1000/conflict"] == ["title_mismatch"]
    assert by_doi["10.1000/lowov"] == ["title_mismatch"]
    assert by_doi["10.1000/badauth"] == ["first_author_mismatch"]


def test_fn08_bib_hygiene_undefined_cite_arxiv_anachronism_and_template_leaks(tmp_path):
    bib = (
        "@article{ok_ref, title={Valid Study}, author={A. Smith}, year={2024}, eprint={2405.01234}, archivePrefix={arXiv}}\n"
        "@article{dup_key, title={First Entry}, author={B. Jones}, year={2020}}\n"
        "@article{dup_key, title={Duplicate Entry with fraud word}, author={C. Lee}, year={2021}}\n"
        "@Misc{None, title={Missing Key}, author={D. Kim}, year={2022}}\n"
        "@article{, title={Empty Key}, author={E. Park}, year={2022}}\n"
        "@article{old_arxiv_1, title={Classic Note}, author={F. Gauss}, journal={arXiv, 1976}}\n"
        "@inproceedings{old_arxiv_2, title={Old Proc}, author={G. Euler}, booktitle={arXiv}, year={1989}}\n"
        "@article{bad_arxiv_seq, title={Overflow ID}, author={H. Ada}, year={2024}, eprint={2405.99999}, archivePrefix={arXiv}}\n"
        "@article{bad_arxiv_404, title={Missing ID}, author={I. Turing}, year={2025}, eprint={2501.00099}, archivePrefix={arXiv}}\n"
        "@article{bad_arxiv_mon, title={Month 13}, author={J. Lin}, year={2024}, note={arXiv:2413.00010}}\n"
    ).encode("utf-8")
    tex = (
        "\\newcommand{\\mycite}[1]{\\cite{#1}}\n"
        "% \\cite{ignored_comment} MASK99 arXiv:2405.99999\n"
        "Valid refs \\cite{ok_ref, inline_item} and wildcard \\cite{*}.\n"
        "Missing refs \\citep[see][p.~2]{ok_ref, missing_alpha} and \\citet{missing_beta}.\n"
        "Inline bad arXiv: https://arxiv.org/abs/2405.99999 and arXiv:2501.00099.\n"
        "Template leaks: \\includegraphics{MASK33.png}, PLEASE FILL IN CAPTION HERE, by Ambitious AI Researcher.\n"
        "\\begin{thebibliography}{9}\n"
        "\\bibitem{inline_item} Inline ref.\n"
        "\\end{thebibliography}\n"
    ).encode("utf-8")
    meta = json.dumps({
        "10.48550/arxiv.2405.01234": {"status": "found", "authoritative": True, "source": "datacite", "title": "Valid Study"},
        "10.48550/arxiv.2501.00099": {"status": "not_found", "authoritative": True, "source": "datacite"},
    }).encode("utf-8")
    corpus = ingest({"refs.bib": bib, "main.tex": tex, "citations_metadata.json": meta})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    by_kind = {}
    for atom in res.atoms:
        by_kind.setdefault(atom.atom_kind, []).append(atom)

    assert len(by_kind["DUPLICATE_BIBTEX_KEY"]) == 1
    assert len(by_kind["DUPLICATE_BIBTEX_KEY"][0].locators) == 2
    assert len(by_kind["MALFORMED_BIBTEX_KEY"]) == 2
    assert len(by_kind["ANACHRONISTIC_PREPRINT_VENUE"]) == 2
    assert {a.metrics["cite_key"] for a in by_kind["UNDEFINED_CITATION_KEY"]} == {"missing_alpha", "missing_beta"}
    assert {a.metrics["placeholder"] for a in by_kind["UNREPLACED_TEMPLATE_PLACEHOLDER"]} == {
        "MASK33", "PLEASE FILL IN CAPTION HERE", "Ambitious AI Researcher",
    }
    arxiv_reasons = [(a.metrics["rel_path"], a.metrics["arxiv_id"], a.metrics["reason"]) for a in by_kind["INVALID_OR_UNRESOLVED_ARXIV_ID"]]
    assert ("refs.bib", "2405.99999", "sequence_overflow") in arxiv_reasons
    assert ("refs.bib", "2501.00099", "arxiv_not_found") in arxiv_reasons
    assert ("refs.bib", "2413.00010", "invalid_month") in arxiv_reasons
    assert ("main.tex", "2405.99999", "sequence_overflow") in arxiv_reasons
    assert ("main.tex", "2501.00099", "arxiv_not_found") in arxiv_reasons

    _assert_all_locators_roundtrip(corpus, res)
    assert check_lexical_neutrality(canonical_json(res)) == []
    assert certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "hygiene").integrity_passed

    # .bbl present disables UNDEFINED_CITATION_KEY check
    bbl_atoms = scan_bib_and_arxiv_hygiene({"refs.bib": bib, "main.tex": tex, "main.bbl": b"\\bibitem{ok_ref} x\n"})
    assert not any(a.atom_kind == "UNDEFINED_CITATION_KEY" for a in bbl_atoms)

    # fetch_citation_metadata accepts arXiv:YYMM.NNNNN & 10.48550/arXiv.YYMM.NNNNN via DataCite + OpenAlex
    seen_urls = []

    def fake_opener(req, timeout=15.0):
        seen_urls.append(req.full_url)
        if "api.datacite.org" in req.full_url and "2405.99999" in req.full_url:
            return _FakeResp(json.dumps({"data": {"id": "10.48550/arxiv.2405.99999", "type": "dois", "attributes": {
                "doi": "10.48550/arxiv.2405.99999", "titles": [{"title": "Found Paper"}],
                "creators": [{"givenName": "Ada", "familyName": "Lovelace"}], "publicationYear": 2024,
            }}}).encode("utf-8"))
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    fetched = json.loads(fetch_citation_metadata(["arXiv:2405.99999", "10.48550/arXiv.2501.00099"], opener=fake_opener).decode("utf-8"))
    assert any("api.datacite.org/dois/10.48550%2Farxiv.2405.99999" in u for u in seen_urls)
    assert fetched["10.48550/arxiv.2405.99999"]["status"] == "found"
    assert fetched["10.48550/arxiv.2405.99999"]["source"] == "datacite"
    assert fetched["10.48550/arxiv.2501.00099"]["status"] == "not_found"
    assert fetched["10.48550/arxiv.2501.00099"]["authoritative"] is True
    assert fetched["10.48550/arxiv.2501.00099"]["source"] == "datacite"


def test_fn09_multirow_mean_pm_std_tables_and_regression_95ci_margin(tmp_path):
    tex = (
        "\\begin{tabular}{lccc}\n"
        "\\toprule\n"
        "\\multirow{2}{*}{Model} & Run1 & Run2 & \\multirow{2}{*}{Avg} \\\\\n"
        "\\midrule\n"
        "\\multirow{2}{*}{Ours} & $80.0 \\pm 1.0$ & 90.0 $\\pm$ 1.0 & 86.0 \\pm 0.5 \\\\\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\begin{tabular}{lc}\n"
        "Bucket & Count \\\\\n"
        "A & 10.0 \\pm 0.5 \\\\\n"
        "B & 20.0 \\pm 0.5 \\\\\n"
        "\\multirow{1}{*}{Total} & 35.0 \\pm 0.7 \\\\\n"
        "\\end{tabular}\n"
        "\\begin{tabular}{lccc}\n"
        "Variable & Beta & SE & 95\\% CI \\\\\n"
        "bad\\_ci & 0.50 & 0.20 & 0.50 \\pm 0.10 \\\\\n"
        "ok\\_ci & 0.50 & 0.20 & 0.50 \\pm 0.39 \\\\\n"
        "\\end{tabular}\n"
        "\\begin{tabular}{lccc}\n"
        "Group & N & Mean $\\pm$ SD & SE \\\\\n"
        "G1 & 10 & 3.50 \\pm 0.70 & 0.22 \\\\\n"
        "\\end{tabular}\n"
    ).encode("utf-8")
    csv_raw = (
        "Method,R1,R2,Avg\n"
        "M1,10.0 ± 1.0,10.0 ± 1.0,12.0 ± 0.5\n"
    ).encode("utf-8")
    csv_reg = (
        "Var,Beta,SE,95% CI\n"
        "x1,0.50,0.20,0.50 ± 0.10\n"
        "x2,0.50,0.20,0.50 ± 0.39\n"
    ).encode("utf-8")

    corpus = ingest({"tbl.tex": tex, "avg.csv": csv_raw, "reg.csv": csv_reg})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    kinds = [a.atom_kind for a in res.atoms]
    assert kinds.count("TABLE_AVERAGE_DISCREPANCY") == 2
    assert kinds.count("TABLE_MARGINAL_SUM_DISCREPANCY") == 1
    assert kinds.count("REGRESSION_CI_WIDTH_DISCREPANCY") == 2
    assert len(res.obligations) == 5
    assert all(ob.family == "linear_sum" for ob in res.obligations)
    _assert_all_locators_roundtrip(corpus, res)
    assert check_lexical_neutrality(canonical_json(res)) == []

    compiled = compile_formal_obligations(res.obligations)
    assert len(compiled.smt_files) == 5
    assert "QEDCheckCore.weighted_sum_gap_impossible" in compiled.lean_expected_theorems
    assert certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "pm-tables").integrity_passed

    # GRIM works on CSV mean ± std cells too
    grim_csv = b"Group,N,Mean \xc2\xb1 SD\nBad,12,3.45 \xc2\xb1 0.12\nOk,12,3.42 \xc2\xb1 0.12\n"
    g_atoms, g_obs = scan_grim_inconsistencies("grim_pm.csv", grim_csv)
    assert len(g_atoms) == 1 and len(g_obs) == 1 and g_obs[0].y_tokens == ("3.45",)
    assert extract_token(grim_csv, g_obs[0].dst_locators[0]) == "3.45"


def test_ipynb_claims_rational_lcm_and_t4_diagnostics(tmp_path):
    ipynb = json.dumps({
        "nbformat": 4, "nbformat_minor": 5, "metadata": {},
        "cells": [
            {"cell_type": "code", "source": ["print(10, 20, 30, 25)"], "outputs": [{"data": {"x1": 10, "x2": 20, "x3": 30, "avg_bad": 25, "avg_ok": 20, "w1": 60, "w2": 60}}]},
        ],
    }).encode("utf-8")
    nb_sha = sha256(ipynb).hexdigest()
    claims_json = json.dumps({
        "claims": [
            {
                "claim_id": "nb-rational-avg-bad",
                "family": "linear_sum",
                "locators": [
                    {"rel_path": "analysis.ipynb", "sha256": nb_sha, "coord": "/cells/0/outputs/0/data/x1", "raw_token": "10"},
                    {"rel_path": "analysis.ipynb", "sha256": nb_sha, "coord": "/cells/0/outputs/0/data/x2", "raw_token": "20"},
                    {"rel_path": "analysis.ipynb", "sha256": nb_sha, "coord": "/cells/0/outputs/0/data/x3", "raw_token": "30"},
                ],
                "coeffs": ["1/3", "1/3", "1/3"],
                "target_locator": {"rel_path": "analysis.ipynb", "sha256": nb_sha, "coord": "/cells/0/outputs/0/data/avg_bad", "raw_token": "25"},
                "target_coeff": "1",
                "eps_str": "0",
            },
            {
                "claim_id": "nb-rational-60-bad",
                "family": "linear_sum",
                "locators": [
                    {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/w1", "raw_token": "60"},
                    {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/w2", "raw_token": "60"},
                ],
                "coeffs": ["1/60", "59/60"],
                "const_target": "10",
                "eps_str": "1/60",
            },
            {
                "claim_id": "nb-rational-avg-ok-skip",
                "family": "linear_sum",
                "locators": [
                    {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x1", "raw_token": "10"},
                    {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x2", "raw_token": "20"},
                    {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x3", "raw_token": "30"},
                ],
                "coeffs": ["1/3", "1/3", "1/3"],
                "target_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/avg_ok", "raw_token": "20"},
                "target_coeff": "1",
                "eps_str": "0",
            },
            {"claim_id": "bad-unknown-fam", "family": "nonexistent_family"},
            {"claim_id": "bad-missing-art", "family": "bound_gap", "lo_locator": {"rel_path": "missing.json", "coord": "/a"}, "hi_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x1"}},
            {"claim_id": "bad_coord", "family": "bound_gap", "lo_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/99/missing"}, "hi_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x1"}},
            {"claim_id": "bad-tok-mismatch", "family": "bound_gap", "lo_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x1", "raw_token": "999"}, "hi_locator": {"rel_path": "analysis.ipynb", "coord": "/cells/0/outputs/0/data/x2", "raw_token": "20"}},
            {"claim_id": "bad-schema-fraud", "family": "linear_sum", "locators": [], "coeffs": ["1"]},
        ]
    }).encode("utf-8")

    corpus = ingest({"analysis.ipynb": ipynb, "claims.json": claims_json})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    t5_atoms = [a for a in res.atoms if a.atom_kind == "CLAIM_LINEAR_SUM_DISCREPANCY"]
    t4_atoms = [a for a in res.atoms if a.atom_kind == "CLAIM_SPEC_INVALID"]
    assert len(t5_atoms) == 2
    assert len(t4_atoms) == 5
    assert all(a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for a in t4_atoms)
    assert len(res.obligations) == 2
    assert res.obligations[0].bounds == {"coeffs": ["1", "1", "1"], "target_coeff": "3"}
    assert res.obligations[1].bounds == {"coeffs": ["1", "59"], "const_target": "600"}
    assert res.obligations[1].eps_str == "1"

    _assert_all_locators_roundtrip(corpus, res)
    assert check_lexical_neutrality(canonical_json(res)) == []

    compiled = compile_formal_obligations(res.obligations)
    assert "QEDCheckCore.weighted_sum_gap_impossible" in compiled.lean_expected_theorems
    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "claims-v7")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    # Pure T4-only diagnostic when only invalid claims exist
    t4_only = json.dumps({"claims": [{"claim_id": "only-bad", "family": "unknown"}]}).encode("utf-8")
    t4_corpus = ingest({"claims.json": t4_only})
    t4_res = probe(t4_corpus, probe_packs=("arxiv_tex_math",))
    assert t4_res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value
    assert [a.atom_kind for a in t4_res.atoms] == ["CLAIM_SPEC_INVALID"]


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay opt-in")
def test_offline_docker_formal_replay_v7_rational_and_pm_ci(tmp_path):
    ipynb = json.dumps({"cells": [{"outputs": [{"x1": 10, "x2": 20, "x3": 30, "avg": 25}]}]}).encode("utf-8")
    claims = json.dumps({"claims": [{
        "claim_id": "docker-rat",
        "family": "linear_sum",
        "locators": [
            {"rel_path": "nb.ipynb", "coord": "/cells/0/outputs/0/x1", "raw_token": "10"},
            {"rel_path": "nb.ipynb", "coord": "/cells/0/outputs/0/x2", "raw_token": "20"},
            {"rel_path": "nb.ipynb", "coord": "/cells/0/outputs/0/x3", "raw_token": "30"},
        ],
        "coeffs": ["1/3", "1/3", "1/3"],
        "target_locator": {"rel_path": "nb.ipynb", "coord": "/cells/0/outputs/0/avg", "raw_token": "25"},
        "target_coeff": "1",
        "eps_str": "0",
    }]}).encode("utf-8")
    tex = (
        "\\begin{tabular}{lccc}\n"
        "Var & Beta & SE & 95\\% CI \\\\\n"
        "x1 & 0.50 & 0.20 & 0.50 \\pm 0.10 \\\\\n"
        "\\end{tabular}\n"
    ).encode("utf-8")
    corpus = ingest({"nb.ipynb": ipynb, "claims.json": claims, "tbl.tex": tex})
    probe_res = probe(corpus, probe_packs=("arxiv_tex_math",))
    assert len(probe_res.obligations) == 2
    cert = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "docker-v7")
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert.integrity_passed is True
    assert cert.formal_verified is True
    assert cert.details["mutation"] == "REJECTED"
    assert cert.details["formal_replay"] == "PASS"


@pytest.mark.parametrize("broken_bib", [
    b"@article{broken, title={Unclosed\n",
    b"\xff",
])
def test_unparseable_second_bib_suppresses_undefined_citation_key(broken_bib):
    artifacts = {
        "paper.tex": b"We cite \\cite{a2024,b2024,missing}.\n",
        "refs1.bib": b"@article{a2024, title={First}, author={A. Example}, year={2024}}\n" * 2,
        "refs2.bib": b"@article{b2024, title={Second}, author={B. Example}, year={2024}}\n" + broken_bib,
    }
    result = probe(ingest(artifacts), probe_packs=("arxiv_tex_math",))
    kinds = {a.atom_kind for a in result.atoms}
    assert "PROBE_ENVIRONMENT_OBSTACLE" in kinds
    assert "DUPLICATE_BIBTEX_KEY" in kinds
    assert "UNDEFINED_CITATION_KEY" not in kinds

    artifacts["refs2.bib"] = b"@article{b2024, title={Second}, author={B. Example}, year={2024}}\n"
    repaired = probe(ingest(artifacts), probe_packs=("arxiv_tex_math",))
    assert not any(a.atom_kind == "PROBE_ENVIRONMENT_OBSTACLE" for a in repaired.atoms)
    assert {a.metrics["cite_key"] for a in repaired.atoms if a.atom_kind == "UNDEFINED_CITATION_KEY"} == {"missing"}
