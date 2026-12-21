from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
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
    chi2_pvalue,
    f_pvalue,
    fetch_citation_metadata,
    parse_bibtex_entries,
    scan_citations,
    scan_grim_inconsistencies,
    scan_statcheck_intervals,
    scan_table_and_stats,
    scan_table_arithmetic,
    t_pvalue,
)


class _FakeResp(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()
        return False


def test_citation_placeholder_conflict_404_mismatch_and_retraction_neutrality(tmp_path):
    bib = (
        "@article{ph1, title={Placeholder One}, doi={10.0000/12345}, author={A. Smith}, year={2021}}\n"
        "@article{ph2, title={Placeholder Two}, doi={10.1109/xxx}, author={B. Jones}, year={2021}}\n"
        "@article{bad, title={Bad Syntax}, doi={not-a-doi}, author={C. Lee}, year={2021}}\n"
        "@article{c1, title={Alpha Circuit Design}, doi={10.1000/shared-1}, author={A. One}, year={2022}}\n"
        "@article{c2, title={Beta Power Control}, doi={10.1000/shared-1}, author={A. One}, year={2022}}\n"
        "@article{cr404, title={Missing In Crossref}, doi={10.1000/cr-404}, author={C. Lee}, year={2022}}\n"
        "@article{oa404, title={Missing In OpenAlex Only}, doi={10.1000/oa-404}, author={D. Kim}, year={2022}}\n"
        "@article{sign, title={CD4+ cells across 1,000 samples}, doi={10.1000/sign-1}, author={J. Li.}, year={2020}}\n"
        "@article{yr_ok, title={Tolerated Year}, doi={10.1000/yr-ok}, author={E. Wang}, year={2020}}\n"
        "@article{yr_bad, title={Year Drift}, doi={10.1000/yr-bad}, author={E. Wang}, year={2020}}\n"
        "@article{ret_cr, title={Retracted CR}, doi={10.1000/ret-cr}, author={F. Park}, year={2021}}\n"
        "@article{ret_oa, title={Retracted OA}, doi={10.1000/ret-oa}, author={G. Chen}, year={2021}}\n"
    ).encode("utf-8")
    tex = b"Inline refs: \\doi{10.0000/12345} and https://doi.org/10.1109/xxx.\n"
    meta_map = json.dumps({
        "10.1000/cr-404": {"status": "not_found", "authoritative": True, "source": "crossref"},
        "10.1000/oa-404": {"status": "not_found", "authoritative": False, "source": "openalex"},
        "10.1000/sign-1": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "CD4- cells across 1.000 samples", "authors": ["J. Xu."], "year": 2020,
        },
        "10.1000/yr-ok": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "Tolerated Year", "authors": ["E. Wang"], "year": 2021,
        },
        "10.1000/yr-bad": {
            "status": "found", "authoritative": True, "source": "crossref",
            "title": "Year Drift", "authors": ["E. Wang"], "year": 2023,
        },
    }).encode("utf-8")
    cr_native = json.dumps({
        "message": {
            "DOI": "10.1000/ret-cr",
            "title": ["Retracted CR"],
            "author": [{"given": "F.", "family": "Park"}],
            "issued": {"date-parts": [[2021]]},
            "updated-by": [{"DOI": "10.1000/notice-1", "type": "retraction", "label": "Retraction for fraud"}],
        }
    }).encode("utf-8")
    oa_native = json.dumps({
        "doi": "https://doi.org/10.1000/ret-oa",
        "title": "Retracted OA",
        "authorships": [{"author": {"display_name": "G. Chen"}}],
        "publication_year": 2021,
        "is_retracted": True,
        "retraction_notice": "Retracted due to fabricated records",
    }).encode("utf-8")

    assert len(parse_bibtex_entries(bib)) == 12
    corpus = ingest({
        "refs.bib": bib,
        "main.tex": tex,
        "citations_metadata.json": meta_map,
        "cr_crossref.json": cr_native,
        "oa_openalex.json": oa_native,
    })
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    by_kind = {}
    for atom in res.atoms:
        by_kind.setdefault(atom.atom_kind, []).append(atom)

    assert len(by_kind["INVALID_OR_PLACEHOLDER_DOI"]) == 5
    assert len(by_kind["CONFLICTING_DOI_BINDING"]) == 1
    unresolved = by_kind["UNRESOLVED_DOI_404"]
    assert len(unresolved) == 1 and unresolved[0].metrics["doi"] == "10.1000/cr-404"

    mismatches = {a.metrics["doi"]: a.metrics["mismatch_axes"] for a in by_kind["CITATION_METADATA_MISMATCH"]}
    assert set(mismatches) == {"10.1000/sign-1", "10.1000/yr-bad"}
    assert set(mismatches["10.1000/sign-1"]) == {"title_mismatch", "first_author_mismatch"}
    assert mismatches["10.1000/yr-bad"] == ["year_mismatch"]

    retracted = {a.metrics["doi"] for a in by_kind["RETRACTED_CITATION_REFERENCE"]}
    assert retracted == {"10.1000/ret-cr", "10.1000/ret-oa"}
    assert check_lexical_neutrality(canonical_json(res)) == []

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "cite-bundle")
    assert cert.integrity_passed is True


def test_clean_bib_only_and_fetch_citation_metadata_roundtrip(tmp_path):
    bib = (
        "@article{ok1, title={Verified Paper One}, doi={10.1000/ok-1}, author={Alice Smith}, year={2022}}\n"
        "@article{ok2, title={Verified Paper Two}, doi={10.1000/ok-2}, author={Bob Jones}, year={2023}}\n"
    ).encode("utf-8")

    def fake_opener(req, timeout=15.0):
        url = req.full_url
        if "api.crossref.org" in url and "ok-1" in url:
            payload = {"message": {
                "DOI": "10.1000/ok-1", "title": ["Verified Paper One"],
                "author": [{"given": "Alice", "family": "Smith"}], "issued": {"date-parts": [[2022]]},
            }}
            return _FakeResp(json.dumps(payload).encode("utf-8"))
        if "api.openalex.org" in url and "ok-1" in url:
            return _FakeResp(json.dumps({"doi": "10.1000/ok-1", "title": "Verified Paper One", "is_retracted": False}).encode("utf-8"))
        if "api.crossref.org" in url and "ok-2" in url:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        payload = {
            "doi": "https://doi.org/10.1000/ok-2", "title": "Verified Paper Two",
            "authorships": [{"author": {"display_name": "Bob Jones"}}], "publication_year": 2023, "is_retracted": False,
        }
        return _FakeResp(json.dumps(payload).encode("utf-8"))

    fetched_a = fetch_citation_metadata(["10.1000/ok-2", "10.1000/ok-1"], opener=fake_opener)
    fetched_b = fetch_citation_metadata(["10.1000/ok-1", "10.1000/ok-2"], opener=fake_opener)
    assert fetched_a == fetched_b
    decoded = json.loads(fetched_a.decode("utf-8"))
    assert decoded["10.1000/ok-1"]["status"] == "found"
    assert decoded["10.1000/ok-2"]["status"] == "found"
    assert decoded["10.1000/ok-2"]["authoritative"] is False

    corpus = ingest({"refs.bib": bib, "citations_metadata.json": fetched_a})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    meta = res.metadata["packs"][0]["metadata"]
    assert meta["tier"] == ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    assert meta["scanned_bib_files"] == ["refs.bib"]
    assert meta["scanned_meta_files"] == ["citations_metadata.json"]
    assert res.atoms == ()

    # .bib-only and malformed files must not silently drop to T0
    bib_only = probe(ingest({"refs.bib": bib}), probe_packs=("arxiv_tex_math",))
    assert bib_only.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    bad_csv = probe(ingest({"bad.csv": b"\xff\xfe"}), probe_packs=("arxiv_tex_math",))
    assert bad_csv.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value
    assert bad_csv.atoms[0].atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"
    bad_bib = probe(ingest({"bad.bib": b"@article{unclosed"}), probe_packs=("arxiv_tex_math",))
    assert bad_bib.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value
    assert bad_bib.atoms[0].atom_kind == "PROBE_ENVIRONMENT_OBSTACLE"


def test_grim_tex_prose_csv_table_and_negative_controls():
    tex_bad = b"Group A had \\(N = 12\\), \\(M = 3.45\\).\nGroup B had N = 12, M = 3.45.\n"
    tex_atoms, tex_obs = scan_grim_inconsistencies("grim.tex", tex_bad)
    assert len(tex_atoms) == 2 and len(tex_obs) == 2
    assert all(a.atom_kind == "GRIM_MEAN_INCONSISTENCY" and ob.family == "grim" for a, ob in zip(tex_atoms, tex_obs))

    csv_bad = b"Group,N,Mean\nBad,12,3.45\nOk1,12,3.42\nOk2,150,3.45\n"
    csv_atoms, csv_obs = scan_grim_inconsistencies("grim.csv", csv_bad)
    assert len(csv_atoms) == 1 and len(csv_obs) == 1
    assert csv_atoms[0].metrics["n"] == 12 and csv_atoms[0].metrics["mean"] == "3.45"
    assert csv_obs[0].x_tokens == ("12",) and csv_obs[0].y_tokens == ("3.45",)

    csv_unit = b"N,Latency (ms)\n12,3.45\n"
    assert scan_grim_inconsistencies("lat.csv", csv_unit) == ([], [])


def test_table_arithmetic_tex_csv_and_clean_benchmarks():
    tex_tbl = (
        "\\begin{tabular}{lccc}\n"
        "\\hline\n"
        "Category & Q1 & Q2 & Share (\\%) \\\\\n"
        "\\hline\n"
        "Alpha & 10 & 20 & 40 \\\\\n"
        "Beta & 15 & 25 & 50 \\\\\n"
        "Total & 30 & 45 & \\\\\n"
        "\\hline\n"
        "\\end{tabular}\n"
        "\\begin{tabular}{lccc}\n"
        "Method & Run1 & Run2 & Avg \\\\\n"
        "M1 & 10 & 20 & 20.0 \\\\\n"
        "M2 & 20 & 30 & 25.0 \\\\\n"
        "\\end{tabular}\n"
    ).encode("utf-8")
    tex_atoms, tex_obs = scan_table_arithmetic("tables.tex", tex_tbl)
    tex_kinds = {a.atom_kind for a in tex_atoms}
    assert tex_kinds == {
        "TABLE_MARGINAL_SUM_DISCREPANCY",
        "TABLE_PERCENTAGE_SUM_DISCREPANCY",
        "TABLE_AVERAGE_DISCREPANCY",
    }
    assert len(tex_obs) == len(tex_atoms) == 3
    for ob in tex_obs:
        assert ob.family == "linear_sum"
        for loc in (*ob.src_locators, *ob.dst_locators):
            assert extract_token(tex_tbl, loc) == loc.raw_token

    csv_tbl = b"Item,Count,Share (%),A,B,Avg\nX,10,40,10,20,20.0\nY,15,50,20,30,25.0\nTotal,30,,30,50,\n"
    csv_atoms, csv_obs = scan_table_arithmetic("metrics.csv", csv_tbl)
    assert {a.atom_kind for a in csv_atoms} == {
        "TABLE_MARGINAL_SUM_DISCREPANCY",
        "TABLE_PERCENTAGE_SUM_DISCREPANCY",
        "TABLE_AVERAGE_DISCREPANCY",
    }
    assert len(csv_obs) == 3
    for ob in csv_obs:
        assert ob.family == "linear_sum"
        for loc in (*ob.src_locators, *ob.dst_locators):
            assert extract_token(csv_tbl, loc) == loc.raw_token

    clean_ml = (
        "\\begin{tabular}{lccc}\n"
        "Model & MMLU & GSM8K & HumanEval \\\\\n"
        "ModelA & 92.1 & 95.3 & 88.4 \\\\\n"
        "ModelB & 90.0 & 91.2 & 85.0 \\\\\n"
        "\\end{tabular}\n"
    ).encode("utf-8")
    clean_csv = b"Item,Val,Share (%)\nA,10,40\nB,15,60\nTotal,25,100\n"
    clean_res = probe(ingest({"ml.tex": clean_ml, "ok.csv": clean_csv}), probe_packs=("arxiv_tex_math",))
    assert clean_res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    assert clean_res.atoms == ()


def test_statcheck_pure_stdlib_accuracy_and_intervals():
    assert t_pvalue(2.086, 20) == pytest.approx(0.05, abs=1e-4)
    assert f_pvalue(4.35, 1, 20) == pytest.approx(0.05, abs=1e-4)
    assert chi2_pvalue(3.841, 1) == pytest.approx(0.05, abs=1e-4)

    tex = (
        "Inconsistent t: $t(20) = 1.20, p < 0.05$.\n"
        "Domain err: $t(20) = 1.20, p = 1.35$.\n"
        "Clean t: $t(20) = 2.50, p = 0.02$.\n"
    ).encode("utf-8")
    atoms, obs = scan_statcheck_intervals("stats.tex", tex)
    assert obs == []
    assert [a.atom_kind for a in atoms] == ["STATCHECK_PVALUE_INCONSISTENCY", "INVALID_STATISTICAL_DOMAIN"]
    assert atoms[0].metrics["decision_reversal"] is True
    assert atoms[1].metrics["reported_p"] == pytest.approx(1.35)


def test_declared_claims_grim_and_linear_sum_integrity(tmp_path):
    csv_raw = b"metric,v1,v2,total,n,mean\nrowA,40,50,95,12,3.45\nrowB,40,60,100,12,3.42\n"
    csv_sha = sha256(csv_raw).hexdigest()
    claims_json = json.dumps({
        "claims": [
            {
                "claim_id": "clm-pct-const",
                "family": "linear_sum",
                "locators": [
                    {"rel_path": "data.csv", "sha256": csv_sha, "coord": "1:1", "raw_token": "40"},
                    {"rel_path": "data.csv", "sha256": csv_sha, "coord": "1:2", "raw_token": "50"},
                ],
                "coeffs": ["1", "1"],
                "const_target": "100",
                "eps_str": "0",
            },
            {
                "claim_id": "clm-tot-loc",
                "family": "marginal_sum",
                "locators": [
                    {"rel_path": "data.csv", "coord": "1:1", "raw_token": "40"},
                    {"rel_path": "data.csv", "coord": "1:2", "raw_token": "50"},
                ],
                "coeffs": ["1", "1"],
                "target_locator": {"rel_path": "data.csv", "coord": "1:3", "raw_token": "95"},
                "target_coeff": "1",
                "eps_str": "0",
            },
            {
                "claim_id": "clm-grim-1",
                "family": "grim",
                "n_locator": {"rel_path": "data.csv", "coord": "1:4", "raw_token": "12"},
                "mean_locator": {"rel_path": "data.csv", "coord": "1:5", "raw_token": "3.45"},
            },
            {
                "claim_id": "clm-grim-ok-skip",
                "family": "grim",
                "n_locator": {"rel_path": "data.csv", "coord": "2:4", "raw_token": "12"},
                "mean_locator": {"rel_path": "data.csv", "coord": "2:5", "raw_token": "3.42"},
            },
        ]
    }).encode("utf-8")

    corpus = ingest({"data.csv": csv_raw, "claims.json": claims_json})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    claim_atoms = [a for a in res.atoms if a.atom_kind.startswith("CLAIM_")]
    assert [a.atom_kind for a in claim_atoms] == [
        "CLAIM_LINEAR_SUM_DISCREPANCY",
        "CLAIM_LINEAR_SUM_DISCREPANCY",
        "CLAIM_GRIM_INCONSISTENCY",
    ]
    claim_obs = [ob for ob in res.obligations if ob.claim_id.startswith("clm-")]
    assert len(claim_obs) == 3
    compiled = compile_formal_obligations(res.obligations)
    assert "QEDCheckCore.grim_sum_impossible" in compiled.lean_expected_theorems
    assert "QEDCheckCore.weighted_sum_gap_impossible" in compiled.lean_expected_theorems

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "claims-v4")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    # Tampering raw CSV must invalidate standalone verify.py
    (tmp_path / "claims-v4" / "raw_files" / "data.csv").write_bytes(csv_raw.replace(b"3.45", b"3.46"))
    proc = subprocess.run(
        [sys.executable, str(tmp_path / "claims-v4" / "verify.py")],
        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=False,
    )
    assert proc.returncode != 0


def test_compliance_neutrality_summary_and_forbidden_token_absence(tmp_path):
    bib = b"@article{r1, title={Trial Study}, doi={10.1000/ret-1}, author={A. Smith}, year={2022}}\n"
    meta = json.dumps({
        "10.1000/ret-1": {
            "message": {
                "DOI": "10.1000/ret-1",
                "title": ["Trial Study"],
                "updated-by": [{"DOI": "10.1000/n-1", "type": "retraction", "label": "Retraction for fraud and misconduct"}],
            }
        }
    }).encode("utf-8")
    csv_raw = b"N,Mean\n12,3.45\n"
    corpus = ingest({"refs.bib": bib, "citations_metadata.json": meta, "tbl.csv": csv_raw})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "neutral-bundle")

    summary = cert.details["compliance_summary"]
    assert isinstance(summary, str) and summary
    assert check_lexical_neutrality(summary) == []
    cert_json = json.loads((tmp_path / "neutral-bundle.certification_result.json").read_text(encoding="utf-8"))
    assert cert_json["compliance_summary"] == summary
    assert check_lexical_neutrality(canonical_json(res)) == []
    assert check_lexical_neutrality((tmp_path / "neutral-bundle" / "REPORT.md").read_text(encoding="utf-8")) == []


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay disabled")
def test_offline_docker_formal_e2e_grim_and_linear_sum(tmp_path):
    tex = (
        "\\section{Audit Corpus}\n"
        "Reported summary had \\(N = 12\\), \\(M = 3.45\\).\n"
    ).encode("utf-8")
    csv_raw = (
        "Item,Count,Share (%)\n"
        "A,10,40\n"
        "B,15,50\n"
        "Total,30,\n"
    ).encode("utf-8")
    corpus = ingest({"paper.tex": tex, "results.csv": csv_raw})
    probe_res = probe(corpus, probe_packs=("arxiv_tex_math",))
    assert {ob.family for ob in probe_res.obligations} == {"grim", "linear_sum"}
    assert len(probe_res.obligations) == 3

    cert = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "bundle")
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert.integrity_passed is True
    assert cert.formal_verified is True
    assert cert.details["mutation"] == "REJECTED"
    assert cert.details["formal_replay"] == "PASS"
    assert check_lexical_neutrality(cert.details["compliance_summary"]) == []

    inst_src = (tmp_path / "bundle" / "lean_proof" / "Instances.lean").read_text(encoding="utf-8")
    assert "grim_sum_impossible" in inst_src
    assert "weighted_sum_gap_impossible" in inst_src
    smt_texts = [p.read_text(encoding="utf-8") for p in (tmp_path / "bundle" / "smt2").glob("*.smt2")]
    assert any("(set-logic QF_LIA)" in s for s in smt_texts)
    assert any("(set-logic QF_LRA)" in s for s in smt_texts)

    outcomes = {co["atom_kind"]: co for co in cert.details["claim_outcomes"]}
    for kind in ("GRIM_MEAN_INCONSISTENCY", "TABLE_MARGINAL_SUM_DISCREPANCY", "TABLE_PERCENTAGE_SUM_DISCREPANCY"):
        assert outcomes[kind]["formal_status"] == "REFUTED"
        assert outcomes[kind]["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value

    by_solver = {}
    for receipt in cert.solver_receipts:
        by_solver.setdefault(receipt.obligation_id, {})[receipt.solver] = receipt.state.value.lower()
    assert len(by_solver) == 3
    for oid, verdicts in by_solver.items():
        assert verdicts == {"z3": "unsat", "cvc5": "unsat"}, (oid, verdicts)


def test_grim_inline_dollar_math_and_currency_skips():
    tex = (
        "Subgroup A reported $N = 12$, $M = 3.45$ on an integer Likert scale.\n"
        "Subgroup B spent N = 12, M = \\$3.45.\n"
        "Subgroup C spent N = 12, M = $3.45.\n"
        "Subgroup D paid N = 12 ($3.45), M = 3.45.\n"
        "Subgroup E paid N = 12 (\\$3.45), M = 3.45.\n"
    ).encode("utf-8")
    atoms, obs = scan_grim_inconsistencies("grim_dollar.tex", tex)
    assert len(atoms) == 1 and len(obs) == 1
    assert atoms[0].atom_kind == "GRIM_MEAN_INCONSISTENCY"
    assert obs[0].family == "grim"
    for loc in (*obs[0].src_locators, *obs[0].dst_locators):
        assert loc.extractor_id == "tex_line_v1"
        assert extract_token(tex, loc) == loc.raw_token

    assert scan_grim_inconsistencies("skip1.tex", b"N = 12, M = \\$3.45.\n") == ([], [])
    assert scan_grim_inconsistencies("skip2.tex", b"N = 12, M = $3.45.\n") == ([], [])
    assert scan_grim_inconsistencies("cost.csv", b"N,Cost ($)\n12,3.45\n") == ([], [])
    assert scan_grim_inconsistencies("mean_usd.csv", b"N,Mean ($)\n12,3.45\n") == ([], [])


def test_retracted_crossref_prefix_stripped_for_title_mismatch():
    bib = (
        "@article{ret_ok, title={Trial Study}, doi={10.1000/ret-ok}, author={A. Smith}, year={2021}}\n"
        "@article{ret_wd, title={Second Trial}, doi={10.1000/ret-wd}, author={B. Jones}, year={2021}}\n"
        "@article{ret_art, title={Third Trial}, doi={10.1000/ret-art}, author={C. Park}, year={2021}}\n"
        "@article{ret_bad, title={Trial Study}, doi={10.1000/ret-bad}, author={D. Lee}, year={2021}}\n"
    ).encode("utf-8")
    meta = json.dumps({
        "10.1000/ret-ok": {
            "message": {
                "DOI": "10.1000/ret-ok",
                "title": ["RETRACTED: Trial Study"],
                "author": [{"given": "A.", "family": "Smith"}],
                "issued": {"date-parts": [[2021]]},
                "updated-by": [{"DOI": "10.1000/n-ok", "type": "retraction", "label": "Retraction"}],
            }
        },
        "10.1000/ret-wd": {
            "message": {
                "DOI": "10.1000/ret-wd",
                "title": ["WITHDRAWN: Second Trial"],
                "author": [{"given": "B.", "family": "Jones"}],
                "issued": {"date-parts": [[2021]]},
                "updated-by": [{"DOI": "10.1000/n-wd", "type": "withdrawal", "label": "Withdrawn"}],
            }
        },
        "10.1000/ret-art": {
            "message": {
                "DOI": "10.1000/ret-art",
                "title": ["RETRACTED ARTICLE: Third Trial"],
                "author": [{"given": "C.", "family": "Park"}],
                "issued": {"date-parts": [[2021]]},
                "updated-by": [{"DOI": "10.1000/n-art", "type": "retraction", "label": "Retraction"}],
            }
        },
        "10.1000/ret-bad": {
            "message": {
                "DOI": "10.1000/ret-bad",
                "title": ["RETRACTED: Unrelated Work"],
                "author": [{"given": "D.", "family": "Lee"}],
                "issued": {"date-parts": [[2021]]},
                "updated-by": [{"DOI": "10.1000/n-bad", "type": "retraction", "label": "Retraction"}],
            }
        },
    }).encode("utf-8")

    atoms = scan_citations({"refs.bib": bib, "citations_metadata.json": meta})
    by_doi = {}
    for atom in atoms:
        by_doi.setdefault(atom.metrics["doi"], []).append(atom)

    assert [a.atom_kind for a in by_doi["10.1000/ret-ok"]] == ["RETRACTED_CITATION_REFERENCE"]
    assert [a.atom_kind for a in by_doi["10.1000/ret-wd"]] == ["RETRACTED_CITATION_REFERENCE"]
    assert [a.atom_kind for a in by_doi["10.1000/ret-art"]] == ["RETRACTED_CITATION_REFERENCE"]
    bad_kinds = {a.atom_kind for a in by_doi["10.1000/ret-bad"]}
    assert bad_kinds == {"RETRACTED_CITATION_REFERENCE", "CITATION_METADATA_MISMATCH"}
    mismatch = next(a for a in by_doi["10.1000/ret-bad"] if a.atom_kind == "CITATION_METADATA_MISMATCH")
    assert mismatch.metrics["mismatch_axes"] == ["title_mismatch"]
