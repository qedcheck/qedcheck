import argparse
import ast
from hashlib import sha256
from importlib import metadata
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest

from qedcheck import (
    EvidenceAtom,
    ForensicTier,
    FormalObligation,
    ProbeResult,
    SourceLocator,
    canonical_json,
    certify_and_verify,
    discover_probe_packs,
    ingest,
    list_probe_packs,
    make_atom,
    make_line_locator,
    make_obligation,
    probe,
    select_probe_packs,
    verify_probe_pack_compliance,
)
from qedcheck import api, cli
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import FORBIDDEN_INTENT_TOKENS_EN, check_lexical_neutrality
from qedcheck.probes.arxiv_tex_math import ArxivTexMathProbePack
from qedcheck.probes.bio_ooxml_jats_pdb import BioOoxmlJatsPdbProbePack

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"


class _FakeResp(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()
        return False


def _load_example_pack_module(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    import importlib
    return importlib.import_module("examples.minimal_community_pack.pack")


def test_v5_ratchets_cli_sdk_stdlib_lf():
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    for path, limit in ((SRC / "cli.py", 280), (SRC / "sdk.py", 225)):
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        lines = raw.decode("utf-8").splitlines()
        assert len(lines) <= limit, (path, len(lines))
        tree = ast.parse(raw.decode("utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (path, name)


def test_code_line_v1_extractor_tamper_and_paper_vs_code_claims(tmp_path):
    code = b"def model_cfg():\n    upper_bound = 0.70\n    return upper_bound\n"
    assert extract_token(code, {"extractor_id": "code_line_v1", "coord": "L2"}) == "upper_bound = 0.70"
    assert extract_token(code, {"extractor_id": "code_line_v1", "coord": "L1-L2"}) == (
        "def model_cfg():\n    upper_bound = 0.70"
    )
    assert extract_token(code, {"extractor_id": "code_line_v1", "coord": "L2@4:8"}) == "uppe"

    loc = make_line_locator("algo.py", code, 2, start_col=18, end_col=22, extractor_id="code_line_v1", series_key="cfg")
    assert loc.raw_token == "0.70"
    assert loc.extractor_id == "code_line_v1"

    with pytest.raises(ValueError, match="^E_TEX_UTF8_REQUIRED$"):
        extract_token(b"\xff\xfe", {"extractor_id": "code_line_v1", "coord": "L1"})
    for bad in ("", "A1", "L2-L1", "L2@5:5", "L2@8:4"):
        with pytest.raises(ValueError, match="^E_TEX_COORD_INVALID$"):
            extract_token(code, {"extractor_id": "code_line_v1", "coord": bad})
    for oob in ("L0", "L9", "L2@0:999"):
        with pytest.raises(ValueError, match="^E_TEX_COORD_OUT_OF_RANGE$"):
            extract_token(code, {"extractor_id": "code_line_v1", "coord": oob})

    paper_tex = b"\\section{Setup}\nWe enforce lower_bound = 0.90 across trials.\n"
    algo_py = b"def clamp():\n    upper_bound = 0.70\n    return upper_bound\n"
    claims_json = json.dumps({
        "claims": [{
            "claim_id": "paper-vs-code-gap",
            "family": "bound_gap",
            "lo_locator": {
                "rel_path": "paper.tex", "extractor_id": "tex_line_v1",
                "sha256": sha256(paper_tex).hexdigest(), "coord": "L2@25:29", "raw_token": "0.90",
            },
            "hi_locator": {
                "rel_path": "algo.py", "extractor_id": "code_line_v1",
                "sha256": sha256(algo_py).hexdigest(), "coord": "L2@18:22", "raw_token": "0.70",
            },
            "eps_str": "0",
        }]
    }).encode("utf-8")

    corpus = ingest({"paper.tex": paper_tex, "algo.py": algo_py, "claims.json": claims_json})
    res = probe(corpus, probe_packs="auto")
    assert [a.atom_kind for a in res.atoms] == ["CLAIM_BOUND_GAP_DISCREPANCY"]
    assert len(res.obligations) == 1
    assert res.obligations[0].family == "bound_gap"
    assert res.obligations[0].src_locators[0].extractor_id == "tex_line_v1"
    assert res.obligations[0].dst_locators[0].extractor_id == "code_line_v1"

    bundle_dir = tmp_path / "paper-code-bundle"
    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=bundle_dir)
    assert cert.integrity_passed is True
    assert check_lexical_neutrality(cert.details["compliance_summary"]) == []

    (bundle_dir / "raw_files" / "algo.py").write_bytes(algo_py.replace(b"0.70", b"0.71"))
    tampered = subprocess.run(
        [sys.executable, str(bundle_dir / "verify.py")],
        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=False,
    )
    assert tampered.returncode != 0


def test_pack_discovery_selection_and_entrypoint_plugin(monkeypatch):
    listed = list_probe_packs()
    by_id = {entry["pack_id"]: entry for entry in listed}
    assert {"arxiv_tex_math", "bio_ooxml_jats_pdb"} <= set(by_id)
    assert by_id["arxiv_tex_math"]["origin"] == "builtin"
    assert by_id["bio_ooxml_jats_pdb"]["origin"] == "builtin"

    tex_corpus = ingest({"paper.tex": b"hello", "refs.bib": b"", "tbl.csv": b"a,b\n1,2\n"})
    bio_corpus = ingest({"sheet.xlsx": b"PK\x03\x04", "article.xml": b"<article/>"})
    mixed_corpus = ingest({"paper.tex": b"hello", "sheet.xlsx": b"PK\x03\x04"})

    assert select_probe_packs(tex_corpus, pack_selector="auto") == ("arxiv_tex_math",)
    assert select_probe_packs(bio_corpus, pack_selector="auto") == ("bio_ooxml_jats_pdb",)
    assert select_probe_packs(mixed_corpus, pack_selector="auto") == ("arxiv_tex_math", "bio_ooxml_jats_pdb")
    assert select_probe_packs(tex_corpus, pack_selector="all") == ("arxiv_tex_math", "bio_ooxml_jats_pdb", "pdf_forensics")
    assert select_probe_packs(tex_corpus, pack_selector="arxiv_tex_math") == ("arxiv_tex_math",)

    empty_res = probe(ingest({}), probe_packs="auto")
    assert empty_res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value
    assert empty_res.atoms == ()

    with pytest.raises(ValueError, match="^E_UNKNOWN_PROBE_PACK:missing_pack$"):
        select_probe_packs(tex_corpus, pack_selector="missing_pack")
    with pytest.raises(ValueError, match="^E_UNKNOWN_PROBE_PACK:missing_pack$"):
        probe(tex_corpus, probe_packs="missing_pack")

    class CommunityPyPack:
        pack_id = "community_py_pack"

        def supports_corpus(self, corpus):
            return any(p.endswith(".py") for p in corpus.artifacts)

        def probe(self, corpus):
            if not corpus.artifacts:
                return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value})
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value})

    class FakeEP:
        name = "community_py_pack"

        def load(self):
            return CommunityPyPack

    class FakeEPS(list):
        def select(self, *, group):
            return list(self) if group == "qedcheck.probes" else []

    monkeypatch.setattr(metadata, "entry_points", lambda: FakeEPS([FakeEP()]))
    discovered = discover_probe_packs()
    assert "community_py_pack" in discovered
    entry_map = {e["pack_id"]: e for e in list_probe_packs()}
    assert entry_map["community_py_pack"]["origin"] == "entrypoint"

    py_corpus = ingest({"script.py": b"x = 1\n"})
    assert "community_py_pack" in select_probe_packs(py_corpus, pack_selector="auto")
    assert "community_py_pack" not in select_probe_packs(tex_corpus, pack_selector="auto")
    assert "community_py_pack" in select_probe_packs(tex_corpus, pack_selector="all")


def test_sdk_compliance_passes_builtin_and_example_packs(monkeypatch):
    pos_tex = ingest({"paper.tex": b"Subgroup A had \\(N = 12\\), \\(M = 3.45\\).\n"})
    neg_tex = ingest({"paper.tex": b"Subgroup A had \\(N = 12\\), \\(M = 3.42\\).\n"})
    arx_rep = verify_probe_pack_compliance(ArxivTexMathProbePack(), positive_corpus=pos_tex, negative_corpus=neg_tex)
    assert arx_rep.passed is True
    assert all(arx_rep.checks.values()) and len(arx_rep.checks) == 7
    assert arx_rep.errors == ()

    bio_rep = verify_probe_pack_compliance(BioOoxmlJatsPdbProbePack())
    assert bio_rep.passed is True
    assert all(bio_rep.checks.values()) and len(bio_rep.checks) == 7
    assert bio_rep.errors == ()

    ex_mod = _load_example_pack_module(monkeypatch)
    pos_ex, neg_ex = ex_mod.sample_corpora()
    ex_rep = verify_probe_pack_compliance(ex_mod.ExampleBoundPack(), positive_corpus=pos_ex, negative_corpus=neg_ex)
    assert ex_rep.passed is True
    assert all(ex_rep.checks.values()) and len(ex_rep.checks) == 7
    assert ex_rep.errors == ()

    raw = b"lower_bound = 0.85\n"
    loc = make_line_locator("cfg.py", raw, 1, start_col=14, end_col=18, series_key="s")
    atom = make_atom("a1", "OBSERVED_VALUE", locators=(loc,), metrics={"value": "0.85"})
    ob = make_obligation("ob1", "bound_gap", "s", src_locators=(loc,), dst_locators=(loc,), eps_str="0")
    assert atom.payload["claim_id"] == "a1" and ob.family == "bound_gap"
    with pytest.raises(ValueError, match="^E_LEXICAL_NEUTRALITY:"):
        make_atom("bad", "OBSERVED_VALUE", metrics={"note": FORBIDDEN_INTENT_TOKENS_EN[0]})


def test_sdk_compliance_fails_closed_on_broken_packs():
    pos = ingest({"data.py": b"val = 10\n"})
    neg = ingest({"clean.py": b"val = 10\n"})
    loc_ok = make_line_locator("data.py", pos.artifacts["data.py"], 1, start_col=6, end_col=8)

    class InvalidIdAndNonT0EmptyPack:
        pack_id = "Bad-Pack!"

        def probe(self, corpus):
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value})

    r_a = verify_probe_pack_compliance(InvalidIdAndNonT0EmptyPack())
    assert r_a.passed is False
    assert r_a.checks["valid_interface"] is False
    assert r_a.checks["empty_corpus_t0"] is False
    assert any("valid_interface" in e for e in r_a.errors)
    assert any("empty_corpus_t0" in e for e in r_a.errors)

    class NonDeterministicPack:
        pack_id = "nondet_pack"

        def __init__(self):
            self.counter = 0

        def probe(self, corpus):
            self.counter += 1
            if not corpus.artifacts:
                return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value, "seq": self.counter})
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value, "seq": self.counter})

    r_b = verify_probe_pack_compliance(NonDeterministicPack(), positive_corpus=pos)
    assert r_b.passed is False
    assert r_b.checks["deterministic"] is False
    assert any("deterministic" in e for e in r_b.errors)

    class BadLocatorPack:
        pack_id = "bad_locator_pack"

        def probe(self, corpus):
            if not corpus.artifacts:
                return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value})
            bad_loc = SourceLocator("data.py", "data.py", "0" * 64, "code_line_v1", coord="L1@6:8", raw_token="99")
            atom = EvidenceAtom("bad-loc-1", "OBSERVED_GAP", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                                locators=(bad_loc,), basis="fact", payload={"claim_id": "bad-loc-1"})
            return ProbeResult(self.pack_id, (atom,), metadata={"tier": ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value})

    r_c = verify_probe_pack_compliance(BadLocatorPack(), positive_corpus=pos)
    assert r_c.passed is False
    assert r_c.checks["locators_verified"] is False
    assert any("locators_verified" in e for e in r_c.errors)

    class NonNeutralAndDirtyNegativePack:
        pack_id = "dirty_neutral_pack"

        def probe(self, corpus):
            if not corpus.artifacts:
                return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value})
            if "clean.py" in corpus.artifacts:
                clean_loc = make_line_locator("clean.py", corpus.artifacts["clean.py"], 1, start_col=6, end_col=8)
                bad_t5 = EvidenceAtom("dirty-neg", "OBSERVED_GAP", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                                      locators=(clean_loc,), basis="fact", payload={"claim_id": "dirty-neg"})
                return ProbeResult(self.pack_id, (bad_t5,), metadata={"tier": ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value})
            bad_atom = EvidenceAtom(
                "non-neutral", "OBSERVED_GAP", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                locators=(loc_ok,), metrics={"tag": FORBIDDEN_INTENT_TOKENS_EN[0]},
                basis="fact", payload={"claim_id": "non-neutral"},
            )
            return ProbeResult(self.pack_id, (bad_atom,), metadata={"tier": ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value})

    r_d = verify_probe_pack_compliance(NonNeutralAndDirtyNegativePack(), positive_corpus=pos, negative_corpus=neg)
    assert r_d.passed is False
    assert r_d.checks["lexical_neutrality"] is False
    assert r_d.checks["negative_control_clean"] is False
    assert any("lexical_neutrality" in e for e in r_d.errors)
    assert any("negative_control_clean" in e for e in r_d.errors)


def test_cli_end_to_end_v5_commands(tmp_path, capsys, monkeypatch):
    assert cli.main(["list-packs"]) == 0
    packs_out = json.loads(capsys.readouterr().out)
    pack_ids = {p["pack_id"] for p in packs_out["packs"]}
    assert {"arxiv_tex_math", "bio_ooxml_jats_pdb"} <= pack_ids

    tex_dir = tmp_path / "tex_src"
    tex_dir.mkdir()
    (tex_dir / "paper.tex").write_bytes(
        b"\\section{Sim}\nTotal power $P_{\\mathrm{total}} = 45$ dBm from $P_b = 30$ dBm and $P_r = 15$ dBm.\n"
    )
    probe_json = tmp_path / "probe.json"
    assert cli.main(["probe", "--corpus", str(tex_dir), "--out", str(probe_json)]) == 0
    probed = json.loads(capsys.readouterr().out)
    assert probed["pack_id"] == "arxiv_tex_math"
    assert [a["atom_kind"] for a in probed["atoms"]] == ["DBM_ADDITION_DISCREPANCY"]
    assert json.loads(probe_json.read_text(encoding="utf-8"))["pack_id"] == "arxiv_tex_math"

    bundle_dir = tmp_path / "bundle"
    assert cli.main(["certify", "--corpus", str(tex_dir), "--packs", "arxiv_tex_math", "--out", str(bundle_dir)]) == 0
    cert_out = json.loads(capsys.readouterr().out)
    assert cert_out["integrity_passed"] is True
    assert cert_out["details"]["compliance_summary"]
    assert check_lexical_neutrality(cert_out["details"]["compliance_summary"]) == []
    assert (bundle_dir / "verify.py").is_file()

    assert cli.main(["probe", "--corpus", str(tex_dir), "--packs", "all"]) == 0
    all_probed = json.loads(capsys.readouterr().out)
    assert "arxiv_tex_math" in all_probed["pack_id"]
    assert [a["atom_kind"] for a in all_probed["atoms"] if a["tier"] == "T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY"] == ["DBM_ADDITION_DISCREPANCY"]

    bib_path = tmp_path / "refs.bib"
    bib_path.write_bytes(
        b"@article{a1, title={Paper One}, doi={10.1000/ok-1}, author={A. Smith}, year={2022}}\n"
        b"@article{a2, title={Paper Two}, url={https://doi.org/10.1000/ok-2}, author={B. Jones}, year={2023}}\n"
    )
    meta_out = tmp_path / "citations_metadata.json"
    seen_calls = []

    def fake_fetch(dois, *, mailto="audit@example.org"):
        seen_calls.append((list(dois), mailto))
        return (json.dumps({d: {"status": "found", "doi": d} for d in dois}, sort_keys=True) + "\n").encode("utf-8")

    monkeypatch.setattr(cli, "fetch_citation_metadata", fake_fetch)
    assert cli.main(["fetch-citations", "--bib", str(bib_path), "--out", str(meta_out), "--mailto", "test@org"]) == 0
    fc_out = json.loads(capsys.readouterr().out)
    assert seen_calls == [(["10.1000/ok-1", "10.1000/ok-2"], "test@org")]
    assert fc_out["status"] == "OK" and fc_out["dois"] == 2
    assert fc_out["sha256"] == sha256(meta_out.read_bytes()).hexdigest()

    assert cli.main(["check-pack", "--pack", "arxiv_tex_math"]) == 0
    cp_ok = json.loads(capsys.readouterr().out)
    assert cp_ok["passed"] is True and all(cp_ok["checks"].values())

    ex_mod = _load_example_pack_module(monkeypatch)
    pos_ex, neg_ex = ex_mod.sample_corpora()
    pos_dir, neg_dir = tmp_path / "pos_ex", tmp_path / "neg_ex"
    pos_dir.mkdir(), neg_dir.mkdir()
    (pos_dir / "bounds.py").write_bytes(pos_ex.artifacts["bounds.py"])
    (neg_dir / "bounds.py").write_bytes(neg_ex.artifacts["bounds.py"])
    assert cli.main([
        "check-pack", "--pack", "examples.minimal_community_pack.pack:ExampleBoundPack",
        "--positive-corpus", str(pos_dir), "--negative-corpus", str(neg_dir),
    ]) == 0
    cp_ex = json.loads(capsys.readouterr().out)
    assert cp_ex["passed"] is True and all(cp_ex["checks"].values())

    class BrokenCliPack:
        pack_id = "BrokenCLI"

        def probe(self, corpus):
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value})

    fake_mod = types.ModuleType("tmp_broken_cli_pack")
    fake_mod.BrokenCliPack = BrokenCliPack
    monkeypatch.setitem(sys.modules, "tmp_broken_cli_pack", fake_mod)
    assert cli.main(["check-pack", "--pack", "tmp_broken_cli_pack:BrokenCliPack"]) == 1
    cp_bad = json.loads(capsys.readouterr().out)
    assert cp_bad["passed"] is False and cp_bad["checks"]["valid_interface"] is False


def test_cli_fetch_citations_injectable_opener_and_dois(tmp_path):
    def fake_opener(req, timeout=15.0):
        if "api.crossref.org" in req.full_url:
            return _FakeResp(json.dumps({"message": {"DOI": "10.1000/x-1", "title": ["Demo"]}}).encode("utf-8"))
        return _FakeResp(json.dumps({"doi": "10.1000/x-1", "title": "Demo", "is_retracted": False}).encode("utf-8"))

    out_path = tmp_path / "out" / "meta.json"
    args = argparse.Namespace(dois="https://doi.org/10.1000/X-1", bib=None, out=str(out_path), mailto="qa@example.org")
    res = cli._fetch_citations(args, opener=fake_opener)
    assert res["status"] == "OK" and res["dois"] == 1
    assert res["sha256"] == sha256(out_path.read_bytes()).hexdigest()
    assert json.loads(out_path.read_text(encoding="utf-8"))["10.1000/x-1"]["title"] == "Demo"


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay disabled")
def test_offline_docker_formal_e2e_example_community_pack(tmp_path, monkeypatch):
    ex_mod = _load_example_pack_module(monkeypatch)
    pack = ex_mod.ExampleBoundPack()
    pos, _neg = ex_mod.sample_corpora()
    monkeypatch.setitem(api._PROBE_PACKS, pack.pack_id, pack)

    probe_res = probe(pos, probe_packs=pack.pack_id)
    assert len(probe_res.atoms) == 1 and len(probe_res.obligations) == 1
    assert probe_res.obligations[0].family == "bound_gap"

    cert = certify_and_verify(pos, probe_res, mode="docker_formal", out_dir=tmp_path / "community-docker")
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert.integrity_passed is True
    assert cert.formal_verified is True
    assert cert.details["mutation"] == "REJECTED"
    assert cert.details["formal_replay"] == "PASS"
    assert check_lexical_neutrality(cert.details["compliance_summary"]) == []

    outcomes = cert.details["claim_outcomes"]
    assert len(outcomes) == 1
    assert outcomes[0]["formal_status"] == "REFUTED"
    assert outcomes[0]["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value
    by_solver = {}
    for receipt in cert.solver_receipts:
        by_solver.setdefault(receipt.obligation_id, {})[receipt.solver] = receipt.state.value.lower()
    assert len(by_solver) == 1
    assert next(iter(by_solver.values())) == {"z3": "unsat", "cvc5": "unsat"}
