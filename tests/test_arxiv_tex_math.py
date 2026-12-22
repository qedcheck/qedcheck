import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from qedcheck import (
    ForensicTier,
    FormalObligation,
    SourceLocator,
    certify_and_verify,
    discover_probe_packs,
    ingest,
    probe,
)
from qedcheck.core.bundle import build_zero_trust_bundle, write_bundle
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.core.obligations import compile_formal_obligations

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"


def _verify(root: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH="")
    return subprocess.run(
        [sys.executable, str(root / "verify.py")],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=60, check=False,
    )


def test_arxiv_pack_stdlib_line_and_lf_ratchets():
    files = list((SRC / "probes" / "arxiv_tex_math").glob("*.py"))
    assert {p.name for p in files} == {
        "__init__.py", "tex_checks.py", "policy.py", "citation_checks.py",
        "table_stats_checks.py", "rate_grim_checks.py", "regression_grimmer_checks.py",
        "bib_arxiv_hygiene.py", "code_ast_checks.py",
    }
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    for path in [*files, *(SRC / "core").glob("*.py"), SRC / "api.py"]:
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        lines = raw.decode("utf-8").splitlines()
        limit = 350
        assert len(lines) <= limit, (path, len(lines))
        tree = ast.parse(raw.decode("utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (path, name)
    packs = discover_probe_packs()
    assert {"bio_ooxml_jats_pdb", "arxiv_tex_math"} <= set(packs)


def test_tex_line_v1_extraction_errors_and_standalone_tamper(tmp_path):
    tex = b"  \\section{Intro}  \nP_{\\mathrm{total}} = 45\\text{ dBm}\n$P_b = 30$ dBm, $P_r = 15$ dBm\n"
    assert extract_token(tex, {"extractor_id": "tex_line_v1", "coord": "L1"}) == "\\section{Intro}"
    assert extract_token(tex, {"extractor_id": "tex_line_v1", "coord": "L1-L2"}) == "\\section{Intro}  \nP_{\\mathrm{total}} = 45\\text{ dBm}"
    assert extract_token(tex, {"extractor_id": "tex_line_v1", "coord": "L2@21:23"}) == "45"
    assert extract_token(tex, {"extractor_id": "tex_line_v1", "coord": "L3@7:9"}) == "30"

    with pytest.raises(ValueError, match="^E_TEX_UTF8_REQUIRED$"):
        extract_token(b"\xff\xfe", {"extractor_id": "tex_line_v1", "coord": "L1"})
    for bad_coord in ("", "A1", "L-1", "L2-L1", "L1@5:5", "L1@6:2"):
        with pytest.raises(ValueError, match="^E_TEX_COORD_INVALID$"):
            extract_token(tex, {"extractor_id": "tex_line_v1", "coord": bad_coord})
    for oob_coord in ("L0", "L9", "L0-L2", "L1-L9", "L0@0:1", "L1@0:999"):
        with pytest.raises(ValueError, match="^E_TEX_COORD_OUT_OF_RANGE$"):
            extract_token(tex, {"extractor_id": "tex_line_v1", "coord": oob_coord})

    corpus = ingest({"paper.tex": tex})
    probe_res = probe(corpus, probe_packs=("arxiv_tex_math",))
    cert = certify_and_verify(corpus, probe_res, mode="integrity", out_dir=tmp_path / "clean")
    assert cert.integrity_passed

    tampered_dir = tmp_path / "tampered"
    shutil.copytree(tmp_path / "clean", tampered_dir)
    tex_path = tampered_dir / "raw_files" / "paper.tex"
    tex_path.write_bytes(tex_path.read_bytes().replace(b"45", b"46", 1))
    assert _verify(tampered_dir).returncode != 0

    lean_tamper = tmp_path / "lean-tamper"
    shutil.copytree(tmp_path / "clean", lean_tamper)
    inst = lean_tamper / "lean_proof" / "Instances.lean"
    inst.write_text(inst.read_text(encoding="utf-8").replace("bound_gap_impossible 45000000", "bound_gap_impossible 44000000"), encoding="utf-8")
    assert _verify(lean_tamper).returncode != 0


def test_clean_ieee_twc_negative_control_is_t1_and_passes(tmp_path):
    clean_tex = (
        "\\documentclass{IEEEtran}\n"
        "\\begin{document}\n"
        "\\section{System Model}\n"
        "% \\frac{x}{\\ln 1} ignored comment\n"
        "The total bandwidth is 10 MHz, while $P_b = 25$ dBm and $P_r = 18$ dBm.\n"
        "We also sweep total power $P_{\\mathrm{total}} = 10$ dBm, $P_{\\mathrm{total}} = 20$ dBm, $P_{\\mathrm{total}} = 30$ dBm.\n"
        "In linear scale, $P_{\\mathrm{tot}} = 30.4$ dBm combines $P_1 = 30$ dBm and $P_2 = 20$ dBm.\n"
        "The parameter satisfies $0 \\le \\varpi \\le 4$ and $x - 1 \\le y \\le 0$ and $1 \\le x \\le 0 + 5$.\n"
        "We evaluate $\\frac{x}{\\ln(1 + \\gamma)}$ and $\\frac{x}{1 + \\ln(1)}$ and $\\frac{x}{\\ln 10}$.\n"
        "The convergent term is $_{2}F_{1}(1, 2; 4; 1)$ and symbolic $_{2}F_{1}(a, b; c; 1)$.\n"
        "\\end{document}\n"
    ).encode("utf-8")
    corpus = ingest({
        "main.tex": clean_tex,
        "fig1.eps": b"%!PS-Adobe-3.0 EPSF-3.0\n%fig1\n",
        "fig2.eps": b"%!PS-Adobe-3.0 EPSF-3.0\n%fig2\n",
    })
    assert probe(ingest({})).atoms[0].tier == ForensicTier.T0_NO_DATA_OR_EMPTY
    empty_res = probe(ingest({}), probe_packs=("arxiv_tex_math",))
    assert empty_res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value
    # Default bio probe stays untouched on .tex-only corpora
    bio_res = probe(corpus)
    assert bio_res.atoms == () and bio_res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T0_NO_DATA_OR_EMPTY.value

    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    pack_meta = res.metadata["packs"][0]["metadata"]
    assert pack_meta["tier"] == ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value
    assert pack_meta["scanned_tex_files"] == ["main.tex"]
    assert res.atoms == ()
    assert res.obligations == ()
    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "twc-clean")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY


def test_arxiv_2412_01251_dbm_addition_discrepancy(tmp_path):
    tex = (
        "\\section{Simulation Parameters}\n"
        "The total transmit power budget is $P_{\\mathrm{total}} = 45\\text{ dBm}$,\n"
        "with base station power $P_b = 30$ dBm and relay power $P_r = 15$ dBm.\n"
    ).encode("utf-8")
    corpus = ingest({"sec_sim.tex": tex})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    assert res.metadata["packs"][0]["metadata"]["tier"] == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
    assert len(res.atoms) == 1
    assert res.atoms[0].atom_kind == "DBM_ADDITION_DISCREPANCY"
    assert len(res.obligations) == 1
    ob = res.obligations[0]
    assert ob.family == "bound_gap"
    assert ob.x_tokens == ("45",)
    assert ob.y_tokens == ("30",)
    assert ob.eps_str == "3.1"

    compiled = compile_formal_obligations(res.obligations)
    assert "QEDCheckCore.bound_gap_impossible" in compiled.lean_expected_theorems
    smt_name = next(iter(compiled.smt_files))
    assert compiled.smt_expected[smt_name] == "unsat"
    assert "(set-logic QF_LRA)" in compiled.smt_files[smt_name]
    assert "bound_gap_impossible 45000000 30000000 3100000 (by decide)" in compiled.lean_instances_source
    assert not check_lexical_neutrality(compiled.lean_instances_source)

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "dbm-bundle")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    tbl_tex = (
        r"$N$ & $8$ &  $P^{\rm{max}}_{\rm{total}}$ & $45$ $\mathrm{dBm}$ \\ \hline" "\n"
        r"$P^{\rm{max}}_r$ & $15$ $\mathrm{dBm}$ &  $P^{\rm{max}}_b$ & $30$ $\mathrm{dBm}$ \\ \hline" "\n"
    ).encode("utf-8")
    tbl_res = probe(ingest({"tbl.tex": tbl_tex}), probe_packs=("arxiv_tex_math",))
    assert len(tbl_res.atoms) == 1
    assert tbl_res.atoms[0].atom_kind == "DBM_ADDITION_DISCREPANCY"
    assert len(tbl_res.obligations) == 1
    tbl_ob = tbl_res.obligations[0]
    assert tbl_ob.family == "bound_gap"
    assert tbl_ob.x_tokens == ("45",)
    assert tbl_ob.y_tokens == ("30",)


def test_empty_interval_zero_denom_hyp2f1_declared_claims_and_dup_vectors(tmp_path):
    tex = (
        "Constraint: $4 \\le \\varpi \\le 0$ and $-1 \\le \\alpha \\le -5$ and $0 \\ge \\beta \\ge 4$.\n"
        "Rate expression: $R = \\frac{x}{\\ln 1}$ and $S = \\frac{y}{\\log_2(1)}$.\n"
        "Outage probability uses $_{2}F_{1}(2, 3; 5; 1)$ and $_{2}F_{1}(\\frac{1}{2}, \\frac{3}{2}; 2; 1)$.\n"
        "Counterexample witness line: lo=12, hi=7.\n"
    ).encode("utf-8")
    tex_sha = sha256(tex).hexdigest()
    claims_json = json.dumps({
        "claims": [
            {
                "claim_id": "clm-bound-1",
                "family": "bound_gap",
                "lo_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L4@32:34", "raw_token": "12"},
                "hi_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L4@39:40", "raw_token": "7"},
                "eps_str": "0",
            },
            {
                "claim_id": "clm-bad-mismatch",
                "family": "bound_gap",
                "lo_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L4@32:34", "raw_token": "99"},
                "hi_locator": {"rel_path": "paper.tex", "sha256": tex_sha, "extractor_id": "tex_line_v1", "coord": "L4@39:40", "raw_token": "7"},
                "eps_str": "0",
            },
        ]
    }).encode("utf-8")
    dup_eps = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\n"
    corpus = ingest({"paper.tex": tex, "claims.json": claims_json, "figA.eps": dup_eps, "sub/figB.eps": dup_eps})
    res = probe(corpus, probe_packs=("arxiv_tex_math",))
    kinds = [a.atom_kind for a in res.atoms]
    assert kinds.count("EMPTY_INTERVAL_CONSTRAINT") == 3
    assert kinds.count("ZERO_DENOMINATOR_EXPRESSION") == 1
    assert kinds.count("DIVERGENT_HYPERGEOMETRIC_AT_UNITY") == 2
    assert kinds.count("CLAIM_BOUND_GAP_DISCREPANCY") == 1
    assert kinds.count("DUPLICATE_VECTOR_ARTIFACT") == 1
    assert len(res.obligations) == 4
    assert all(ob.family == "bound_gap" for ob in res.obligations)
    assert any(ob.x_tokens == ("4",) and ob.y_tokens == ("0",) for ob in res.obligations)
    assert any(ob.x_tokens == ("-1",) and ob.y_tokens == ("-5",) for ob in res.obligations)
    assert any(ob.x_tokens == ("12",) and ob.y_tokens == ("7",) for ob in res.obligations)

    cert = certify_and_verify(corpus, res, mode="integrity", out_dir=tmp_path / "all-checks")
    assert cert.integrity_passed is True
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    # Also check bound_gap validation edge cases
    multi_ob = FormalObligation("bad-multi", "bound_gap", "s", x_tokens=("4", "5"), y_tokens=("0", "1"), eps_str="0")
    with pytest.raises(ValueError, match="^E_BOUND_GAP_SINGLE_PAIR_REQUIRED$"):
        compile_formal_obligations((multi_ob,))
    non_ref = FormalObligation("ok-gap", "int_ineq_refutation", "s", x_tokens=("1",), y_tokens=("4",), eps_str="0")
    assert compile_formal_obligations((non_ref,)).smt_files == {}


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="Docker formal replay opt-in")
def test_offline_docker_formal_replay_on_real_arxiv_tex_contradictions(tmp_path):
    tex_2412 = (
        "\\section{2412.01251 Power Setup}\n"
        "Total power $P_{\\mathrm{total}} = 45\\text{ dBm}$, "
        "$P_b = 30$ dBm, $P_r = 15$ dBm.\n"
    ).encode("utf-8")
    tex_2409 = (
        "\\section{2409.15894 Bound Setup}\n"
        "Feasible range requires $4 \\le \\varpi \\le 0$ and $-1 \\le \\alpha \\le -5$.\n"
    ).encode("utf-8")
    corpus = ingest({"arxiv_2412_01251.tex": tex_2412, "arxiv_2409_15894.tex": tex_2409})
    probe_result = probe(corpus, probe_packs=("arxiv_tex_math",))
    assert len(probe_result.obligations) == 3

    cert = certify_and_verify(corpus, probe_result, mode="docker_formal", out_dir=tmp_path / "docker-arxiv")
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert cert.integrity_passed is True
    assert cert.formal_verified is True
    assert cert.details["mutation"] == "REJECTED"
    assert cert.details["formal_replay"] == "PASS"

    by_solver = {}
    for receipt in cert.solver_receipts:
        by_solver.setdefault(receipt.obligation_id, {})[receipt.solver] = receipt.state.value.lower()
    assert len(by_solver) == 3
    for oid, verdicts in by_solver.items():
        assert verdicts["z3"] == "unsat", (oid, verdicts)
        assert verdicts["cvc5"] == "unsat", (oid, verdicts)
