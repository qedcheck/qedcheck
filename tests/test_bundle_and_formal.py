from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest

from qedcheck import (EvidenceAtom, ForensicTier, FormalObligation, ProbeResult,
                           SealedCorpus, SourceLocator, certify_and_verify, ingest, probe)
from qedcheck.core.bundle import build_zero_trust_bundle, write_bundle
from qedcheck.core.obligations import compile_formal_obligations


def _ooxml_artifacts():
    def workbook(values):
        cells = "".join(f'<c r="A{i}"><v>{value}</v></c>' for i, value in enumerate(values, 1))
        member = ('<worksheet xmlns="urn:test"><sheetData>' + cells + '</sheetData></worksheet>').encode()
        output = BytesIO()
        with ZipFile(output, "w") as archive:
            archive.writestr("xl/worksheets/sheet1.xml", member)
        return output.getvalue(), member
    src, src_member = workbook(("0", "1", "2"))
    dst, dst_member = workbook(("0", "2", "2"))
    locators = []
    for side, raw, member, tokens in (("src", src, src_member, ("0", "1", "2")),
                                      ("dst", dst, dst_member, ("0", "2", "2"))):
        locators.append(tuple(SourceLocator(
            artifact_id=side, rel_path=side + ".xlsx", sha256=sha256(raw).hexdigest(),
            member="xl/worksheets/sheet1.xml", member_sha256=sha256(member).hexdigest(),
            coord=f"A{i}", series_key="observed", raw_token=token)
            for i, token in enumerate(tokens, 1)))
    return SealedCorpus({"src.xlsx": src, "dst.xlsx": dst}), locators[0], locators[1]


def _non_ooxml_artifacts():
    src = b'{"series":[{"x":"0"},{"x":"1"},{"x":"2"}]}'
    dst = b'x,y\n0,0\n1,2\n2,2\n'
    src_locs = tuple(SourceLocator(
        artifact_id="series", rel_path="series.json", sha256=sha256(src).hexdigest(),
        extractor_id="json_pointer_v1", coord=f"/series/{i}/x", series_key="sensor_calibration",
        raw_token=str(i)) for i in range(3))
    dst_locs = tuple(SourceLocator(
        artifact_id="measurements", rel_path="measurements.csv", sha256=sha256(dst).hexdigest(),
        extractor_id="csv_rc_v1", coord=f"{i + 1}:1", series_key="sensor_calibration",
        raw_token=token) for i, token in enumerate(("0", "2", "2")))
    return SealedCorpus({"series.json": src, "measurements.csv": dst}), src_locs, dst_locs


def _compiled(corpus, src, dst, series="observed"):
    obligation = FormalObligation(
        obligation_id="claim-v1", family="affine", series_key=series,
        src_locators=src, dst_locators=dst, x_tokens=tuple(loc.raw_token for loc in src),
        y_tokens=tuple(loc.raw_token for loc in dst), eps_str="1/1000")
    atom = EvidenceAtom(atom_id="claim-v1", atom_kind="affine",
                        tier=ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                        locators=src, dst_locators=dst, basis="fact")
    probe = ProbeResult(pack_id="synthetic", atoms=(atom,), obligations=(obligation,))
    return probe, compile_formal_obligations((obligation,))


def _emit(tmp_path, factory):
    corpus, src, dst = factory()
    series = "observed" if factory is _ooxml_artifacts else "sensor_calibration"
    probe, compiled = _compiled(corpus, src, dst, series)
    bundle = build_zero_trust_bundle(corpus, probe, compiled)
    root = write_bundle(bundle, tmp_path / "bundle")
    return corpus, probe, root


def _verify(root):
    env = dict(os.environ, PYTHONPATH="")
    return subprocess.run([sys.executable, str(root / "verify.py")], capture_output=True,
                          text=True, encoding="utf-8", env=env, timeout=60, check=False)


def _reseal_bundle(root):
    manifest_path = root / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for name in list(manifest["files"]):
        manifest["files"][name] = sha256((root / name).read_bytes()).hexdigest()
    from qedcheck.core.bundle import render_neutral_report
    (root / "REPORT.md").write_bytes(render_neutral_report(manifest))
    manifest["files"]["REPORT.md"] = sha256((root / "REPORT.md").read_bytes()).hexdigest()
    manifest_path.write_bytes((json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2,
                                          allow_nan=False) + "\n").encode("utf-8"))


def test_ooxml_standalone_integrity_and_never_promotes(tmp_path):
    corpus, probe, root = _emit(tmp_path, _ooxml_artifacts)
    result = _verify(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "INTEGRITY PASS" in result.stdout
    certified = certify_and_verify(corpus, probe, out_dir=tmp_path / "api")
    assert certified.integrity_passed
    assert certified.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def test_json_pointer_and_csv_standalone_integrity(tmp_path):
    _, _, root = _emit(tmp_path, _non_ooxml_artifacts)
    result = _verify(root)
    assert result.returncode == 0, result.stdout + result.stderr


def test_ooxml_source_and_destination_tamper_fail(tmp_path):
    _, _, original = _emit(tmp_path, _ooxml_artifacts)
    for name in ("src.xlsx", "dst.xlsx"):
        root = tmp_path / ("tamper-" + name)
        shutil.copytree(original, root)
        path = root / "raw_files" / name
        raw = bytearray(path.read_bytes())
        raw[len(raw) // 2] ^= 1
        path.write_bytes(raw)
        assert _verify(root).returncode != 0


def test_json_raw_value_tamper_fails(tmp_path):
    _, _, root = _emit(tmp_path, _non_ooxml_artifacts)
    path = root / "raw_files" / "series.json"
    path.write_bytes(path.read_bytes().replace(b'"x":"2"', b'"x":"3"'))
    assert _verify(root).returncode != 0


def test_lean_theorem_argument_tamper_fails(tmp_path):
    _, _, root = _emit(tmp_path, _ooxml_artifacts)
    path = root / "lean_proof" / "Instances.lean"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("exact affine_three_point_farkas_upper 1000000",
                                 "exact affine_three_point_farkas_upper 10000000"), encoding="utf-8")
    assert _verify(root).returncode != 0


def test_unknown_extractor_fails_standalone_verifier(tmp_path):
    _, _, root = _emit(tmp_path, _non_ooxml_artifacts)
    path = root / "farkas_certificates.json"
    certs = json.loads(path.read_text(encoding="utf-8"))
    certs[0]["locators"][0]["extractor_id"] = "missing_v9"
    path.write_text(json.dumps(certs), encoding="utf-8")
    assert _verify(root).returncode != 0


def test_table_vs_archive_t5_zero_obligations_never_promotes_to_t6(tmp_path, monkeypatch):
    corpus = ingest({"article.nxml": b"<article><body><p>9SYN</p></body></article>"})
    atom = EvidenceAtom("table-check", "TABLE_VS_ARCHIVE", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                        basis="fact", payload={"pdb_id": "9SYN"})
    probe_res = ProbeResult("synthetic_jats", atoms=(atom,), obligations=())
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False, timeout_s=180):
        if not docker:
            return real_runner(out_dir, docker=False, timeout_s=timeout_s)
        payload = json.dumps({"formal_replay": "PASS", "solvers": {}, "theorems": [], "mutation": "REJECTED"})
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=payload + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    certified = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "t5-bundle")
    assert certified.integrity_passed
    assert certified.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def test_raw_json_with_misconduct_string_survives_bundle_and_verify(tmp_path):
    corpus = ingest({"data.json": b'{"note":"No misconduct is inferred","x":1}'})
    probe_res = probe(corpus)
    compiled = compile_formal_obligations(probe_res.obligations)
    bundle = build_zero_trust_bundle(corpus, probe_res, compiled)
    root = write_bundle(bundle, tmp_path / "neutral-raw")
    res = _verify(root)
    assert res.returncode == 0, res.stdout + res.stderr
    assert certify_and_verify(corpus, probe_res).integrity_passed
    bad_ob = FormalObligation("bad-id", "benign", "misconduct",
                              (SourceLocator("a", "data.json", corpus.to_dict()["artifacts"]["data.json"]["sha256"],
                                             "json_pointer_v1", coord="/x", raw_token="1"),),
                              (SourceLocator("a", "data.json", corpus.to_dict()["artifacts"]["data.json"]["sha256"],
                                             "json_pointer_v1", coord="/x", raw_token="1"),),
                              ("1",), ("1",), "0")
    with pytest.raises(ValueError, match="E_LEXICAL_NEUTRALITY"):
        build_zero_trust_bundle(corpus, ProbeResult("p", obligations=(bad_ob,)),
                                compile_formal_obligations((bad_ob,)))


def test_lean_comment_spoof_and_prop_tamper_fail(tmp_path):
    _, _, base = _emit(tmp_path, _ooxml_artifacts)
    line_comment = tmp_path / "line-comment"
    shutil.copytree(base, line_comment)
    inst = line_comment / "lean_proof" / "Instances.lean"
    text = inst.read_text(encoding="utf-8")
    target = "exact affine_three_point_farkas_upper 1000000"
    spoof = "-- " + target + " 0 0 1000000 2000000 2000000 2000000 1000 A B D hD\n  " + target.replace("1000000", "10000000")
    inst.write_text(text.replace(target, spoof), encoding="utf-8")
    _reseal_bundle(line_comment)
    assert _verify(line_comment).returncode != 0

    block_comment = tmp_path / "block-comment"
    shutil.copytree(base, block_comment)
    inst_b = block_comment / "lean_proof" / "Instances.lean"
    text_b = inst_b.read_text(encoding="utf-8")
    nested = "/- /- " + text_b.split("theorem ", 1)[1] + " -/ -/\n"
    thm_name = json.loads((block_comment / "obligations.json").read_text())[0]["theorem_name"]
    inst_b.write_text(text_b.split("theorem ", 1)[0] + nested + f"theorem {thm_name} : True := by\n  trivial\n", encoding="utf-8")
    _reseal_bundle(block_comment)
    assert _verify(block_comment).returncode != 0

    check_tamper = tmp_path / "check-tamper"
    shutil.copytree(base, check_tamper)
    chk = check_tamper / "lean_proof" / "CheckAxioms.lean"
    chk.write_text("\n".join("-- " + line if line.startswith("example :") else line
                             for line in chk.read_text(encoding="utf-8").splitlines()) + "\n", encoding="utf-8")
    _reseal_bundle(check_tamper)
    assert _verify(check_tamper).returncode != 0


def _non_affine_bundle(tmp_path, name="non-affine"):
    src = b'{"series":[{"x":"0"},{"x":"2"},{"x":"2"}]}'
    dst = b"x,y\n0,2\n2,1\n2,1\n"
    src_sha, dst_sha = sha256(src).hexdigest(), sha256(dst).hexdigest()
    src_locs = tuple(SourceLocator("series", "series.json", src_sha, "json_pointer_v1",
                                   coord=f"/series/{i}/x", series_key="s", raw_token=t)
                     for i, t in enumerate(("0", "2", "2")))
    dst_locs = tuple(SourceLocator("measurements", "measurements.csv", dst_sha, "csv_rc_v1",
                                   coord=f"{i + 1}:1", series_key="s", raw_token=t)
                     for i, t in enumerate(("2", "1", "1")))
    dup_src = (src_locs[1], src_locs[2])
    dup_dst = tuple(SourceLocator("series", "series.json", src_sha, "json_pointer_v1",
                                  coord=f"/series/{i}/x", series_key="s", raw_token="2") for i in (1, 2))
    obs = (
        FormalObligation("mono-1", "monotone", "s", src_locs, dst_locs, ("0", "2", "2"), ("2", "1", "1"), "1/1000"),
        FormalObligation("dup-1", "duplicate", "s", dup_src, dup_dst, ("2", "2"), ("2", "2"), "1/1000"),
    )
    corpus = ingest({"series.json": src, "measurements.csv": dst})
    probe_res = ProbeResult("non-affine", (EvidenceAtom("mono-1", "monotone", basis="fact"),), obs)
    compiled = compile_formal_obligations(obs)
    return corpus, probe_res, write_bundle(build_zero_trust_bundle(corpus, probe_res, compiled), tmp_path / name)


def test_non_affine_monotone_and_duplicate_obligations_tamper_fail(tmp_path):
    _, _, root = _non_affine_bundle(tmp_path)
    obligs = json.loads((root / "obligations.json").read_text(encoding="utf-8"))
    assert {ob["family"] for ob in obligs} == {"monotone", "duplicate"}
    assert _verify(root).returncode == 0

    tamper_mono = tmp_path / "tamper-mono"
    shutil.copytree(root, tamper_mono)
    csv_path = tamper_mono / "raw_files" / "measurements.csv"
    csv_path.write_bytes(csv_path.read_bytes().replace(b"2,1", b"2,9", 1))
    assert _verify(tamper_mono).returncode != 0

    tamper_dup_resealed = tmp_path / "tamper-dup-resealed"
    shutil.copytree(root, tamper_dup_resealed)
    json_path = tamper_dup_resealed / "raw_files" / "series.json"
    new_json = b'{"series":[{"x":"0"},{"x":"2"},{"x":"9"}]}'
    json_path.write_bytes(new_json)
    manifest = json.loads((tamper_dup_resealed / "MANIFEST.json").read_text(encoding="utf-8"))
    manifest["raw_files"]["series.json"]["sha256"] = sha256(new_json).hexdigest()
    (tamper_dup_resealed / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    _reseal_bundle(tamper_dup_resealed)
    assert _verify(tamper_dup_resealed).returncode != 0


def test_metadata_parameterized_clip_obligation_verifies(tmp_path):
    src = b"v,x,y\n1,0,2\n2,2,1\n"
    sha = sha256(src).hexdigest()
    v_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                   for r, t in ((1, "1"), (2, "2")))
    x_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "2")))
    y_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:2", series_key="s", raw_token=t)
                   for r, t in ((1, "2"), (2, "1")))
    ob = FormalObligation("clip-meta", "clip", "s", x_locs, y_locs, ("0", "2"), ("2", "1"), "0",
                          bounds=(), metadata={"anchor": "0", "v_tokens": ("1", "2")}, axis_locators=v_locs)
    corpus = ingest({"cb.csv": src})
    probe_res = ProbeResult("meta-clip", (EvidenceAtom("clip-meta", "clip", basis="fact"),), (ob,))
    compiled = compile_formal_obligations((ob,))
    root = write_bundle(build_zero_trust_bundle(corpus, probe_res, compiled), tmp_path / "meta-clip")
    res = _verify(root)
    assert res.returncode == 0, res.stdout + res.stderr
    obligs = json.loads((root / "obligations.json").read_text(encoding="utf-8"))
    assert obligs[0]["bounds"] == {"anchor": "0", "v_tokens": ["1", "2"]}


@pytest.mark.skipif(os.environ.get("ALLOW_DOCKER_TESTS") != "1", reason="offline Docker replay not enabled")
def test_offline_hardened_dual_solver_lean_and_mutation(tmp_path):
    corpus, probe_res, root = _emit(tmp_path, _ooxml_artifacts)
    result = _verify(root)
    assert result.returncode == 0
    formal = subprocess.run([sys.executable, str(root / "verify.py"), "--docker"],
                            capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
    assert formal.returncode == 0, formal.stdout + formal.stderr
    summary = json.loads(formal.stdout.strip().splitlines()[-1])
    assert summary["formal_replay"] == "PASS"
    assert summary["mutation"] == "REJECTED"
    assert all(item["z3"] == item["cvc5"] for item in summary["solvers"].values())
    certified = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "formal-api")
    assert certified.formal_verified
    assert certified.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    _, _, non_aff = _non_affine_bundle(tmp_path, "docker-non-affine")
    formal_na = subprocess.run([sys.executable, str(non_aff / "verify.py"), "--docker"],
                               capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
    assert formal_na.returncode == 0, formal_na.stdout + formal_na.stderr
    cb_src = b"v,x,y\n1,0,2\n2,2,1\n"
    cb_sha = sha256(cb_src).hexdigest()
    cb_v = tuple(SourceLocator("cb", "cb.csv", cb_sha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                 for r, t in ((1, "1"), (2, "2")))
    cb_x = tuple(SourceLocator("cb", "cb.csv", cb_sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                 for r, t in ((1, "0"), (2, "2")))
    cb_y = tuple(SourceLocator("cb", "cb.csv", cb_sha, "csv_rc_v1", coord=f"{r}:2", series_key="s", raw_token=t)
                 for r, t in ((1, "2"), (2, "1")))
    cb_ben = tuple(SourceLocator("cb", "cb.csv", cb_sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "2")))
    cb_obs = (
        FormalObligation("clip-1", "clip", "s", cb_x, cb_y, ("0", "2"), ("2", "1"), "1/10000000",
                         bounds={"anchor": "0.0000001", "v_tokens": ("1", "2")}, axis_locators=cb_v),
        FormalObligation("ben-1", "benign", "s", cb_ben, cb_ben, ("0", "2"), ("0", "2"), "0"),
    )
    cb_corpus = ingest({"cb.csv": cb_src})
    cb_probe = ProbeResult("cb", (EvidenceAtom("clip-1", "clip", basis="fact"),), cb_obs)
    cb_root = write_bundle(build_zero_trust_bundle(cb_corpus, cb_probe, compile_formal_obligations(cb_obs)),
                           tmp_path / "docker-clip-benign")
    formal_cb = subprocess.run([sys.executable, str(cb_root / "verify.py"), "--docker"],
                               capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
    assert formal_cb.returncode == 0, formal_cb.stdout + formal_cb.stderr
    t5_corpus = ingest({"article.nxml": b"<article><body><p>9SYN</p></body></article>"})
    t5_probe = ProbeResult("jats", atoms=(EvidenceAtom("t5", "TABLE_VS_ARCHIVE",
        ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, basis="fact"),))
    t5_cert = certify_and_verify(t5_corpus, t5_probe, mode="docker_formal", out_dir=tmp_path / "docker-t5")
    assert t5_cert.integrity_passed and t5_cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def test_per_obligation_decimal_scale_avoids_global_blowup(tmp_path):
    csv_raw = b"x,y1,y2\n0,0,0\n1,2,0.000000005\n2,2,0.000000002\n"
    csha = sha256(csv_raw).hexdigest()
    x_locs = tuple(SourceLocator("c", "c.csv", csha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "1"), (3, "2")))
    y1_locs = tuple(SourceLocator("c", "c.csv", csha, "csv_rc_v1", coord=f"{r}:1", series_key="s1", raw_token=t)
                    for r, t in ((1, "0"), (2, "2"), (3, "2")))
    y2_locs = tuple(SourceLocator("c", "c.csv", csha, "csv_rc_v1", coord=f"{r}:2", series_key="s2", raw_token=t)
                    for r, t in ((1, "0"), (2, "0.000000005"), (3, "0.000000002")))
    ob1 = FormalObligation("ob1", "affine", "s1", x_locs, y1_locs, ("0", "1", "2"), ("0", "2", "2"), "1/1000")
    ob2 = FormalObligation("ob2", "affine", "s2", x_locs, y2_locs, ("0", "1", "2"), ("0", "0.000000005", "0.000000002"), "1/1000000000")
    compiled = compile_formal_obligations((ob1, ob2))
    assert compiled.obligation_scales == {"ob1": 6, "ob2": 9}
    assert compiled.scale_power == 9
    assert " 1000000 " in compiled.lean_instances_source
    assert " 1000000000 " in compiled.lean_instances_source
    corpus = ingest({"c.csv": csv_raw})
    probe_res = ProbeResult("scale-p", (EvidenceAtom("ob1", "affine", basis="fact"), EvidenceAtom("ob2", "affine", basis="fact")), (ob1, ob2))
    root = write_bundle(build_zero_trust_bundle(corpus, probe_res, compiled), tmp_path / "per-ob-scale")
    assert _verify(root).returncode == 0


def test_formal_budget_cap_prioritizes_non_benign_and_blocks_t6(tmp_path, monkeypatch):
    from qedcheck.core.obligations import MAX_FORMAL_OBLIGATIONS
    assert MAX_FORMAL_OBLIGATIONS == 128
    src = b"x,y\n0,0\n1,2\n2,2\n"
    sha = sha256(src).hexdigest()
    x_locs = tuple(SourceLocator("c", "c.csv", sha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "1"), (3, "2")))
    y_locs = tuple(SourceLocator("c", "c.csv", sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "2"), (3, "2")))
    ben = FormalObligation("ben-low", "benign", "s", x_locs, x_locs, ("0", "1", "2"), ("0", "1", "2"), "0")
    affs = [FormalObligation(f"aff-{i}", "affine", f"s{i}", x_locs, y_locs, ("0", "1", "2"), ("0", "2", "2"),
                             "1/1000", claim_id=f"claim-{i}") for i in range(130)]
    compiled = compile_formal_obligations([ben, *affs])
    assert compiled.formal_budget_exceeded is True
    assert len(compiled.obligation_scales) == 128
    assert compiled.deferred_obligation_ids == ("aff-128", "aff-129", "ben-low")

    corpus = ingest({"c.csv": src})
    atoms = (EvidenceAtom("claim-0", "affine", basis="fact"), EvidenceAtom("claim-1", "affine", basis="fact"))
    obs = (affs[0], affs[1])
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False, timeout_s=180):
        if not docker:
            return real_runner(out_dir, docker=False, timeout_s=timeout_s)
        obligs = json.loads((Path(out_dir) / "obligations.json").read_text())
        solvers = {ob["theorem_name"] + ".smt2": {"z3": "unsat", "cvc5": "unsat"} for ob in obligs}
        for name in (Path(out_dir) / "smt2").glob("vacuity_*.smt2"):
            solvers[name.name] = {"z3": "sat", "cvc5": "sat"}
        payload = json.dumps({"formal_replay": "PASS", "solvers": solvers, "theorems": [], "mutation": "REJECTED"})
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=payload + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    cert = certify_and_verify(corpus, ProbeResult("b", atoms, obs), mode="docker_formal",
                              out_dir=tmp_path / "budget-cap", max_obligations=1)
    assert cert.details["formal_budget_exceeded"] is True
    assert cert.details["deferred_obligation_ids"] == ["aff-1"]
    by_claim = {c["claim_id"]: c for c in cert.details["claim_outcomes"]}
    assert by_claim["claim-0"]["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value
    assert by_claim["claim-1"]["tier"] == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
    assert by_claim["claim-1"]["formal_status"] == "FORMAL_BUDGET_EXCEEDED"


def test_clip_axis_locator_replay_and_tamper_rejected(tmp_path):
    src = b"v,x,y\n1,0,2\n2,2,1\n"
    sha = sha256(src).hexdigest()
    v_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                   for r, t in ((1, "1"), (2, "2")))
    x_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "2")))
    y_locs = tuple(SourceLocator("cb", "cb.csv", sha, "csv_rc_v1", coord=f"{r}:2", series_key="s", raw_token=t)
                   for r, t in ((1, "2"), (2, "1")))
    corpus = ingest({"cb.csv": src})
    ob_good = FormalObligation("clip-g", "clip", "s", x_locs, y_locs, ("0", "2"), ("2", "1"), "0",
                               bounds={"anchor": "0", "v_tokens": ("1", "2")}, axis_locators=v_locs)
    root = write_bundle(build_zero_trust_bundle(corpus, ProbeResult("c", obligations=(ob_good,)),
                                                compile_formal_obligations((ob_good,))), tmp_path / "clip-ok")
    assert _verify(root).returncode == 0
    tamper = tmp_path / "clip-axis-tamper"
    shutil.copytree(root, tamper)
    (tamper / "raw_files" / "cb.csv").write_bytes(b"v,x,y\n9,0,2\n2,2,1\n")
    assert _verify(tamper).returncode != 0
    ob_no_ax = FormalObligation("clip-bad", "clip", "s", x_locs, y_locs, ("0", "2"), ("2", "1"), "0",
                                bounds={"anchor": "0", "v_tokens": ("1", "2")})
    bad_root = write_bundle(build_zero_trust_bundle(corpus, ProbeResult("c", obligations=(ob_no_ax,)),
                                                    compile_formal_obligations((ob_no_ax,))), tmp_path / "clip-noax")
    assert _verify(bad_root).returncode != 0


def test_clearances_json_and_claim_scoped_t6(tmp_path, monkeypatch):
    src = b"x,y\n0,0\n1,2\n2,2\n"
    sha = sha256(src).hexdigest()
    x_locs = tuple(SourceLocator("c", "c.csv", sha, "csv_rc_v1", coord=f"{r}:0", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "1"), (3, "2")))
    y_locs = tuple(SourceLocator("c", "c.csv", sha, "csv_rc_v1", coord=f"{r}:1", series_key="s", raw_token=t)
                   for r, t in ((1, "0"), (2, "2"), (3, "2")))
    clr = {"clearance_id": "clr-1", "mechanism": "SHARED_CONSTRUCT_CONTROL",
           "src_locators": [x_locs[0].to_dict()], "dst_locators": [x_locs[0].to_dict()],
           "sample_pairs": [], "evidence_note": "Exact shared control."}
    ob = FormalObligation("claim-a", "affine", "s", x_locs, y_locs, ("0", "1", "2"), ("0", "2", "2"), "1/1000", claim_id="claim-a")
    atoms = (EvidenceAtom("claim-a", "affine", basis="fact"),
             EvidenceAtom("table-b", "TABLE_VS_ARCHIVE", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, basis="fact"))
    probe_res = ProbeResult("mixed", atoms, (ob,), metadata={"benign_clearances": [clr]})
    corpus = ingest({"c.csv": src})
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False, timeout_s=180):
        if not docker:
            return real_runner(out_dir, docker=False, timeout_s=timeout_s)
        obligs = json.loads((Path(out_dir) / "obligations.json").read_text())
        solvers = {ob["theorem_name"] + ".smt2": {"z3": "unsat", "cvc5": "unsat"} for ob in obligs}
        for name in (Path(out_dir) / "smt2").glob("vacuity_*.smt2"):
            solvers[name.name] = {"z3": "sat", "cvc5": "sat"}
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=json.dumps({
            "formal_replay": "PASS", "solvers": solvers, "theorems": [], "mutation": "REJECTED"}) + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    cert = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=tmp_path / "claim-t6")
    assert cert.integrity_passed and cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    assert json.loads((tmp_path / "claim-t6" / "clearances.json").read_text())[0]["src_count"] == 1
    assert "benign_identity_witness" not in (tmp_path / "claim-t6" / "lean_proof" / "Instances.lean").read_text()
    by_claim = {c["claim_id"]: c for c in cert.details["claim_outcomes"]}
    assert by_claim["claim-a"]["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value
    assert by_claim["table-b"]["tier"] == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
    tamper = tmp_path / "clr-tamper"
    shutil.copytree(tmp_path / "claim-t6", tamper)
    (tamper / "clearances.json").write_text("[]", encoding="utf-8")
    assert _verify(tamper).returncode != 0


def test_r1_s1_f2_hard_cap_cannot_be_bypassed(tmp_path):
    from qedcheck.core.obligations import MAX_FORMAL_OBLIGATIONS
    with pytest.raises(ValueError, match="E_FORMAL_BUDGET_EXCEEDS_HARD_CAP"):
        compile_formal_obligations((), max_obligations=MAX_FORMAL_OBLIGATIONS + 1)
    corpus = ingest({"a.json": b"{}"})
    with pytest.raises(ValueError, match="E_FORMAL_BUDGET_EXCEEDS_HARD_CAP"):
        certify_and_verify(corpus, ProbeResult("empty"), max_obligations=MAX_FORMAL_OBLIGATIONS + 1)


def test_r1_s1_f3_duplicate_vector_stays_t5_under_docker_formal(tmp_path, monkeypatch):
    src = b"x,y\n1,1\n2,2\n"
    sha = sha256(src).hexdigest()
    a_locs = tuple(SourceLocator("d", "d.csv", sha, "csv_rc_v1", coord=f"{r}:0", series_key="A", raw_token=t)
                   for r, t in ((1, "1"), (2, "2")))
    b_locs = tuple(SourceLocator("d", "d.csv", sha, "csv_rc_v1", coord=f"{r}:1", series_key="B", raw_token=t)
                   for r, t in ((1, "1"), (2, "2")))
    ob = FormalObligation("dup-claim", "duplicate_vector", "A", a_locs, b_locs, ("1", "2"), ("1", "2"), claim_id="dup-claim")
    atom = EvidenceAtom("dup-claim", "formula_linked_duplicate", ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY,
                        locators=a_locs, dst_locators=b_locs, basis="fact")
    corpus = ingest({"d.csv": src})
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False, timeout_s=180):
        if not docker:
            return real_runner(out_dir, docker=False, timeout_s=timeout_s)
        obligs = json.loads((Path(out_dir) / "obligations.json").read_text())
        solvers = {item["theorem_name"] + ".smt2": {"z3": "unsat", "cvc5": "unsat"} for item in obligs}
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=json.dumps({
            "formal_replay": "PASS", "solvers": solvers, "theorems": [], "mutation": "REJECTED"}) + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    cert = certify_and_verify(corpus, ProbeResult("dup", (atom,), (ob,)), mode="docker_formal", out_dir=tmp_path / "dup-bundle")
    assert cert.integrity_passed and cert.formal_verified
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert cert.details["claim_outcomes"][0]["formal_status"] == "DUPLICATE_EQUALITY_PROVED"
    assert cert.details["claim_outcomes"][0]["tier"] == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value


def test_r1_s1_f4_ooxml_inlinestr_always_extracts_real_text(tmp_path):
    from qedcheck.core.extractors import extract_token
    member = (b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              b'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>WT Control</t></is></c>'
              b'<c r="A2"><v>1</v></c></row></sheetData></worksheet>')
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", member)
    raw = out.getvalue()
    empty_spoof = SourceLocator("w", "w.xlsx", sha256(raw).hexdigest(), "ooxml_cell_v1",
                                member="xl/worksheets/sheet1.xml", member_sha256=sha256(member).hexdigest(),
                                coord="A1", raw_token="")
    assert extract_token(raw, empty_spoof) == "WT Control"
    corpus, src, dst = _ooxml_artifacts()
    probe_res, compiled = _compiled(corpus, src, dst)
    clr = {"clearance_id": "clr-inline", "mechanism": "SHARED_CONSTRUCT_CONTROL",
           "src_locators": [empty_spoof.to_dict()], "dst_locators": [empty_spoof.to_dict()],
           "sample_pairs": [], "evidence_note": "spoof"}
    bad_bundle = build_zero_trust_bundle(SealedCorpus({"w.xlsx": raw, **corpus.artifacts}),
                                         ProbeResult("p", probe_res.atoms, probe_res.obligations,
                                                     metadata={"benign_clearances": [clr]}), compiled)
    bad_root = write_bundle(bad_bundle, tmp_path / "inline-spoof")
    assert _verify(bad_root).returncode != 0


def test_r2_s1_f1_obligation_comparability_refused_blocks_t6(tmp_path, monkeypatch):
    corpus, src, dst = _ooxml_artifacts()
    atom = EvidenceAtom(
        atom_id="claim-comp-refused", atom_kind="aligned_sparse_diff",
        tier=ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, locators=src[:1], dst_locators=dst[:1],
        metrics={"comparability_status": "ESTABLISHED"}, basis="fact",
    )
    ob = FormalObligation(
        obligation_id="claim-comp-refused:monotone", claim_id="claim-comp-refused",
        family="monotone_inversion", series_key="observed", src_locators=src, dst_locators=dst,
        x_tokens=("0", "1", "2"), y_tokens=("0", "2", "2"), comparability_status="REFUSED",
    )
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False):
        if not docker:
            return real_runner(out_dir, docker=False)
        obligs = json.loads((Path(out_dir) / "obligations.json").read_text())
        solvers = {item["theorem_name"] + ".smt2": {"z3": "unsat", "cvc5": "unsat"} for item in obligs}
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=json.dumps({
            "formal_replay": "PASS", "solvers": solvers, "theorems": [], "mutation": "REJECTED"}) + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    cert = certify_and_verify(corpus, ProbeResult("comp", (atom,), (ob,)), mode="docker_formal", out_dir=tmp_path / "comp-ref")
    assert cert.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert cert.details["claim_outcomes"][0]["comparability_status"] == "REFUSED"
    assert cert.details["claim_outcomes"][0]["formal_status"] == "BLOCKED_COMPARABILITY"
    assert cert.details["claim_outcomes"][0]["tier"] == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value


def test_r2_s1_f2_sibling_bundles_write_isolated_certification_results(tmp_path):
    corpus_a, src_a, dst_a = _ooxml_artifacts()
    probe_a, _ = _compiled(corpus_a, src_a, dst_a)
    cert_a = certify_and_verify(corpus_a, probe_a, mode="integrity", out_dir=tmp_path / "paper_a")
    corpus_b, src_b, dst_b = _ooxml_artifacts()
    probe_b, _ = _compiled(corpus_b, src_b, dst_b)
    cert_b = certify_and_verify(corpus_b, probe_b, mode="integrity", out_dir=tmp_path / "paper_b")
    path_a = tmp_path / "paper_a.certification_result.json"
    path_b = tmp_path / "paper_b.certification_result.json"
    assert path_a.is_file() and path_b.is_file()
    assert cert_a.details["certification_result_path"] == str(path_a.resolve())
    assert cert_b.details["certification_result_path"] == str(path_b.resolve())


def test_r1_s1_f5_bundle_pre_formal_snapshot_and_certification_result_json(tmp_path, monkeypatch):
    corpus, src, dst = _ooxml_artifacts()
    probe_res, _ = _compiled(corpus, src, dst)
    import qedcheck.api as api_mod
    real_runner = api_mod.run_bundle_verifier

    def fake_runner(out_dir, *, docker=False, timeout_s=180):
        if not docker:
            return real_runner(out_dir, docker=False, timeout_s=timeout_s)
        obligs = json.loads((Path(out_dir) / "obligations.json").read_text())
        solvers = {item["theorem_name"] + ".smt2": {"z3": "unsat", "cvc5": "unsat"} for item in obligs}
        for name in (Path(out_dir) / "smt2").glob("vacuity_*.smt2"):
            solvers[name.name] = {"z3": "sat", "cvc5": "sat"}
        return subprocess.CompletedProcess(["verify.py", "--docker"], 0, stdout=json.dumps({
            "formal_replay": "PASS", "solvers": solvers, "theorems": [], "mutation": "REJECTED"}) + "\n", stderr="")

    monkeypatch.setattr(api_mod, "run_bundle_verifier", fake_runner)
    bundle_dir = tmp_path / "bundle"
    cert = certify_and_verify(corpus, probe_res, mode="docker_formal", out_dir=bundle_dir)
    assert cert.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
    snap = json.loads((bundle_dir / "claim_outcomes.json").read_text(encoding="utf-8"))
    assert snap["stage"] == "pre_formal_snapshot"
    assert snap["claims"][0]["formal_status"] == "NOT_RUN"
    assert "pre_formal_snapshot" in (bundle_dir / "REPORT.md").read_text(encoding="utf-8")
    assert _verify(bundle_dir).returncode == 0
    post_path = tmp_path / "bundle.certification_result.json"
    assert post_path.is_file() and cert.details["certification_result_path"] == str(post_path.resolve())
    post = json.loads(post_path.read_text(encoding="utf-8"))
    assert post["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value
    assert post["formal_verified"] is True
    assert post["claim_outcomes"][0]["tier"] == ForensicTier.T6_DECLARED_MODELS_REFUTED.value
    assert post["claim_outcomes"][0]["formal_status"] == "REFUTED"


def test_h2_s1_f1_forged_manifest_relation_requires_sealed_corroboration():
    from qedcheck.core.manifest import build_corpus_manifest

    clean_cr = json.dumps({"message": {"DOI": "10.1038/clean-study", "updated-by": []}}).encode("utf-8")
    forged_rel = [{"subject": "10.1038/clean-study", "predicate": "updated-by",
                   "object": "10.1038/forged-retraction", "event_type": "retraction",
                   "source_ref": "clean_crossref.json"}]
    m_bytes = json.dumps(build_corpus_manifest({"clean_crossref.json": clean_cr}, relations=forged_rel)).encode("utf-8")
    res = probe(ingest({"clean_crossref.json": clean_cr}, manifest_bytes=m_bytes))
    assert res.metadata["revision_status"] == "NONE"
    assert not any(a.tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM for a in res.atoms)

    missing_rel = [{"subject": "10.1038/clean-study", "predicate": "updated-by",
                    "object": "10.1038/ghost-ret", "event_type": "retraction",
                    "source_ref": "missing_crossref.json"}]
    res_missing = probe(SealedCorpus(
        {"clean_crossref.json": clean_cr},
        manifest={"files": [{"rel_path": "clean_crossref.json", "sha256": sha256(clean_cr).hexdigest()}],
                  "relations": missing_rel},
    ))
    assert res_missing.metadata["revision_status"] == "NONE"
    assert not any(a.tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM for a in res_missing.atoms)

    real_cr = json.dumps({"message": {
        "DOI": "10.1038/retracted-study",
        "updated-by": [{"DOI": "10.1038/ret-notice", "type": "retraction"}],
    }}).encode("utf-8")
    real_rel = [{"subject": "10.1038/retracted-study", "predicate": "updated-by",
                 "object": "10.1038/ret-notice", "event_type": "retraction",
                 "source_ref": "alias_meta.bin"}]
    res_real = probe(SealedCorpus(
        {"alias_meta.bin": real_cr},
        manifest={"files": [{"rel_path": "alias_meta.bin", "sha256": sha256(real_cr).hexdigest()}],
                  "relations": real_rel},
    ))
    t2_atoms = [a for a in res_real.atoms if a.tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM]
    assert res_real.metadata["revision_status"] == "RETRACTED"
    assert len(t2_atoms) == 1 and t2_atoms[0].locators and t2_atoms[0].locators[0].rel_path == "alias_meta.bin"


def test_h2_s2_f3_corpus_manifest_embedded_and_tamper_evidence_detected(tmp_path):
    from qedcheck.core.bundle import render_neutral_report
    from qedcheck.core.manifest import build_corpus_manifest

    base, src, dst = _ooxml_artifacts()
    raw_manifest = json.dumps(build_corpus_manifest(
        base.artifacts,
        papers=[{"doi": "10.1038/study-a", "title": "Study A"}],
        file_meta={"src.xlsx": {"paper_doi": "10.1038/study-a"}},
        relations=[],
    )).encode("utf-8")
    corpus = ingest(base.artifacts, manifest_bytes=raw_manifest)
    probe_res, compiled = _compiled(corpus, src, dst)
    valid_root = write_bundle(build_zero_trust_bundle(corpus, probe_res, compiled), tmp_path / "valid")
    assert (valid_root / "corpus_manifest.json").read_bytes() == raw_manifest
    assert _verify(valid_root).returncode == 0

    def rerender_with(folder_name, mutator):
        bad_root = tmp_path / folder_name
        shutil.copytree(valid_root, bad_root)
        manifest = json.loads((bad_root / "MANIFEST.json").read_text(encoding="utf-8"))
        mutator(bad_root, manifest)
        manifest["files"]["REPORT.md"] = sha256(render_neutral_report(manifest)).hexdigest()
        (bad_root / "REPORT.md").write_bytes(render_neutral_report(manifest))
        (bad_root / "MANIFEST.json").write_text(
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        return _verify(bad_root)

    res_papers = rerender_with("tamper_papers", lambda _r, m: m["corpus"]["manifest"].update(
        papers=[{"doi": "10.1038/tampered", "title": "Study A"}]))
    assert res_papers.returncode != 0 and "papers parity mismatch" in res_papers.stderr + res_papers.stdout

    res_rel = rerender_with("tamper_relations", lambda _r, m: m["corpus"]["manifest"].update(
        relations=[{"subject": "10.1038/study-a", "predicate": "updated-by", "object": "10.1038/fake"}]))
    assert res_rel.returncode != 0 and "relations parity mismatch" in res_rel.stderr + res_rel.stdout

    res_bytes = rerender_with("tamper_cm_bytes", lambda r, _m: (r / "corpus_manifest.json").write_bytes(b'{"altered":true}'))
    assert res_bytes.returncode != 0
