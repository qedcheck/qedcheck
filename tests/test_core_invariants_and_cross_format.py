import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from qedcheck import (EvidenceAtom, ForensicTier, FormalObligation, ProbeResult,
                           SourceLocator, certify_and_verify, ingest, probe)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
ALLOWED_IMPORTS = set(sys.stdlib_module_names) | {"qedcheck", "openpyxl", "pdfplumber", "pdfminer", "certifi", "z3"}


def _verify(bundle):
    env = dict(os.environ, PYTHONPATH="")
    result = subprocess.run([sys.executable, str(bundle / "verify.py")], capture_output=True,
                            text=True, encoding="utf-8", env=env, timeout=90, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "INTEGRITY PASS" in result.stdout


def _json_manifest(artifacts):
    records = [{"name": name, "rel_path": name, "sha256": sha256(raw).hexdigest()} for name, raw in artifacts.items()]
    return json.dumps({"files": records}, sort_keys=True).encode()


class _CrossFormatPack:
    pack_id = "real_cross_format"

    def probe(self, corpus):
        src_raw, dst_raw = corpus.artifacts["series.json"], corpus.artifacts["measurements.csv"]
        src = tuple(SourceLocator("series", "series.json", sha256(src_raw).hexdigest(),
            extractor_id="json_pointer_v1", coord=f"/series/{i}/x", series_key="sensor_calibration",
            raw_token=str(i)) for i in range(3))
        dst = tuple(SourceLocator("measurements", "measurements.csv", sha256(dst_raw).hexdigest(),
            extractor_id="csv_rc_v1", coord=f"{i + 1}:1", series_key="sensor_calibration", raw_token=token)
            for i, token in enumerate(("0", "2", "2")))
        obligation = FormalObligation("cross-format", "affine", "sensor_calibration", src, dst,
            tuple(loc.raw_token for loc in src), tuple(loc.raw_token for loc in dst))
        atom = EvidenceAtom("cross-format", "affine", locators=src, dst_locators=dst, basis="fact")
        return ProbeResult(self.pack_id, (atom,), (obligation,))


def test_standalone_import_boundary_line_cap_and_lf():
    assert list(SRC.rglob("*.py"))
    for path in SRC.rglob("*.py"):
        raw = path.read_bytes()
        assert b"\r\n" not in raw, path
        assert len(raw.decode("utf-8").splitlines()) <= 350, path
        tree = ast.parse(raw.decode("utf-8"), filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            assert all(name.split(".")[0] in ALLOWED_IMPORTS for name in names), (path, names)


def test_real_json_pointer_and_csv_end_to_end(tmp_path):
    artifacts = {"series.json": b'{"series":[{"x":"0"},{"x":"1"},{"x":"2"}]}',
                 "measurements.csv": b"x,y\n0,0\n1,2\n2,2\n"}
    corpus = ingest(artifacts, manifest_bytes=_json_manifest(artifacts))
    result = probe(corpus, extra_packs=(_CrossFormatPack(),))
    certified = certify_and_verify(corpus, result, out_dir=tmp_path / "cross-format")
    assert certified.integrity_passed
    assert any(oblig.series_key == "sensor_calibration" for oblig in result.obligations)
    certificates = json.loads((tmp_path / "cross-format" / "farkas_certificates.json").read_text())
    assert certificates[0]["locators"][0]["extractor_id"] == "json_pointer_v1"
    assert certificates[0]["dst_locators"][0]["extractor_id"] == "csv_rc_v1"
    _verify(tmp_path / "cross-format")
