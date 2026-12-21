import ast
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile

import pytest

from qedcheck import FormalObligation, SourceLocator, ingest
from qedcheck.core.extractors import EXTRACTORS, extract_token
from qedcheck.core.neutrality import (FORBIDDEN_INTENT_TOKENS_EN,
    FORBIDDEN_INTENT_TOKENS_ZH, check_lexical_neutrality)
from qedcheck.core.obligations import compile_formal_obligations, compute_decimal_scale

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"


def _ooxml(token="1.25"):
    member = (b'<worksheet xmlns="urn:test"><sheetData><row r="1">'
              b'<c r="A1"><v>' + token.encode() + b'</v></c></row></sheetData></worksheet>')
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", member)
    return output.getvalue(), member


def _locator(raw, member=b"", **changes):
    values = dict(artifact_id="a", rel_path="a.xlsx", sha256=sha256(raw).hexdigest(),
                  member="xl/worksheets/sheet1.xml",
                  member_sha256=sha256(member).hexdigest(), coord="A1")
    values.update(changes)
    return SourceLocator(**values)


def test_mechanical_stdlib_and_line_ratchet():
    files = list((SRC / "core").glob("*.py")) + [SRC / "api.py", SRC / "__init__.py"]
    allowed = set(sys.stdlib_module_names) | {"qedcheck"}
    for path in files:
        assert len(path.read_text(encoding="utf-8").splitlines()) <= 350, path
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (path, name)
    allowed_pkg = allowed | {"openpyxl", "pdfplumber", "pdfminer", "certifi", "z3"}
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.append(node.module)
            assert all(name.split(".")[0] in allowed_pkg for name in names), (path, names)


def test_ooxml_extractor_and_member_digest():
    raw, member = _ooxml()
    locator = _locator(raw, member)
    assert extract_token(raw, locator) == "1.25"
    bad = SourceLocator(**{**locator.to_dict(), "member_sha256": "0" * 64})
    with pytest.raises(ValueError, match="E_OOXML_MEMBER_SHA256_MISMATCH"):
        extract_token(raw, bad)


def test_ooxml_missing_extractor_id_uses_v1_default():
    raw, member = _ooxml("9.500")
    locator = _locator(raw, member).to_dict()
    del locator["extractor_id"]
    assert extract_token(raw, locator) == "9.500"


def test_json_pointer_preserves_numbers_and_escaping():
    raw = b'{"a/b":{"~x":[1.2300,2e-03,"7"]}}'
    assert extract_token(raw, {"extractor_id": "json_pointer_v1", "coord": "/a~1b/~0x/0"}) == "1.2300"
    assert extract_token(raw, {"extractor_id": "json_pointer_v1", "coord": "/a~1b/~0x/1"}) == "2e-03"
    assert extract_token(raw, {"extractor_id": "json_pointer_v1", "coord": "/a~1b/~0x/2"}) == "7"


def test_csv_rc_extractor_both_coordinate_forms():
    raw = "name,value\na,1.00\nb,2.50\n".encode()
    assert extract_token(raw, {"extractor_id": "csv_rc_v1", "coord": "1:1"}) == "1.00"
    assert extract_token(raw, {"extractor_id": "csv_rc_v1", "coord": "2,1"}) == "2.50"


def test_xml_attr_and_text_with_namespaces_and_indices():
    raw = b'<r xmlns="u"><v n="0">1.0</v><v n="1">2.0</v></r>'
    assert extract_token(raw, {"extractor_id": "xml_attr_v1", "coord": "r/v[1]@n"}) == "1"
    assert extract_token(raw, {"extractor_id": "xml_attr_v1", "coord": "r/v[0]#text"}) == "1.0"


def test_unknown_extractor_fails_closed():
    with pytest.raises(ValueError, match="^E_UNKNOWN_EXTRACTOR:not_registered$"):
        extract_token(b"{}", {"extractor_id": "not_registered"})


def test_ingest_cas_mismatch_fails_closed():
    raw = b"payload"
    manifest = json.dumps({"artifacts": {"a.bin": "0" * 64}}).encode()
    with pytest.raises(ValueError, match="^E_CAS_SHA256_MISMATCH:a.bin$"):
        ingest({"a.bin": raw}, manifest_bytes=manifest)
    good = json.dumps({"artifacts": {"a.bin": sha256(raw).hexdigest()}}).encode()
    assert ingest({"a.bin": raw}, manifest_bytes=good).artifacts["a.bin"] == raw


def test_single_canonical_neutrality_lexicon():
    assert FORBIDDEN_INTENT_TOKENS_EN[0] in check_lexical_neutrality(FORBIDDEN_INTENT_TOKENS_EN[0])
    assert check_lexical_neutrality("quantitative observation") == []
    assert FORBIDDEN_INTENT_TOKENS_ZH[0] in check_lexical_neutrality(FORBIDDEN_INTENT_TOKENS_ZH[0])
    for path in (SRC / "core").glob("*.py"):
        if path.name != "neutrality.py":
            assert "FORBIDDEN_INTENT_TOKENS_EN =" not in path.read_text(encoding="utf-8")


def test_nonterminating_fraction_is_rejected_exactly():
    assert compute_decimal_scale(["1.25", "1/8"], min_power=0) == (3, 1000)
    with pytest.raises(ValueError, match="^E_NONTERMINATING_DECIMAL_UNSUPPORTED$"):
        compute_decimal_scale(["1/3"])


def test_clip_anchor_terminating_and_nonterminating_decimal():
    valid = FormalObligation(
        obligation_id="clip-scale-ok", family="clip", series_key="s",
        x_tokens=("0.1", "0.2"), y_tokens=("0.25", "0.15"), eps_str="1/10000000",
        bounds={"anchor": "0.0000001", "v_tokens": ("1", "2")})
    compiled = compile_formal_obligations((valid,))
    assert compiled.scale_power == 7
    assert compiled.scale_int == "10000000"
    assert any(line.startswith("example : ") and ":= thm_clip_" in line
               for line in compiled.lean_check_axioms_source.splitlines())
    bad = FormalObligation(
        obligation_id="clip-scale-bad", family="clip", series_key="s",
        x_tokens=("0.1", "0.2"), y_tokens=("0.25", "0.1"), eps_str="1/1000",
        bounds={"anchor": "1/3", "v_tokens": ("1", "2")})
    with pytest.raises(ValueError, match="^E_NONTERMINATING_DECIMAL_UNSUPPORTED$"):
        compile_formal_obligations((bad,))
