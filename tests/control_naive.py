import argparse
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
from itertools import combinations
import json
import math
from pathlib import Path
import statistics
import sys
import tempfile
from xml.etree import ElementTree as ET
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "src")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from qedcheck import (EvidenceAtom, ForensicTier, FormalObligation, ProbeResult,
                           SourceLocator, certify_and_verify, ingest, probe)
from qedcheck.core.extractors import extract_token
from qedcheck.probes.bio_ooxml_jats_pdb import parse_wwpdb_validation_xml, parse_xlsx_bytes

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
FROZEN_DIGEST = "4009770d2367fc2368e31b71bbfed53dbbaf581c1b7c3996f483e64d4e8009f6"


def summary_check(values, reported_mean, reported_sd):
    if not values:
        return False
    floats = [float(value) for value in values]
    return (math.isclose(statistics.mean(floats), float(reported_mean), rel_tol=1e-5)
            and math.isclose(statistics.stdev(floats), float(reported_sd), rel_tol=1e-5)
            if len(floats) > 1 else math.isclose(statistics.mean(floats), float(reported_mean)))


def resolve_token(raw, locator):
    if locator.get("extractor_id", "ooxml_cell_v1") != "ooxml_cell_v1":
        raise ValueError("NAIVE_OOXML_ONLY")
    with ZipFile(BytesIO(raw)) as archive:
        root = ET.fromstring(archive.read(locator["member"]))
    for cell in root.iter():
        if cell.tag.rsplit("}", 1)[-1] == "c" and cell.get("r") == locator["coord"]:
            return next((node.text for node in cell if node.tag.rsplit("}", 1)[-1] == "v"), None)
    raise ValueError("NAIVE_CELL_MISSING")


def manifest_hash_only(manifest, artifacts):
    records = manifest.get("files", manifest.get("artifacts", []))
    if isinstance(records, dict):
        records = [{"name": name, **(record if isinstance(record, dict) else {"sha256": record})}
                   for name, record in records.items()]
    try:
        return all(sha256(artifacts[record["name"]]).hexdigest() == record["sha256"]
                   for record in records)
    except (KeyError, TypeError):
        return False


def run_naive_baseline(case_bundle):
    panels = []
    for workbook in case_bundle["workbooks"]:
        for sheet in workbook.sheets.values():
            columns = {}
            for cell in sheet.cells.values():
                if cell.is_numeric:
                    columns.setdefault(cell.col, {})[cell.row] = cell.raw_v
            for column, values in columns.items():
                panels.append((workbook.file_sha256, sheet.name, column, values, workbook.filename))
    flags = []
    for left, right in combinations(panels, 2):
        if left[:2] == right[:2]:
            continue
        shared = sorted(left[3].keys() & right[3].keys())
        if len(shared) >= 5 and all(left[3][row] == right[3][row] for row in shared):
            flags.append({"kind": "EXACT_DUPLICATE_COLUMN", "left": left[:3], "right": right[:3],
                          "left_file": left[4], "right_file": right[4]})
    for parsed in case_bundle["wwpdb"]:
        if "ELECTRON" not in parsed["experimental_method"].upper():
            continue
        for group in ("polymer_residues", "ligands", "buffer_residues"):
            for residue in parsed.get(group, []):
                for key in ("Qscore", "Q_score", "Q-score"):
                    try:
                        value = float(residue[key])
                    except (KeyError, TypeError, ValueError):
                        continue
                    if value < 0.7:
                        flags.append({"kind": "RAW_QSCORE", "residue": residue})
    return {"flags": flags, "negative_mutation_verified": False, "farkas_verified": False,
            "formal_replay_passed": False}


def _xlsx(sheets):
    output, book, relationships = BytesIO(), ET.Element("workbook", xmlns=NS), ET.Element("Relationships", xmlns=PKG)
    members = ET.SubElement(book, "sheets")
    with ZipFile(output, "w", ZIP_STORED) as archive:
        def write(name, data):
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            info.external_attr = 0
            info.compress_type = ZIP_STORED
            archive.writestr(info, data)
        for index, (name, cells) in enumerate(sheets.items(), 1):
            ET.SubElement(members, "sheet", name=name, sheetId=str(index), attrib={f"{{{REL}}}id": f"rId{index}"})
            ET.SubElement(relationships, "Relationship", Id=f"rId{index}", Type=REL + "/worksheet",
                          Target=f"/xl/worksheets/sheet{index}.xml")
            root = ET.Element("worksheet", xmlns=NS)
            data, rows = ET.SubElement(root, "sheetData"), {}
            for ref, payload in cells.items():
                token, formula, kind = payload if isinstance(payload, tuple) else (payload, None, "n")
                row = int("".join(c for c in ref if c.isdigit()))
                if row not in rows:
                    rows[row] = ET.SubElement(data, "row", r=str(row))
                cell = ET.SubElement(rows[row], "c", r=ref, t=kind)
                if formula is not None:
                    ET.SubElement(cell, "f").text = formula
                if kind == "inlineStr":
                    ET.SubElement(ET.SubElement(cell, "is"), "t").text = token
                elif token is not None:
                    ET.SubElement(cell, "v").text = token
            write(f"xl/worksheets/sheet{index}.xml", ET.tostring(root))
        write("xl/workbook.xml", ET.tostring(book))
        write("xl/_rels/workbook.xml.rels", ET.tostring(relationships))
    return output.getvalue()


def build_frozen_fixture():
    source_values = [".1", ".2", ".4", ".7", ".8", "1.1", "1.3", "1.6", "1.9", "2.2"]
    destination_values = [".1", ".35", ".25", *source_values[3:]]
    source, destination = {}, {}
    for row in range(2, 12):
        source[f"A{row}"], destination[f"A{row}"] = str(row - 1), str(row - 1)
        source[f"B{row}"], destination[f"B{row}"] = source_values[row - 2], destination_values[row - 2]
    left, right = {"B1": ("shared_construct", None, "inlineStr")}, {"E1": ("shared_construct", None, "inlineStr")}
    for row, value in enumerate([".21", ".53", ".32", ".74", ".43", ".95", ".64", ".86", ".17"], 2):
        left[f"A{row}"], right[f"D{row}"] = str(row), str(row)
        left[f"B{row}"], right[f"E{row}"] = value, value
    formula = {}
    for row, value in enumerate([".11", ".46", ".28", ".82", ".39", ".67", ".58"], 2):
        mean = (2 * Fraction(value) + row) / 3
        formula.update({f"B{row}": value, f"C{row}": value, f"D{row}": str(row),
                        f"E{row}": (str(float(mean)), f"AVERAGE(B{row}:D{row})", "n")})
    formula["F2"] = (formula["E2"][0], "E2", "n")
    root = ET.Element("wwPDB-validation-information")
    ET.SubElement(root, "Entry", pdbid="9SYN", attrib={"experimental-method": "ELECTRON MICROSCOPY",
        "EMDB-resolution": "3.20", "PDB-R": ".201", "PDB-Rfree": ".249", "relative-percentile-clashscore": "80"})
    for number in range(3):
        ET.SubElement(root, "ModelledSubgroup", resname="ALA", chain="A", model="1", resnum=str(number), Q_score=".12")
    ET.SubElement(root, "ModelledSubgroup", resname="LIG", chain="A", model="1", resnum="100", Q_score=".1")
    artifacts = {
        "case_ooxml_farkas_src.xlsx": _xlsx({"source": source}),
        "case_ooxml_farkas_dst.xlsx": _xlsx({"destination": destination}),
        "case_benign_shared_control.xlsx": _xlsx({"left": left, "right": right}),
        "case_formula_dup.xlsx": _xlsx({"replicates": formula}),
        "case_low_res_qscore.xml": ET.tostring(root),
        "case_article.nxml": b'<article><body><p>Protein Data Bank PDB 9SYN.</p><table-wrap id="t1"><label>Table 1</label><table><tr><th>Metric</th><th>9SYN</th></tr><tr><td>Rwork</td><td>0.18</td></tr></table></table-wrap></body></article>',
        "case_json_teardown.json": b'{"claims":[{"x":"0"},{"x":"1"},{"x":"2"}]}',
        "case_json_teardown.csv": b"x,y\n0,0\n1,2\n2,1\n",
    }
    digest = sha256(b"".join(name.encode() + b"\0" + artifacts[name] for name in sorted(artifacts))).hexdigest()
    books = [parse_xlsx_bytes(artifacts[name], name) for name in artifacts if name.endswith(".xlsx")]
    archive = parse_wwpdb_validation_xml(artifacts["case_low_res_qscore.xml"], pdb_id="9SYN")
    return {"artifacts": artifacts, "workbooks": books, "wwpdb": [archive], "held_fixed_digest": digest}


def build_manifest(artifacts):
    files = []
    for name, raw in artifacts.items():
        kind = ("ooxml" if name.endswith(".xlsx") else "jats" if name.endswith(".nxml")
                else "wwpdb_validation" if name.endswith(".xml") else "data")
        files.append({"name": name, "rel_path": name, "sha256": sha256(raw).hexdigest(), "kind": kind,
                      **({"pdb_id": "9SYN"} if name.endswith(".xml") else {})})
    return json.dumps({"schema": "qedcheck.corpus.v1", "files": files}, sort_keys=True).encode()


class JsonTeardownPack:
    pack_id = "json_teardown"

    def probe(self, corpus):
        src_name, dst_name = "case_json_teardown.json", "case_json_teardown.csv"
        src_raw, dst_raw = corpus.artifacts[src_name], corpus.artifacts[dst_name]
        src = tuple(SourceLocator(src_name, src_name, sha256(src_raw).hexdigest(), "json_pointer_v1",
                                  coord=f"/claims/{i}/x", series_key="sensor_calibration", raw_token=str(i)) for i in range(3))
        dst = tuple(SourceLocator(dst_name, dst_name, sha256(dst_raw).hexdigest(), "csv_rc_v1",
                                  coord=f"{i + 1}:1", series_key="sensor_calibration", raw_token=token)
                    for i, token in enumerate(("0", "2", "1")))
        obligations = tuple(FormalObligation("json-teardown:" + family, family, "sensor_calibration", src, dst,
            tuple(loc.raw_token for loc in src), tuple(loc.raw_token for loc in dst))
            for family in ("affine", "monotone_inversion"))
        atom = EvidenceAtom("json-teardown", "monotone_inversion", locators=src, dst_locators=dst, basis="fact")
        return ProbeResult(self.pack_id, (atom,), obligations)


def _grade_d4(exact_farkas_verified, formal_replay_passed, negative_mutation_verified):
    if not (exact_farkas_verified and formal_replay_passed and negative_mutation_verified):
        return ["D4 Farkas, formal replay, or negative mutation absent/failed"]
    return []


def evaluate_control_arm(case):
    baseline = run_naive_baseline(case)
    flags = baseline["flags"]
    columns = [flag for flag in flags if flag["kind"] == "EXACT_DUPLICATE_COLUMN"]
    defects = []
    if any(f["left_file"] == f["right_file"] == "case_benign_shared_control.xlsx" for f in columns):
        defects.append("D1 benign shared control flagged")
    if any(f["kind"] == "RAW_QSCORE" for f in flags):
        defects.append("D2 uncalibrated raw Q-score flagged")
    if any({f["left_file"], f["right_file"]} == {"case_ooxml_farkas_src.xlsx", "case_ooxml_farkas_dst.xlsx"}
           and f["left"][2] == f["right"][2] == "B" for f in columns):
        defects.append("D3 sparse perturbation reduced to exact duplicates")
    else:
        defects.append("D3 aligned sparse perturbation missed")
    defects.extend(_grade_d4(baseline["farkas_verified"], baseline.get("formal_replay_passed", False),
                             baseline["negative_mutation_verified"]))
    raw = case["artifacts"]["case_json_teardown.json"]
    try:
        resolve_token(raw, {"extractor_id": "json_pointer_v1", "coord": "/claims/0/x"})
    except ValueError:
        defects.append("D5 non-OOXML extractor unsupported")
    artifacts = dict(case["artifacts"])
    artifacts["case_json_teardown.json"] = raw.replace(b'"x":"2"', b'"x":"3"')
    if manifest_hash_only(json.loads(build_manifest(artifacts)), artifacts):
        defects.append("D6 hash-only checker lacks raw-token/formal parity")
    return defects


def _run_treatment_arm(case):
    corpus = ingest(case["artifacts"], manifest_bytes=build_manifest(case["artifacts"]))
    result = probe(corpus, extra_packs=(JsonTeardownPack(),))
    bio = next(pack for pack in result.metadata["packs"] if pack["pack_id"] == "bio_ooxml_jats_pdb")
    clearances = {item["mechanism"] for item in bio["metadata"]["benign_clearances"]}
    defects = []
    if not ({"SHARED_CONSTRUCT_CONTROL", "FORMULA_PLOT_MIRROR", "MONOTONIC_X_AXIS"} <= clearances):
        defects.append("D1 benign clearances missing")
    if any(atom.atom_kind in {"POCKET_DIFFERENTIAL_LIGAND", "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
           and atom.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for atom in result.atoms):
        defects.append("D2 uncalibrated raw Q-score flagged")
    if not any(atom.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER" for atom in result.atoms):
        defects.append("D2 chain-calibrated density observation missing")
    if not any(atom.atom_kind == "aligned_sparse_diff" and atom.metrics["diff_count"] == 2 for atom in result.atoms):
        defects.append("D3 aligned sparse perturbation missed")
    if not any(atom.atom_kind == "formula_linked_duplicate" for atom in result.atoms):
        defects.append("D3 formula-linked duplicate missed")
    if any(ob.family in {"benign", "benign_identity"} for ob in result.obligations):
        defects.append("B5 routine benign_identity obligation emitted")
    if extract_token(case["artifacts"]["case_json_teardown.json"],
                     {"extractor_id": "json_pointer_v1", "coord": "/claims/0/x"}) != "0":
        defects.append("D5 non-OOXML extractor failed")
    with tempfile.TemporaryDirectory(prefix="qedcheck-treat-") as tmp:
        out = Path(tmp) / "bundle"
        certified = certify_and_verify(corpus, result, mode="docker_formal", out_dir=out)
        certs = json.loads((out / "farkas_certificates.json").read_text(encoding="utf-8"))
        obligs = json.loads((out / "obligations.json").read_text(encoding="utf-8"))
        clr_json = json.loads((out / "clearances.json").read_text(encoding="utf-8"))
        if any(ob["family"] in {"benign", "benign_identity"} for ob in obligs) or not clr_json:
            defects.append("B5 clearances.json or benign obligation separation failed")
        exact_farkas_verified = bool(
            certs and obligs and certified.integrity_passed
            and certified.tier == ForensicTier.T6_DECLARED_MODELS_REFUTED
            and certified.details.get("revision_status") == "NONE"
            and certified.details.get("claim_outcomes"))
        formal_replay_passed = bool(
            certified.formal_verified and certified.details.get("formal_replay") == "PASS")
        negative_mutation_verified = certified.details.get("mutation") == "REJECTED"
        defects.extend(_grade_d4(exact_farkas_verified, formal_replay_passed, negative_mutation_verified))
        details = {
            "tier": certified.tier.value,
            "formal_replay": certified.details.get("formal_replay", ""),
            "mutation": certified.details.get("mutation", ""),
        }
    changed = dict(case["artifacts"])
    changed["case_json_teardown.json"] = changed["case_json_teardown.json"].replace(b'"x":"2"', b'"x":"3"')
    if certify_and_verify(ingest(changed, manifest_bytes=build_manifest(changed)), result).integrity_passed:
        defects.append("D6 tampered raw token was not rejected")
    return defects, details


def evaluate_treatment_arm(case):
    return _run_treatment_arm(case)[0]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm", choices=("control", "treatment"), required=True)
    args = parser.parse_args(argv)
    case = build_frozen_fixture()
    assert case["held_fixed_digest"] == FROZEN_DIGEST
    if args.arm == "control":
        defects = evaluate_control_arm(case)
        details = {"tier": "NAIVE", "formal_replay": "NOT_RUN", "mutation": "NOT_RUN"}
    else:
        defects, details = _run_treatment_arm(case)
    print(json.dumps({"arm": args.arm, "held_fixed_digest": case["held_fixed_digest"],
                      "status": "PASS" if not defects else "FAIL", "defects": defects,
                      **details}, sort_keys=True))
    return 0 if not defects else 1


if __name__ == "__main__":
    raise SystemExit(main())
