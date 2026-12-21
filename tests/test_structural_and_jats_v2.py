import json
import os
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from qedcheck.core.extractors import extract_token
from qedcheck.core.schema import ForensicTier
from qedcheck.probes.bio_ooxml_jats_pdb.jats import (
    correction_atoms,
    cross_check_jats_vs_tables,
    crossref_revision_atoms,
    parse_jats_xml,
)
from qedcheck.probes.bio_ooxml_jats_pdb.structural import (
    evaluate_structural_observations,
    parse_emdb_entry_json,
    parse_wwpdb_validation_xml,
)


def _xml_bytes(entry_attrs, subgroups):
    root = ET.Element("wwPDB-validation-information")
    ET.SubElement(root, "Entry", **entry_attrs)
    for sg in subgroups:
        ET.SubElement(root, "ModelledSubgroup", **sg)
    return ET.tostring(root)


def test_polymer_linked_vs_nonpolymer_ion_solvent_synthetic():
    raw = _xml_bytes(
        {
            "pdbid": "9TST",
            "experimental-method": "ELECTRON MICROSCOPY",
            "EMDB-resolution": "2.94",
            "relative-percentile-clashscore": "80",
        },
        [
            {"resname": "ALA", "chain": "A", "model": "1", "resnum": "1", "seq": "1", "Q_score": "0.70"},
            {"resname": "UNK", "chain": "A", "model": "1", "resnum": "2", "seq": "2", "Q_score": "0.02"},
            {"resname": "2MR", "chain": "A", "model": "1", "resnum": "3", "seq": "3", "Q_score": "0.55"},
            {"resname": "AYA", "chain": "A", "model": "1", "resnum": "4", "seq": "4", "Q_score": "0.50"},
            {"resname": "FME", "chain": "A", "model": "1", "resnum": "5", "seq": "5", "Q_score": "0.60"},
            {"resname": "HOH", "chain": "A", "model": "1", "resnum": "101", "seq": ".", "Q_score": "0.40"},
            {"resname": "K", "chain": "A", "model": "1", "resnum": "201", "seq": ".", "mogul-ignore": "yes", "Q-score": "0.05"},
            {"resname": "K", "chain": "A", "model": "1", "resnum": "202", "seq": ".", "mogul-ignore": "yes", "Q_score": "0.75"},
            {"resname": "CA", "chain": "B", "model": "1", "resnum": "301", "seq": ".", "Q_score": "0.40"},
            {"resname": "EIC", "chain": "A", "model": "1", "resnum": "401", "seq": ".", "Q_score": "0.08", "rsr": "0.2"},
        ],
    )
    parsed = parse_wwpdb_validation_xml(raw, pdb_id="9TST")
    polymer_names = {r["resname"] for r in parsed["polymer_residues"]}
    assert {"ALA", "UNK", "2MR", "AYA", "FME"} == polymer_names
    assert all(r["chemical_class"] == "polymer_linked" for r in parsed["polymer_residues"])
    assert {r["resname"] for r in parsed["buffer_residues"]} == {"HOH"}
    assert parsed["buffer_residues"][0]["chemical_class"] == "solvent"
    assert not (polymer_names & {r["resname"] for r in parsed["ligands"]})

    meta = {
        "CA": {"atom_count_heavy": 1},
        "K": {"atom_count_heavy": 1, "is_subject_of_investigation": "Y"},
    }
    atoms = evaluate_structural_observations(parsed, nonpolymer_meta=meta)
    assert not any(a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for a in atoms)
    density = {a.metrics["comp_id"]: a for a in atoms if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert set(density) == {"CA", "EIC", "K"}
    assert density["K"].metrics["chemical_class"] == "ion"
    assert density["K"].metrics["experimental_role"] == "cofactor"
    assert density["K"].metrics["n_instances"] == 2
    assert density["K"].metrics["n_flagged"] == 1
    assert density["K"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY
    assert density["CA"].metrics["chemical_class"] == "ion"
    assert density["CA"].metrics["experimental_role"] == "context"
    assert density["CA"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY
    assert density["EIC"].metrics["experimental_role"] == "unknown"
    assert density["EIC"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY
    required_keys = {
        "pdb_id", "comp_id", "chemical_class", "experimental_role",
        "n_instances", "n_flagged", "worst_metric", "worst_value",
        "baseline", "baseline_count", "instance_refs",
    }
    assert required_keys <= set(density["K"].metrics)


def test_target_ion_xray_claims_and_revision_preservation():
    raw = _xml_bytes(
        {"pdbid": "9ION", "experimental-method": "ELECTRON MICROSCOPY", "EMDB-resolution": "3.16",
         "relative-percentile-clashscore": "90"},
        [
            {"resname": "ALA", "chain": "A", "resnum": "1", "Q_score": "0.70"},
            {"resname": "ALA", "chain": "A", "resnum": "2", "Q_score": "0.72"},
            {"resname": "K", "chain": "A", "resnum": "402", "seq": ".", "mogul-ignore": "yes", "Q_score": "0.08"},
            {"resname": "EIC", "chain": "A", "resnum": "401", "seq": ".", "Q_score": "0.66"},
        ],
    )
    parsed = parse_wwpdb_validation_xml(raw, pdb_id="9ION")
    atoms = evaluate_structural_observations(
        parsed,
        rcsb_entry_json={"rcsb_id": "9ION", "pdbx_audit_revision_history": [{"description": "Coordinate replacement"}]},
        paper_table_claims={"resolution": "3.16", "clashscore": "5.0"},
        target_ligands=("k",),
        nonpolymer_meta={
            "data": {"entry": {"nonpolymer_entities": [{
                "nonpolymer_comp": {
                    "chem_comp": {"id": "EIC", "type": "NON-POLYMER"},
                    "rcsb_chem_comp_info": {"atom_count_heavy": 20},
                },
                "nonpolymer_entity_instances": [{
                    "rcsb_nonpolymer_entity_instance_container_identifiers": {"comp_id": "EIC", "auth_asym_id": "A", "auth_seq_id": 401},
                    "rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "Y"}],
                }],
            }]}}
        },
    )
    assert not any(a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for a in atoms)
    by_kind = {a.atom_kind: a for a in atoms if a.atom_kind != "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert by_kind["COORDINATE_REVISION"].tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert by_kind["TABLE_VS_ARCHIVE"].tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN
    assert by_kind["GLOBAL_PERCENTILE_CONTEXT"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY
    density = {a.metrics["comp_id"]: a for a in atoms if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert density["K"].metrics["chemical_class"] == "ion"
    assert density["K"].metrics["experimental_role"] == "target"
    assert density["K"].tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
    assert density["EIC"].metrics["experimental_role"] == "target"
    assert density["EIC"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY

    xray = parse_wwpdb_validation_xml(_xml_bytes(
        {"pdbid": "8XRY", "experimental-method": "X-RAY DIFFRACTION", "PDB-resolution": "1.9", "PDB-R": "0.18"},
        [{"resname": "ALA", "chain": "A", "resnum": "1", "rscc": "0.95"},
         {"resname": "SO4", "chain": "A", "resnum": "201", "seq": ".", "rscc": "0.90"}],
    ), pdb_id="8XRY")
    x_atoms = evaluate_structural_observations(xray, paper_table_claims={"r_work": "0.25"})
    assert any(a.atom_kind == "TABLE_VS_ARCHIVE" and a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY for a in x_atoms)
    so4 = next(a for a in x_atoms if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER")
    assert so4.metrics["experimental_role"] == "context"
    assert so4.tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN


def test_emdb_explicit_schema_resolution_ignores_decoys():
    decoy_payload = {
        "interpretation": {"modelling": [{"resolution": "0.85"}]},
        "sample": {"supramolecule": {"resolution": "1.11"}},
        "structure_determination_list": {
            "structure_determination": [{
                "image_processing": [{
                    "final_reconstruction": {
                        "resolution": {"res_type": "BY AUTHOR", "units": "Å", "valueOf_": "3.16"}
                    }
                }]
            }]
        },
    }
    parsed = parse_emdb_entry_json(json.dumps(decoy_payload).encode("utf-8"), emdb_id="EMD-50741")
    assert parsed["resolution"] == "3.16"
    only_decoy = parse_emdb_entry_json({"interpretation": {"resolution": "1.20"}})
    assert only_decoy["resolution"] is None
    alt_schema = parse_emdb_entry_json({"map": {"em_3d_reconstruction": [{"resolution": "2.75"}]}})
    assert alt_schema["resolution"] == "2.75"


def test_jats_revisions_crossref_spans_and_pdb_regex():
    nxml = b"""<article xmlns:xlink="http://www.w3.org/1999/xlink">
      <front><article-meta>
        <article-id pub-id-type="doi">10.1038/example-paper</article-id>
        <related-article related-article-type="retraction-forward" xlink:href="10.1038/ret"/>
        <related-article related-article-type="retracted-article" xlink:href="10.1038/orig"/>
        <related-article related-article-type="expression-of-concern" xlink:href="10.1038/eoc"/>
        <related-article related-article-type="corrected-article" xlink:href="10.1038/cor1"/>
        <related-article related-article-type="erratum" xlink:href="10.1038/err"/>
        <related-article related-article-type="companion" xlink:href="10.1038/nv"/>
      </article-meta></front>
      <body>
        <p>Protein Data Bank coordinates deposited in 2024 under PDB 9FT7 and 8PW5 (released 2023, prior 1998).</p>
        <table-wrap id="t1"><label>Table 1</label>
          <caption><p>Refinement statistics.</p></caption>
          <table>
            <thead>
              <tr><th rowspan="2">Group</th><th rowspan="2">Metric</th><th colspan="2">Cryo-EM Structures</th></tr>
              <tr><th>8ABC</th><th>9XYZ</th></tr>
            </thead>
            <tbody>
              <tr><td rowspan="2">Refinement</td><td>Rwork</td><td>0.18</td><td>0.21</td></tr>
              <tr><td>Rfree</td><td>0.22</td><td>0.25</td></tr>
            </tbody>
          </table>
        </table-wrap>
      </body>
    </article>"""
    parsed = parse_jats_xml(nxml)
    assert parsed["pdb_ids"] == ["8PW5", "9FT7"]
    assert all(yr not in parsed["pdb_ids"] for yr in ("2024", "2023", "1998"))

    catoms = correction_atoms(parsed)
    assert len(catoms) == 5
    assert all(a.tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM for a in catoms)
    assert {a.metrics["event_type"] for a in catoms} == {"RETRACTION", "EOC", "CORRECTION"}
    assert {a.payload["event_type"] for a in catoms} == {"RETRACTION", "EOC", "CORRECTION"}

    rows = parsed["tables"][0]["rows"]
    assert rows[1] == ["", "", "8ABC", "9XYZ"]
    assert rows[2] == ["Refinement", "Rwork", "0.18", "0.21"]
    assert rows[3] == ["", "Rfree", "0.22", "0.25"]
    wwpdb_9xyz = parse_wwpdb_validation_xml(
        _xml_bytes({"pdbid": "9XYZ", "PDB-R": "0.210", "PDB-Rfree": "0.250"}, []), pdb_id="9XYZ"
    )
    checks = cross_check_jats_vs_tables(parsed, wwpdb_parsed=wwpdb_9xyz)
    assert len(checks) == 2
    assert {c.metrics["reported"] for c in checks} == {"0.21", "0.25"}
    assert all(c.tier == ForensicTier.T3_EXPLAINED_BENIGN_PATTERN for c in checks)

    cr_raw = json.dumps({
        "status": "ok",
        "message": {
            "DOI": "10.1000/demo-struct-01",
            "updated-by": [{
                "DOI": "10.1000/demo-corr-01",
                "type": "correction",
                "label": "Correction",
                "updated": {"date-parts": [[2025, 1, 15]], "timestamp": 1736899200000},
            }],
        },
    }).encode("utf-8")
    cr_atoms = crossref_revision_atoms(cr_raw, filename="crossref.json")
    assert len(cr_atoms) == 1
    assert cr_atoms[0].tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert cr_atoms[0].metrics["event_type"] == "CORRECTION"
    assert cr_atoms[0].locators[0].extractor_id == "json_pointer_v1"
    assert cr_atoms[0].locators[0].coord == "/message/updated-by/0/DOI"
    assert cr_atoms[0].locators[0].raw_token == "10.1000/demo-corr-01"
    assert extract_token(cr_raw, cr_atoms[0].locators[0]) == cr_atoms[0].locators[0].raw_token

    fallback_raw = json.dumps({"DOI": "10.1/a", "updates": [{"type": "retraction", "timestamp": 1700000000}]}).encode("utf-8")
    fallback_atoms = crossref_revision_atoms(fallback_raw)
    assert len(fallback_atoms) == 1
    assert fallback_atoms[0].tier == ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM
    assert fallback_atoms[0].metrics["event_type"] == "RETRACTION"
    assert fallback_atoms[0].locators[0].coord == "/updates/0/type"
    assert extract_token(fallback_raw, fallback_atoms[0].locators[0]) == fallback_atoms[0].locators[0].raw_token == "retraction"


def test_instance_subject_flag_N_not_overwritten_by_sibling_Y():
    raw = _xml_bytes(
        {"pdbid": "9MIX", "experimental-method": "X-RAY DIFFRACTION", "PDB-resolution": "2.0"},
        [
            {"resname": "ALA", "chain": "A", "resnum": "1", "rscc": "0.95"},
            {"resname": "ALA", "chain": "A", "resnum": "2", "rscc": "0.95"},
            {"resname": "LIG", "chain": "A", "resnum": "101", "seq": ".", "rscc": "0.95"},
            {"resname": "LIG", "chain": "A", "resnum": "102", "seq": ".", "rscc": "0.10"},
        ],
    )
    parsed = parse_wwpdb_validation_xml(raw, pdb_id="9MIX")
    meta = {
        "data": {"entry": {"nonpolymer_entities": [{
            "nonpolymer_comp": {
                "chem_comp": {"id": "LIG", "type": "NON-POLYMER"},
                "rcsb_chem_comp_info": {"atom_count_heavy": 18},
            },
            "nonpolymer_entity_instances": [
                {
                    "rcsb_nonpolymer_entity_instance_container_identifiers": {
                        "comp_id": "LIG", "auth_asym_id": "A", "auth_seq_id": 101,
                    },
                    "rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "Y"}],
                },
                {
                    "rcsb_nonpolymer_entity_instance_container_identifiers": {
                        "comp_id": "LIG", "auth_asym_id": "A", "auth_seq_id": 102,
                    },
                    "rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "N"}],
                },
            ],
        }]}}
    }
    atoms = evaluate_structural_observations(parsed, nonpolymer_meta=meta)
    assert not any(a.tier in {ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE, ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY} for a in atoms)
    by_role = {a.metrics["experimental_role"]: a for a in atoms if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert set(by_role) == {"target", "unknown"}
    assert by_role["target"].metrics["n_instances"] == 1
    assert by_role["target"].metrics["n_flagged"] == 0
    assert by_role["target"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY
    assert by_role["unknown"].metrics["n_instances"] == 1
    assert by_role["unknown"].metrics["n_flagged"] == 1
    assert by_role["unknown"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY


def test_glycan_context_suppression_target_override_and_free_saccharide_t5():
    raw = _xml_bytes(
        {"pdbid": "6KZO", "experimental-method": "ELECTRON MICROSCOPY", "EMDB-resolution": "3.0"},
        [
            {"resname": "ALA", "chain": "A", "resnum": "1", "seq": "1", "Q_score": "0.50"},
            {"resname": "ALA", "chain": "A", "resnum": "2", "seq": "2", "Q_score": "0.52"},
            {"resname": "ALA", "chain": "A", "resnum": "3", "seq": "3", "Q_score": "0.54"},
            {"resname": "NAG", "chain": "A", "resnum": "501", "seq": ".", "Q_score": "0.04"},
            {"resname": "BGC", "chain": "A", "resnum": "502", "seq": ".", "Q_score": "0.04"},
        ],
    )
    parsed = parse_wwpdb_validation_xml(raw, pdb_id="6KZO")
    meta = {
        "data": {"entry": {"nonpolymer_entities": [
            {
                "nonpolymer_comp": {
                    "chem_comp": {"id": "NAG", "type": "D-saccharide, beta linking"},
                    "rcsb_chem_comp_info": {"atom_count_heavy": 14},
                },
                "nonpolymer_entity_instances": [{
                    "rcsb_nonpolymer_entity_instance_container_identifiers": {
                        "comp_id": "NAG", "auth_asym_id": "A", "auth_seq_id": 501,
                    },
                    "rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "Y"}],
                }],
            },
            {
                "nonpolymer_comp": {
                    "chem_comp": {"id": "BGC", "type": "D-saccharide"},
                    "rcsb_chem_comp_info": {"atom_count_heavy": 12},
                },
                "nonpolymer_entity_instances": [{
                    "rcsb_nonpolymer_entity_instance_container_identifiers": {
                        "comp_id": "BGC", "auth_asym_id": "A", "auth_seq_id": 502,
                    },
                    "rcsb_nonpolymer_instance_validation_score": [{"is_subject_of_investigation": "Y"}],
                }],
            },
        ]}}
    }

    atoms = evaluate_structural_observations(parsed, nonpolymer_meta=meta)
    density = {a.metrics["comp_id"]: a for a in atoms if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert density["NAG"].metrics["chemical_class"] == "glycan"
    assert density["NAG"].metrics["experimental_role"] == "context"
    assert density["NAG"].metrics["n_flagged"] == 1
    assert density["NAG"].metrics["baseline"] == "13/25"
    assert density["NAG"].tier == ForensicTier.T1_NO_OBSERVABLE_ANOMALY

    assert density["BGC"].metrics["chemical_class"] == "nonpolymer"
    assert density["BGC"].metrics["experimental_role"] == "target"
    assert density["BGC"].metrics["n_flagged"] == 1
    assert density["BGC"].tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY

    targeted = evaluate_structural_observations(parsed, target_ligands=("NAG",), nonpolymer_meta=meta)
    t_density = {a.metrics["comp_id"]: a for a in targeted if a.atom_kind == "CHAIN_CALIBRATED_DENSITY_OUTLIER"}
    assert t_density["NAG"].metrics["chemical_class"] == "glycan"
    assert t_density["NAG"].metrics["experimental_role"] == "target"
    assert t_density["NAG"].metrics["n_flagged"] == 1
    assert t_density["NAG"].tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
