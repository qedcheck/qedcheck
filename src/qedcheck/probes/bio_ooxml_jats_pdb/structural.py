from decimal import Decimal, InvalidOperation
from fractions import Fraction
import gzip
from hashlib import sha256
import json
from statistics import median
from xml.etree import ElementTree as ET

from ...core.schema import EvidenceAtom, ForensicTier as Tier, SourceLocator

SOLVENT_RESNAMES = frozenset({"HOH", "DOD", "WAT"})
SMALL_CONTEXT_BUFFERS = frozenset({"HOH", "DOD", "WAT", "SO4", "PO4", "GOL", "EDO", "PEG", "DMS", "ACT"})
POLYMER = frozenset("ALA ARG ASN ASP CYS GLN GLU GLY HIS ILE LEU LYS MET PHE PRO SER THR TRP TYR VAL A C G U DA DC DG DT".split())
GLYCAN_RESNAMES = frozenset({"NAG", "NDG", "BMA", "MAN", "FUC", "FUL", "GAL", "SIA"})
METRICS = {"resolution": ("PDB-resolution", "EMDB-resolution"), "r_work": ("PDB-R",), "r_free": ("PDB-Rfree",),
           "clashscore": ("clashscore",), "rama_outliers": ("percent-rama-outliers",)}
AUTHOR_DEPOSITED = frozenset({"resolution", "r_work", "r_free"})


def rounding_interval(token):
    try:
        decimal = Decimal(token)
        if not decimal.is_finite():
            raise ValueError("A finite decimal token is required")
        decimals = -decimal.as_tuple().exponent
        half = Fraction(10) ** (-decimals) / 2
        value = Fraction(decimal)
        return value - half, value + half, decimals
    except (InvalidOperation, TypeError) as exc:
        raise ValueError("A finite decimal token is required") from exc


def _number(token):
    try:
        return Fraction(token)
    except (ValueError, TypeError, ZeroDivisionError):
        return None


def _as_int(value):
    try:
        return int(value) if value is not None and not isinstance(value, bool) else None
    except (TypeError, ValueError):
        return None


def _flag_y(value):
    if value is None or isinstance(value, bool):
        return "Y" if value is True else ("N" if value is False else None)
    token = str(value).strip().casefold()
    return "Y" if token in {"y", "yes", "true", "1"} else ("N" if token in {"n", "no", "false", "0"} else None)


def _as_list(value):
    return value if isinstance(value, list) else ([value] if isinstance(value, dict) else ())


def archived_metric(parsed, name):
    entry = parsed.get("entry", {})
    keys = METRICS.get(name, ())
    if name == "resolution" and "ELECTRON" in parsed.get("experimental_method", "").upper():
        keys = tuple(reversed(keys))
    return next((entry[k] for k in keys if k in entry and _number(entry[k]) is not None), None)


def _classify_residue(resname, *, seq, mogul_ignore, meta=None):
    comp_id = resname.upper()
    ccd_type = str((meta or {}).get("ccd_type") or "").upper()
    heavy = _as_int((meta or {}).get("atom_count_heavy"))
    has_valid_seq = seq is not None and str(seq).strip() not in {"", "."}
    if ("SACCHARIDE" in ccd_type and "LINKING" in ccd_type) or (not has_valid_seq and comp_id in GLYCAN_RESNAMES):
        return "glycan"
    if has_valid_seq or (not has_valid_seq and comp_id in POLYMER) or ("LINKING" in ccd_type and "SACCHARIDE" not in ccd_type and not has_valid_seq):
        return "polymer_linked"
    if comp_id in SOLVENT_RESNAMES or "SOLVENT" in ccd_type:
        return "solvent"
    return "ion" if (mogul_ignore or (heavy is not None and heavy <= 1)) else "nonpolymer"


def parse_wwpdb_validation_xml(raw_bytes, *, pdb_id="", emdb_id=None, filename="validation.xml"):
    raw = raw_bytes
    root = ET.fromstring(gzip.decompress(raw) if raw.startswith(b"\x1f\x8b") else raw)
    entry = next((dict(e.attrib) for e in root.iter() if e.tag.rsplit("}", 1)[-1] == "Entry"), {})
    reported_id = entry.get("pdbid", "")
    if pdb_id and reported_id and reported_id.casefold() != pdb_id.casefold():
        raise ValueError("Caller PDB accession does not match validation entry")
    pdb_id = (pdb_id or reported_id).upper()
    polymer, ligands, buffers = [], [], []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] != "ModelledSubgroup":
            continue
        a = elem.attrib
        resname, seq = a.get("resname", "").strip(), a.get("seq")
        mogul_ignore = "mogul-ignore" in a and a["mogul-ignore"].strip().casefold() not in {"no", "false", "0"}
        chem_class = _classify_residue(resname, seq=seq, mogul_ignore=mogul_ignore)
        q_score = next((a[k] for k in ("Q_score", "Q-score", "Qscore") if a.get(k) not in (None, "")), None)
        record = {
            "resname": resname, "chain": a.get("chain", ""), "resnum": a.get("resnum", ""),
            "icode": a.get("icode", "").strip(), "altcode": a.get("altcode", "").strip(),
            "model": a.get("model", "1"), "ent": a.get("ent", ""), "seq": seq, "said": a.get("said", ""),
            "mogul_ignore": mogul_ignore, "Q_score": q_score, "rscc": a.get("rscc"), "rsr": a.get("rsr"),
            "residue_inclusion": a.get("residue_inclusion"), "mogul_bonds_rmsz": a.get("mogul_bonds_rmsz"),
            "mogul_angles_rmsz": a.get("mogul_angles_rmsz"), "chemical_class": chem_class,
        }
        (polymer if chem_class == "polymer_linked" else buffers if chem_class == "solvent" else ligands).append(record)
    method = entry.get("experimental-method", entry.get("PDB-experimental-method", "")) or (
        "ELECTRON MICROSCOPY" if "EMDB-resolution" in entry else "X-RAY DIFFRACTION" if "PDB-R" in entry or "DCC_R" in entry else "UNKNOWN"
    )
    resolved_name = filename or (pdb_id.lower() + "_validation.xml" if pdb_id else "validation.xml")
    return {
        "pdb_id": pdb_id, "emdb_id": emdb_id, "entry": entry, "experimental_method": method,
        "source_sha256": sha256(raw).hexdigest(), "filename": resolved_name,
        "ligands": ligands, "polymer_residues": polymer, "buffer_residues": buffers,
    }


def _extract_res_value(node):
    if isinstance(node, dict):
        return next((v for k in ("valueOf_", "value", "resolution") if k in node and (v := _extract_res_value(node[k])) is not None), None)
    if isinstance(node, list):
        return next((v for item in node if (v := _extract_res_value(item)) is not None), None)
    text = "" if (node is None or isinstance(node, bool)) else str(node).strip()
    return text if text and _number(text) is not None else None


def _emdb_resolution(data):
    if not isinstance(data, dict):
        return None
    sdl = data.get("structure_determination_list")
    if isinstance(sdl, dict):
        for sd in _as_list(sdl.get("structure_determination")):
            for ip in _as_list(sd.get("image_processing")):
                fr = ip.get("final_reconstruction")
                if isinstance(fr, dict) and "resolution" in fr and (res := _extract_res_value(fr["resolution"])) is not None:
                    return res
    map_node = data.get("map") if isinstance(data.get("map"), dict) else {}
    for container in (map_node.get("em_3d_reconstruction"), data.get("em_3d_reconstruction")):
        for item in _as_list(container):
            if "resolution" in item and (res := _extract_res_value(item["resolution"])) is not None:
                return res
    proc = data.get("processing")
    candidates = [
        proc["final_reconstruction"].get("resolution") if isinstance(proc, dict) and isinstance(proc.get("final_reconstruction"), dict) else None,
        map_node.get("resolution"),
        data.get("resolution"),
    ]
    return next((res for cand in candidates if (res := _extract_res_value(cand)) is not None), None)


def parse_emdb_entry_json(raw_bytes, *, emdb_id=None, filename="emdb.json"):
    data = json.loads(raw_bytes) if isinstance(raw_bytes, (bytes, str)) else raw_bytes
    digest_bytes = (raw_bytes if isinstance(raw_bytes, bytes)
                    else raw_bytes.encode("utf-8") if isinstance(raw_bytes, str)
                    else json.dumps(data, sort_keys=True).encode("utf-8"))
    return {
        "emdb_id": emdb_id or (data.get("emdb_id") if isinstance(data, dict) else None),
        "data": data, "resolution": _emdb_resolution(data),
        "filename": filename, "source_sha256": sha256(digest_bytes).hexdigest(),
    }


def _merge_meta(target, source):
    if source.get("atom_count_heavy") is not None and target.get("atom_count_heavy") is None:
        target["atom_count_heavy"] = source["atom_count_heavy"]
    if source.get("ccd_type") and not target.get("ccd_type"):
        target["ccd_type"] = source["ccd_type"]
    if source.get("is_subject_of_investigation") is not None and target.get("is_subject_of_investigation") is None:
        target["is_subject_of_investigation"] = source["is_subject_of_investigation"]


def _index_nonpolymer_meta(nonpolymer_meta):
    by_comp, by_inst, by_said = {}, {}, {}
    if not nonpolymer_meta:
        return by_comp, by_inst, by_said
    data = json.loads(nonpolymer_meta) if isinstance(nonpolymer_meta, (bytes, str)) else nonpolymer_meta
    entities = data if isinstance(data, list) else []
    if isinstance(data, dict):
        entry = data.get("data", {}).get("entry", {}) if isinstance(data.get("data"), dict) else {}
        entities = (entry.get("nonpolymer_entities") if isinstance(entry.get("nonpolymer_entities"), list)
                    else data.get("nonpolymer_entities") if isinstance(data.get("nonpolymer_entities"), list)
                    else data.get("items") if isinstance(data.get("items"), list)
                    else [{"comp_id": str(v.get("comp_id") or k).strip().upper(), **v}
                          for k, v in data.items() if isinstance(v, dict) and k not in {"data", "entry"}])
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        npc = entity.get("nonpolymer_comp") if isinstance(entity.get("nonpolymer_comp"), dict) else {}
        chem = npc.get("chem_comp") if isinstance(npc.get("chem_comp"), dict) else (entity.get("chem_comp") if isinstance(entity.get("chem_comp"), dict) else entity)
        info = npc.get("rcsb_chem_comp_info") if isinstance(npc.get("rcsb_chem_comp_info"), dict) else (entity.get("rcsb_chem_comp_info") if isinstance(entity.get("rcsb_chem_comp_info"), dict) else entity)
        comp = str(chem.get("id") or entity.get("comp_id") or entity.get("resname") or "").strip().upper()
        base = {
            "atom_count_heavy": _as_int(info.get("atom_count_heavy", info.get("heavy_atom_count", entity.get("atom_count_heavy")))),
            "ccd_type": str(chem.get("type") or entity.get("ccd_type") or entity.get("type") or "").strip(),
            "is_subject_of_investigation": _flag_y(entity.get("is_subject_of_investigation")),
        }
        echain = str(entity.get("chain") or "").strip()
        eresnum = str(entity.get("resnum") or "").strip()
        esaid = str(entity.get("said") or "").strip()
        if comp and echain and eresnum:
            _merge_meta(by_inst.setdefault((comp, echain, eresnum), {}), base)
        if comp and esaid:
            _merge_meta(by_said.setdefault((comp, esaid), {}), base)
        if comp:
            comp_base = base if not (echain and eresnum) and not esaid else {k: v for k, v in base.items() if k != "is_subject_of_investigation"}
            _merge_meta(by_comp.setdefault(comp, {}), comp_base)
        for inst in entity.get("nonpolymer_entity_instances") or ():
            if not isinstance(inst, dict):
                continue
            ids = inst.get("rcsb_nonpolymer_entity_instance_container_identifiers") or {}
            scores = _as_list(inst.get("rcsb_nonpolymer_instance_validation_score"))
            subj = inst.get("is_subject_of_investigation")
            if subj is None:
                subj = next((s.get("is_subject_of_investigation") for s in scores if s.get("is_subject_of_investigation") is not None), None)
            icomp = str(ids.get("comp_id") or inst.get("comp_id") or comp).strip().upper()
            inst_subj = _flag_y(subj)
            rec = {**base, "is_subject_of_investigation": inst_subj if inst_subj is not None else base["is_subject_of_investigation"]}
            chain = str(ids.get("auth_asym_id") or inst.get("chain") or "").strip()
            resnum = str(ids.get("auth_seq_id") or inst.get("resnum") or "").strip()
            said = str(ids.get("asym_id") or inst.get("said") or "").strip()
            if icomp and chain and resnum:
                _merge_meta(by_inst.setdefault((icomp, chain, resnum), {}), rec)
            if icomp and said:
                _merge_meta(by_said.setdefault((icomp, said), {}), rec)
            if icomp:
                comp_rec = rec if not (chain and resnum) and not said else {k: v for k, v in rec.items() if k != "is_subject_of_investigation"}
                _merge_meta(by_comp.setdefault(icomp, {}), comp_rec)
    return by_comp, by_inst, by_said


def _resolve_meta(res, by_comp, by_inst, by_said):
    comp, merged = res["resname"].upper(), {}
    for src in (by_inst.get((comp, res.get("chain", ""), str(res.get("resnum", "")))),
                by_said.get((comp, res.get("said", ""))), by_comp.get(comp)):
        if src:
            _merge_meta(merged, src)
    return merged


def _experimental_role(comp_id, chem_class, meta, targets):
    if comp_id in targets:
        return "target"
    if chem_class == "glycan":
        return "context"
    if meta.get("is_subject_of_investigation") == "Y":
        return "cofactor" if chem_class == "ion" else "target"
    return "context" if (chem_class in {"ion", "solvent"} or comp_id in SMALL_CONTEXT_BUFFERS) else "unknown"


def _locator(parsed, raw=""):
    return SourceLocator(parsed["filename"], parsed["filename"], parsed["source_sha256"],
                         extractor_id="xml_attr_v1", coord="", raw_token=raw, series_key=parsed.get("pdb_id", ""))


def evaluate_structural_observations(parsed, *, rcsb_entry_json=None, emdb_entry_json=None,
                                     paper_table_claims=None, target_ligands=(), nonpolymer_meta=None):
    result = []
    resolution = _number(archived_metric(parsed, "resolution"))
    if resolution is None and emdb_entry_json:
        resolution = _number(emdb_entry_json.get("resolution"))

    def emit(kind, tier, metrics, detail):
        identity = json.dumps([parsed["source_sha256"], kind, metrics], sort_keys=True)
        payload = {"observation_kind": kind, "pdb_id": parsed["pdb_id"], "emdb_id": parsed.get("emdb_id"),
                   "experimental_method": parsed["experimental_method"],
                   "resolution_angstrom": str(resolution) if resolution is not None else None, "detail": detail}
        result.append(EvidenceAtom(sha256(identity.encode()).hexdigest(), kind, tier,
                                   (_locator(parsed),), metrics=metrics, basis="fact", payload=payload))

    if rcsb_entry_json:
        if rcsb_entry_json.get("rcsb_id", parsed["pdb_id"]).upper() != parsed["pdb_id"].upper():
            raise ValueError("RCSB entry accession does not match validation entry")
        history = rcsb_entry_json.get("pdbx_audit_revision_history", []) + rcsb_entry_json.get("pdbx_audit_revision_details", [])
        rcsb_digest = sha256(json.dumps(rcsb_entry_json, sort_keys=True).encode()).hexdigest()
        for revision in history:
            if "coordinate replacement" in json.dumps(revision).casefold():
                emit("COORDINATE_REVISION", Tier.T2_OFFICIAL_REVISION_OR_ERRATUM,
                     {"revision": revision, "rcsb_json_sha256": rcsb_digest},
                     "Archive explicitly records coordinate replacement.")
    for metric, claim in (paper_table_claims or {}).items():
        archived, recomputed = archived_metric(parsed, metric), metric in METRICS and metric not in AUTHOR_DEPOSITED
        kind = "GLOBAL_PERCENTILE_CONTEXT" if recomputed else "TABLE_VS_ARCHIVE"
        if archived is None:
            emit(kind, Tier.T0_NO_DATA_OR_EMPTY, {"metric": metric, "reported": claim}, "Archive metric unavailable.")
            continue
        try:
            low, high, _ = rounding_interval(claim)
        except ValueError:
            emit(kind, Tier.T0_NO_DATA_OR_EMPTY, {"metric": metric, "reported": claim}, "Claim is not a scalar decimal.")
            continue
        matches = low <= Fraction(archived) <= high
        tier = Tier.T1_NO_OBSERVABLE_ANOMALY if recomputed else (
            Tier.T3_EXPLAINED_BENIGN_PATTERN if matches else Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY)
        emit(kind, tier, {"metric": metric, "reported": claim, "archived": archived, "matches": matches,
                          "rounding_interval": [str(low), str(high)]},
             "Official archive context." if recomputed else "Author-deposited same-unit scalar comparison.")

    targets = {str(n).strip().upper() for n in target_ligands if str(n).strip()}
    by_comp, by_inst, by_said = _index_nonpolymer_meta(nonpolymer_meta)
    em = "ELECTRON" in parsed["experimental_method"].upper()
    keys, metric_name = (("Q_score", "Q-score", "Qscore"), "Q_score") if em else (("rscc",), "rscc")
    baseline_groups = {}
    for residue in parsed.get("polymer_residues", []):
        value = next((_number(residue.get(k)) for k in keys if _number(residue.get(k)) is not None), None)
        if value is not None and residue.get("chain"):
            baseline_groups.setdefault((residue["chain"], residue.get("model", "1")), []).append(value)

    grouped = {}
    candidates = list(parsed.get("ligands", [])) + [r for r in parsed.get("buffer_residues", []) if r.get("resname", "").upper() in targets]
    for lig in candidates:
        comp_id = lig["resname"].upper()
        meta = _resolve_meta(lig, by_comp, by_inst, by_said)
        chem_class = _classify_residue(comp_id, seq=lig.get("seq"), mogul_ignore=bool(lig.get("mogul_ignore")), meta=meta)
        if chem_class == "polymer_linked" or (chem_class == "solvent" and comp_id not in targets):
            continue
        role = _experimental_role(comp_id, chem_class, meta, targets)
        val = next((_number(lig.get(k)) for k in keys if _number(lig.get(k)) is not None), None)
        vals = baseline_groups.get((lig.get("chain"), lig.get("model", "1")), []) if lig.get("chain") else []
        baseline = median(vals) if vals else None
        flagged = bool(val is not None and baseline is not None and (not em or resolution is not None) and (
            (val < Fraction(".15") and resolution <= Fraction("3.8") and baseline - val >= Fraction(".25")) if em
            else (val < Fraction(".65") and baseline >= Fraction(".85") and baseline - val >= Fraction(".20"))
        ))
        grouped.setdefault((parsed["pdb_id"], comp_id, chem_class, role), []).append((val, baseline, len(vals), flagged, lig))

    for (pdb_id, comp_id, chem_class, role), items in sorted(grouped.items()):
        scored = [item for item in items if item[0] is not None]
        worst = min(scored, key=lambda x: (x[0], x[4].get("chain", ""), x[4].get("resnum", ""))) if scored else items[0]
        n_flagged, any_baseline = sum(1 for item in items if item[3]), any(item[1] is not None for item in items)
        tier = (Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY if n_flagged > 0 else Tier.T1_NO_OBSERVABLE_ANOMALY) if role == "target" else (
            Tier.T3_EXPLAINED_BENIGN_PATTERN if role == "context" and any_baseline and n_flagged == 0 else Tier.T1_NO_OBSERVABLE_ANOMALY)
        refs = [{"model": it[4].get("model", "1"), "chain": it[4].get("chain", ""), "resnum": it[4].get("resnum", ""),
                 "icode": it[4].get("icode", ""), "altcode": it[4].get("altcode", ""), "said": it[4].get("said", ""),
                 "value": str(it[0]) if it[0] is not None else None, "flagged": it[3]} for it in items]
        emit("CHAIN_CALIBRATED_DENSITY_OUTLIER", tier, {
            "pdb_id": pdb_id, "comp_id": comp_id, "chemical_class": chem_class, "experimental_role": role,
            "n_instances": len(items), "n_flagged": n_flagged, "worst_metric": metric_name,
            "worst_value": str(worst[0]) if worst[0] is not None else None,
            "baseline": str(worst[1]) if worst[1] is not None else None, "baseline_count": worst[2],
            "baseline_scope": "same_chain_and_model", "instance_refs": refs,
        }, "Chain-calibrated official density observation; no spatial pocket or intent inferred.")

    context = {k: v for k, v in parsed.get("entry", {}).items() if "percentile" in k or k.startswith("percent-")}
    if context:
        emit("GLOBAL_PERCENTILE_CONTEXT", Tier.T1_NO_OBSERVABLE_ANOMALY, context,
             "Official resolution-matched relative percentiles; percent-rama-outliers is a residue percentage.")
    return result
