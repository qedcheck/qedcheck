from collections.abc import Mapping
from hashlib import sha256
import json
from pathlib import PurePosixPath
from typing import Any
from xml.etree import ElementTree as ET
import zipfile
import zlib

from ...core.manifest import _infer_kind, normalize_manifest_dict
from ...core.schema import EvidenceAtom, ForensicTier as Tier, ProbeResult, RevisionStatus
from .jats import (_revision_event_type, correction_atoms, cross_check_jats_vs_tables,
                   crossref_revision_atoms, parse_jats_xml)
from .lowering import evidence_from_tabular, lower_obligations
from .ooxml import parse_xlsx_bytes
from .structural import (evaluate_structural_observations, parse_emdb_entry_json,
                         parse_wwpdb_validation_xml)
from .tabular import (scan_aligned_sparse_diffs, scan_formula_cache_conflicts,
                      scan_formula_linked_duplicates)

_PARSE_ERRORS = (zipfile.BadZipFile, ET.ParseError, KeyError, ValueError,
                 UnicodeDecodeError, OSError, TypeError, EOFError, zlib.error, AttributeError)
_REV_ORDER = (RevisionStatus.RETRACTED, RevisionStatus.EOC, RevisionStatus.CORRECTED, RevisionStatus.OTHER)
_REV_KEYWORDS = ("correct", "errat", "corrigend", "addend", "retract", "withdraw",
                 "concern", "eoc", "updated-by", "updates", "official_update", "is-replaced-by")
_BIO_EXTS = (".xlsx", ".xlsm", ".docx", ".xml", ".xml.gz", ".nxml", ".jats", ".cif", ".pdb")
_BIO_KINDS = frozenset({"ooxml", "jats", "wwpdb_validation", "rcsb_entry", "rcsb_nonpolymer", "emdb_entry", "crossref_metadata"})


def _raw_file_extras(manifest: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    source = manifest.get("files", manifest.get("artifacts", {}))
    extras: dict[str, dict[str, Any]] = {}
    if isinstance(source, Mapping):
        for key, item in source.items():
            if isinstance(item, Mapping):
                rp = str(item.get("rel_path") or item.get("name") or key)
                extras[rp] = dict(item)
    elif isinstance(source, list):
        for item in source:
            if isinstance(item, Mapping):
                rp = str(item.get("rel_path") or item.get("name") or "")
                if rp:
                    extras[rp] = dict(item)
    return extras


def _records_and_manifest(corpus):
    raw_extras = _raw_file_extras(corpus.manifest) if corpus.manifest else {}
    normalized = (normalize_manifest_dict(corpus.manifest) if corpus.manifest
                  else {"files": [], "papers": [], "relations": [], "acquisition": []})
    papers_by_doi = {str(p.get("doi") or "").strip().casefold(): p for p in normalized.get("papers", ()) if p.get("doi")}
    records, known = [], set()
    for item in normalized.get("files", ()):
        rec = dict(item)
        rp = rec["rel_path"]
        known.add(rp)
        extra, prov = raw_extras.get(rp, {}), rec.get("provenance") or {}
        paper = papers_by_doi.get(str(rec.get("paper_doi") or "").strip().casefold(), {})
        for key in ("target_ligands", "paper_table_claims", "pdb_id", "emdb_id"):
            if key not in rec or not rec[key]:
                val = extra.get(key) or prov.get(key) or paper.get(key)
                if val:
                    rec[key] = val
        if not rec.get("pdb_id") and rec.get("pdb_ids"):
            rec["pdb_id"] = rec["pdb_ids"][0]
        if not rec.get("emdb_id") and rec.get("emdb_ids"):
            rec["emdb_id"] = rec["emdb_ids"][0]
        if not rec.get("kind"):
            rec["kind"] = _infer_kind(rp) or "unknown"
        records.append(rec)
    for name in sorted(corpus.artifacts.keys() - known):
        records.append({"name": name, "rel_path": name, "kind": _infer_kind(name) or "unknown",
                        "paper_doi": "", "pdb_ids": [], "emdb_ids": [], "provenance": {}})
    return [r for r in records if r["name"] in corpus.artifacts], normalized


def _obstacle(name, exc):
    identity = sha256((name + type(exc).__name__ + str(exc)).encode()).hexdigest()
    return EvidenceAtom(identity, "PROBE_ENVIRONMENT_OBSTACLE", Tier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE,
                        metrics={"artifact": name, "error": type(exc).__name__}, basis="fact",
                        payload={"error": str(exc)})


def _corroborated_atoms(source_ref: str, raw: bytes) -> list[EvidenceAtom]:
    lower, stripped = source_ref.casefold(), raw.lstrip()
    try:
        if lower.endswith(".json") or stripped.startswith((b"{", b"[")):
            return crossref_revision_atoms(raw, filename=source_ref, file_sha256=sha256(raw).hexdigest())
        if lower.endswith((".xml", ".nxml")) or stripped.startswith(b"<"):
            return correction_atoms(parse_jats_xml(raw, filename=source_ref))
    except _PARSE_ERRORS:
        return []
    return []


def _matches_corroborated(cand: EvidenceAtom, ev_type: str, subj_cf: str, target_cf: str) -> bool:
    cand_ev = str(cand.metrics.get("event_type") or cand.payload.get("event_type") or "").strip().upper()
    if cand_ev != ev_type:
        return False
    c_targets = {str(v).strip().casefold() for v in (cand.metrics.get("target_doi"), cand.metrics.get("href"), cand.payload.get("target_doi")) if str(v or "").strip()}
    c_sources = {str(v).strip().casefold() for v in (cand.metrics.get("source_doi"), cand.payload.get("doi")) if str(v or "").strip()}
    c_all = c_targets | c_sources
    if not c_all:
        return False
    if subj_cf and target_cf and c_sources and c_targets:
        return (target_cf in c_targets and subj_cf in c_sources) or (subj_cf in c_targets and target_cf in c_sources)
    if target_cf and c_targets:
        return target_cf in c_targets or (bool(subj_cf) and subj_cf in c_targets and target_cf in c_all)
    if subj_cf and c_sources:
        return subj_cf in c_sources and (not target_cf or target_cf in c_all)
    return (bool(target_cf) and target_cf in c_all) or (bool(subj_cf) and subj_cf in c_all)


def _relation_revision_atoms(relations, seen_keys, artifacts):
    atoms, cache = [], {}
    for rel in relations:
        pred = str(rel.get("predicate") or "")
        etype_raw = str(rel.get("event_type") or "")
        if not any(tok in f"{pred} {etype_raw}".casefold() for tok in _REV_KEYWORDS):
            continue
        source_ref = str(rel.get("source_ref") or "").strip()
        if not source_ref or source_ref not in artifacts:
            continue
        ev_type = _revision_event_type(etype_raw or pred)
        target, subj = str(rel.get("object") or "").strip(), str(rel.get("subject") or "").strip()
        key = (target.casefold(), ev_type)
        if key in seen_keys:
            continue
        if source_ref not in cache:
            cache[source_ref] = _corroborated_atoms(source_ref, artifacts[source_ref])
        matches = [ca for ca in cache[source_ref] if _matches_corroborated(ca, ev_type, subj.casefold(), target.casefold())]
        if not matches:
            continue
        seen_keys.add(key)
        locs = tuple(dict.fromkeys(loc for ca in matches for loc in ca.locators))
        metrics = {"source": "manifest_relation", "relation": pred, "type": etype_raw, "event_type": ev_type,
                   "target_doi": target, "source_doi": subj, "source_ref": source_ref}
        payload = {"doi": subj, "target_doi": target, "event_type": ev_type, "relation": pred,
                   "source": "manifest_relation", "filename": source_ref}
        identity = sha256(json.dumps(metrics, sort_keys=True).encode("utf-8")).hexdigest()
        atoms.append(EvidenceAtom(identity, "OFFICIAL_CORRECTION", Tier.T2_OFFICIAL_REVISION_OR_ERRATUM,
                                  locators=locs, metrics=metrics, basis="fact", payload=payload))
    return atoms


def _summarize_revisions(atoms):
    statuses, events = set(), []
    for atom in atoms:
        if atom.tier != Tier.T2_OFFICIAL_REVISION_OR_ERRATUM:
            continue
        if atom.atom_kind == "COORDINATE_REVISION":
            ev_type = "CORRECTION"
            rev = RevisionStatus.CORRECTED
        else:
            ev_type = str(atom.metrics.get("event_type") or "").upper()
            rev = {"RETRACTION": RevisionStatus.RETRACTED, "EOC": RevisionStatus.EOC,
                   "CORRECTION": RevisionStatus.CORRECTED, "OTHER": RevisionStatus.OTHER}.get(ev_type)
            if rev is None:
                text = f"{ev_type} {atom.metrics.get('relation', '')} {atom.metrics.get('type', '')}".casefold()
                rev = (RevisionStatus.RETRACTED if "retract" in text or "withdraw" in text
                       else RevisionStatus.EOC if "concern" in text or "eoc" in text
                       else RevisionStatus.CORRECTED if any(k in text for k in ("correct", "errat", "corrigend", "addend"))
                       else RevisionStatus.OTHER)
        statuses.add(rev)
        events.append({
            "atom_id": atom.atom_id, "atom_kind": atom.atom_kind, "event_type": ev_type or "OTHER",
            "source": atom.metrics.get("source", atom.payload.get("source", "")),
            "source_doi": atom.metrics.get("source_doi", atom.payload.get("doi", "")),
            "target_doi": atom.metrics.get("target_doi", atom.metrics.get("href", "")),
            "relation": atom.metrics.get("relation", ""),
            "filename": atom.payload.get("filename", atom.metrics.get("source_ref", "")),
        })
    status = next((s for s in _REV_ORDER if s in statuses), RevisionStatus.NONE)
    return status, events


def _modality_tiers(books, sparse, duplicates, conflicts, clearances, structural, jats, corrections):
    tabular = (Tier.T0_NO_DATA_OR_EMPTY if not books else
               Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY if sparse or duplicates or conflicts else
               Tier.T3_EXPLAINED_BENIGN_PATTERN if clearances else Tier.T1_NO_OBSERVABLE_ANOMALY)
    structural_tier = Tier.T0_NO_DATA_OR_EMPTY
    for atom in structural:
        if atom.tier == Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY:
            structural_tier = atom.tier
            break
        if atom.tier == Tier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE:
            structural_tier = atom.tier
        elif atom.tier == Tier.T2_OFFICIAL_REVISION_OR_ERRATUM and structural_tier != Tier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE:
            structural_tier = atom.tier
        elif structural_tier == Tier.T0_NO_DATA_OR_EMPTY:
            structural_tier = atom.tier
    jats_tier = (Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY if any(atom.tier == Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY for atom in jats)
                 else Tier.T2_OFFICIAL_REVISION_OR_ERRATUM if corrections else
                 Tier.T3_EXPLAINED_BENIGN_PATTERN if jats else Tier.T0_NO_DATA_OR_EMPTY)
    return {"ooxml_tabular": tabular.value, "structural_bio": structural_tier.value, "jats_text": jats_tier.value}


class BioOoxmlJatsPdbProbePack:
    pack_id = "bio_ooxml_jats_pdb"

    def supports_corpus(self, corpus: Any) -> bool:
        manifest = corpus.manifest if isinstance(corpus.manifest, Mapping) else {}
        if manifest.get("relations"):
            return True
        files = manifest.get("files")
        if isinstance(files, list) and any(isinstance(f, Mapping) and f.get("kind") in _BIO_KINDS for f in files):
            return True
        for rel_path in corpus.artifacts:
            n = PurePosixPath(rel_path).name.casefold()
            if (n.endswith(_BIO_EXTS)
                    or (n.startswith(("crossref", "pubpeer", "retraction")) and n.endswith(".json"))
                    or n.endswith(("_entry.json", "_nonpolymer.json", "_crossref.json", "_crossref_updates.json"))
                    or (n.startswith("emd-") and n.endswith(".json"))):
                return True
        return False

    def probe(self, corpus):
        if not corpus.artifacts:
            atom = EvidenceAtom("empty-corpus", "EMPTY_CORPUS", Tier.T0_NO_DATA_OR_EMPTY, basis="fact")
            return ProbeResult(self.pack_id, (atom,), metadata={
                "tier": Tier.T0_NO_DATA_OR_EMPTY.value, "benign_clearances": [],
                "revision_status": RevisionStatus.NONE.value, "official_events": []})
        records, normalized = _records_and_manifest(corpus)
        atoms, books, archives, entries, nonpolymers, emdb, corrections = [], [], [], {}, {}, {}, []
        book_dois: dict[str, str] = {}
        for record in records:
            name, kind, raw = record["name"], record["kind"], corpus.artifacts[record["name"]]
            try:
                if kind == "ooxml":
                    books.append(parse_xlsx_bytes(raw, name))
                    book_dois[name] = str(record.get("paper_doi") or "").strip().casefold()
                elif kind == "rcsb_entry":
                    data = json.loads(raw)
                    if not isinstance(data, dict):
                        raise ValueError("E_INVALID_RCSB_ENTRY_JSON")
                    for pid in {*(str(x).upper() for x in record.get("pdb_ids", ())),
                                str(record.get("pdb_id") or data.get("rcsb_id") or "").upper()} - {""}:
                        entries[pid] = data
                elif kind == "rcsb_nonpolymer":
                    data = json.loads(raw)
                    if not isinstance(data, dict):
                        raise ValueError("E_INVALID_RCSB_NONPOLYMER_JSON")
                    data_node = data.get("data")
                    entry_node = data_node.get("entry") if isinstance(data_node, dict) else None
                    gql_id = entry_node.get("rcsb_id") if isinstance(entry_node, dict) else ""
                    pids = {*(str(x).upper() for x in record.get("pdb_ids", ())),
                            str(record.get("pdb_id") or gql_id or name.split("_", 1)[0]).upper()} - {""}
                    for pid in pids:
                        nonpolymers[pid] = data
                elif kind == "emdb_entry":
                    data = parse_emdb_entry_json(raw, emdb_id=record.get("emdb_id"), filename=name)
                    for pid in {*(str(x).upper() for x in record.get("pdb_ids", ())), str(record.get("pdb_id") or "").upper()} - {""}:
                        emdb[pid] = data
                    for eid in {*(str(x).upper() for x in record.get("emdb_ids", ())), str(record.get("emdb_id") or data.get("emdb_id") or "").upper()} - {""}:
                        emdb[eid] = data
                elif kind == "crossref_metadata":
                    found = crossref_revision_atoms(raw, filename=name, file_sha256=sha256(raw).hexdigest())
                    corrections.extend(found), atoms.extend(found)
            except _PARSE_ERRORS as exc:
                atoms.append(_obstacle(name, exc))
        sparse, clearances = scan_aligned_sparse_diffs(books, book_dois=book_dois if book_dois else None)
        duplicates, conflicts = [], []
        for book in books:
            found, benign = scan_formula_linked_duplicates(book)
            duplicates.extend(found), clearances.extend(benign)
            conflicts.extend(scan_formula_cache_conflicts(book))
        atoms.extend(evidence_from_tabular(sparse, duplicates, conflicts))
        structural = []
        for record in records:
            if record["kind"] != "wwpdb_validation":
                continue
            name = record["name"]
            try:
                parsed = parse_wwpdb_validation_xml(
                    corpus.artifacts[name], pdb_id=record.get("pdb_id", ""),
                    emdb_id=record.get("emdb_id"), filename=name)
                archives.append(parsed)
                pdb_id = parsed["pdb_id"].upper()
                emdb_match = emdb.get(pdb_id) or emdb.get(str(record.get("emdb_id") or "").upper())
                structural.extend(evaluate_structural_observations(
                    parsed, rcsb_entry_json=entries.get(pdb_id), emdb_entry_json=emdb_match,
                    paper_table_claims=record.get("paper_table_claims"),
                    target_ligands=record.get("target_ligands", ()),
                    nonpolymer_meta=nonpolymers.get(pdb_id)))
            except _PARSE_ERRORS as exc:
                atoms.append(_obstacle(name, exc))
        atoms.extend(structural)
        jats = []
        for record in records:
            if record["kind"] != "jats":
                continue
            try:
                parsed = parse_jats_xml(corpus.artifacts[record["name"]], filename=record["name"])
                found = correction_atoms(parsed)
                corrections.extend(found), atoms.extend(found)
                for archive in archives:
                    jats.extend(cross_check_jats_vs_tables(parsed, wwpdb_parsed=archive))
            except _PARSE_ERRORS as exc:
                atoms.append(_obstacle(record["name"], exc))
        atoms.extend(jats)
        seen_rev = {(str(a.metrics.get("target_doi") or a.metrics.get("href") or "").casefold(),
                     str(a.metrics.get("event_type") or "")) for a in corrections}
        rel_atoms = _relation_revision_atoms(normalized.get("relations", ()), seen_rev, corpus.artifacts)
        corrections.extend(rel_atoms), atoms.extend(rel_atoms)
        no_bio = not books and not archives and not any(r["kind"] == "jats" for r in records) and not corrections
        rev_status, official_events = _summarize_revisions(atoms)
        tiers = _modality_tiers(books, sparse, duplicates, conflicts, clearances, structural, jats, corrections)
        if no_bio and not atoms:
            pack_tier = Tier.T0_NO_DATA_OR_EMPTY.value
        elif any(a.tier == Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY for a in atoms):
            pack_tier = Tier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
        elif any(a.tier == Tier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for a in atoms):
            pack_tier = Tier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value
        elif any(a.tier == Tier.T2_OFFICIAL_REVISION_OR_ERRATUM for a in atoms) or rev_status != RevisionStatus.NONE:
            pack_tier = Tier.T2_OFFICIAL_REVISION_OR_ERRATUM.value
        elif any(a.tier == Tier.T3_EXPLAINED_BENIGN_PATTERN for a in atoms) or clearances or jats:
            pack_tier = Tier.T3_EXPLAINED_BENIGN_PATTERN.value
        else:
            pack_tier = Tier.T1_NO_OBSERVABLE_ANOMALY.value
        return ProbeResult(self.pack_id, tuple(atoms), lower_obligations(sparse, duplicates), metadata={
            "tier": pack_tier,
            "modality_tiers": tiers,
            "benign_clearances": [item.to_dict() for item in clearances],
            "revision_status": rev_status.value,
            "official_events": official_events,
            "workbook_count": len(books), "archive_count": len(archives),
            "sparse_count": len(sparse), "duplicate_count": len(duplicates),
        })
