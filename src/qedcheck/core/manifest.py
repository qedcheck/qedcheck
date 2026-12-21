from collections.abc import Mapping, Sequence
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
from typing import Any

MANIFEST_SCHEMA = "qedcheck.corpus.v1"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ENVELOPE_KEYS = frozenset({"schema", "corpus_id", "papers", "files", "relations", "acquisition"})
_KNOWN_FILE_KEYS = frozenset({
    "artifact_id", "rel_path", "name", "sha256", "size", "kind", "paper_doi",
    "pdb_ids", "emdb_ids", "pdb_id", "emdb_id", "provenance", "target_ligands", "paper_table_claims",
})


def _safe_rel_path(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("E_INVALID_CAS_MANIFEST")
    path = PurePosixPath(value)
    if (not path.parts or path.is_absolute() or path.as_posix() != value
            or ".." in path.parts or "\\" in value or ":" in value):
        raise ValueError("E_UNSAFE_ARTIFACT_PATH")
    return value


def _normalize_sha256(value: Any) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    return value.lower()


def _normalize_ids(*values: Any) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value is None:
            continue
        items = [value] if isinstance(value, str) else value
        if not isinstance(items, (list, tuple, set)):
            raise ValueError("E_INVALID_CAS_MANIFEST")
        for item in items:
            token = str(item).strip() if item is not None else ""
            if token and token not in seen:
                seen.append(token)
    return seen


def _infer_kind(rel_path: str) -> str:
    lower = rel_path.casefold()
    if lower.endswith((".xlsx", ".xlsm")):
        return "ooxml"
    if lower.endswith(".nxml"):
        return "jats"
    if "validation" in lower and lower.endswith((".xml", ".xml.gz")):
        return "wwpdb_validation"
    if lower.endswith("_entry.json"):
        return "rcsb_entry"
    if lower.endswith("_nonpolymer.json"):
        return "rcsb_nonpolymer"
    if lower.endswith(("_crossref.json", "_crossref_updates.json")):
        return "crossref_metadata"
    if lower.startswith("emd-") and lower.endswith(".json"):
        return "emdb_entry"
    return ""


def _adapt_legacy_records(raw: Mapping[str, Any]) -> list[dict[str, Any]]:
    if "files" in raw:
        source = raw["files"]
    elif "artifacts" in raw:
        source = raw["artifacts"]
    elif any(key in raw for key in _ENVELOPE_KEYS):
        source = []
    else:
        source = raw
    if isinstance(source, Mapping):
        adapted = []
        for key in sorted(source):
            item = source[key]
            if isinstance(item, Mapping):
                entry = dict(item)
                entry.setdefault("rel_path", entry.get("name") or key)
                adapted.append(entry)
            else:
                adapted.append({"rel_path": key, "name": key, "sha256": item})
        return adapted
    if isinstance(source, list):
        adapted = []
        for item in source:
            if not isinstance(item, Mapping):
                raise ValueError("E_INVALID_CAS_MANIFEST")
            entry = dict(item)
            if not entry.get("rel_path") and entry.get("name"):
                entry["rel_path"] = entry["name"]
            adapted.append(entry)
        return adapted
    raise ValueError("E_INVALID_CAS_MANIFEST")


def _normalize_file_record(item: Mapping[str, Any]) -> dict[str, Any]:
    rel_path = _safe_rel_path(item.get("rel_path"))
    digest = _normalize_sha256(item.get("sha256"))
    raw_size = item.get("size")
    if raw_size is not None and (isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    raw_prov = item.get("provenance")
    if raw_prov is None:
        provenance: dict[str, Any] = {}
    elif isinstance(raw_prov, Mapping):
        provenance = dict(raw_prov)
    elif isinstance(raw_prov, str):
        provenance = {"source": raw_prov}
    else:
        raise ValueError("E_INVALID_CAS_MANIFEST")
    artifact_id = item.get("artifact_id")
    if artifact_id is not None and not isinstance(artifact_id, str):
        artifact_id = str(artifact_id)
    kind, paper_doi = item.get("kind"), item.get("paper_doi")
    record: dict[str, Any] = {
        "artifact_id": artifact_id or rel_path, "rel_path": rel_path, "name": rel_path,
        "sha256": digest, "size": raw_size, "kind": str(kind) if kind else "",
        "paper_doi": str(paper_doi) if paper_doi else "",
        "pdb_ids": _normalize_ids(item.get("pdb_ids"), item.get("pdb_id")),
        "emdb_ids": _normalize_ids(item.get("emdb_ids"), item.get("emdb_id")),
        "provenance": provenance,
    }
    if item.get("target_ligands") is not None:
        record["target_ligands"] = _normalize_ids(item.get("target_ligands"))
    if item.get("paper_table_claims") is not None:
        if not isinstance(item["paper_table_claims"], Mapping):
            raise ValueError("E_INVALID_CAS_MANIFEST")
        record["paper_table_claims"] = dict(item["paper_table_claims"])
    for key, val in item.items():
        if key not in _KNOWN_FILE_KEYS and val is not None:
            record[key] = val
    return record


def _normalize_list_of_dicts(raw: Any, *, allow_str_key: str = "") -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    result: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Mapping):
            result.append(dict(item))
        elif allow_str_key and isinstance(item, str):
            result.append({allow_str_key: item})
        else:
            raise ValueError("E_INVALID_CAS_MANIFEST")
    return result


def normalize_manifest_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    schema = raw.get("schema")
    if schema is not None and schema != "" and (not isinstance(schema, str) or schema != MANIFEST_SCHEMA):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    corpus_id = raw.get("corpus_id") or ""
    if not isinstance(corpus_id, str):
        raise ValueError("E_INVALID_CAS_MANIFEST")
    files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for item in _adapt_legacy_records(raw):
        record = _normalize_file_record(item)
        if record["rel_path"] in seen_paths:
            raise ValueError("E_CAS_MANIFEST_DUPLICATE_PATH")
        seen_paths.add(record["rel_path"])
        files.append(record)
    papers = _normalize_list_of_dicts(raw.get("papers"), allow_str_key="doi")
    relations = [{**rel, "subject": str(rel.get("subject") or ""), "predicate": str(rel.get("predicate") or ""),
                  "object": str(rel.get("object") or ""), "event_type": str(rel.get("event_type") or ""),
                  "source_ref": str(rel.get("source_ref") or "")}
                 for rel in _normalize_list_of_dicts(raw.get("relations"))]
    acquisition = _normalize_list_of_dicts(raw.get("acquisition"))
    return {"schema": MANIFEST_SCHEMA, "corpus_id": corpus_id, "papers": papers,
            "files": files, "relations": relations, "acquisition": acquisition}


def parse_and_validate_manifest(manifest_bytes: bytes, artifacts: Mapping[str, bytes]) -> tuple[dict[str, Any], str]:
    if not isinstance(manifest_bytes, (bytes, bytearray)):
        raise TypeError("E_MANIFEST_BYTES_REQUIRED")
    try:
        raw = json.loads(bytes(manifest_bytes).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("E_INVALID_CAS_MANIFEST") from exc
    normalized = normalize_manifest_dict(raw)
    by_path = {entry["rel_path"]: entry for entry in normalized["files"]}
    if set(by_path) != set(artifacts):
        raise ValueError("E_CAS_MANIFEST_INVENTORY_MISMATCH")
    for rel_path, raw_bytes in sorted(artifacts.items()):
        _safe_rel_path(rel_path)
        if not isinstance(raw_bytes, bytes):
            raise TypeError("E_ARTIFACT_BYTES_REQUIRED")
        entry = by_path[rel_path]
        if sha256(raw_bytes).hexdigest() != entry["sha256"]:
            raise ValueError("E_CAS_SHA256_MISMATCH:" + rel_path)
        if entry["size"] is not None and entry["size"] != len(raw_bytes):
            raise ValueError("E_INVALID_CAS_MANIFEST")
    for rel in normalized["relations"]:
        source_ref = str(rel.get("source_ref") or "").strip()
        if not source_ref or source_ref not in by_path:
            raise ValueError("E_CAS_MANIFEST_INVALID_RELATION_REF")
    return normalized, sha256(bytes(manifest_bytes)).hexdigest()


def build_corpus_manifest(
    artifacts: Mapping[str, bytes], *, corpus_id: str = "",
    papers: Sequence[Mapping[str, Any]] | None = None,
    file_meta: Mapping[str, Mapping[str, Any]] | Sequence[Mapping[str, Any]] | None = None,
    relations: Sequence[Mapping[str, Any]] | None = None,
    acquisition: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    meta_map: dict[str, Mapping[str, Any]] = {}
    if isinstance(file_meta, Mapping):
        meta_map = {str(k): v for k, v in file_meta.items()}
    elif isinstance(file_meta, Sequence):
        meta_map = {str(k): item for item in file_meta if (k := item.get("rel_path") or item.get("name"))}
    files: list[dict[str, Any]] = []
    for rel_path, raw_bytes in sorted(artifacts.items()):
        _safe_rel_path(rel_path)
        if not isinstance(raw_bytes, bytes):
            raise TypeError("E_ARTIFACT_BYTES_REQUIRED")
        meta = dict(meta_map.get(rel_path) or {})
        meta.update(rel_path=rel_path, name=rel_path, sha256=sha256(raw_bytes).hexdigest(), size=len(raw_bytes))
        if not meta.get("kind"):
            meta["kind"] = _infer_kind(rel_path)
        files.append(meta)
    return normalize_manifest_dict({
        "schema": MANIFEST_SCHEMA, "corpus_id": corpus_id,
        "papers": [dict(p) for p in (papers or ())], "files": files,
        "relations": [dict(r) for r in (relations or ())],
        "acquisition": [dict(a) for a in (acquisition or ())],
    })


__all__ = ["MANIFEST_SCHEMA", "build_corpus_manifest", "normalize_manifest_dict", "parse_and_validate_manifest"]
