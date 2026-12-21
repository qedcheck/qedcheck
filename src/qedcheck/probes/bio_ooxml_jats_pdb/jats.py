from fractions import Fraction
from hashlib import sha256
import json
import re
from xml.etree import ElementTree as ET

from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator
from .structural import AUTHOR_DEPOSITED, archived_metric, rounding_interval

LABELS = {
    "resolution": "resolution", "resolution (å)": "resolution", "resolution (a)": "resolution",
    "rwork": "r_work", "r work": "r_work", "r_work": "r_work", "r-work": "r_work",
    "rfree": "r_free", "r free": "r_free", "r_free": "r_free", "r-free": "r_free",
    "clashscore": "clashscore", "ramachandran outliers (%)": "rama_outliers",
    "rama outliers (%)": "rama_outliers", "ramachandran outliers": "rama_outliers",
}
_PDB_ID_RE = re.compile(r"\b[0-9](?=[A-Za-z0-9]{3}\b)(?=[0-9]*[A-Za-z])[A-Z0-9a-z]{3}\b")
_REVISION_TOKENS = (
    "correct", "errat", "corrigend", "addend", "retract", "withdraw",
    "expression-of-concern", "expression_of_concern", "concern",
)


def _text(element):
    return "".join(element.itertext()).strip() if element is not None else ""


def _span_int(raw):
    try:
        return max(1, min(int(str(raw).strip()), 256))
    except (TypeError, ValueError):
        return 1


def _revision_event_type(raw):
    token = str(raw or "").strip().casefold()
    if any(k in token for k in ("retract", "withdraw")):
        return "RETRACTION"
    if any(k in token for k in ("expression-of-concern", "expression_of_concern", "concern")):
        return "EOC"
    if any(k in token for k in ("correct", "errat", "corrigend", "addend")):
        return "CORRECTION"
    return "OTHER"


def _table_rows(table_elem):
    grid, max_col = {}, 0
    for r_idx, tr in enumerate(table_elem.findall(".//tr")):
        c_idx = 0
        for cell in tr:
            if cell.tag not in {"td", "th"}:
                continue
            while (r_idx, c_idx) in grid:
                c_idx += 1
            rs = _span_int(cell.get("rowspan"))
            cs = _span_int(cell.get("colspan"))
            txt = _text(cell)
            for dr in range(rs):
                for dc in range(cs):
                    grid[(r_idx + dr, c_idx + dc)] = txt if (dr == 0 and dc == 0) else ""
            max_col = max(max_col, c_idx + cs)
            c_idx += cs
    n_rows = max((r for r, _ in grid), default=-1) + 1
    return [[grid.get((r, c), "") for c in range(max_col)] for r in range(n_rows)]


def parse_jats_xml(xml_bytes, *, filename="article.nxml"):
    root = ET.fromstring(xml_bytes)
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    text = " ".join(root.itertext())
    pdb = set()
    for match in re.finditer(r"\b(?:PDB|Protein Data Bank)\b[^.;\n]{0,100}", text, re.I):
        pdb.update(token.upper() for token in _PDB_ID_RE.findall(match.group()))
    tables = []
    for table in root.findall(".//table-wrap"):
        rows = _table_rows(table)
        metrics = []
        for index, row in enumerate(rows):
            for col_idx, cell_text in enumerate(row[:-1]):
                key = LABELS.get(re.sub(r"\s+", " ", cell_text.casefold()).strip())
                if key:
                    metrics.append({"metric": key, "row_index": index,
                                    "label_col": col_idx, "values": row[col_idx + 1:]})
                    break
        tables.append({"id": table.get("id", ""), "label": _text(table.find("label")),
                       "caption": _text(table.find("caption")), "rows": rows, "metrics": metrics})
    corrections = []
    for elem in root.findall(".//related-article"):
        relation = elem.get("related-article-type", "")
        if any(k in relation.casefold() for k in _REVISION_TOKENS):
            corrections.append({
                "relation": relation,
                "event_type": _revision_event_type(relation),
                "href": elem.get("{http://www.w3.org/1999/xlink}href", elem.get("href", "")),
                "text": _text(elem),
                "tier": ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM.value,
            })
    captions = []
    for fig in root.findall(".//fig"):
        caption = _text(fig.find("caption"))
        captions.append({
            "id": fig.get("id", ""), "text": caption,
            "sample_sizes": re.findall(r"\bn\s*=\s*(\d+)\b", caption, re.I),
            "p_values": re.findall(r"\bp\s*([=<>≤≥])\s*(\d*\.?\d+(?:[eE][+-]?\d+)?)", caption, re.I),
        })
    return {
        "filename": filename, "source_sha256": sha256(xml_bytes).hexdigest(),
        "doi": next((_text(e) for e in root.findall(".//article-id") if e.get("pub-id-type") == "doi"), ""),
        "title": _text(root.find(".//article-title")), "journal": _text(root.find(".//journal-title")),
        "year": _text(root.find(".//pub-date/year")), "corrections": corrections,
        "pdb_ids": sorted(pdb), "emdb_ids": sorted(set(re.findall(r"\bEMD-\d+\b", text, re.I))),
        "tables": tables, "figure_captions": captions,
    }


def correction_atoms(parsed):
    result = []
    for correction in parsed.get("corrections", ()):
        event_type = correction.get("event_type") or _revision_event_type(
            correction.get("relation") or correction.get("type") or ""
        )
        if event_type not in {"CORRECTION", "RETRACTION", "EOC", "OTHER"}:
            event_type = "OTHER"
        metrics = {**correction, "event_type": event_type}
        payload = {"filename": parsed["filename"], "doi": parsed.get("doi", ""),
                   "event_type": event_type, "relation": correction.get("relation", "")}
        identity = sha256((parsed["source_sha256"] + repr(metrics)).encode("utf-8")).hexdigest()
        result.append(EvidenceAtom(
            identity, "OFFICIAL_CORRECTION", ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM,
            metrics=metrics, basis="fact", payload=payload,
        ))
    return result


def crossref_revision_atoms(crossref_data, *, filename="crossref.json", file_sha256="") -> list[EvidenceAtom]:
    if not crossref_data:
        return []
    if isinstance(crossref_data, bytes):
        data = json.loads(crossref_data.decode("utf-8"))
        digest = file_sha256 or sha256(crossref_data).hexdigest()
    elif isinstance(crossref_data, str):
        data = json.loads(crossref_data)
        digest = file_sha256 or sha256(crossref_data.encode("utf-8")).hexdigest()
    else:
        data = crossref_data
        digest = file_sha256 or sha256(
            json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("message"), dict):
        container, prefix = data["message"], "/message"
    else:
        container, prefix = data, ""
    source_doi = str(container.get("DOI") or data.get("DOI") or "").strip()
    atoms, seen = [], set()
    for field_name in ("updated-by", "updates"):
        entries = container.get(field_name)
        if not isinstance(entries, list):
            continue
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                continue
            raw_type = str(item.get("type") or item.get("relation") or "").strip()
            target_doi = str(item.get("DOI") or item.get("doi") or "").strip()
            dedup_key = (target_doi.casefold(), raw_type.casefold())
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            event_type = _revision_event_type(raw_type or str(item.get("label") or ""))
            leaf_key, raw_token = next(
                ((k, str(item[k])) for k in ("DOI", "doi", "type", "relation", "label")
                 if isinstance(item.get(k), str) and item[k].strip()),
                ("", json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"))),
            )
            coord = f"{prefix}/{field_name}/{idx}" + (f"/{leaf_key}" if leaf_key else "")
            loc = SourceLocator(
                artifact_id=filename, rel_path=filename, sha256=digest,
                extractor_id="json_pointer_v1", coord=coord,
                series_key=source_doi, raw_token=raw_token,
            )
            identity = sha256(f"{digest}|{coord}|{raw_token}|{event_type}".encode("utf-8")).hexdigest()
            metrics = {
                "source": "crossref", "relation": field_name, "type": raw_type,
                "event_type": event_type, "target_doi": target_doi,
                "label": str(item.get("label") or ""), "source_doi": source_doi,
            }
            payload = {
                "filename": filename, "doi": source_doi, "target_doi": target_doi,
                "event_type": event_type, "type": raw_type, "source": "crossref",
            }
            atoms.append(EvidenceAtom(
                identity, "OFFICIAL_CORRECTION", ForensicTier.T2_OFFICIAL_REVISION_OR_ERRATUM,
                (loc,), metrics=metrics, basis="fact", payload=payload,
            ))
    return atoms


def cross_check_jats_vs_tables(parsed_jats, *, wwpdb_parsed=None):
    if wwpdb_parsed is None:
        return []
    result, accession = [], wwpdb_parsed["pdb_id"].upper()
    for table in parsed_jats["tables"]:
        if not re.fullmatch(r"table\s*1[.]?", table["label"], re.I):
            continue
        columns = {
            i for row in table["rows"] for i, value in enumerate(row)
            if re.fullmatch(r"(?:PDB\s*(?:ID|code)?\s*[:=]?\s*)?" + re.escape(accession), value, re.I)
        }
        for metric in table["metrics"]:
            if metric["metric"] not in AUTHOR_DEPOSITED:
                continue
            label_col = metric.get("label_col", 0)
            row = table["rows"][metric["row_index"]]
            bound = columns or (
                {label_col + 1}
                if len(metric["values"]) == 1 and re.search(r"\b" + re.escape(accession) + r"\b", table["caption"], re.I)
                else set()
            )
            archived = archived_metric(wwpdb_parsed, metric["metric"])
            if archived is None:
                continue
            for col in sorted(bound):
                if not label_col < col < len(row):
                    continue
                reported = row[col]
                try:
                    low, high, decimals = rounding_interval(reported)
                except ValueError:
                    continue
                feasible = low <= Fraction(archived) <= high
                coord = f"{table['id']}/row[{metric['row_index']}]/col[{col}]"
                loc = SourceLocator(
                    parsed_jats["filename"], parsed_jats["filename"],
                    parsed_jats["source_sha256"], extractor_id="xml_attr_v1",
                    coord=coord, series_key=accession, raw_token=reported,
                    locator_extra=(("table", table["id"]),),
                )
                identity = sha256((repr(loc) + wwpdb_parsed["source_sha256"]).encode()).hexdigest()
                tier = (ForensicTier.T3_EXPLAINED_BENIGN_PATTERN if feasible
                        else ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY)
                result.append(EvidenceAtom(
                    identity, "TABLE_VS_ARCHIVE", tier, (loc,),
                    metrics={"metric": metric["metric"], "reported": reported, "archived": archived,
                             "decimals": decimals, "feasible": feasible,
                             "rounding_interval": [str(low), str(high)]},
                    basis="fact",
                    payload={"pdb_id": accession, "archive_sha256": wwpdb_parsed["source_sha256"],
                             "binding": "explicit_accession_column"},
                ))
    return result
