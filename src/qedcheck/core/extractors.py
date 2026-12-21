import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
from typing import Any, Protocol
from xml.etree import ElementTree as ET
from zipfile import ZipFile, is_zipfile


def _field(locator: Any, name: str, default: str = "") -> str:
    if isinstance(locator, dict):
        return locator.get(name, default) or default
    return getattr(locator, name, default) or default


def _extractor_id(locator: Any) -> str:
    return _field(locator, "extractor_id") or "ooxml_cell_v1"


class TokenExtractor(Protocol):
    def extract(self, raw_bytes: bytes, locator: Any) -> str: ...


class OoxmlCellExtractor:
    def extract(self, raw_bytes: bytes, locator: Any) -> str:
        if not is_zipfile(BytesIO(raw_bytes)):
            raise ValueError("E_OOXML_ZIP_REQUIRED")
        member = _field(locator, "member")
        with ZipFile(BytesIO(raw_bytes)) as archive:
            if member not in archive.namelist():
                raise ValueError("E_OOXML_MEMBER_MISSING")
            payload = archive.read(member)
        expected = _field(locator, "member_sha256")
        if sha256(payload).hexdigest() != expected:
            raise ValueError("E_OOXML_MEMBER_SHA256_MISMATCH")
        root = ET.fromstring(payload)
        coord = _field(locator, "coord")
        cells = [node for node in root.iter()
                 if node.tag.rsplit("}", 1)[-1] == "c" and node.get("r") == coord]
        if len(cells) != 1:
            raise ValueError("E_OOXML_CELL_MISSING_OR_AMBIGUOUS")
        values = [node.text for node in cells[0]
                  if node.tag.rsplit("}", 1)[-1] == "v"]
        if len(values) != 1 or values[0] is None:
            if cells[0].get("t") == "inlineStr" and any(n.tag.rsplit("}", 1)[-1] == "is" for n in cells[0]):
                return "".join(n.text or "" for n in cells[0].iter() if n.tag.rsplit("}", 1)[-1] == "t")
            raise ValueError("E_OOXML_VALUE_MISSING_OR_AMBIGUOUS")
        return values[0]


class _JsonNumber(str):
    pass


class JsonPointerExtractor:
    def extract(self, raw_bytes: bytes, locator: Any) -> str:
        document = json.loads(raw_bytes.decode("utf-8"), parse_int=_JsonNumber,
                              parse_float=_JsonNumber)
        pointer = _field(locator, "coord")
        if pointer == "":
            value = document
        else:
            if not pointer.startswith("/"):
                raise ValueError("E_JSON_POINTER_INVALID")
            value = document
            for part in pointer[1:].split("/"):
                if re.search(r"~(?![01])", part):
                    raise ValueError("E_JSON_POINTER_INVALID")
                token = part.replace("~1", "/").replace("~0", "~")
                try:
                    if isinstance(value, list):
                        if re.fullmatch(r"0|[1-9][0-9]*", token) is None:
                            raise ValueError("E_JSON_POINTER_INVALID")
                        value = value[int(token)]
                    else:
                        value = value[token]
                except (KeyError, IndexError, TypeError) as exc:
                    raise ValueError("E_JSON_POINTER_MISSING") from exc
        if isinstance(value, _JsonNumber):
            return str(value)
        if isinstance(value, str):
            return value
        if value is True:
            return "true"
        if value is False:
            return "false"
        if value is None:
            return "null"
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class CsvRcExtractor:
    def extract(self, raw_bytes: bytes, locator: Any) -> str:
        coord = _field(locator, "coord")
        match = re.fullmatch(r"(?:([0-9]+):([0-9]+)|([0-9]+),([0-9]+))", coord)
        if match is None:
            raise ValueError("E_CSV_COORD_INVALID")
        row, col = (int(value) for value in match.groups() if value is not None)
        rows = list(csv.reader(StringIO(raw_bytes.decode("utf-8"))))
        try:
            return rows[row][col]
        except IndexError as exc:
            raise ValueError("E_CSV_COORD_MISSING") from exc


class XmlAttrExtractor:
    def extract(self, raw_bytes: bytes, locator: Any) -> str:
        coord = _field(locator, "coord")
        match = re.fullmatch(r"(.+?)(?:@([A-Za-z_][\w:.-]*)|#text)", coord)
        if match is None:
            raise ValueError("E_XML_COORD_INVALID")
        path, attribute = match.groups()
        segments = []
        for part in path.split("/"):
            item = re.fullmatch(r"([A-Za-z_][\w:.-]*)(?:\[([0-9]+)\])?", part)
            if item is None:
                raise ValueError("E_XML_PATH_INVALID")
            segments.append((item.group(1).split(":")[-1], int(item.group(2) or 0)))
        root = ET.fromstring(raw_bytes)
        nodes = [root]
        if not segments or root.tag.rsplit("}", 1)[-1] != segments[0][0]:
            raise ValueError("E_XML_ROOT_MISMATCH")
        for tag, index in segments[1:]:
            matches = [node for parent in nodes for node in parent
                       if node.tag.rsplit("}", 1)[-1] == tag]
            if index >= len(matches):
                raise ValueError("E_XML_PATH_MISSING")
            nodes = [matches[index]]
        if len(nodes) != 1:
            raise ValueError("E_XML_PATH_AMBIGUOUS")
        if attribute is None:
            return nodes[0].text or ""
        value = nodes[0].get(attribute)
        if value is None:
            value = nodes[0].get("{*}" + attribute)
        if value is None:
            for key, candidate in nodes[0].attrib.items():
                if key.rsplit("}", 1)[-1] == attribute:
                    value = candidate
                    break
        if value is None:
            raise ValueError("E_XML_ATTRIBUTE_MISSING")
        return value


class TexLineExtractor:
    def extract(self, raw_bytes: bytes, locator: Any) -> str:
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("E_TEX_UTF8_REQUIRED") from exc
        lines = text.splitlines()
        coord = _field(locator, "coord")
        if m := re.fullmatch(r"L([0-9]+)", coord):
            line_no = int(m.group(1))
            if line_no < 1 or line_no > len(lines):
                raise ValueError("E_TEX_COORD_OUT_OF_RANGE")
            return lines[line_no - 1].strip()
        if m := re.fullmatch(r"L([0-9]+)-L([0-9]+)", coord):
            start, end = int(m.group(1)), int(m.group(2))
            if start < 1 or end < 1:
                raise ValueError("E_TEX_COORD_OUT_OF_RANGE")
            if start > end:
                raise ValueError("E_TEX_COORD_INVALID")
            if end > len(lines):
                raise ValueError("E_TEX_COORD_OUT_OF_RANGE")
            return "\n".join(lines[start - 1:end]).strip()
        if m := re.fullmatch(r"L([0-9]+)@([0-9]+):([0-9]+)", coord):
            line_no, start, end = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if line_no < 1 or line_no > len(lines):
                raise ValueError("E_TEX_COORD_OUT_OF_RANGE")
            line = lines[line_no - 1]
            if start >= end:
                raise ValueError("E_TEX_COORD_INVALID")
            if end > len(line):
                raise ValueError("E_TEX_COORD_OUT_OF_RANGE")
            return line[start:end]
        raise ValueError("E_TEX_COORD_INVALID")


EXTRACTORS: dict[str, TokenExtractor] = {
    "ooxml_cell_v1": OoxmlCellExtractor(),
    "json_pointer_v1": JsonPointerExtractor(),
    "csv_rc_v1": CsvRcExtractor(),
    "xml_attr_v1": XmlAttrExtractor(),
    "tex_line_v1": TexLineExtractor(),
    "code_line_v1": TexLineExtractor(),
}


def extract_token(raw_bytes: bytes, locator: Any) -> str:
    extractor_id = _extractor_id(locator)
    if extractor_id not in EXTRACTORS:
        raise ValueError("E_UNKNOWN_EXTRACTOR:" + extractor_id)
    return EXTRACTORS[extractor_id].extract(raw_bytes, locator)


def index_artifact_members(raw_bytes: bytes, extractor_id: str) -> dict[str, str]:
    extractor_id = extractor_id or "ooxml_cell_v1"
    if extractor_id not in EXTRACTORS:
        raise ValueError("E_UNKNOWN_EXTRACTOR:" + extractor_id)
    if extractor_id != "ooxml_cell_v1" or not is_zipfile(BytesIO(raw_bytes)):
        return {"": sha256(raw_bytes).hexdigest()}
    with ZipFile(BytesIO(raw_bytes)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("E_AMBIGUOUS_ARCHIVE_MEMBERS")
        return {name: sha256(archive.read(name)).hexdigest()
                for name in sorted(names) if name.endswith(".xml")}


STANDALONE_EXTRACTOR_SOURCE = Path(__file__).read_text(encoding="utf-8").split(
    "\nSTANDALONE_EXTRACTOR_SOURCE =", 1)[0]
