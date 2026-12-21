import argparse
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
from urllib.parse import quote

from . import __version__, api
from .check_cmd import collect_safe_dir_files, register_check_subparser, render_check_text, run_check_command
from .core.manifest import build_corpus_manifest, normalize_manifest_dict
from .probes.arxiv_tex_math.citation_checks import (
    fetch_citation_metadata, normalize_doi, parse_bibtex_entries)
from .probes.bio_ooxml_jats_pdb.fetch_official import (
    discover_author_corpus, fetch_paper_official, fetch_url, select_matched_controls)
from .sdk import verify_probe_pack_compliance

def _json_bytes(value): return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
def _write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode() + b"\n")
def _seal(value): return sha256(_json_bytes(value)).hexdigest()
def _safe(name):
    path = PurePosixPath(name)
    if path.is_absolute() or path.as_posix() != name or any(p in {".", ".."} for p in path.parts): raise ValueError("E_UNSAFE_ARTIFACT_PATH")
    return name

def _crossref_target(doi):
    result = fetch_url("https://api.crossref.org/works/" + quote(doi, safe=""))
    if result["status"] != "OK":
        return {"doi": doi, "source": "Crossref", "retrieval_status": result["status"]}
    item = json.loads(result["bytes"])["message"]
    parts = item.get("issued", {}).get("date-parts", [[]])
    return {"doi": doi, "title": (item.get("title") or [""])[0], "issn": item.get("ISSN", []),
            "year": int(parts[0][0]) if parts and parts[0] else None, "source": "Crossref",
            "authors": [" ".join(filter(None, (a.get("given"), a.get("family")))) for a in item.get("author", [])]}

def _fetch(args):
    if args.orcid:
        discovered = discover_author_corpus(args.orcid, None)
        targets, exclusions = discovered["targets"], discovered["exclusions"]
    else:
        targets, exclusions = [_crossref_target(d.strip().casefold()) for d in args.dois.split(",") if d.strip()], []
    if not targets:
        raise ValueError("No DOI-bearing targets discovered")
    controls = select_matched_controls(targets, seed=args.seed, per_target=args.controls_per_target) if args.controls_per_target else []
    preregistration = {"schema": "qedcheck.cohort_preregistration.v1", "seed": args.seed,
                       "targets": targets, "controls": controls, "exclusions": exclusions}
    manifest = {"preregistration": preregistration, "preregistration_sha256": _seal(preregistration), "papers": []}
    out = Path(args.out)
    _write_json(out / "cohort_manifest.json", manifest)
    for paper in [*targets, *controls]:
        result = fetch_paper_official(paper["doi"], out / "cas", corpus_id=manifest["preregistration_sha256"])
        result["role"] = paper.get("role", "TARGET")
        manifest["papers"].append(result)
        _write_json(out / "cohort_manifest.json", manifest)
    return {"status": "OK", "manifest": str(out / "cohort_manifest.json"),
            "papers": len(manifest["papers"]), "preregistration_sha256": manifest["preregistration_sha256"]}

def _load_cohort(manifest_path, cas):
    sealed = json.loads(manifest_path.read_text(encoding="utf-8"))
    if _seal(sealed["preregistration"]) != sealed["preregistration_sha256"]:
        raise ValueError("E_PREREGISTRATION_SEAL_MISMATCH")
    artifacts, file_meta, papers, relations, acquisition = {}, {}, [], [], []
    for paper in sealed["papers"]:
        doi, rename_map = paper.get("doi", ""), {}
        papers.append({"doi": doi, "role": paper.get("role", "TARGET"), "status": paper.get("status", "")})
        for record in paper.get("files", []):
            old, digest = record.get("rel_path") or record["name"], record["sha256"]
            raw = (cas / "blobs" / "sha256" / digest).read_bytes()
            if sha256(raw).hexdigest() != digest:
                raise ValueError("E_CAS_SHA256_MISMATCH:" + digest)
            new = digest[:16] + "_" + old if old in artifacts and artifacts[old] != raw else old
            rename_map[old], artifacts[new] = new, raw
            aid = new if new != old or record.get("artifact_id") in (None, "", old) else record["artifact_id"]
            file_meta[new] = {**record, "artifact_id": aid, "paper_doi": record.get("paper_doi") or doi, "rel_path": new, "name": new}
        relations.extend({**r, "source_ref": rename_map.get(str(r.get("source_ref") or ""), str(r.get("source_ref") or ""))} for r in paper.get("relations", []))
        acquisition.extend({**a, "artifacts": [rename_map.get(x, x) for x in (a.get("artifacts") or ())]} for a in paper.get("acquisition", []))
    manifest = build_corpus_manifest(artifacts, corpus_id=sealed["preregistration_sha256"], papers=papers,
                                     file_meta=file_meta, relations=relations, acquisition=acquisition)
    return api.ingest(artifacts, manifest_bytes=_json_bytes(manifest))

def _expand_pdf(artifacts, *, extract_pdf=False):
    if extract_pdf and any(p.casefold().endswith(".pdf") for p in artifacts):
        from .probes.pdf_forensics.extract import prepare_pdf_artifacts
        return prepare_pdf_artifacts(artifacts)
    return dict(artifacts)

def _is_companion_metadata(rel_path):
    name = PurePosixPath(rel_path).name.casefold()
    return name in {"citations_metadata.json", "claims.json"} or name.endswith(("_citations_metadata.json", "_claims.json"))

def _reingest_manifest(corpus, artifacts):
    m = corpus.manifest or {}
    file_meta = {f["rel_path"]: f for f in m.get("files", []) if "rel_path" in f}
    manifest = build_corpus_manifest(
        artifacts, corpus_id=str(m.get("corpus_id") or ""), papers=m.get("papers"),
        file_meta=file_meta, relations=m.get("relations"), acquisition=m.get("acquisition"))
    return api.ingest(artifacts, manifest_bytes=_json_bytes(manifest))

def _reingest_with_pdf(corpus, *, extract_pdf=False):
    expanded = _expand_pdf(corpus.artifacts, extract_pdf=extract_pdf)
    return corpus if expanded == corpus.artifacts else _reingest_manifest(corpus, expanded)

def _read_corpus(root, *, extract_pdf=False):
    root = Path(root)
    if (root / "corpus_manifest.json").is_file():
        manifest_bytes = (root / "corpus_manifest.json").read_bytes()
        try:
            norm = normalize_manifest_dict(json.loads(manifest_bytes.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("E_INVALID_CAS_MANIFEST") from exc
        raw_root = root / "raw_files"
        raw_map = {_safe(p.relative_to(raw_root).as_posix()): p.read_bytes()
                   for p in raw_root.rglob("*") if p.is_file()} if raw_root.is_dir() else {}
        expected = {entry["rel_path"] for entry in norm["files"]}
        for rel_path in sorted(expected):
            if rel_path not in raw_map:
                raise ValueError("E_CAS_MISSING_ARTIFACT:" + rel_path)
        if any(p not in expected and not _is_companion_metadata(p) for p in raw_map):
            corpus = api.ingest(raw_map, manifest_bytes=manifest_bytes)
        else:
            sealed = {rp: raw_map[rp] for rp in expected}
            corpus = api.ingest(sealed, manifest_bytes=manifest_bytes)
            companions = {rp: raw_map[rp] for rp in sorted(raw_map) if rp not in expected}
            for p in sorted(root.iterdir()):
                if p.is_file() and _is_companion_metadata(p.name) and (rel := _safe(p.name)) not in expected and rel not in companions:
                    companions[rel] = p.read_bytes()
            if companions:
                corpus = _reingest_manifest(corpus, {**sealed, **companions})
        return _reingest_with_pdf(corpus, extract_pdf=extract_pdf)
    if (root / "cohort_manifest.json").is_file():
        return _reingest_with_pdf(
            _load_cohort(root / "cohort_manifest.json", root / "cas"), extract_pdf=extract_pdf)
    raw_dir_files, _ = collect_safe_dir_files(root)
    artifacts = _expand_pdf(raw_dir_files, extract_pdf=extract_pdf)
    return api.ingest(artifacts, manifest_bytes=_json_bytes(build_corpus_manifest(artifacts)))

def _load_source_corpus(input_path, *, cas=None, extract_pdf=False):
    source = Path(input_path)
    if not source.exists(): raise FileNotFoundError(f"E_MISSING_INPUT:{source}")
    if source.is_file():
        if cas or source.name == "cohort_manifest.json":
            return _reingest_with_pdf(_load_cohort(source, Path(cas) if cas else source.parent / "cas"), extract_pdf=extract_pdf)
        if source.suffix.casefold() == ".json":
            try: parsed = json.loads(source.read_bytes().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError): parsed = None
            if isinstance(parsed, dict) and "preregistration" in parsed and "papers" in parsed:
                return _reingest_with_pdf(_load_cohort(source, source.parent / "cas"), extract_pdf=extract_pdf)
        artifacts = _expand_pdf({source.name: source.read_bytes()}, extract_pdf=extract_pdf)
        return api.ingest(artifacts, manifest_bytes=_json_bytes(build_corpus_manifest(artifacts)))
    return _read_corpus(source, extract_pdf=extract_pdf)

def _write_corpus(corpus, out):
    out = Path(out)
    for name, raw in corpus.artifacts.items():
        target = out / "raw_files" / _safe(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    manifest = normalize_manifest_dict(corpus.manifest) if corpus.manifest else build_corpus_manifest(corpus.artifacts)
    _write_json(out / "corpus_manifest.json", manifest)
    return {"status": "OK", "artifacts": len(corpus.artifacts), "out": str(out)}

def _ingest(args):
    return _write_corpus(
        _load_source_corpus(args.input, cas=args.cas, extract_pdf=bool(getattr(args, "extract_pdf", False))),
        args.out)

def _extract_pdf(args):
    corpus = _load_source_corpus(args.input, extract_pdf=True)
    res = _write_corpus(corpus, args.out)
    res["pdfs"] = sum(1 for p in corpus.artifacts if p.casefold().endswith(".pdf"))
    return res

def _list_packs(_args):
    return {"packs": api.list_probe_packs()}

def _extract_bib_dois(bib_path):
    dois = []
    for _key, _line, fields in parse_bibtex_entries(Path(bib_path).read_bytes()):
        raw = fields.get("doi") or (fields.get("url") if "doi.org/" in str(fields.get("url") or "").lower() else "")
        if raw and (norm := normalize_doi(raw)):
            dois.append(norm)
    return list(dict.fromkeys(dois))

def _fetch_citations(args, *, opener=None):
    dois = (_extract_bib_dois(args.bib) if args.bib
            else list(dict.fromkeys(norm for d in args.dois.split(",") if d.strip() and (norm := normalize_doi(d)))))
    raw = (fetch_citation_metadata(dois, mailto=args.mailto) if opener is None
           else fetch_citation_metadata(dois, mailto=args.mailto, opener=opener))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return {"status": "OK", "dois": len(dois), "out": str(out_path), "sha256": sha256(raw).hexdigest()}

def _load_pack(spec):
    if ":" in spec:
        mod_name, cls_name = spec.split(":", 1)
        if not mod_name or not cls_name:
            raise ValueError("E_INVALID_PACK_SPEC:" + spec)
        obj = getattr(importlib.import_module(mod_name), cls_name)
        return obj() if isinstance(obj, type) or (callable(obj) and not hasattr(obj, "probe")) else obj
    packs = api.discover_probe_packs()
    if spec not in packs:
        raise ValueError("E_UNKNOWN_PROBE_PACK:" + spec)
    return packs[spec]

def _check_pack(args):
    for label, path in (("positive", args.positive_corpus), ("negative", args.negative_corpus)):
        if path and not Path(path).is_dir():
            raise FileNotFoundError(f"E_MISSING_{label.upper()}_CORPUS:{path}")
    pos = _read_corpus(args.positive_corpus) if args.positive_corpus else None
    neg = _read_corpus(args.negative_corpus) if args.negative_corpus else None
    return verify_probe_pack_compliance(_load_pack(args.pack), positive_corpus=pos, negative_corpus=neg).to_dict()

def _probe(args):
    corpus = _read_corpus(args.corpus, extract_pdf=bool(getattr(args, "extract_pdf", False)))
    result = api.probe(corpus, probe_packs=args.packs).to_dict()
    if args.out:
        _write_json(Path(args.out), result)
    return result

def _certify_corpus(corpus, args):
    return api.certify_and_verify(corpus, api.probe(corpus, probe_packs=args.packs),
        mode="docker_formal" if args.docker else "integrity", out_dir=args.out).to_dict()

def _certify(args):
    return _certify_corpus(_read_corpus(args.corpus, extract_pdf=bool(getattr(args, "extract_pdf", False))), args)

def _audit(args):
    return _certify_corpus(_load_cohort(Path(args.manifest), Path(args.cas)), args)

def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(errors="replace")
    if hasattr(sys.stderr, "reconfigure"): sys.stderr.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="qedcheck")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    register_check_subparser(sub)
    sub.add_parser("list-packs")
    fetch = sub.add_parser("fetch")
    src = fetch.add_mutually_exclusive_group(required=True)
    src.add_argument("--dois"), src.add_argument("--orcid")
    fetch.add_argument("--out", required=True), fetch.add_argument("--controls-per-target", type=int, default=0), fetch.add_argument("--seed", default="qedcheck-v1")
    fc = sub.add_parser("fetch-citations")
    fc_src = fc.add_mutually_exclusive_group(required=True)
    fc_src.add_argument("--dois"), fc_src.add_argument("--bib")
    fc.add_argument("--out", required=True), fc.add_argument("--mailto", default=os.environ.get("QEDCHECK_MAILTO", ""))
    ing = sub.add_parser("ingest")
    ing.add_argument("--input", required=True), ing.add_argument("--cas"), ing.add_argument("--out", required=True), ing.add_argument("--extract-pdf", action="store_true")
    ep = sub.add_parser("extract-pdf")
    ep.add_argument("--input", required=True), ep.add_argument("--out", required=True)
    prb = sub.add_parser("probe")
    prb.add_argument("--corpus", required=True), prb.add_argument("--out"), prb.add_argument("--packs", default="auto"), prb.add_argument("--extract-pdf", action="store_true")
    for name in ("certify", "audit"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--corpus" if name == "certify" else "--manifest", required=True)
        cmd.add_argument("--cas", required=True) if name == "audit" else cmd.add_argument("--extract-pdf", action="store_true")
        cmd.add_argument("--out", required=True), cmd.add_argument("--docker", action="store_true"), cmd.add_argument("--packs", default="auto")
    cp = sub.add_parser("check-pack")
    cp.add_argument("--pack", required=True), cp.add_argument("--positive-corpus"), cp.add_argument("--negative-corpus")
    args = parser.parse_args(argv)
    if args.command == "check":
        payload, rc = run_check_command(args, __version__)
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) if args.as_json else render_check_text(payload))
        return rc
    handlers = {"list-packs": _list_packs, "fetch": _fetch, "fetch-citations": _fetch_citations, "ingest": _ingest,
                "extract-pdf": _extract_pdf, "probe": _probe, "certify": _certify, "audit": _audit, "check-pack": _check_pack}
    payload = handlers[args.command](args)
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    if args.command == "check-pack" and not payload.get("passed"): return 1
    if args.command in {"certify", "audit"} and (not payload.get("integrity_passed") or (args.docker and not payload.get("formal_verified"))): return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
