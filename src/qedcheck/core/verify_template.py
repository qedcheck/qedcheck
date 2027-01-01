from pathlib import Path

from .extra_obligations import STANDALONE_EXTRA_VERIFY_SOURCE
from .extractors import STANDALONE_EXTRACTOR_SOURCE
from .obligations import LEAN_TOOLCHAIN


def build_verify_template(*, docker_image: str = "qedcheck-lean:v1") -> str:
    neutrality = Path(__file__).with_name("neutrality.py").read_text(encoding="utf-8")
    constants = f"LEAN_TOOLCHAIN = {LEAN_TOOLCHAIN!r}; DOCKER_IMAGE = {docker_image!r}\n"
    source = STANDALONE_EXTRACTOR_SOURCE + STANDALONE_EXTRA_VERIFY_SOURCE + neutrality + constants + _VERIFY_TAIL
    return "\n".join(line for line in source.splitlines() if line.strip()) + "\n"


_VERIFY_TAIL = r'''
import argparse, os, shutil, subprocess, sys, tempfile
from fractions import Fraction
from pathlib import PurePosixPath
def require(condition, message):
    if not condition: raise ValueError(message)
def safe(name):
    path = PurePosixPath(name)
    require(path.parts and not path.is_absolute() and path.as_posix() == name
            and all(part not in {".", ".."} for part in path.parts)
            and "\\" not in name and ":" not in name, "Unsafe bundle path")
    return name
def _norm(text):
    return re.sub(r"\s+", " ", text).strip()
def _numeric(text): return text.replace("{,}", "").replace(r"\,", "")
def strip_lean_comments(text):
    out, i, n, depth = [], 0, len(text), 0
    while i < n:
        two = text[i:i + 2]
        if depth == 0 and two == "--":
            i = text.find("\n", i); i = n if i < 0 else i
        elif two == "/-":
            depth, i = depth + 1, i + 2
        elif depth > 0 and two == "-/":
            depth, i = depth - 1, i + 2
            if depth == 0: out.append(" ")
        else:
            if depth == 0 or text[i] == "\n": out.append(text[i])
            i += 1
    require(depth == 0, "Unclosed Lean block comment")
    return "".join(out)
def lean_int(value, scale):
    scaled = Fraction(value) * scale
    require(scaled.denominator == 1, "Obligation scaling is not exact")
    return f"({scaled.numerator})" if scaled < 0 else str(scaled.numerator)
class _CachedOoxml(OoxmlCellExtractor):
    def __init__(self): self._sheets = {}
    def extract(self, raw_bytes, locator):
        member, expected = _field(locator, "member"), _field(locator, "member_sha256")
        key = (id(raw_bytes), member, expected)
        entry = self._sheets.get(key)
        if entry is None or entry[0] is not raw_bytes:
            require(is_zipfile(BytesIO(raw_bytes)), "E_OOXML_ZIP_REQUIRED")
            with ZipFile(BytesIO(raw_bytes)) as archive:
                require(member in archive.namelist(), "E_OOXML_MEMBER_MISSING")
                payload = archive.read(member)
            require(sha256(payload).hexdigest() == expected, "E_OOXML_MEMBER_SHA256_MISMATCH")
            cells = {}
            for node in ET.fromstring(payload).iter():
                if node.tag.rsplit("}", 1)[-1] == "c" and (ref := node.get("r")):
                    vals = [v.text for v in node if v.tag.rsplit("}", 1)[-1] == "v"]
                    if ref not in cells and len(vals) == 1 and vals[0] is not None:
                        cells[ref] = vals[0]
                    elif ref not in cells and node.get("t") == "inlineStr" and any(v.tag.rsplit("}", 1)[-1] == "is" for v in node):
                        cells[ref] = "".join(n.text or "" for n in node.iter() if n.tag.rsplit("}", 1)[-1] == "t")
                    else:
                        cells[ref] = None
            entry = self._sheets[key] = (raw_bytes, cells)
        val = entry[1].get(_field(locator, "coord"))
        return val if val is not None else super().extract(raw_bytes, locator)
def exact_certificate(cert):
    x1, x2, x3 = map(Fraction, cert["x_tokens"])
    y1, y2, y3 = map(Fraction, cert["y_tokens"])
    l1, l2, l3, eps, gap, margin = (Fraction(cert[k]) for k in ("lambda_1", "lambda_2", "lambda_3", "eps", "gap", "margin"))
    require(cert["side"] in ("upper", "lower"), "Invalid certificate side")
    actual = (y2 - l1 * y1 - l3 * y3) * (1 if cert["side"] == "upper" else -1)
    require(x1 < x2 < x3 and l1 > 0 and l2 == 1 and l3 > 0 and eps >= 0 and l1 * x1 - l2 * x2 + l3 * x3 == 0
            and l1 - l2 + l3 == 0 and gap == actual and gap > 2 * eps and margin == gap - 2 * eps, "Invalid Farkas certificate")
def theorem_parts(clean_instances, name):
    matches = list(re.finditer(r"(?m)^[ \t]*theorem\s+" + re.escape(name) + r"\s*:", clean_instances))
    require(len(matches) == 1, "Theorem missing or duplicated: " + name)
    tail = clean_instances[matches[0].end():]
    following = re.search(r"(?m)^[ \t]*theorem\s+", tail)
    block = tail[:following.start()] if following else tail
    require(":= by" in block, "Missing tactic proof block: " + name)
    prop, body = block.split(":= by", 1)
    return _norm(prop), _norm(body)
def verify_obligation_proof(ob, src_tokens, dst_tokens, prop, body, scale, cert_by_id):
    family, e = ob["family"], lean_int(ob["eps_str"], scale)
    if family == "affine":
        require(ob["theorem_name"] in cert_by_id, "Missing Farkas certificate for affine obligation")
        return
    if family == "monotone":
        m = re.fullmatch(r"exact monotone_inversion_impossible (\S+) (\S+) (\S+) (\S+) (\S+) \(by decide\) \(by decide\)", body)
        require(m is not None, "Invalid monotone theorem proof body")
        x1, y1, x2, y2, e_tok = m.groups()
        pairs = {(lean_int(x, scale), lean_int(y, scale)) for x, y in zip(src_tokens, dst_tokens)}
        require((x1, y1) in pairs and (x2, y2) in pairs and e_tok == e, "Monotone arguments mismatch")
        expected = f"¬ ∃ (f : Int → Int), (∀ u v, u ≤ v → f u ≤ f v) ∧ -{e} ≤ f {x1} - {y1} ∧ f {x1} - {y1} ≤ {e} ∧ -{e} ≤ f {x2} - {y2} ∧ f {x2} - {y2} ≤ {e}"
    elif family == "clip":
        bounds = ob.get("bounds")
        v_tokens, anchor = ((list(bounds.get("v_tokens", ())), bounds.get("anchor")) if isinstance(bounds, dict)
                            else (list(bounds or ())[1:], (list(bounds or ())[0] if bounds else None)))
        require(anchor is not None and len(v_tokens) == len(src_tokens), "Clip bounds missing")
        m = re.fullmatch(r"exact contiguous_upper_clip_impossible (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) \(by decide\) \(by decide\) \(by decide\)", body)
        require(m is not None, "Invalid clip theorem proof body")
        s_t, v1, x1, y1, v2, x2, y2, e_tok = m.groups()
        triples = {(lean_int(v, scale), lean_int(x, scale), lean_int(y, scale)) for v, x, y in zip(v_tokens, src_tokens, dst_tokens)}
        require(s_t == lean_int(anchor, scale) and e_tok == e and (v1, x1, y1) in triples and (v2, x2, y2) in triples, "Clip arguments mismatch")
        expected = (f"¬ ∃ (cut : Int), (({v1} ≥ cut → -{e} ≤ ({y1} : Int) - {s_t} ∧ ({y1} : Int) - {s_t} ≤ {e}) ∧ "
                    f"({v1} < cut → -{e} ≤ ({y1} : Int) - {x1} ∧ ({y1} : Int) - {x1} ≤ {e})) ∧ "
                    f"(({v2} ≥ cut → -{e} ≤ ({y2} : Int) - {s_t} ∧ ({y2} : Int) - {s_t} ≤ {e}) ∧ "
                    f"({v2} < cut → -{e} ≤ ({y2} : Int) - {x2} ∧ ({y2} : Int) - {x2} ≤ {e}))")
    elif family in {"duplicate", "benign"}:
        left, right = "[" + ", ".join(lean_int(t, scale) for t in src_tokens) + "]", "[" + ", ".join(lean_int(t, scale) for t in dst_tokens) + "]"
        require(left == right, "Exact equality mismatch for " + family)
        expected = (f"∀ (prefixCols restCols : List (List Int)), ¬ List.Pairwise (· ≠ ·) (prefixCols ++ {left} :: {right} :: restCols)"
                    if family == "duplicate" else f"∃ (a b : Int), a = 1 ∧ b = 0 ∧ ({left} : List Int).map (fun x => a * x + b) = {right}")
        call = (f"exact duplicate_vectors_not_pairwise_distinct {left} {right} (by decide)"
                if family == "duplicate" else f"exact benign_identity_witness {left} {right} (by decide)")
        require(body == call, f"{family} theorem arguments mismatch")
    elif family in {"bound_gap", "grim", "linear_sum"}:
        expected = verify_extra_obligation(ob, src_tokens, dst_tokens, prop, body, scale)
    else:
        raise ValueError("Unsupported obligation family: " + family)
    require(prop == _norm(expected), f"{family} theorem proposition mismatch")
def _norm_cm_files(cm):
    src = (cm["files"] if "files" in cm else cm["artifacts"] if "artifacts" in cm
           else [] if any(k in cm for k in ("schema", "corpus_id", "papers", "relations", "acquisition")) else cm)
    require(isinstance(src, (dict, list)), "Invalid corpus manifest files container")
    rows = ([v if isinstance(v, dict) and (v.get("rel_path") or v.get("name"))
             else {"rel_path": k, **(v if isinstance(v, dict) else {"sha256": v})} for k, v in src.items()]
            if isinstance(src, dict) else src)
    out = {}
    for v in rows:
        require(isinstance(v, dict), "Invalid corpus manifest file item")
        rp, dg = v.get("rel_path") or v.get("name") or "", str(v.get("sha256", "")).lower()
        require(rp and rp not in out and bool(re.fullmatch(r"[0-9a-f]{64}", dg)), "Invalid corpus manifest file record")
        out[rp] = dg
    return out
def _check_corpus_manifest(root, manifest, raw_files):
    m_sha, c_manifest = manifest.get("manifest_sha256", ""), (manifest.get("corpus") or {}).get("manifest") or {}
    if not m_sha and not c_manifest: return
    require(bool(re.fullmatch(r"[0-9a-fA-F]{64}", str(m_sha))) and isinstance(c_manifest, dict), "Invalid manifest metadata")
    require(not c_manifest.get("manifest_sha256") or str(c_manifest["manifest_sha256"]).lower() == str(m_sha).lower(), "Manifest sha256 mismatch")
    require("corpus_manifest.json" in manifest["files"], "Missing corpus_manifest.json")
    raw_cm = (root / "corpus_manifest.json").read_bytes()
    require(sha256(raw_cm).hexdigest() == str(m_sha).lower() == manifest["files"]["corpus_manifest.json"], "corpus_manifest.json sha256 mismatch")
    parsed_cm = json.loads(raw_cm.decode("utf-8"))
    require(isinstance(parsed_cm, dict), "corpus_manifest.json must be JSON object")
    cm_files, parsed_files = _norm_cm_files(c_manifest), _norm_cm_files(parsed_cm)
    require(cm_files == parsed_files and all(rp in raw_files and dg == raw_files[rp]["sha256"] for rp, dg in parsed_files.items()), "Manifest files mismatch")
    for key in ("papers", "relations"):
        cm_raw, pm_raw = c_manifest.get(key), parsed_cm.get(key)
        require(cm_raw is None or isinstance(cm_raw, list), "Invalid corpus manifest " + key)
        require(pm_raw is None or isinstance(pm_raw, list), "Invalid raw manifest " + key)
        norm = lambda seq: ([dict(p) if isinstance(p, dict) else {"doi": p} for p in (seq or ())] if key == "papers"
                            else [{**r, "subject": str(r.get("subject") or ""), "predicate": str(r.get("predicate") or ""),
                                   "object": str(r.get("object") or ""), "event_type": str(r.get("event_type") or ""),
                                   "source_ref": str(r.get("source_ref") or "")} for r in (seq or ())])
        require(all(isinstance(x, (dict, str) if key == "papers" else dict) for x in [*(cm_raw or ()), *(pm_raw or ())]), "Invalid " + key)
        require(norm(cm_raw) == norm(pm_raw), f"Corpus manifest {key} parity mismatch")
def read_bundle(root):
    manifest_text = (root / "MANIFEST.json").read_text(encoding="utf-8")
    require(not check_lexical_neutrality(manifest_text), "Lexical neutrality violation")
    manifest = json.loads(manifest_text)
    files = manifest["files"]
    required = {"REPORT.md", "verify.py", "farkas_certificates.json", "obligations.json", "clearances.json", "claim_outcomes.json",
                "lean_proof/lean-toolchain", "lean_proof/lakefile.lean", "lean_proof/QEDCheckCore.lean", "lean_proof/Instances.lean", "lean_proof/CheckAxioms.lean", "lean_proof_mutation/MutatedInstances.lean"}
    require(required <= files.keys() and "MANIFEST.json" not in files, "Incomplete hash inventory")
    for name in files: safe(name)
    all_paths = list(root.rglob("*"))
    require(not any(path.is_symlink() for path in all_paths), "Symlinks are not bundle evidence")
    require({p.relative_to(root).as_posix() for p in all_paths if p.is_file()} == set(files) | {"MANIFEST.json"}, "Bundle inventory differs from manifest")
    lean_files = {"lean_proof/QEDCheckCore.lean", "lean_proof/Instances.lean", "lean_proof/CheckAxioms.lean", "lean_proof_mutation/MutatedInstances.lean"}
    generated_text = {"REPORT.md", "farkas_certificates.json", "obligations.json", "clearances.json", "claim_outcomes.json"} | lean_files
    raw_cache = {}
    for name, digest in files.items():
        raw = (root / safe(name)).read_bytes()
        require(sha256(raw).hexdigest() == digest, "Digest mismatch: " + name)
        if name.startswith("raw_files/"): raw_cache[name] = (raw, digest)
        if name in generated_text:
            text = raw.decode("utf-8")
            require(not check_lexical_neutrality(text), "Lexical neutrality violation")
            if name in lean_files:
                cleaned = strip_lean_comments(text)
                require(not re.search(r"\b(sorry|native_decide|axiom)\b", text) and not re.search(r"\b(sorry|native_decide|axiom)\b", cleaned), "Forbidden Lean proof token")
    require(manifest["verifier_sha256"] == sha256((root / "verify.py").read_bytes()).hexdigest(), "Verifier identity mismatch")
    require(manifest["lean_toolchain"] == LEAN_TOOLCHAIN, "Wrong Lean toolchain")
    view = {**manifest, "files": {k: v for k, v in files.items() if k != "REPORT.md"}}
    claims = (view.get("claim_outcomes") or {}).get("claims") or []
    rows = "".join(f"| `{c.get('claim_id', '')}` | `{c.get('atom_kind', '')}` | `{c.get('formal_status', '')}` |\n" for c in claims)
    tbl = ("\n| Claim | Rule | Formal Status |\n| --- | --- | --- |\n" + rows) if claims else ""
    report = (
        f"# QEDCheck Report\n\n- **Files sealed**: {len(view.get('raw_files') or {})}\n"
        f"- **Evaluated discrepancies**: {len(claims)}\n- **Compiled proof obligations**: {len(view.get('smt_expected') or {})}\n"
        + tbl + "\n<details>\n<summary>Pre-replay manifest JSON (report digest excluded)</summary>\n\n```json\n"
        + json.dumps(view, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n```\n</details>\n"
    )
    require((root / "REPORT.md").read_text(encoding="utf-8") == report, "Report is not the manifest projection")
    certs, obligations, clearances, outcomes = (json.loads((root / fn).read_text(encoding="utf-8")) for fn in ("farkas_certificates.json", "obligations.json", "clearances.json", "claim_outcomes.json"))
    require(certs == manifest["farkas_certificates"] and obligations == manifest["obligations"]
            and clearances == manifest["clearances"] and outcomes == manifest["claim_outcomes"]
            and isinstance(outcomes, dict) and outcomes.get("stage") == "pre_formal_snapshot"
            and isinstance(outcomes.get("claims"), list), "Artifact/report mismatch")
    raw_files = manifest["raw_files"]
    _check_corpus_manifest(root, manifest, raw_files)
    clean_instances = strip_lean_comments((root / "lean_proof/Instances.lean").read_text(encoding="utf-8"))
    scale = int(manifest["scale_int"])
    require(scale > 0 and scale == 10 ** int(manifest["scale_power"]), "Invalid decimal scale")
    names = manifest["lean_expected_theorems"]
    require(len(set(names)) == len(names) and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", n) for n in names), "Invalid theorem identities")
    EXTRACTORS["ooxml_cell_v1"] = _CachedOoxml()
    def raw_locator_token(locator, label):
        rel_path = locator["rel_path"]
        require(rel_path in raw_files, label + " raw file is not in the manifest")
        raw, digest = raw_cache["raw_files/" + safe(rel_path)]
        require(digest == locator["sha256"] == raw_files[rel_path]["sha256"], label + " raw file digest mismatch")
        extractor_id = locator.get("extractor_id") or "ooxml_cell_v1"
        require(extractor_id in EXTRACTORS, "E_UNKNOWN_EXTRACTOR:" + extractor_id)
        token = EXTRACTORS[extractor_id].extract(raw, locator)
        require(token == locator.get("raw_token", ""), label + " raw token mismatch")
        return token
    for clr in clearances:
        s_locs, d_locs = clr.get("src_locators", []), clr.get("dst_locators", [])
        require(clr.get("src_count") == len(s_locs) and clr.get("dst_count") == len(d_locs) and clr.get("pair_count") == len(clr.get("sample_pairs", [])), "Clearance count mismatch")
        exp_dig = sha256(json.dumps({"dst": d_locs, "src": s_locs}, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8")).hexdigest()
        require(clr.get("locator_digest") == exp_dig, "Clearance locator digest mismatch")
        for loc in (*s_locs, *d_locs): raw_locator_token(loc, "Clearance")
    for w in manifest.get("comparability_witnesses", ()):
        require(w.get("status") in {"ESTABLISHED", "CONTESTED", "REFUSED"}, "Invalid comparability status")
        for loc in (*w.get("src_header_locators", ()), *w.get("dst_header_locators", ())): raw_locator_token(loc, "Comparability")
    cert_by_id = {cert["cert_id"]: cert for cert in certs}
    require(len(cert_by_id) == len(certs), "Duplicate Farkas certificate identities")
    ob_by_thm, ob_scales = {}, manifest.get("obligation_scales", {})
    for ob in obligations:
        require(ob["theorem_name"] in names, "Compiled theorem missing from axiom audit")
        allow_empty_dst = ob["family"] == "linear_sum" and isinstance(ob.get("bounds"), dict) and ob["bounds"].get("const_target") is not None
        require(len(ob["src_locators"]) == len(ob["x_tokens"]) > 0 and len(ob["dst_locators"]) == len(ob["y_tokens"]) and (len(ob["y_tokens"]) > 0 or allow_empty_dst), "Locator parity mismatch")
        ob_power = int(ob.get("scale_power", manifest["scale_power"]))
        ob_scale = 10 ** ob_power
        require(ob_scale > 0 and str(ob_scale) == str(ob.get("scale_int", ob_scale)), "Invalid obligation scale")
        if ob["obligation_id"] in ob_scales: require(ob_scales[ob["obligation_id"]] == ob_power, "Obligation scale map mismatch")
        ob_by_thm[ob["theorem_name"]] = (ob, ob_scale)
        src, dst = [raw_locator_token(l, "Obligation") for l in ob["src_locators"]], [raw_locator_token(l, "Obligation") for l in ob["dst_locators"]]
        proof_src, proof_dst = [[_numeric(t) for t in tokens] for tokens in (src, dst)]
        require(proof_src == list(ob["x_tokens"]) and proof_dst == list(ob["y_tokens"]), "Obligation token/locator parity mismatch")
        ax_locs = ob.get("axis_locators") or []
        if ob["family"] == "clip":
            b = ob.get("bounds")
            vt = list(b.get("v_tokens", ())) if isinstance(b, dict) else list(b or ())[1:]
            require(len(ax_locs) == len(vt) > 0, "Clip axis_locators missing or parity mismatch")
            require([raw_locator_token(l, "Axis") for l in ax_locs] == vt, "Clip axis token/locator parity mismatch")
        elif ax_locs:
            for l in ax_locs: raw_locator_token(l, "Axis")
        prop, body = theorem_parts(clean_instances, ob["theorem_name"])
        require(prop == _norm(ob["expected_prop"]), "Obligation theorem proposition mismatch")
        verify_obligation_proof(ob, proof_src, proof_dst, prop, body, ob_scale, cert_by_id)
    require({ob["theorem_name"] for ob in obligations if ob["family"] == "affine"} == set(cert_by_id), "Affine inventory mismatch")
    for cert in certs:
        exact_certificate(cert)
        _, cert_scale = ob_by_thm[cert["cert_id"]]
        require(len(cert["locators"]) == len(cert["dst_locators"]) == 3, "Certificate needs 3 locators")
        src, dst = [raw_locator_token(l, "Certificate") for l in cert["locators"]], [raw_locator_token(l, "Certificate") for l in cert["dst_locators"]]
        require([_numeric(t) for t in src] == list(cert["x_tokens"]) and [_numeric(t) for t in dst] == list(cert["y_tokens"]), "Certificate token parity mismatch")
        xs_s, ys_s, e_s = [lean_int(t, cert_scale) for t in cert["x_tokens"]], [lean_int(t, cert_scale) for t in cert["y_tokens"]], lean_int(cert["eps"], cert_scale)
        prop, body = theorem_parts(clean_instances, cert["cert_id"])
        b_terms = [c for x, y in zip(xs_s, ys_s) for c in (f"-(D * {e_s}) ≤ D * {y} - (A * {x} + B * {cert_scale})", f"D * {y} - (A * {x} + B * {cert_scale}) ≤ D * {e_s}")]
        require(prop == _norm("¬ ∃ (A B D : Int), 0 < D ∧ " + " ∧ ".join(b_terms)), "Certificate prop mismatch")
        require(f"exact affine_three_point_farkas_{cert['side']} {cert_scale} {' '.join(val for pair in zip(xs_s, ys_s) for val in pair)} {e_s} A B D hD" in body, "Certificate args mismatch")
    for name, record in raw_files.items():
        raw, digest = raw_cache["raw_files/" + safe(name)]
        require(digest == record["sha256"], "Raw source digest mismatch")
        for member, m_digest in record.get("xml_members", {}).items():
            with ZipFile(BytesIO(raw)) as archive: require(sha256(archive.read(member)).hexdigest() == m_digest, "XML member digest mismatch")
    require({"smt2/" + safe(name) for name in manifest["smt_expected"]} == {name for name in files if name.startswith("smt2/")}, "SMT inventory mismatch")
    require(all(value in ("sat", "unsat") for value in manifest["smt_expected"].values()), "Unsupported verdict")
    clean_checks = strip_lean_comments((root / "lean_proof/CheckAxioms.lean").read_text(encoding="utf-8"))
    expected_lines = ["import Instances", *(f"example : {_norm(ob['expected_prop'])} := {ob['theorem_name']}" for ob in obligations), *("#print axioms " + name for name in names)]
    require([_norm(line) for line in clean_checks.splitlines() if line.strip()] == expected_lines, "Axiom or example assertion inventory mismatch")
    require((root / "lean_proof/lean-toolchain").read_text(encoding="utf-8").strip() == LEAN_TOOLCHAIN, "Wrong toolchain")
    return manifest
SOLVER_DRIVER = """
import sys, z3, cvc5
path = sys.argv[1]
s = z3.Solver(); s.add(z3.parse_smt2_file(path)); print('z3=' + str(s.check()))
tm = cvc5.TermManager(); s = cvc5.Solver(tm); p = cvc5.InputParser(s)
p.setFileInput(cvc5.InputLanguage.SMT_LIB_2_6, path)
while True:
    c = p.nextCommand()
    if c.isNull(): break
    r = c.invoke(s, p.getSymbolManager())
    if r: print('cvc5=' + (r.decode() if isinstance(r, bytes) else str(r)).strip())
"""
def run(argv, cwd=None, must_succeed=True):
    proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=180)
    require(not must_succeed or proc.returncode == 0, "Replay failed: " + proc.stdout + proc.stderr)
    return proc
def replay(root, manifest):
    os.environ["PATH"] = "/opt/elan/bin:" + os.environ.get("PATH", "")
    require(re.search(r"\bversion 4\.14\.0\b", run(["lean", "--version"]).stdout), "Lean version mismatch")
    verdicts = {}
    for name, expected in manifest["smt_expected"].items():
        lines = run(["python3", "-c", SOLVER_DRIVER, str(root / "smt2" / safe(name))]).stdout.strip().splitlines()
        require(lines == ["z3=" + expected, "cvc5=" + expected], "Dual solver mismatch: " + name + repr(lines))
        verdicts[name] = {"z3": expected, "cvc5": expected}
    found = {}
    with tempfile.TemporaryDirectory(prefix="sf-replay-") as directory:
        work = Path(directory) / "proof"
        shutil.copytree(root / "lean_proof", work)
        run(["lake", "build"], work)
        for line in run(["lake", "env", "lean", "CheckAxioms.lean"], work).stdout.strip().splitlines():
            match = re.fullmatch(r"'([A-Za-z_][A-Za-z0-9_.]*)' (?:depends on axioms: \[(.*?)\]|does not depend on any axioms)", line.strip())
            require(match is not None, "Unexpected axiom output: " + line)
            name, axioms = match.groups()
            require(name not in found, "Duplicate axiom output")
            found[name] = {item.strip() for item in (axioms or "").split(",") if item.strip()}
            require(found[name] <= {"propext", "Classical.choice", "Quot.sound"}, "Unexpected axiom dependency")
        require(set(found) == set(manifest["lean_expected_theorems"]), "Missing or extra theorem audit")
        shutil.copyfile(root / "lean_proof_mutation/MutatedInstances.lean", work / "MutatedInstances.lean")
        result = run(["lake", "env", "lean", "MutatedInstances.lean"], work, False)
        output = result.stdout + result.stderr
        require(result.returncode != 0 and "decide" in output and "error:" in output, "Negative mutation was not rejected by its numeric proof")
    print(json.dumps({"formal_replay": "PASS", "solvers": verdicts, "theorems": sorted(found), "mutation": "REJECTED"}, sort_keys=True))
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--docker", action="store_true")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = read_bundle(root)
    if args.inside: replay(root, manifest)
    elif args.docker:
        result = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                      "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "2g",
                      "--tmpfs", "/tmp:rw,exec,size=1g",
                      "--mount", f"type=bind,src={root.resolve()},dst=/bundle,readonly",
                      "--entrypoint", "python3", DOCKER_IMAGE, "/bundle/verify.py", "--inside"])
        print(result.stdout, end="")
    else: print("INTEGRITY PASS; FORMAL REPLAY NOT_RUN")
if __name__ == "__main__": main()
'''
