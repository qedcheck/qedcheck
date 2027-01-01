from __future__ import annotations

from io import BytesIO
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from qedcheck import __version__
from qedcheck.probes.bio_ooxml_jats_pdb import fetch_official, fetch_transport

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
ACTION_YML = ROOT / "action.yml"


class _FakeResp:
    def __init__(self, payload: dict | bytes, *, status: int = 200, url: str = "") -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._buf = BytesIO(raw)
        self.status, self._url = status, url
        self.headers = {"Content-Type": "application/json"}

    def __enter__(self) -> _FakeResp: return self
    def __exit__(self, *args) -> bool: return False
    def geturl(self) -> str: return self._url
    def read(self, amt=None) -> bytes: return self._buf.read() if amt is None else self._buf.read(amt)


def _extract_action_step_script(step_name: str) -> str:
    text = ACTION_YML.read_text(encoding="utf-8")
    pattern = re.compile(rf"- name: {re.escape(step_name)}\n.*?\n      run: \|\n(.*?)(?:\n\n    - name: |\Z)", re.DOTALL)
    match = pattern.search(text)
    assert match is not None, f"Could not extract step {step_name!r} from action.yml"
    return "\n".join(line[8:] if line.startswith("        ") else line for line in match.group(1).splitlines()) + "\n"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _find_working_bash() -> str | None:
    candidates = [shutil.which("bash")]
    if os.name == "nt":
        candidates.extend([
            "C:/Program Files/Git/bin/bash.exe",
            "C:/Program Files/Git/usr/bin/bash.exe",
        ])
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            proc = subprocess.run([cand, "-c", "true"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            return cand
    return None


def test_action_yml_inputs_and_install_extras_matrix(tmp_path: Path):
    action_text = ACTION_YML.read_text(encoding="utf-8")
    assert re.search(r'(?ms)^  online:\n(?:    [^\n]+\n)*?    default: "false"$', action_text)
    assert re.search(r'(?ms)^  mailto:\n(?:    [^\n]+\n)*?    default: ""$', action_text)

    bash = _find_working_bash()
    if bash is None:
        pytest.skip("working POSIX bash unavailable on this host")
    install_script = _extract_action_step_script("Install qedcheck")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "pip_args.txt"
    py_code = "import json, pathlib, sys; pathlib.Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]), encoding='utf-8')"
    _write_exec(
        bin_dir / "python",
        "#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -c " + shlex.quote(py_code) + " " + shlex.quote(str(log_file)) + ' "$@"\n',
    )

    tex_only = tmp_path / "tex_only"
    tex_only.mkdir()
    (tex_only / "paper.tex").write_text("hi\n", encoding="utf-8")

    pdf_dir = tmp_path / "pdf_dir"
    (pdf_dir / "nested").mkdir(parents=True)
    (pdf_dir / "nested" / "paper.PDF").write_bytes(b"%PDF-1.4\n")

    xlsx_dir = tmp_path / "xlsx_dir"
    (xlsx_dir / "a" / "b" / "c" / "d").mkdir(parents=True)
    (xlsx_dir / "a" / "b" / "c" / "d" / "source_data.xlsx").write_bytes(b"PK\x03\x04")

    pruned_dir = tmp_path / "pruned_dir"
    (pruned_dir / ".git").mkdir(parents=True)
    (pruned_dir / ".git" / "ignored.xlsx").write_bytes(b"PK\x03\x04")
    (pruned_dir / "manuscript.bundle").mkdir()
    (pruned_dir / "manuscript.bundle" / "paper.pdf").write_bytes(b"%PDF-1.4\n")
    (pruned_dir / "manuscript.bundle" / "data.xlsx").write_bytes(b"PK\x03\x04")
    (pruned_dir / "paper.tex").write_text("hi\n", encoding="utf-8")

    xlsm_file = tmp_path / "macros.XLSM"
    xlsm_file.write_bytes(b"PK\x03\x04")

    both_dir = tmp_path / "both_dir"
    both_dir.mkdir()
    (both_dir / "paper.pdf").write_bytes(b"%PDF-1.4\n")
    (both_dir / "supp.xlsm").write_bytes(b"PK\x03\x04")
    both_alias = tmp_path / "both_alias"
    both_alias_case = []
    try:
        both_alias.symlink_to(both_dir, target_is_directory=True)
    except OSError:
        pass
    else:
        both_alias_case.append((both_alias, "auto", "/act[pdf,bio]"))
    inner_link_dir = tmp_path / "inner_link_dir"
    inner_link_dir.mkdir()
    (inner_link_dir / "paper.tex").write_text("hi\n", encoding="utf-8")
    inner_link_case = []
    try:
        (inner_link_dir / "linked_sub").symlink_to(both_dir, target_is_directory=True)
    except OSError:
        pass
    else:
        inner_link_case.append((inner_link_dir, "auto", "/act"))

    cases = [
        (tex_only, "auto", "/act"),
        (tex_only / "paper.tex", "auto", "/act"),
        (tex_only, "true", "/act[pdf]"),
        (pruned_dir, "auto", "/act"),
        (pruned_dir / "manuscript.bundle", "auto", "/act[pdf,bio]"),
        *inner_link_case,
        (pdf_dir, "auto", "/act[pdf]"),
        (pdf_dir / "nested" / "paper.PDF", "auto", "/act[pdf]"),
        (pdf_dir, "false", "/act"),
        (xlsx_dir, "auto", "/act[bio]"),
        (xlsx_dir / "a" / "b" / "c" / "d" / "source_data.xlsx", "auto", "/act[bio]"),
        (xlsm_file, "auto", "/act[bio]"),
        (both_dir, "auto", "/act[pdf,bio]"),
        *both_alias_case,
        (both_dir, "false", "/act[bio]"),
    ]
    env_base = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}", "ACTION_PATH": "/act"}
    if os.name == "nt":
        env_base["MSYS2_ARG_CONV_EXCL"] = "*"
    for input_path, extract_pdf, expected_spec in cases:
        log_file.unlink(missing_ok=True)
        proc = subprocess.run(
            [bash, "-c", install_script],
            env={**env_base, "INPUT_PATH": str(input_path), "EXTRACT_PDF": extract_pdf},
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0, f"{input_path} ({extract_pdf}): {proc.stdout}{proc.stderr}"
        assert json.loads(log_file.read_text(encoding="utf-8")) == ["-m", "pip", "install", expected_spec]


def test_action_yml_run_step_passes_online_and_mailto_with_env_fallback(tmp_path: Path):
    bash = _find_working_bash()
    if bash is None:
        pytest.skip("working POSIX bash unavailable on this host")
    run_script = _extract_action_step_script("Run qedcheck check")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    argv_log = tmp_path / "qedcheck_argv.json"
    shim_py = (
        "import json, os, pathlib, sys; pathlib.Path(sys.argv[1]).write_text(json.dumps({'argv': sys.argv[2:], 'env_mailto': os.environ.get('QEDCHECK_MAILTO')}), encoding='utf-8'); "
        "print(json.dumps({'status': 'PASS', 'files_sealed': 1, 'discrepancy_count': 0, "
        "'generated_obligations': 0, 'compiled_obligations': 0, 'verified_refutations': 0}))"
    )
    _write_exec(
        bin_dir / "qedcheck",
        "#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -c " + shlex.quote(shim_py) + " " + shlex.quote(str(argv_log)) + ' "$@"\n',
    )
    _write_exec(bin_dir / "python", "#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' "$@"\n')

    def _run_step(*, online: str, mailto: str, env_mailto: str | None) -> tuple[list[str], str | None]:
        argv_log.unlink(missing_ok=True)
        env = {k: v for k, v in os.environ.items() if k != "QEDCHECK_MAILTO"}
        env.update({
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}", "RUNNER_TEMP": str(tmp_path),
            "INPUT_PATH": "paper", "PACKS": "auto", "EXTRACT_PDF": "auto",
            "ONLINE": online, "MAILTO": mailto, "BUNDLE_OUT": "", "FAIL_ON_DISCREPANCY": "false",
        })
        if env_mailto is not None:
            env["QEDCHECK_MAILTO"] = env_mailto
        proc = subprocess.run([bash, "-c", run_script], env=env, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        rec = json.loads(argv_log.read_text(encoding="utf-8"))
        return rec["argv"], rec["env_mailto"]

    base = ["check", "paper", "--packs", "auto", "--extract-pdf", "auto", "--json"]
    assert _run_step(online="false", mailto="", env_mailto=None) == (base, None)
    assert _run_step(online="true", mailto="", env_mailto=None) == ([*base, "--online"], None)
    assert _run_step(online=" TRUE ", mailto="", env_mailto="") == ([*base, "--online"], None)
    assert _run_step(online="true", mailto="", env_mailto="   ") == ([*base, "--online"], None)
    assert _run_step(online="true", mailto="  user@uni.edu  ", env_mailto="env@uni.edu")[0] == [*base, "--online", "--mailto", "user@uni.edu"]
    assert _run_step(online="true", mailto="", env_mailto="  env@uni.edu  ")[0] == [*base, "--online", "--mailto", "env@uni.edu"]
    assert _run_step(online="true", mailto="   ", env_mailto="fallback@uni.edu")[0] == [*base, "--online", "--mailto", "fallback@uni.edu"]
    assert _run_step(online="false", mailto="quiet@uni.edu", env_mailto=None)[0] == [*base, "--mailto", "quiet@uni.edu"]


def test_fetch_transport_user_agent_and_mailto_resolution(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("QEDCHECK_MAILTO", raising=False)
    assert "audit@example.org" not in fetch_transport.USER_AGENT and "mailto:" not in fetch_transport.USER_AGENT
    assert fetch_transport.resolve_mailto() == "" and fetch_transport.build_user_agent() == fetch_transport.USER_AGENT

    seen_uas: list[str] = []

    def opener(request, timeout):
        seen_uas.append(request.get_header("User-agent"))
        return _FakeResp({"ok": True}, url=request.full_url)

    url = "https://api.crossref.org/works/10.1000%2Fdemo"
    assert fetch_transport.fetch_url(url, opener=opener)["status"] == "OK"
    assert seen_uas[-1] == fetch_transport.USER_AGENT and "mailto:" not in seen_uas[-1]

    monkeypatch.setenv("QEDCHECK_MAILTO", "  env@uni.edu  ")
    expected_env_ua = "QEDCheck/1.0 (+https://github.com/qedcheck/qedcheck; mailto:env@uni.edu)"
    assert fetch_transport.resolve_mailto() == "env@uni.edu" and fetch_transport.build_user_agent() == expected_env_ua
    assert fetch_transport.fetch_url(url, opener=opener)["status"] == "OK" and seen_uas[-1] == expected_env_ua

    expected_exp_ua = "QEDCheck/1.0 (+https://github.com/qedcheck/qedcheck; mailto:explicit@uni.edu)"
    assert fetch_transport.fetch_url(url, opener=opener, mailto="  explicit@uni.edu  ")["status"] == "OK"
    assert seen_uas[-1] == expected_exp_ua


def test_fetch_official_until_date_default_none_and_mailto_modes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("QEDCHECK_MAILTO", raising=False)
    requests_log: list[tuple[str, str]] = []

    def discover_opener(request, timeout):
        url = request.full_url
        requests_log.append((url, request.get_header("User-agent")))
        if "pub.orcid.org" in url:
            groups = [
                {"work-summary": [{"title": {"title": {"value": "Before"}}, "publication-date": {"year": {"value": "2024"}, "month": {"value": "12"}, "day": {"value": "31"}},
                                   "external-ids": {"external-id": [{"external-id-type": "doi", "external-id-value": "10.1000/orcid-2024"}]}}]},
                {"work-summary": [{"title": {"title": {"value": "After"}}, "publication-date": {"year": {"value": "2025"}, "month": {"value": "01"}, "day": {"value": "01"}},
                                   "external-ids": {"external-id": [{"external-id-type": "doi", "external-id-value": "10.1000/orcid-2025"}]}}]},
            ]
            return _FakeResp({"group": groups}, url=url)
        if "api.crossref.org/works?" in url:
            return _FakeResp({"message": {"items": [{"DOI": "10.1000/future-2027", "title": ["Future"], "issued": {"date-parts": [[2027]]}}]}}, url=url)
        if "esearch.fcgi" in url:
            return _FakeResp({"esearchresult": {"idlist": ["12345"]}}, url=url)
        if "pmc.ncbi.nlm.nih.gov/tools/idconv" in url:
            return _FakeResp({"records": [{"pmid": "12345", "doi": "10.1000/pm-2027"}]}, url=url)
        raise HTTPError(url, 404, "Not Found", {}, None)

    res = fetch_official.discover_author_corpus("0000-0001-2345-6789", "Jane Doe", opener=discover_opener)
    assert res["until_date"] is None
    assert {t["doi"] for t in res["targets"]} == {"10.1000/orcid-2024", "10.1000/orcid-2025", "10.1000/future-2027", "10.1000/pm-2027"}
    cr_qs = parse_qs(urlsplit(next(u for u, _ in requests_log if "api.crossref.org" in u)).query)
    pm_qs = parse_qs(urlsplit(next(u for u, _ in requests_log if "esearch.fcgi" in u)).query)
    pmc_qs = parse_qs(urlsplit(next(u for u, _ in requests_log if "idconv" in u)).query)
    assert "filter" not in cr_qs and "mailto" not in cr_qs and "maxdate" not in pm_qs and "email" not in pmc_qs
    assert all("mailto:" not in ua and "audit@example.org" not in ua for _, ua in requests_log)
    assert all("2026-12-15" not in u and "audit@example.org" not in u for u, _ in requests_log)

    requests_log.clear()
    monkeypatch.setenv("QEDCHECK_MAILTO", "  env-lab@uni.edu  ")
    res_env = fetch_official.discover_author_corpus("0000-0001-2345-6789", "Jane Doe", until_date="2024-12-31", opener=discover_opener)
    assert res_env["until_date"] == "2024-12-31"
    assert "10.1000/orcid-2024" in {t["doi"] for t in res_env["targets"]}
    assert "10.1000/orcid-2025" not in {t["doi"] for t in res_env["targets"]}
    assert any(e.get("reason") == "AFTER_UNTIL_DATE" and e.get("doi") == "10.1000/orcid-2025" for e in res_env["exclusions"])
    cr_qs_env = parse_qs(urlsplit(next(u for u, _ in requests_log if "api.crossref.org" in u)).query)
    pm_qs_env = parse_qs(urlsplit(next(u for u, _ in requests_log if "esearch.fcgi" in u)).query)
    pmc_qs_env = parse_qs(urlsplit(next(u for u, _ in requests_log if "idconv" in u)).query)
    assert cr_qs_env["filter"] == ["until-pub-date:2024-12-31"] and cr_qs_env["mailto"] == ["env-lab@uni.edu"]
    assert pm_qs_env["datetype"] == ["pdat"] and pm_qs_env["maxdate"] == ["2024/12/31"]
    assert pmc_qs_env["email"] == ["env-lab@uni.edu"] and all("mailto:env-lab@uni.edu" in ua for _, ua in requests_log)

    res_yr = fetch_official.discover_author_corpus("0000-0001-2345-6789", None, until_date="2025", opener=discover_opener)
    assert res_yr["until_date"] == "2025-12-31" and {"10.1000/orcid-2024", "10.1000/orcid-2025"} == {t["doi"] for t in res_yr["targets"]}
    res_mo = fetch_official.discover_author_corpus("0000-0001-2345-6789", None, until_date="2025-01", opener=discover_opener)
    assert res_mo["until_date"] == "2025-01-31" and {"10.1000/orcid-2024", "10.1000/orcid-2025"} == {t["doi"] for t in res_mo["targets"]}
    res_leap = fetch_official.discover_author_corpus("0000-0001-2345-6789", None, until_date="2024-02", opener=discover_opener)
    assert res_leap["until_date"] == "2024-02-29" and res_leap["targets"] == []
    requests_log.clear()
    fetch_official.discover_author_corpus(None, "Ward", until_date="1799", opener=discover_opener)
    pm_qs_1799 = parse_qs(urlsplit(next(u for u, _ in requests_log if "esearch.fcgi" in u)).query)
    assert pm_qs_1799["mindate"][0] <= pm_qs_1799["maxdate"][0] == "1799/12/31"
    with pytest.raises(ValueError):
        fetch_official.discover_author_corpus("0000-0001-2345-6789", None, until_date="2025-02-29", opener=discover_opener)

    def outage_opener(req, timeout):
        raise HTTPError(req.full_url, 503, "Service Unavailable", {"Retry-After": "0"}, None)

    out_res = fetch_official.discover_author_corpus("0000-0001-2345-6789", None, opener=outage_opener)
    assert out_res["status"] == "WAITING_EXTERNAL_WINDOW" and out_res["targets"] == [] and out_res["exclusions"]
    partial_res = fetch_official.discover_author_corpus(
        "0000-0001-2345-6789", "Jane Doe",
        opener=lambda r, timeout: outage_opener(r, timeout) if "pub.orcid.org" in r.full_url else discover_opener(r, timeout),
    )
    assert partial_res["status"] == "PARTIAL" and partial_res["targets"]
    empty_ok = fetch_official.discover_author_corpus("0000-0001-2345-6789", None, opener=lambda r, timeout: _FakeResp({"group": []}, url=r.full_url))
    assert empty_ok["status"] == "OK" and empty_ok["targets"] == []

    requests_log.clear()
    res_exp = fetch_official.discover_author_corpus(None, "Jane Doe", until_date="  ", opener=discover_opener, mailto="  exp@uni.edu  ")
    assert res_exp["until_date"] is None
    cr_qs_exp = parse_qs(urlsplit(next(u for u, _ in requests_log if "api.crossref.org" in u)).query)
    pmc_qs_exp = parse_qs(urlsplit(next(u for u, _ in requests_log if "idconv" in u)).query)
    assert "filter" not in cr_qs_exp and cr_qs_exp["mailto"] == ["exp@uni.edu"] and pmc_qs_exp["email"] == ["exp@uni.edu"]
    assert all("mailto:exp@uni.edu" in ua for _, ua in requests_log)

    ctrl_log: list[tuple[str, str]] = []

    def ctrl_opener(request, timeout):
        ctrl_log.append((request.full_url, request.get_header("User-agent")))
        return _FakeResp({"message": {"items": []}}, url=request.full_url)

    targets = [{"doi": "10.1000/target-1", "issn": ["1234-5678"], "year": 2026, "authors": ["A. Smith"]}]
    monkeypatch.delenv("QEDCHECK_MAILTO", raising=False)
    fetch_official.select_matched_controls(targets, seed="s1", opener=ctrl_opener)
    assert "mailto" not in parse_qs(urlsplit(ctrl_log[-1][0]).query) and "mailto:" not in ctrl_log[-1][1]

    monkeypatch.setenv("QEDCHECK_MAILTO", "ctrl-env@uni.edu")
    fetch_official.select_matched_controls(targets, seed="s1", opener=ctrl_opener)
    assert parse_qs(urlsplit(ctrl_log[-1][0]).query)["mailto"] == ["ctrl-env@uni.edu"] and "mailto:ctrl-env@uni.edu" in ctrl_log[-1][1]

    fetch_official.select_matched_controls(targets, seed="s1", opener=ctrl_opener, mailto=" ctrl-exp@uni.edu ")
    assert parse_qs(urlsplit(ctrl_log[-1][0]).query)["mailto"] == ["ctrl-exp@uni.edu"] and "mailto:ctrl-exp@uni.edu" in ctrl_log[-1][1]

    def _run_paper(sub_name: str, *, env_mailto: str | None, arg_mailto: str | None) -> list[tuple[str, str]]:
        if env_mailto is None:
            monkeypatch.delenv("QEDCHECK_MAILTO", raising=False)
        else:
            monkeypatch.setenv("QEDCHECK_MAILTO", env_mailto)
        seen: list[tuple[str, str]] = []

        def paper_opener(request, timeout):
            url = request.full_url
            seen.append((url, request.get_header("User-agent")))
            if "/works/10.1000%2Fdemo-paper" in url:
                return _FakeResp({"message": {"DOI": "10.1000/demo-paper", "title": ["Demo"]}}, url=url)
            if "filter=updates" in url:
                return _FakeResp({"message": {"items": []}}, url=url)
            if "idconv" in url:
                return _FakeResp({"records": [{}]}, url=url)
            if "search.rcsb.org" in url:
                return _FakeResp({"result_set": []}, url=url)
            raise HTTPError(url, 404, "Not Found", {}, None)

        res_p = fetch_official.fetch_paper_official(
            "10.1000/demo-paper", tmp_path / sub_name, opener=paper_opener, sleep_fn=lambda _: None, mailto=arg_mailto,
        )
        assert res_p["status"] == "OK"
        return seen

    unset_calls = _run_paper("cas_unset", env_mailto=None, arg_mailto=None)
    assert all("audit@example.org" not in u and "audit@example.org" not in ua and "mailto:" not in ua for u, ua in unset_calls)
    for u, _ in unset_calls:
        qs = parse_qs(urlsplit(u).query)
        assert "mailto" not in qs and "email" not in qs

    for sub, env_m, arg_m, exp in (
        ("cas_env", "  paper-env@uni.edu  ", None, "paper-env@uni.edu"),
        ("cas_exp", "paper-env@uni.edu", "  paper-exp@uni.edu  ", "paper-exp@uni.edu"),
    ):
        calls = _run_paper(sub, env_mailto=env_m, arg_mailto=arg_m)
        assert all(f"mailto:{exp}" in ua for _, ua in calls)
        assert parse_qs(urlsplit(next(u for u, _ in calls if "/works/10.1000%2Fdemo-paper" in u)).query)["mailto"] == [exp]
        assert parse_qs(urlsplit(next(u for u, _ in calls if "filter=updates" in u)).query)["mailto"] == [exp]
        assert parse_qs(urlsplit(next(u for u, _ in calls if "idconv" in u)).query)["email"] == [exp]


def test_source_hygiene_docs_version_alignment_and_red_lines():
    for rel in ("probes/bio_ooxml_jats_pdb/fetch_official.py", "probes/bio_ooxml_jats_pdb/fetch_transport.py"):
        raw = (SRC / rel).read_bytes()
        assert b"\r" not in raw, rel
        txt = raw.decode("utf-8")
        assert len(txt.splitlines()) <= 350 and "audit@example.org" not in txt and "2026-12-15" not in txt, rel

    assert __version__ == "0.1.7"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"qedcheck {__version__} - 1 file(s) inspected" in readme
    assert f"uses: qedcheck/qedcheck@v{__version__}" in readme
    assert "tol +/-3/20" in readme and "[0.0496, 0.05058]" in readme
    assert "qedcheck 0.1.0" not in readme and "@v0.1.1" not in readme and "@v0.1.0" not in readme
    assert "ai-scientist-audit-2026" in readme and "obligations.py" in readme and "leanprover/lean4:v4.14.0" in readme
    assert "Dockerfile" in readme and not (ROOT / "Dockerfile").exists()

    preflight = (ROOT / "examples" / "github-workflows" / "paper-preflight.yml").read_text(encoding="utf-8")
    assert f"uses: qedcheck/qedcheck@v{__version__}" in preflight and "@v0.1.0" not in preflight

    bench = (ROOT / "examples" / "reproduce_public_benchmark.py").read_text(encoding="utf-8")
    assert f"qedcheck-benchmark/{__version__}" in bench and "qedcheck-benchmark/0.1.0" not in bench

    for rel in ("probes/arxiv_tex_math/bib_arxiv_hygiene.py", "probes/pdf_forensics/policy.py", "check_support.py"):
        assert "yy <= 25 and seq > 28000" in (SRC / rel).read_text(encoding="utf-8"), rel
