from types import SimpleNamespace

import pytest

from qedcheck import __version__
from qedcheck.cli import run_check_command
from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.rate_grim_checks import scan_rate_grim_inconsistencies


@pytest.mark.parametrize("filename", ["paper.tex", "paper.pdf_pages.txt"])
@pytest.mark.parametrize("rate", [
    "43/47 (91.49%)", "43 of 47 (91.49%)", "91.49% of 47 cases",
    "43 of 47 cases (91.49%)", "43/47 trials (91.49%)",
])
def test_correct_subgroup_rate_does_not_fail_the_check(tmp_path, filename, rate):
    # Five entries are still pending. 43/47 rounds to 91.49%, impossible for N=52.
    text = f"N = 52 entries in total, {rate} passed grading. Five were pending."
    path = tmp_path / filename
    text = text.replace("%", r"\%") if filename.endswith(".tex") else "%% PAGE 1\n" + text
    path.write_text(text, encoding="utf-8")
    args = SimpleNamespace(target=str(path), extract_pdf="false", packs="auto", bundle=None,
                           docker=False, exit_zero=False)
    payload, code = run_check_command(args, __version__)
    assert code == 0 and payload["status"] == "PASS", payload


@pytest.mark.parametrize(("claim", "denominator", "percentage"), [
    # 90.38% works for 47/52, but no integer over 47 rounds to it.
    ("N = 52 entries, 43/47 (90.38%) passed.", "47", "90.38"),
    ("N = 52 entries, $43 / 47$ ($90.38%$) passed.", "47", "90.38"),
    # Both directions of the prose scanner match, but there is just one rate.
    ("N = 52 entries, 93.91% of 47 cases passed.", "47", "93.91"),
    ("N = 52 entries, 91.49% passed.", "52", "91.49"),
    ("N = 52 entries, 43/47 in a different task, 91.49% passed.", "52", "91.49"),
    ("N = 52 entries in 2023/2024 (91.49%) passed.", "52", "91.49"),
    ("N = 52 entries in 2023/24 (91.49%) passed.", "52", "91.49"),
])
def test_finding_uses_the_matching_denominator_and_source_span(claim, denominator, percentage):
    raw = claim.replace("%", r"\%").encode()
    atom, = scan_rate_grim_inconsistencies("paper.tex", raw)
    assert atom.atom_kind == "GRIM_RATE_INCONSISTENCY"
    assert atom.metrics["n"] == int(denominator)
    assert extract_token(raw, atom.locators[0]) == denominator
    assert extract_token(raw, atom.dst_locators[0]) == percentage


@pytest.mark.parametrize("claim", [
    "N = 52 entries in 2023/24 (90.38%) passed.",
    "N = 52 sites open 24/7 (90.38%) responded.",
    "N = 52 entries in 2023/24 (91.49% of 47 cases) passed.",
])
def test_years_and_times_are_not_subgroup_counts(claim):
    assert scan_rate_grim_inconsistencies("paper.txt", claim.encode()) == []
