from __future__ import annotations

import ast
from pathlib import Path

import pytest

from qedcheck import api
from qedcheck.core.extractors import extract_token
from qedcheck.probes.arxiv_tex_math.citation_checks import doi_syntax_error, scan_citations
from qedcheck.probes.arxiv_tex_math.code_ast_checks import scan_python_eval_ast
from qedcheck.probes.arxiv_tex_math.tex_checks import scan_empty_interval_bounds
from qedcheck.probes.bio_ooxml_jats_pdb import scan_document_equations


def _roundtrip(raw: bytes, atoms) -> None:
    for atom in atoms:
        assert atom.tier.value == "T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY"
        for loc in (*atom.locators, *atom.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token


def _citation_kinds(artifacts: dict[str, bytes]) -> list[str]:
    atoms = scan_citations(artifacts)
    for rel_path, raw in artifacts.items():
        _roundtrip(raw, [a for a in atoms if all(loc.rel_path == rel_path for loc in a.locators)])
    return [a.atom_kind for a in atoms]


def _equation_roundtrip(raw: bytes, result) -> None:
    _roundtrip(raw, result.atoms)
    for entry in (*result.obligations, *result.abstentions):
        assert extract_token(raw, entry.locator) == entry.verbatim_anchor


@pytest.mark.parametrize("text", [
    r"\providecommand{\doi}[1]{doi: #1}\else",
    r"\newcommand{\doi}[1]{doi: #1}",
    r"\renewcommand{\doi}[1]{doi: #1}",
    r"\def\doi#1{doi: #1}",
    "doi: official",
    "doi: +",
])
def test_doi_ignores_macro_parameters_and_prose(text):
    assert _citation_kinds({"paper.tex": (text + "\n").encode()}) == []


@pytest.mark.parametrize("url", [
    "http://doi.acm.org/10.1145/351827.384253",
    "https://dx.doi.org/10.1145/351827.384253",
    "https://www.doi.org/10.1145/351827.384253",
    "https://doi.ieeecomputersociety.org/10.1109/ABC.2024.123",
])
def test_doi_accepts_known_resolver_prefixes(url):
    assert doi_syntax_error(url) == ""
    assert _citation_kinds({"paper.tex": (url + "\n").encode()}) == []


@pytest.mark.parametrize("doi", [
    "99.9999/woot07-S422",
    "10.945/woot07-S422",
    "doi:/10.4231/R7SF2TCW",
    "10.1234/XXXX",
    "in press",
])
def test_doi_true_positives_remain_flagged(doi):
    bib = f"@article{{x, title={{X}}, doi={{{doi}}}}}\n".encode()
    assert _citation_kinds({"refs.bib": bib}) == ["INVALID_OR_PLACEHOLDER_DOI"]


def test_doi_prose_numeric_and_placeholder_controls():
    for doi in ("99.9999/woot07-S422", "10.945/woot07-S422", "10.1234/XXXX"):
        assert _citation_kinds({"paper.tex": f"doi: {doi}\n".encode()}) == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert _citation_kinds({"paper.tex": b"doi:/10.4231/R7SF2TCW\n"}) == ["INVALID_OR_PLACEHOLDER_DOI"]
    assert _citation_kinds({"paper.tex": b"\\doi{official}\n"}) == ["INVALID_OR_PLACEHOLDER_DOI"]


def test_doi_confirmed_invalid_resolution_still_flags():
    doi = "10.37965.jdmd.2023.141"
    metadata = (f'{{"{doi}": {{"status": "not_found", "authoritative": true, "source": "crossref"}}}}').encode()
    assert _citation_kinds({"refs.bib": f"@article{{x, title={{X}}, doi={{{doi}}}}}\n".encode(),
                            "citations_metadata.json": metadata}) == ["INVALID_OR_PLACEHOLDER_DOI"]


def _title_pair(doi: str, first: str, second: str) -> dict[str, bytes]:
    return {"refs.bib": (f"@article{{a, title={{{first}}}, doi={{{doi}}}}}\n"
                         f"@article{{b, title={{{second}}}, doi={{{doi}}}}}\n").encode()}


@pytest.mark.parametrize("doi,first,second", [
    ("10.5270/esa-c5d3d65", "Copernicus DEM -- Global Digital Elevation Model GLO-30",
     "Copernicus Digital Elevation Model (DEM) GLO-30"),
    ("10.1038/s42256-021-00302-5", "Learning nonlinear operators via {DeepONet} based on the universal approximation theorem of operators",
     "DeepONet: Learning nonlinear operators for identifying..."),
    ("10.1111/2041-210x.70218", "animal2vec and MeerKAT: a self-supervised transformer for animal vocalisations",
     "animal2vec and <scp>MeerKAT</scp>: a self-supervised transformer for animal vocalisations"),
])
def test_same_paper_title_variants_do_not_conflict(doi, first, second):
    assert _citation_kinds(_title_pair(doi, first, second)) == []


def test_unrelated_titles_sharing_doi_still_conflict():
    artifacts = _title_pair("10.1000/shared", "Alpha Circuit Design", "Beta Power Control")
    assert _citation_kinds(artifacts) == ["CONFLICTING_DOI_BINDING"]


@pytest.mark.parametrize("text", [
    r"$100 \leq \cdot \leq 1{,}500$",
    r"$100 \leq \cdot \leq 10{,}000$",
    r"$100 \leq \cdot \leq 1\,500$",
    r"$2{,}000 \leq x \leq 10{,}000$",
])
def test_interval_braced_thousands_are_not_empty(text):
    assert scan_empty_interval_bounds("paper.tex", text.encode()) == ([], [])


def test_impossible_interval_still_flags_with_exact_spans():
    raw = b"$100 \\leq x \\leq 10$"
    atoms, obligations = scan_empty_interval_bounds("paper.tex", raw)
    assert len(atoms) == len(obligations) == 1
    assert atoms[0].atom_kind == "EMPTY_INTERVAL_CONSTRAINT"
    assert [loc.raw_token for loc in atoms[0].locators] == ["100"]
    assert [loc.raw_token for loc in atoms[0].dst_locators] == ["10"]
    _roundtrip(raw, atoms)


def _tex_equation(text: str):
    raw = text.encode()
    result = scan_document_equations("paper.tex", raw)
    _equation_roundtrip(raw, result)
    return result


@pytest.mark.parametrize("text", [
    r"$\frac{2}{7} \times 2425.59 + 2.22 = 695$",
    r"task-level acceptance by $9/948=0.95$ percentage points.",
    r"task-level acceptance by $9/948=0.95$\%.",
    r"task-level acceptance by $9/948=0.95$ percent.",
    r"$x=0$, the compared identities evaluate to $49=0$ and $49=49$, respectively. The discrepancy arises here.",
    r"The construction yields the false $1=2$.",
])
def test_equation_context_false_positives_are_suppressed(text):
    assert _tex_equation(text).atoms == ()


@pytest.mark.parametrize("text", [
    r"$12 / 4 = 5$",
    r"$2 + 2 = 5$",
    r"$\frac{2}{7} \times 2425.59 + 2.22 = 812$",
    r"$9/948 = 0.95$",
])
def test_real_equation_errors_still_flag(text):
    result = _tex_equation(text)
    assert len(result.atoms) == 1
    assert result.atoms[0].atom_kind == "EQUATION_CONSISTENCY_MISMATCH"


def _jats(body: str):
    raw = f"<article>{body}</article>".encode()
    result = scan_document_equations("article.nxml", raw)
    _equation_roundtrip(raw, result)
    return result


def test_symbolic_constant_binding_is_local_not_stale():
    raw = ("<article><sec><p>Earlier \\alpha=0.00208.</p>"
           "<p>For RQ3, the Bonferroni threshold is <inline-formula><tex-math>"
           "\\alpha/24=0.00208</tex-math></inline-formula>.</p></sec></article>").encode()
    result = api.probe(api.ingest({"article.nxml": raw}), probe_packs=("bio_ooxml_jats_pdb",))
    assert result.atoms == ()


def test_symbolic_constant_explicit_local_assignment_is_used():
    good = _jats("<p>Let \\alpha=0.05. For RQ3, <inline-formula><tex-math>"
                 "\\alpha/24=0.00208</tex-math></inline-formula>.</p>")
    bad = _jats("<p>Let \\alpha=0.10. For RQ3, <inline-formula><tex-math>"
                "\\alpha/24=0.00208</tex-math></inline-formula>.</p>")
    assert good.atoms == ()
    assert len(bad.atoms) == 1


@pytest.mark.parametrize("code", [
    'self.validation_config.get("early_stop_on_success", True)',
    'self.config.get("can_filter_expert_correct", True)',
    'cfg.embeddings.get("esm3_keep_featurized_after_success", True)',
    'cfg["runtime"].get("resume_success_only", True)',
    'spec.get("success_only", True)',
    'inputs.get("expect_success", True)',
    'sec_ok = sec.get("all_ft_passed", False) and not sec.get("callback_success", True)',
    'blocked = not data.get("attack_success", True)',
    'blocked = not data.get("exploit_success", True)',
])
def test_config_options_and_fail_closed_checks_do_not_flag(code):
    raw = (code + "\n").encode()
    if code.startswith('"'):
        raw = ("result = {" + code + "}\n").encode()
    atoms = scan_python_eval_ast("eval.py", raw)
    assert atoms == []


@pytest.mark.parametrize("code", [
    'if not entry.get("success", True): pass',
    'success = bool(data.get("success", True))',
    'is_correct = ans_data.get("is_correct", True)',
    '"success": fix_data.get("success", True)',
    'agent_info.get("initial_correct", True)',
])
def test_fail_open_success_defaults_still_flag(code):
    raw = (code + "\n").encode()
    if code.startswith('"'):
        raw = ("result = {" + code + "}\n").encode()
    atoms = scan_python_eval_ast("eval.py", raw)
    assert len(atoms) == 1
    assert atoms[0].atom_kind == "CODE_METRIC_DEFAULT_SUCCESS_BIAS"
    _roundtrip(raw, atoms)


def _api_probe(name: str, text: str, pack: str = "arxiv_tex_math"):
    return api.probe(api.ingest({name: text.encode()}), probe_packs=(pack,))


def test_grouped_interval_tokens_certify_without_losing_raw_spans():
    raw = r"$2{,}000 \leq x \leq 1{,}500$"
    corpus = api.ingest({"paper.tex": raw.encode()})
    result = api.probe(corpus, probe_packs=("arxiv_tex_math",))
    atom = next(a for a in result.atoms if a.atom_kind == "EMPTY_INTERVAL_CONSTRAINT")
    obligation = next(o for o in result.obligations if o.family == "bound_gap")
    assert (atom.metrics["lo"], atom.metrics["hi"]) == ("2000", "1500")
    assert (obligation.x_tokens, obligation.y_tokens) == (("2000",), ("1500",))
    assert (atom.locators[0].raw_token, atom.dst_locators[0].raw_token) == ("2{,}000", "1{,}500")
    _roundtrip(raw.encode(), [atom])
    for loc in (*obligation.src_locators, *obligation.dst_locators):
        assert extract_token(raw.encode(), loc) == loc.raw_token
    assert api.certify_and_verify(corpus, result).integrity_passed


@pytest.mark.parametrize("text,expected", [
    (r"$1/3 = 33$ percent", 0),
    (r"$1/4 = 0$ percent", 1),
])
def test_percentage_comparison_uses_scaled_integer_rounding(text, expected):
    result = _api_probe("paper.tex", text)
    hits = [a for a in result.atoms if a.atom_kind == "EQUATION_CONSISTENCY_MISMATCH"]
    assert len(hits) == expected


def test_decimal_display_rounding_does_not_hide_real_mismatch():
    result = _api_probe("paper.tex", r"$12/5 = 2.00$")
    assert [a.atom_kind for a in result.atoms] == ["EQUATION_CONSISTENCY_MISMATCH"]


@pytest.mark.parametrize("text,expected", [
    (r"Our rate is $12/40=0.60$. We prove the next theorem by contradiction.", 1),
    (r"The rates evaluate to $12/40=0.60$ and $6/40=0.15$.", 1),
])
def test_counterexample_context_is_explicit_and_sentence_local(text, expected):
    result = _api_probe("paper.tex", text)
    hits = [a for a in result.atoms if a.atom_kind == "EQUATION_CONSISTENCY_MISMATCH"]
    assert len(hits) == expected


def test_same_doi_distinct_authors_and_years_still_conflict():
    bib = ("@article{a, title={Graph Neural Networks for Drug Discovery}, "
           "author={Alice Brown}, year={2019}, doi={10.1000/shared}}\n"
           "@article{b, title={Graph Neural Networks for Traffic Forecasting}, "
           "author={Bob Smith}, year={2025}, doi={10.1000/shared}}\n")
    result = _api_probe("refs.bib", bib)
    assert [a.atom_kind for a in result.atoms] == ["CONFLICTING_DOI_BINDING"]


def test_same_doi_low_overlap_without_metadata_still_conflicts():
    artifacts = _title_pair("10.1000/shared", "Alpha Beta Gamma Delta Epsilon Zeta",
                            "Alpha Beta Gamma Theta Iota Kappa")
    corpus = api.ingest(artifacts)
    result = api.probe(corpus, probe_packs=("arxiv_tex_math",))
    assert [a.atom_kind for a in result.atoms] == ["CONFLICTING_DOI_BINDING"]


@pytest.mark.parametrize("code", [
    'rate = sum(r.get("check_passed", True) for r in results) / len(results)',
    'rate = policy_result.get("success", True)',
    'rate = policy_output.get("success", True)',
    'rate = policy_eval.get("success", True)',
])
def test_outcome_receivers_and_check_keys_remain_fail_open(code):
    result = _api_probe("eval.py", code)
    assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in [a.atom_kind for a in result.atoms]


def test_macro_definition_concrete_placeholder_still_flags():
    result = _api_probe("paper.tex", r"\newcommand{\paperdoi}{\doi{10.1234/XXXX}}")
    assert [a.atom_kind for a in result.atoms] == ["INVALID_OR_PLACEHOLDER_DOI"]


def test_text_guards_parses_as_python_310():
    path = Path(__file__).resolve().parents[1] / "src/qedcheck/text_guards.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))
    assert isinstance(tree, ast.Module) and tree.body


@pytest.mark.parametrize("text,expected", [
    (r"$1/3=0.34$", 1),
    (r"$1/3=33.4$ percent", 1),
    (r"$1/3=33$ percent", 0),
    (r"$\frac{2}{7} \times 2425.59 + 2.22 = 695$", 0),
])
def test_integer_only_additional_half_ulp(text, expected):
    result = _api_probe("paper.tex", text)
    hits = [a for a in result.atoms if a.atom_kind == "EQUATION_CONSISTENCY_MISMATCH"]
    assert len(hits) == expected


def test_false_positive_rate_is_not_reductio_context():
    result = _api_probe("paper.tex", r"Our false positive rate is $12/40=0.60$.")
    assert [a.atom_kind for a in result.atoms] == ["EQUATION_CONSISTENCY_MISMATCH"]


def test_display_formula_does_not_merge_conflicting_sibling_bindings():
    body = "<sec><p>For group A, n=100.</p><disp-formula>n/2=50</disp-formula><p>For group B, n=50.</p></sec>"
    result = _api_probe("article.nxml", f"<article>{body}</article>", "bio_ooxml_jats_pdb")
    assert result.atoms == ()


def test_retrospective_discrepancy_subject_is_explicit():
    original = r"$x=0$, the compared identities evaluate to $49=0$ and $49=49$, respectively. The discrepancy arises here."
    assert _tex_equation(original).atoms == ()
    result = _api_probe("paper.tex", r"Our rate is $12/40=0.60$. We prove the next theorem by contradiction.")
    assert [a.atom_kind for a in result.atoms] == ["EQUATION_CONSISTENCY_MISMATCH"]


def test_tex_comment_is_not_percentage_suffix():
    result = _api_probe("paper.tex", r"We measured $1/3=0.33$ % rounded to two decimals")
    assert result.atoms == ()


def test_compound_config_receiver_and_outcome_receiver_controls():
    assert _api_probe("eval.py", 'validation_options.get("check_success", True)').atoms == ()
    for code in (
        'total = sum(r.get("check_passed", True) for r in results)',
        'total = sum(policy_result.get("success", True) for _ in results)',
    ):
        result = _api_probe("eval.py", code)
        assert "CODE_METRIC_DEFAULT_SUCCESS_BIAS" in [a.atom_kind for a in result.atoms]


def test_parameterized_macro_doi_body_is_ignored():
    result = _api_probe("paper.tex", r"\newcommand{\linkdoi}[1]{\doi{\detokenize{#1}}}")
    assert result.atoms == ()
