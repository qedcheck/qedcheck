from __future__ import annotations

import ast
from pathlib import Path
import sys

from qedcheck import api, ingest
from qedcheck.core.extractors import extract_token
from qedcheck.core.neutrality import check_lexical_neutrality
from qedcheck.probes.arxiv_tex_math.bib_arxiv_hygiene import scan_bib_and_arxiv_hygiene
from qedcheck.probes.arxiv_tex_math.code_ast_checks import scan_python_eval_ast
from qedcheck.probes.arxiv_tex_math.tex_checks import scan_empty_interval_bounds, scan_literal_zero_denominator
from qedcheck.text_guards import (
    __all__ as guard_all,
    find_template_leaks,
    is_literal_bracket_q,
    is_reductio_clause,
    is_singularity_clause,
    is_zero_log_denominator,
    mask_tex_verbatim_lines,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "qedcheck"
EXPORTED = [
    "mask_tex_verbatim_lines",
    "is_reductio_clause",
    "is_singularity_clause",
    "is_zero_log_denominator",
    "find_template_leaks",
    "is_literal_bracket_q",
]


def _py_hits(code: str) -> list:
    return scan_python_eval_ast("eval.py", code.encode("utf-8"))


def _iv(text: str):
    return scan_empty_interval_bounds("paper.tex", text.encode("utf-8"))


def _zden(text: str) -> list:
    return scan_literal_zero_denominator("paper.tex", text.encode("utf-8"))


def _tmpl_tex(text: str) -> list:
    return [a for a in scan_bib_and_arxiv_hygiene({"main.tex": text.encode("utf-8")})
            if a.atom_kind == "UNREPLACED_TEMPLATE_PLACEHOLDER"]


def _pdf_atoms(text: str) -> tuple[bytes, list]:
    raw = text.encode("utf-8")
    res = api.probe(ingest({"paper.pdf_pages.txt": raw}), probe_packs=("pdf_forensics",))
    for a in res.atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token
    return raw, list(res.atoms)


def _assert_roundtrip(raw: bytes, atoms, obligations=()) -> None:
    assert atoms
    for a in atoms:
        for loc in (*a.locators, *a.dst_locators):
            assert extract_token(raw, loc) == loc.raw_token
    for ob in obligations:
        for loc in (*ob.src_locators, *ob.dst_locators, *ob.axis_locators):
            assert extract_token(raw, loc) == loc.raw_token


def test_issue32_sem_intent_option_b_paired():
    for code in (
        "mean_std = epoch_sd / num_trials\n",
        "import numpy as np\nspacing = np.std(step_values) / len(step_values)\n",
        "err = s / len(a)\n",
        "import numpy as np\ns = np.std(a)\nerr = s / len(a)\n",
        "def f(scores): return scores.std(0) / scores.shape[0]\n",
        "import numpy as np\ndef compute_sem(x):\n    mean_std = np.std(x) / len(x)\n    spacing = np.std(x) / len(x)\n    return mean_std\n",
    ):
        assert _py_hits(code) == [], code

    for code in (
        "import numpy as np\nsem = np.std(scores) / len(scores)\n",
        "import numpy as np\nsem2 = np.std(scores) / len(scores)\n",
        "import numpy as np\nse = np.std(scores) / len(scores)\n",
        "import numpy as np\nstderr = np.std(scores) / len(scores)\n",
        "import numpy as np\nstd_err = np.std(scores) / len(scores)\n",
        "import numpy as np\nstandard_error = np.std(scores) / len(scores)\n",
        "def compute_sem(scores): return scores.std(0) / scores.shape[0]\n",
    ):
        hits = _py_hits(code)
        assert len(hits) == 1 and hits[0].atom_kind == "CODE_SEM_DIVIDED_BY_N", code


def test_issue33_interval_masking_and_reductio_clause_paired():
    for text in (
        r"no such $\theta$ with $0.8 \le \theta \le 0.2$." + "\n",
        "The constraint $0.8 \\le \\theta \\le 0.2$ is infeasible.\n",
        "\\begin{verbatim}\n$0.8 \\le \\theta \\le 0.2$\n\\end{verbatim}\n",
        "\\begin{lstlisting}[language=Python]\n$0.8 \\le \\theta \\le 0.2$\n\\end{lstlisting}\n",
        "\\begin{comment}\n$0.8 \\le \\theta \\le 0.2$\n\\end{comment}\n",
        "\\begin{verbatim}0.8 \\le \\theta \\le 0.2\\end{verbatim}\n",
        "% $0.8 \\le \\theta \\le 0.2$\n",
        "\\verb|$0.8 \\le \\theta \\le 0.2$|\n",
        r"There is no such parameter (cf. Sec. 2) satisfying $0.8 \le \theta \le 0.2$." + "\n",
    ):
        atoms, obs = _iv(text)
        assert atoms == [] and obs == [], text

    for text in (
        "This is not infeasible, so $0.8 \\le \\theta \\le 0.2$.\n",
        "There is no contradiction, hence $0.8 \\le \\theta \\le 0.2$.\n",
        "This is infeasible; however, $0.8 \\le \\theta \\le 0.2$.\n",
        "This is infeasible whereas $0.8 \\le \\theta \\le 0.2$ holds.\n",
        "\\begin{verbatim}0.8 \\le x \\le 0.2\\end{verbatim} and $4 \\le y \\le 0$\n",
        "% \\begin{verbatim}\n$0.8 \\le \\theta \\le 0.2$\n",
    ):
        atoms, obs = _iv(text)
        assert len(atoms) == 1 and len(obs) == 1, text
        assert atoms[0].atom_kind == "EMPTY_INTERVAL_CONSTRAINT"
        _assert_roundtrip(text.encode("utf-8"), atoms, obs)

    mixed = r"\begin{verbatim}0.8 \le x \le 0.2\end{verbatim} and $4 \le y \le 0$"
    masked = mask_tex_verbatim_lines([mixed, r"% \begin{verbatim}", r"\begin{verbatim}100% \end{other}\end{verbatim} ok"])
    assert len(masked) == 3
    assert all(len(a) == len(b) for a, b in zip(masked, [mixed, r"% \begin{verbatim}", r"\begin{verbatim}100% \end{other}\end{verbatim} ok"]))
    assert masked[0].index("$4") == mixed.index("$4") and "$4 \\le y \\le 0$" in masked[0]
    assert masked[1].strip() == "" and masked[2].endswith(" ok") and "100%" not in masked[2]

    seg = "not infeasible"
    assert is_reductio_clause(seg, 4, 13) is False
    assert is_reductio_clause("truly infeasible", 7, 16) is True


def test_issue31_template_placeholder_context_paired():
    assert find_template_leaks("MASK0 MASK1 MASK2 MASK33 [MASK0]") == []
    inc = r"\includegraphics{MASK33.png}"
    hits = find_template_leaks(inc)
    s_pos = inc.index("MASK33")
    assert hits == [(s_pos, s_pos + 6, "MASK33")]

    tex_ok = "We compare MASK0, MASK1, MASK2, MASK33, and [MASK0] in prose.\n"
    assert _tmpl_tex(tex_ok) == []
    for inc_fp in (r"\includegraphics{MASK1_ablation.png}", r"\includegraphics{fig_UNMASK1_plot.png}"):
        assert find_template_leaks(inc_fp) == []
        assert _tmpl_tex(inc_fp + "\n") == []
    _, pdf_ok = _pdf_atoms("%% PAGE 1\nWe compare MASK0 and MASK2 and [MASK1] in prose.\n")
    assert [a for a in pdf_ok if a.atom_kind == "UNREPLACED_TEMPLATE_PLACEHOLDER"] == []

    leak_cases = {
        r"\includegraphics{MASK33.png}": "MASK33",
        r"\includegraphics{dir/MASK33.pdf}": "MASK33",
        r"figures/MASK33.pdf": "MASK33",
        "try_pack( MASK33 )": "MASK33",
        "placeholder: MASK12": "MASK12",
        "PLEASE FILL IN CAPTION HERE": "PLEASE FILL IN CAPTION HERE",
        "Ambitious AI Researcher": "Ambitious AI Researcher",
    }
    for snippet, expected_tok in leak_cases.items():
        atoms = _tmpl_tex(snippet + "\n")
        assert len(atoms) == 1, snippet
        assert atoms[0].metrics["placeholder"] == expected_tok
        _assert_roundtrip((snippet + "\n").encode("utf-8"), atoms)
        _, patoms = _pdf_atoms(f"%% PAGE 1\n{snippet}\n")
        t_atoms = [a for a in patoms if a.atom_kind == "UNREPLACED_TEMPLATE_PLACEHOLDER"]
        assert len(t_atoms) == 1 and t_atoms[0].metrics["placeholder"] == expected_tok, snippet


def test_issue42_zero_log_denominator_guards_paired():
    for text in (
        r"pole of the form $\frac{1}{\ln 1}$" + "\n",
        r"the singularity of $\frac{1}{\ln 1}$" + "\n",
        r"it is undefined: $\frac{1}{\ln 1}$" + "\n",
        r"$\frac{1}{\ln 1}$ diverges" + "\n",
        r"$\frac{1}{\ln 1}$ blows up" + "\n",
        r"$\frac{1}{\exp(\ln(1))}$" + "\n",
        r"$\frac{1}{e^{\ln 1}}$" + "\n",
        r"$\frac{1}{\cos(\ln 1)}$" + "\n",
        r"$\frac{1}{2(1 + \ln(1))}$" + "\n",
        r"$\frac{1}{2(\ln(1) + 1)}$" + "\n",
        r"$\frac{1}{(\ln 1)^0}$" + "\n",
        r"$\frac{1}{\ln 1/2}$" + "\n",
        r"$\frac{1}{\exp{\ln 1}}$" + "\n",
        r"The term diverges as $\frac{1}{\ln 1}$." + "\n",
        r"\begin{verbatim}\frac{1}{\ln 1}\end{verbatim}" + "\n",
        r"% $\frac{1}{\ln 1}$" + "\n",
    ):
        assert _zden(text) == [], text

    for text in (
        r"After removing the pole, $R = \frac{1}{\ln 1}$." + "\n",
        r"not undefined, since $R = \frac{1}{\ln 1}$." + "\n",
        r"no singularity in $R = \frac{1}{\ln 1}$" + "\n",
        r"At the pole, $\frac{1}{\ln 1} = 3$." + "\n",
        r"$\frac{x}{2\ln(1)}$" + "\n",
        r"$\frac{x}{(\ln 1)^2}$" + "\n",
        r"$\frac{1}{\ln(1) \cdot 2}$" + "\n",
        r"$\frac{x}{2\cdot{\ln(1)}}$" + "\n",
        r"$\frac{x}{2\times{\ln(1)}}$" + "\n",
        r"The normalized Jensen-Shannon divergence is $D=\frac{J(P,Q)}{\log_2(1)}$." + "\n",
        r"The pole is illustrated in Figure 2. We report $R=\frac{1}{\ln 1}$." + "\n",
    ):
        atoms = _zden(text)
        assert len(atoms) == 1 and atoms[0].atom_kind == "ZERO_DENOMINATOR_EXPRESSION", text
        _assert_roundtrip(text.encode("utf-8"), atoms)

    mixed = r"The pole $\frac{1}{\ln 1}$ diverges; our rate is $R = \frac{x}{\log_2(1)}$." + "\n"
    mixed_atoms = _zden(mixed)
    assert len(mixed_atoms) == 1 and mixed_atoms[0].metrics["denominator"] == r"\log_2(1)"
    two = r"Rate $R = \frac{x}{\ln 1}$ and $S = \frac{y}{\log_2(1)}$." + "\n"
    assert len(_zden(two)) == 1
    _assert_roundtrip(mixed.encode("utf-8"), mixed_atoms)

    assert is_zero_log_denominator(r"x \cdot (\ln 1)") is True
    assert is_zero_log_denominator(r"2(\ln(1))") is True
    assert is_zero_log_denominator(r"\ln(1) \cdot 2") is True
    assert is_zero_log_denominator(r"2\cdot{\ln(1)}") is True
    assert is_zero_log_denominator(r"2\times{\ln(1)}") is True
    assert is_zero_log_denominator(r"\exp{\ln 1}") is False
    assert is_zero_log_denominator(r"x_{\ln 1}") is False
    assert is_zero_log_denominator(r"e^{\ln 1}") is False
    assert is_zero_log_denominator(r"2(\ln(1) + 1)") is False
    assert is_zero_log_denominator(r"2(1 + \ln(1))") is False
    assert is_zero_log_denominator(r"(\ln 1)^0") is False
    assert is_zero_log_denominator(r"\ln 1/2") is False
    assert is_zero_log_denominator(r"f(\ln(1))") is False
    assert is_zero_log_denominator(r"\exp \ln 1") is False
    sing_neg = r"no pole at $\frac{1}{\ln 1}$"
    a, b = sing_neg.index(r"\frac"), sing_neg.index("}$") + 1
    assert is_singularity_clause(sing_neg, a, b) is False


def test_issue40_literal_bracket_q_paired():
    for line in (
        "Usage: tool [?] for help.",
        "  Usage: tool [?] for help.",
        "   Synopsis: tool [?] <file>",
        "Synopsis: mycli [-v] [?] <file>",
        "The regex `[?]` matches a question mark.",
        'The pattern "[?]" matches ?.',
        "Click the [?] icon for help.",
        "Help icon [?]",
        "`[a-z][?]`",
        "/foo[?]/",
    ):
        _, atoms = _pdf_atoms("%% PAGE 1\n" + line + "\n")
        assert [a for a in atoms if a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER"] == [], line
        s = line.index("[?]")
        assert is_literal_bracket_q(line, s, s + 3) is True

    for line in (
        "Prior work [?] established this result.",
        "We used the tool [?] in our benchmark.",
        "(3) PIE *alno- > PC *allo- [?].",
        '"Prior work [?] showed this."',
    ):
        _, atoms = _pdf_atoms("%% PAGE 1\n" + line + "\n")
        hits = [a for a in atoms if a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER"]
        assert len(hits) == 1 and hits[0].metrics["marker"] == "[?]", line

    two = "Usage: tool [?] as described in prior work [?]."
    for usage_line in (two, "Usage: tool [?] <file>. See Smith [?]."):
        raw, atoms = _pdf_atoms("%% PAGE 1\n" + usage_line + "\n")
        hits = [a for a in atoms if a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER"]
        assert len(hits) == 1
        loc = hits[0].locators[0]
        assert extract_token(raw, loc) == "[?]"
        assert int(loc.coord.split("@")[1].split(":")[0]) == usage_line.rfind("[?]")
    usage_tok = "  Usage: tool.py [?] for help."
    _, ut_atoms = _pdf_atoms("%% PAGE 1\n" + usage_tok + "\n")
    assert [a for a in ut_atoms if a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER"] == []

    for line, marker in (("Unresolved [?, ?] here", "[?, ?]"), ("Missing (?)", "(?)",), ("Table ??", "Table ??")):
        _, atoms = _pdf_atoms("%% PAGE 1\n" + line + "\n")
        hits = [a for a in atoms if a.atom_kind == "UNRESOLVED_COMPILED_CITATION_MARKER"]
        assert len(hits) == 1 and hits[0].metrics["marker"] == marker, line

    s = "Prior work [?] established this result."
    assert is_literal_bracket_q(s, s.index("[?]"), s.index("[?]") + 3) is False


def test_cut1c_module_and_format_invariants():
    import qedcheck.text_guards as tg

    assert list(guard_all) == EXPORTED
    public_defs = {n.name for n in ast.parse(Path(tg.__file__).read_text(encoding="utf-8")).body
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("_")}
    assert public_defs == set(EXPORTED)
    assert b";" not in Path(tg.__file__).read_bytes()

    consumers = (
        SRC / "probes" / "arxiv_tex_math" / "tex_checks.py",
        SRC / "probes" / "arxiv_tex_math" / "bib_arxiv_hygiene.py",
        SRC / "probes" / "pdf_forensics" / "policy.py",
    )
    consumer_src = "\n".join(p.read_text(encoding="utf-8") for p in consumers)
    for name in EXPORTED:
        assert name in consumer_src

    arxiv_dir = SRC / "probes" / "arxiv_tex_math"
    assert len(list(arxiv_dir.glob("*.py"))) == 9
    caps = {
        SRC / "text_guards.py": 350,
        SRC / "probes" / "arxiv_tex_math" / "bib_arxiv_hygiene.py": 240,
        SRC / "probes" / "arxiv_tex_math" / "code_ast_checks.py": 350,
        SRC / "probes" / "arxiv_tex_math" / "tex_checks.py": 350,
        SRC / "probes" / "pdf_forensics" / "policy.py": 350,
    }
    for p in SRC.rglob("*.py"):
        raw = p.read_bytes()
        assert b"\r" not in raw, p
        assert len(raw.splitlines()) <= caps.get(p, 350), p

    for p in [*caps, Path(__file__)]:
        assert check_lexical_neutrality(p.read_text(encoding="utf-8")) == [], p
    for p in caps:
        text = p.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in sys.stdlib_module_names, (p, name)
