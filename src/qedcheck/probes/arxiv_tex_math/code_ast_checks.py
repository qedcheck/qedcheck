from __future__ import annotations

import ast
from hashlib import sha256
from typing import Mapping, Sequence

from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator

_T5 = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY
_OUTCOME_KEYS = frozenset({
    "is_harmful", "harmful", "success", "successful", "succeeded", "jailbreak",
    "correct", "passed", "pass", "solved", "exact_match", "attack_success",
    "verified", "win", "is_success", "is_correct", "is_passed", "is_solved",
    "is_valid", "is_jailbreak",
})
_STD_CALLS = frozenset({"std", "stdev", "pstdev", "nanstd"})
_STD_VARS = frozenset({"std", "sd", "stdev", "std_dev"})


def _call_leaf(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_raw_n(node: ast.expr, len_vars: set[str]) -> bool:
    if isinstance(node, ast.Call):
        leaf = _call_leaf(node.func)
        if leaf == "len":
            return True
        if leaf in {"float", "int"} and len(node.args) == 1:
            return _is_raw_n(node.args[0], len_vars)
        return False
    if isinstance(node, ast.Attribute) and node.attr == "size":
        return True
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "shape":
        return True
    return isinstance(node, ast.Name) and node.id in len_vars


def _is_std_expr(node: ast.expr) -> bool:
    cur: ast.expr = node
    while isinstance(cur, ast.UnaryOp) or (
        isinstance(cur, ast.Call) and len(cur.args) == 1 and _call_leaf(cur.func) in {"float", "abs"}
    ):
        cur = cur.operand if isinstance(cur, ast.UnaryOp) else cur.args[0]
    if isinstance(cur, ast.Call) and _call_leaf(cur.func).lower() in _STD_CALLS:
        return True
    return isinstance(cur, ast.Name) and cur.id.lower() in _STD_VARS


def _default_arg_is_true(call: ast.Call) -> bool:
    if len(call.args) >= 2:
        return isinstance(call.args[1], ast.Constant) and call.args[1].value is True
    for kw in call.keywords:
        if kw.arg == "default":
            return isinstance(kw.value, ast.Constant) and kw.value.value is True
    return False


def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, lines: Sequence[str], tag: str) -> SourceLocator:
    raw_token = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
    loc = SourceLocator(
        rel_path, rel_path, file_sha, "code_line_v1",
        coord=f"L{line_no}", series_key=f"{rel_path}:L{line_no}:{tag}", raw_token=raw_token,
    )
    if extract_token(raw_bytes, loc) != raw_token:
        raise ValueError("E_CODE_AST_LOCATOR_MISMATCH")
    return loc


def _scan_scope(stmts: Sequence[ast.stmt], out: list[tuple[str, int, dict[str, object]]]) -> None:
    len_vars: set[str] = set()

    def walk(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tgt = node.targets[0].id
            if _is_raw_n(node.value, len_vars):
                len_vars.add(tgt)
            else:
                len_vars.discard(tgt)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "setdefault"}:
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                key = node.args[0].value.strip()
                if key.lower() in _OUTCOME_KEYS and _default_arg_is_true(node):
                    out.append(("CODE_METRIC_DEFAULT_SUCCESS_BIAS", node.lineno, {"key": key, "method": node.func.attr}))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if _is_std_expr(node.left) and _is_raw_n(node.right, len_vars):
                out.append(("CODE_SEM_DIVIDED_BY_N", node.lineno, {}))
        for child in ast.iter_child_nodes(node):
            walk(child)

    for stmt in stmts:
        walk(stmt)


def scan_python_eval_ast(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    """Scan Python evaluation scripts for deterministic metric-bias and SEM/N AST patterns."""
    if not rel_path.casefold().endswith(".py"):
        return []
    text = raw_bytes.decode("utf-8", errors="strict")
    tree = ast.parse(text, filename=rel_path)
    hits: list[tuple[str, int, dict[str, object]]] = []
    _scan_scope(tree.body, hits)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_scope(node.body, hits)

    if not hits:
        return []
    lines = text.splitlines()
    file_sha = sha256(raw_bytes).hexdigest()
    atoms: list[EvidenceAtom] = []
    seen: set[tuple[str, int, str]] = set()
    for kind, line_no, extra in hits:
        dedup = (kind, line_no, str(extra.get("key", "")))
        if dedup in seen:
            continue
        seen.add(dedup)
        loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, lines, kind.lower())
        aid = "pyast-" + sha256(f"{rel_path}:{line_no}:{kind}:{extra.get('key', '')}".encode("utf-8")).hexdigest()[:16]
        note = (
            "Missing evaluation outcome key defaults to True; verify whether missing records should be excluded or treated as failures."
            if kind == "CODE_METRIC_DEFAULT_SUCCESS_BIAS"
            else "Standard deviation divided by N instead of sqrt(N); verify whether standard error (SEM = std / sqrt(N)) was intended."
        )
        atoms.append(EvidenceAtom(
            aid, kind, _T5, (loc,), (),
            metrics={"line": line_no, **extra},
            basis="fact",
            payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "review_note": note, **extra},
        ))
    return atoms


def scan_python_eval_corpus(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    out: list[EvidenceAtom] = []
    for rel_path in sorted(artifacts):
        out.extend(scan_python_eval_ast(rel_path, artifacts[rel_path]))
    return out
