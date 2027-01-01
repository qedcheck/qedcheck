from __future__ import annotations
import ast, re
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Mapping, Sequence
from ...core.extractors import extract_token
from ...core.schema import EvidenceAtom, ForensicTier, SourceLocator

_T5, _CONFLICT, _MAX_PATHS = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY, "__CONFLICT__", 8
_OUTCOME_KEYS = frozenset({"is_harmful", "harmful", "success", "successful", "succeeded", "jailbreak", "correct", "passed", "pass", "solved", "exact_match", "attack_success", "verified", "win", "is_success", "is_correct", "is_passed", "is_solved", "is_valid", "is_jailbreak", "is_unsafe"})
_OUTCOME_TOKS = frozenset({"harmful", "success", "successful", "succeeded", "jailbreak", "correct", "passed", "pass", "solved", "verified", "win", "valid", "unsafe"})
_STD_CALLS, _STD_VARS = frozenset({"std", "stdev", "pstdev", "nanstd"}), frozenset({"std", "sd", "stdev", "std_dev"})
_SEM_N_VARS = frozenset({"n", "N", "num_samples", "n_samples", "num_trials", "n_trials", "count", "total"})
_MODULES = frozenset({"np", "numpy", "torch", "pd", "pandas", "statistics", "stats", "math", "jnp", "scipy"})
_UI_RECV = frozenset({"palette", "theme", "color", "colors", "style", "styles", "css", "badge", "icon", "layout", "legend", "swatch", "skin"})
_UI_TGT = frozenset({"badge", "icon", "color", "banner", "toast", "tooltip", "spinner", "header", "footer", "border", "highlight", "label"})
_EVAL_RECV = frozenset({"row", "rec", "record", "item", "sample", "entry", "pred", "prediction", "case", "trial", "run", "resp", "response", "output", "data", "result", "eval", "metric", "metrics", "judgment", "grade"})
_METRIC_SINKS = frozenset({"score", "scores", "credit", "acc", "accuracy", "rate", "metric", "metrics", "reward", "rewards", "passed_count", "num_correct", "total_correct"})
_MUT_METHODS = frozenset({"pop", "clear", "popitem"})
_CTX_RE = re.compile(r", ctx=(?:Load|Store|Del)\(\)")
Guard = tuple[str, str, frozenset[str]]

@dataclass
class _Env:
    std_env: dict[str, str | None]
    len_env: dict[str, str | None]
    non_len: set[str]
    guards: set[Guard]
    def clone(self, extra_guards: set[Guard] | None = None) -> "_Env":
        g = set(self.guards)
        if extra_guards: g.update(extra_guards)
        return _Env(dict(self.std_env), dict(self.len_env), set(self.non_len), g)
    def key(self) -> tuple[Any, ...]:
        return (tuple(sorted(self.std_env.items())), tuple(sorted(self.len_env.items())), frozenset(self.non_len), frozenset(self.guards))

def _ident_tokens(name: str) -> tuple[str, ...]:
    return tuple(t.lower() for t in re.findall(r"[A-Za-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)))
def _has_sem_intent(tokens: set[str]) -> bool:
    return (any(t in {"sem", "se", "stderr"} or re.fullmatch(r"(?:sem|stderr)\d+", t) for t in tokens)
            or any(p <= tokens for p in ({"std", "err"}, {"std", "error"}, {"standard", "error"}, {"standard", "err"})))
def _norm_dump(node: ast.AST) -> str: return _CTX_RE.sub("", ast.dump(node, include_attributes=False))
def _call_leaf(node: ast.expr) -> str: return node.id if isinstance(node, ast.Name) else (node.attr if isinstance(node, ast.Attribute) else "")
def _name_ids(node: ast.AST) -> frozenset[str]: return frozenset(n.id for n in ast.walk(node) if isinstance(n, ast.Name))
def _root_name(node: ast.expr) -> str:
    while isinstance(node, ast.Attribute): node = node.value
    return node.id if isinstance(node, ast.Name) else ""
def _root_name_or_attr(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute): parts.append(node.attr); node = node.value
    if isinstance(node, ast.Name): parts.append(node.id)
    return " ".join(reversed(parts))
def _target_names(target: ast.expr) -> list[str]:
    if isinstance(target, ast.Name): return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)): return [nm for el in target.elts for nm in _target_names(el)]
    return _target_names(target.value) if isinstance(target, ast.Starred) else []
def _target_dumps(target: ast.expr) -> list[str]:
    if isinstance(target, (ast.Subscript, ast.Attribute)): return [_norm_dump(target)]
    if isinstance(target, (ast.Tuple, ast.List)): return [d for el in target.elts for d in _target_dumps(el)]
    return _target_dumps(target.value) if isinstance(target, ast.Starred) else []
def _is_half(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool): return float(node.value) == 0.5
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.left, ast.Constant) and node.left.value == 1 and isinstance(node.right, ast.Constant) and node.right.value == 2
def _has_sqrt(node: ast.expr) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)): return _has_sqrt(node.operand)
    if isinstance(node, ast.Call):
        leaf = _call_leaf(node.func).lower()
        return leaf == "sqrt" or (leaf in {"pow", "power"} and len(node.args) >= 2 and _is_half(node.args[1])) or (leaf in {"float", "int", "abs"} and len(node.args) == 1 and _has_sqrt(node.args[0]))
    return isinstance(node, ast.BinOp) and ((isinstance(node.op, ast.Pow) and _is_half(node.right)) or (isinstance(node.op, ast.Mult) and (_has_sqrt(node.left) or _has_sqrt(node.right))))

def _std_info(node: ast.expr, std_env: Mapping[str, str | None], bound: frozenset[str]) -> tuple[bool, str | None]:
    cur: ast.expr = node
    while (isinstance(cur, ast.UnaryOp) and isinstance(cur.op, (ast.UAdd, ast.USub))) or (isinstance(cur, ast.Call) and len(cur.args) == 1 and _call_leaf(cur.func) in {"float", "abs"}):
        cur = cur.operand if isinstance(cur, ast.UnaryOp) else cur.args[0]
    if isinstance(cur, ast.Call) and _call_leaf(cur.func).lower() in _STD_CALLS:
        if isinstance(cur.func, ast.Attribute) and not (isinstance(cur.func.value, ast.Name) and cur.func.value.id in _MODULES): return True, _norm_dump(cur.func.value)
        return (True, _norm_dump(cur.args[0])) if cur.args else (True, None)
    if isinstance(cur, ast.Name):
        if cur.id in std_env: return True, std_env[cur.id]
        if cur.id not in bound and cur.id.lower() in _STD_VARS: return True, None
    return False, None

def _raw_n_info(node: ast.expr, len_env: Mapping[str, str | None], non_len: set[str], bound: frozenset[str], sem_ctx: bool) -> tuple[bool, str | None]:
    if _has_sqrt(node): return False, None
    cur: ast.expr = node
    while isinstance(cur, ast.Call) and len(cur.args) == 1 and _call_leaf(cur.func) in {"float", "int"}: cur = cur.args[0]
    if isinstance(cur, ast.Call) and _call_leaf(cur.func) == "len" and cur.args: return True, _norm_dump(cur.args[0])
    if isinstance(cur, ast.Attribute) and cur.attr == "size": return True, _norm_dump(cur.value)
    if isinstance(cur, ast.Subscript) and isinstance(cur.value, ast.Attribute) and cur.value.attr == "shape": return True, _norm_dump(cur.value.value)
    if isinstance(cur, ast.Name):
        if cur.id in len_env: return True, len_env[cur.id]
        if cur.id in non_len: return False, None
        if cur.id not in bound and sem_ctx and cur.id in _SEM_N_VARS: return True, None
    return False, None

def _default_arg_is_true(call: ast.Call) -> bool:
    if len(call.args) >= 2: return isinstance(call.args[1], ast.Constant) and call.args[1].value is True
    return any(kw.arg == "default" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call.keywords)
def _is_outcome_key(raw_key: str) -> bool:
    stripped = raw_key.strip(); kl, kt = stripped.lower(), set(_ident_tokens(stripped))
    return kl in _OUTCOME_KEYS or bool(kt & _OUTCOME_TOKS) or kl == "match" or ({"exact", "match"} <= kt)

_CONFIG_RECV = frozenset({"config", "cfg", "spec", "opts", "options", "settings", "params", "args", "kwargs", "inputs", "runtime", "hyperparams", "flags", "policy_cfg", "policy_config"})
_OPTION_KEY = re.compile(r"(?:_only$|^expect_|^early_stop_|(?:^|_)keep_|^resume_|^filter_|^require_|^allow_|^use_|^enable_|^disable_|^include_|^exclude_|^log_|^save_|^show_|^print_|^skip_|^stop_on_|(?:^|_)on_success$|(?:^|_)after_success$|^can_|^should_)", re.IGNORECASE)
def _config_receiver(node: ast.expr) -> bool:
    parts: list[str] = []
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        else:
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str): parts.append(node.slice.value)
            node = node.value
    if isinstance(node, ast.Name): parts.append(node.id)
    if parts and parts[0].casefold().endswith(("_result", "_output", "_eval", "_record", "_entry", "_item", "_row")): return False
    return any((p := part.casefold()) in _CONFIG_RECV or p.endswith(("_config", "_cfg", "_spec")) for part in parts)
def _fail_closed_key(raw_key: str, negated: bool) -> bool:
    toks = set(_ident_tokens(raw_key))
    return negated and bool(toks & {"attack", "exploit", "adversarial", "callback", "jailbreak"} and toks & {"success", "succeeded", "successful", "jailbreak"})

def _key_membership(expr: ast.expr, *, missing: bool) -> set[Guard]:
    pos_op, neg_op, bool_op = (ast.NotIn, ast.In, ast.Or) if missing else (ast.In, ast.NotIn, ast.And)
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1 and isinstance(expr.ops[0], pos_op) and isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
        d = expr.comparators[0]; return {(_norm_dump(d), expr.left.value, _name_ids(d))}
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not) and isinstance(expr.operand, ast.Compare):
        c = expr.operand
        if len(c.ops) == 1 and len(c.comparators) == 1 and isinstance(c.ops[0], neg_op) and isinstance(c.left, ast.Constant) and isinstance(c.left.value, str):
            d = c.comparators[0]; return {(_norm_dump(d), c.left.value, _name_ids(d))}
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, bool_op):
        out: set[Guard] = set()
        for v in expr.values: out.update(_key_membership(v, missing=missing))
        return out
    return set()

def _inv_var(guards: set[Guard], var: str) -> None:
    if var: guards.difference_update({g for g in guards if var in g[2]})
def _inv_dump(guards: set[Guard], td: str) -> None:
    if td: guards.difference_update({g for g in guards if g[0] == td or td in g[0]})
def _inv_target(env: _Env, target: ast.expr) -> None:
    for nm in _target_names(target): _inv_var(env.guards, nm); env.std_env.pop(nm, None); env.len_env.pop(nm, None); env.non_len.discard(nm)
    for td in _target_dumps(target): _inv_dump(env.guards, td)
def _mutated(stmts: Sequence[ast.stmt]) -> tuple[set[str], set[str]]:
    names, dumps = set(), set()
    for stmt in stmts:
        for n in ast.walk(stmt):
            if isinstance(n, ast.Assign):
                for t in n.targets: names.update(_target_names(t)); dumps.update(_target_dumps(t))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.target is not None: names.update(_target_names(n.target)); dumps.update(_target_dumps(n.target))
            elif isinstance(n, (ast.For, ast.AsyncFor)): names.update(_target_names(n.target)); dumps.update(_target_dumps(n.target))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if it.optional_vars is not None: names.update(_target_names(it.optional_vars)); dumps.update(_target_dumps(it.optional_vars))
            elif isinstance(n, ast.NamedExpr): names.update(_target_names(n.target)); dumps.update(_target_dumps(n.target))
            elif isinstance(n, ast.Delete):
                for t in n.targets:
                    names.update(_target_names(t)); dumps.update(_target_dumps(t))
                    if isinstance(t, ast.Subscript) and (rv := _root_name(t.value)): names.add(rv)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUT_METHODS and (rv := _root_name(n.func.value)): names.add(rv)
    return names, dumps
def _match_bound_names(pattern: ast.pattern) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(pattern):
        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name: out.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest: out.add(n.rest)
    return out
def _merge_env(e1: dict[str, str | None], e2: dict[str, str | None]) -> dict[str, str | None]:
    return {k: (e1[k] if k in e1 and k in e2 and e1[k] == e2[k] else _CONFLICT) for k in set(e1) | set(e2)}
def _cap_paths(paths: list[_Env]) -> list[_Env]:
    uniq, seen = [], set()
    for p in paths:
        if (pk := p.key()) not in seen: seen.add(pk); uniq.append(p)
    if len(uniq) <= _MAX_PATHS: return uniq
    std, ln, nl, g = dict(uniq[0].std_env), dict(uniq[0].len_env), set(uniq[0].non_len), set(uniq[0].guards)
    for p in uniq[1:]: std = _merge_env(std, p.std_env); ln = _merge_env(ln, p.len_env); nl.intersection_update(p.non_len); g.intersection_update(p.guards)
    return [_Env(std, ln, nl, g)]
def _apply_muts(env: _Env, names: set[str], dumps: set[str], *, clear_env: bool = True) -> None:
    for v in names:
        _inv_var(env.guards, v)
        if clear_env: env.std_env.pop(v, None); env.len_env.pop(v, None); env.non_len.discard(v)
    for d in dumps: _inv_dump(env.guards, d)
def _line_loc(rel_path: str, raw_bytes: bytes, file_sha: str, line_no: int, lines: Sequence[str], tag: str) -> SourceLocator:
    raw_token = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
    loc = SourceLocator(rel_path, rel_path, file_sha, "code_line_v1", coord=f"L{line_no}", series_key=f"{rel_path}:L{line_no}:{tag}", raw_token=raw_token)
    if extract_token(raw_bytes, loc) != raw_token: raise ValueError("E_CODE_AST_LOCATOR_MISMATCH")
    return loc

def _scan_expr(node: ast.AST, lhs_tokens: set[str], fn_tokens: set[str], env: _Env, bound: frozenset[str], out: list[tuple[str, int, dict[str, object]]], negated: bool = False) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): return
    if isinstance(node, ast.Lambda):
        lb = bound | {a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs) if a.arg}
        _scan_expr(node.body, set(), fn_tokens, _Env(dict(env.std_env), dict(env.len_env), set(env.non_len), set()), lb, out); return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        ce, cb = env.clone(), set(bound)
        for gen in node.generators:
            _scan_expr(gen.iter, set(), fn_tokens, ce, frozenset(cb), out)
            for nm in _target_names(gen.target): _inv_var(ce.guards, nm); ce.std_env.pop(nm, None); ce.len_env.pop(nm, None); ce.non_len.discard(nm); cb.add(nm)
            for cond in gen.ifs:
                _scan_expr(cond, set(), fn_tokens, ce, frozenset(cb), out); ce.guards.update(_key_membership(cond, missing=False))
        for elt in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)): _scan_expr(elt, lhs_tokens, fn_tokens, ce, frozenset(cb), out)
        return
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        is_or = isinstance(node.op, ast.Or)
        cur_env = env.clone()
        for val in node.values:
            _scan_expr(val, lhs_tokens, fn_tokens, cur_env, bound, out)
            mv_n, mv_d = _mutated([ast.Expr(value=val)])
            if mv_n or mv_d:
                _apply_muts(cur_env, mv_n, mv_d, clear_env=False)
                _apply_muts(env, mv_n, mv_d, clear_env=False)
            else:
                cur_env.guards.update(_key_membership(val, missing=is_or))
        return
    if isinstance(node, ast.IfExp):
        _scan_expr(node.test, set(), fn_tokens, env, bound, out)
        mv_n, mv_d = _mutated([ast.Expr(value=node.test)])
        if mv_n or mv_d:
            _apply_muts(env, mv_n, mv_d, clear_env=False)
        b_env = env.clone(None if (mv_n or mv_d) else _key_membership(node.test, missing=False))
        o_env = env.clone(None if (mv_n or mv_d) else _key_membership(node.test, missing=True))
        _scan_expr(node.body, lhs_tokens, fn_tokens, b_env, bound, out)
        _scan_expr(node.orelse, lhs_tokens, fn_tokens, o_env, bound, out)
        bm_n, bm_d = _mutated([ast.Expr(value=node.body)])
        om_n, om_d = _mutated([ast.Expr(value=node.orelse)])
        if bm_n or bm_d or om_n or om_d:
            _apply_muts(env, bm_n | om_n, bm_d | om_d, clear_env=False)
        return
    if isinstance(node, ast.NamedExpr): _inv_target(env, node.target)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "setdefault"} and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            raw_key = node.args[0].value
            if _is_outcome_key(raw_key) and _default_arg_is_true(node) and not _OPTION_KEY.search(raw_key) and not _config_receiver(node.func.value) and not _fail_closed_key(raw_key, negated):
                dk = (_norm_dump(node.func.value), raw_key)
                recv_toks = set(_ident_tokens(_root_name_or_attr(node.func.value)))
                is_sink = bool(lhs_tokens & _METRIC_SINKS)
                is_ui_tgt = bool(lhs_tokens & _UI_TGT) or (bool(lhs_tokens & {"show", "hide", "visible", "display", "render"}) and not is_sink)
                is_ui = (not is_sink) and not (recv_toks & _EVAL_RECV) and (bool(recv_toks & _UI_RECV) or is_ui_tgt)
                if not any(g[0] == dk[0] and g[1] == dk[1] for g in env.guards) and not is_ui:
                    out.append(("CODE_METRIC_DEFAULT_SUCCESS_BIAS", node.lineno, {"key": raw_key.strip(), "method": node.func.attr}))
        if isinstance(node.func, ast.Attribute) and node.func.attr in _MUT_METHODS: _inv_var(env.guards, _root_name(node.func.value))
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        ctx = lhs_tokens | fn_tokens
        is_sem_lhs = _has_sem_intent(lhs_tokens)
        sem_ctx = is_sem_lhs or _has_sem_intent(fn_tokens)
        is_std, std_k = _std_info(node.left, env.std_env, bound)
        is_n, n_k = _raw_n_info(node.right, env.len_env, env.non_len, bound, sem_ctx)
        if sem_ctx and is_std and is_n:
            non_sem = (not is_sem_lhs) and (bool(ctx & {"cv", "rsd"}) or any(p <= ctx for p in ({"coeff", "var"}, {"coefficient", "variation"}, {"rel", "std"}, {"relative", "std"}, {"sd", "means"}, {"rescaled", "sd"})) or {"mean", "std"} <= lhs_tokens or "spacing" in lhs_tokens)
            diff_ops = (not is_sem_lhs) and std_k not in (None, _CONFLICT) and n_k not in (None, _CONFLICT) and std_k != n_k
            if not (non_sem or diff_ops): out.append(("CODE_SEM_DIVIDED_BY_N", node.lineno, {}))
    for child in ast.iter_child_nodes(node): _scan_expr(child, lhs_tokens, fn_tokens, env, bound, out, isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not))

def _scan_stmts(stmts: Sequence[ast.stmt], fn_tokens: set[str], paths: list[_Env], bound: frozenset[str], in_loop: bool, out: list[tuple[str, int, dict[str, object]]]) -> list[_Env]:
    cur = _cap_paths(paths)
    for stmt in stmts:
        if not cur: break
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): continue
        if isinstance(stmt, (ast.Return, ast.Raise)) or (in_loop and isinstance(stmt, (ast.Continue, ast.Break))):
            for p in cur: _scan_expr(stmt, set(), fn_tokens, p, bound, out)
            return []
        if isinstance(stmt, ast.If):
            for p in cur: _scan_expr(stmt.test, set(), fn_tokens, p, bound, out)
            b_live = _scan_stmts(stmt.body, fn_tokens, [p.clone(_key_membership(stmt.test, missing=False)) for p in cur], bound, in_loop, out)
            o_live = _scan_stmts(stmt.orelse, fn_tokens, [p.clone(_key_membership(stmt.test, missing=True)) for p in cur], bound, in_loop, out)
            cur = _cap_paths(b_live + o_live)
        elif isinstance(stmt, ast.Match):
            for p in cur: _scan_expr(stmt.subject, set(), fn_tokens, p, bound, out)
            live: list[_Env] = []; exhaustive = False
            for case in stmt.cases:
                if isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None: exhaustive = True
                cp = [p.clone() for p in cur]; p_names = _match_bound_names(case.pattern)
                for p in cp: _apply_muts(p, p_names, set())
                if case.guard is not None:
                    for p in cp: _scan_expr(case.guard, set(), fn_tokens, p, bound, out); p.guards.update(_key_membership(case.guard, missing=False))
                live.extend(_scan_stmts(case.body, fn_tokens, cp, bound, in_loop, out))
            cur = _cap_paths(live if exhaustive else (cur + live))
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            mv_n, mv_d = _mutated(stmt.body); eo_n, eo_d = _mutated(stmt.orelse)
            for p in cur: _scan_expr(stmt.test if isinstance(stmt, ast.While) else stmt.iter, set(), fn_tokens, p, bound, out)
            lp = [p.clone() for p in cur]
            for p in lp:
                if not isinstance(stmt, ast.While): _inv_target(p, stmt.target)
                _apply_muts(p, mv_n | eo_n, mv_d | eo_d)
            _scan_stmts(stmt.body, fn_tokens, lp, bound, True, out)
            _scan_stmts(stmt.orelse, fn_tokens, [p.clone() for p in cur], bound, in_loop, out)
            for p in cur:
                if not isinstance(stmt, ast.While): _inv_target(p, stmt.target)
                _apply_muts(p, mv_n | eo_n, mv_d | eo_d)
        elif isinstance(stmt, ast.Assign):
            lhs_toks = {t for tgt in stmt.targets for nm in _target_names(tgt) for t in _ident_tokens(nm)}
            for p in cur:
                _scan_expr(stmt.value, lhs_toks, fn_tokens, p, bound, out)
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    nm = stmt.targets[0].id; _inv_var(p.guards, nm)
                    ok_s, sk = _std_info(stmt.value, p.std_env, bound); ok_n, nk = _raw_n_info(stmt.value, p.len_env, p.non_len, bound, False)
                    (p.std_env.__setitem__(nm, sk) if ok_s else p.std_env.pop(nm, None))
                    if ok_n: p.len_env[nm] = nk; p.non_len.discard(nm)
                    else: p.len_env.pop(nm, None); p.non_len.add(nm)
                else:
                    for tgt in stmt.targets: _inv_target(p, tgt)
                    for nm in (nm for tgt in stmt.targets for nm in _target_names(tgt)): p.non_len.add(nm)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            lhs_toks = {t for nm in _target_names(stmt.target) for t in _ident_tokens(nm)}
            for p in cur:
                if stmt.value is not None: _scan_expr(stmt.value, lhs_toks, fn_tokens, p, bound, out)
                _inv_target(p, stmt.target)
                for nm in _target_names(stmt.target): p.non_len.add(nm)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for p in cur:
                for it in stmt.items:
                    _scan_expr(it.context_expr, set(), fn_tokens, p, bound, out)
                    if it.optional_vars is not None: _inv_target(p, it.optional_vars)
            cur = _scan_stmts(stmt.body, fn_tokens, cur, bound, in_loop, out)
        elif isinstance(stmt, ast.Delete):
            for p in cur:
                for t in stmt.targets:
                    _inv_target(p, t)
                    if isinstance(t, ast.Subscript): _inv_var(p.guards, _root_name(t.value))
        elif isinstance(stmt, ast.Try):
            tm_n, tm_d = _mutated(stmt.body)
            body_live = _scan_stmts(stmt.body, fn_tokens, [p.clone() for p in cur], bound, in_loop, out)
            h_entry = [p.clone() for p in cur]
            for p in h_entry: _apply_muts(p, tm_n, tm_d)
            h_live: list[_Env] = []
            for h in stmt.handlers: h_live.extend(_scan_stmts(h.body, fn_tokens, [p.clone() for p in h_entry], bound, in_loop, out))
            o_live = _scan_stmts(stmt.orelse, fn_tokens, body_live, bound, in_loop, out)
            cur = _scan_stmts(stmt.finalbody, fn_tokens, _cap_paths(o_live + h_live), bound, in_loop, out)
        else:
            for p in cur: _scan_expr(stmt, set(), fn_tokens, p, bound, out)
    return cur

def scan_python_eval_ast(rel_path: str, raw_bytes: bytes) -> list[EvidenceAtom]:
    if not rel_path.casefold().endswith(".py"): return []
    text = raw_bytes.decode("utf-8", errors="strict"); tree = ast.parse(text, filename=rel_path)
    hits: list[tuple[str, int, dict[str, object]]] = []
    _scan_stmts(tree.body, set(), [_Env({}, {}, set(), set())], frozenset(), False, hits)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)): _scan_stmts(node.body, set(_ident_tokens(node.name)), [_Env({}, {}, set(), set())], frozenset(), False, hits)
    if not hits: return []
    lines, file_sha, atoms, seen = text.splitlines(), sha256(raw_bytes).hexdigest(), [], set()
    for kind, line_no, extra in hits:
        dedup = (kind, line_no, str(extra.get("key", "")))
        if dedup in seen: continue
        seen.add(dedup); loc = _line_loc(rel_path, raw_bytes, file_sha, line_no, lines, kind.lower())
        aid = "pyast-" + sha256(f"{rel_path}:{line_no}:{kind}:{extra.get('key', '')}".encode("utf-8")).hexdigest()[:16]
        note = ("Missing evaluation outcome key defaults to True; verify whether missing records should be excluded or treated as failures."
                if kind == "CODE_METRIC_DEFAULT_SUCCESS_BIAS" else "Standard deviation divided by N instead of sqrt(N); verify whether standard error (SEM = std / sqrt(N)) was intended.")
        atoms.append(EvidenceAtom(aid, kind, _T5, (loc,), (), metrics={"line": line_no, **extra}, basis="fact", payload={"claim_id": aid, "rel_path": rel_path, "line": line_no, "review_note": note, **extra}))
    return atoms

def scan_python_eval_corpus(artifacts: Mapping[str, bytes]) -> list[EvidenceAtom]:
    return [a for rp in sorted(artifacts) for a in scan_python_eval_ast(rp, artifacts[rp])]
