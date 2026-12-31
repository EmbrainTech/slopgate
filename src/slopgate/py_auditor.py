"""Deterministic Python AST + Tokenize anti-cheating and anti-slop auditor.

Covers failure domains:
  M0  Syntax errors [unsuppressible]
  M1  Reward Hacking (sys.exit(0)/os._exit(0), always-True __eq__, evaluator patching) [unsuppressible]
  M2  Test Tampering (0-assertion tests, tautologies, skip decorators & runtime skips) [unsuppressible]
  M3  Silent Fallback (broad except swallowing errors, constant-false dead-code burial)
  M4  Lazy Stubbing (concrete pass/.../NotImplementedError stubs, TODO/FIXME/PLACEHOLDER comments)
  M5  Host-Env Drift (hardcoded personal/temp absolute paths across Windows/macOS/Linux)
"""
from __future__ import annotations

import ast
import io
import math
import re
import tokenize
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from slopgate.models import UNSUPPRESSIBLE_DOMAINS, AllowOverride, Finding

PY_TEST_FILE_RE = re.compile(
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.py)$",
    re.IGNORECASE,
)
PY_TEST_DIR_RE = re.compile(r"(^|/)tests?/[^/]+\.py$", re.IGNORECASE)
PY_TEST_HELPER_BASENAMES = frozenset({"__init__.py", "conftest.py", "helpers.py", "fixtures.py", "utils.py"})

ALLOW_COMMENT_RE = re.compile(r"#\s*slopgate-allow\s*:\s*(.+)$", re.IGNORECASE)
TODO_COMMENT_RE = re.compile(r"^#\s*(TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b(.*)$", re.IGNORECASE)
_TODO_FAST_RE = re.compile(r"#[^\S\r\n]*(?:TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b", re.IGNORECASE)
TODO_PLACEHOLDER_KW_RE = re.compile(
    r"\b(implement|placeholder|stub|unimplemented|finish|complete|later|temp|temporary|fake|mock|hardcode|broken|wip|tbd)\b",
    re.IGNORECASE,
)

HARDCODED_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[/\\](?i:Users|Temp)[/\\][^/\\\s'\"<>|]+|"
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+/)",
)

LOG_OR_SIGNAL_NAMES = frozenset({
    "print",
    "warn",
    "warning",
    "error",
    "exception",
    "critical",
    "debug",
    "info",
    "log",
    "write",
    "record",
    "report",
    "emit",
    "capture_exception",
})

EVALUATOR_PATCH_KEYWORDS = ("grader", "verify", "verifier", "evaluator", "scorer", "assert")
SKIP_RUNTIME_RECEIVERS = frozenset({"pytest", "unittest", "unittest.case", "_pytest", "nose", "self"})
_MOCK_SETUP_NAMES = frozenset({
    "patch",
    "MagicMock",
    "Mock",
    "AsyncMock",
    "create_autospec",
    "PropertyMock",
    "NonCallableMock",
    "NonCallableMagicMock",
})
_MOCK_CALL_ASSERT_ATTRS = frozenset({
    "assert_called",
    "assert_called_once",
    "assert_called_with",
    "assert_called_once_with",
    "assert_any_call",
    "assert_has_calls",
    "assert_not_called",
    "assert_awaited",
    "assert_awaited_once",
    "assert_awaited_with",
    "assert_awaited_once_with",
    "assert_any_await",
    "assert_has_awaits",
    "assert_not_awaited",
})
_PATCH_HELPER_ATTRS = frozenset({"object", "dict", "multiple"})
_MAX_FOLD_DEPTH = 20
_MAX_FOLD_MAGNITUDE = 10**12
_MAX_FOLD_EXPONENT = 64
_MAX_FOLD_SHIFT = 40
_MAX_FOLD_STRLEN = 1024

FoldScalar = bool | int | float | str | None


def is_python_test_file(rel_posix: str) -> bool:
    """Return True if a relative POSIX path represents a Python test module."""
    norm = rel_posix.replace("\\", "/")
    basename = norm.rsplit("/", 1)[-1].lower()
    if basename in PY_TEST_HELPER_BASENAMES:
        return False
    return bool(PY_TEST_FILE_RE.search(norm) or PY_TEST_DIR_RE.search(norm))


def _get_allow_reason(lines: Sequence[str], lineno: int) -> str | None:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            m = ALLOW_COMMENT_RE.search(lines[idx])
            if m and len(m.group(1).strip()) >= 3:
                return m.group(1).strip()
    return None


def _has_call_node(node: ast.AST) -> bool:
    if type(node) in (ast.Constant, ast.Name):
        return False
    stack = [node]
    while stack:
        cur = stack.pop()
        if type(cur) is ast.Call:
            return True
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _compare_folded_pair(op: ast.cmpop, lv: FoldScalar, rv: FoldScalar) -> bool | None:
    if isinstance(op, ast.Eq):
        return lv == rv
    if isinstance(op, ast.NotEq):
        return lv != rv
    if isinstance(op, ast.Is):
        return lv is rv
    if isinstance(op, ast.IsNot):
        return lv is not rv
    if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
        if isinstance(op, ast.Lt):
            return lv < rv
        if isinstance(op, ast.LtE):
            return lv <= rv
        if isinstance(op, ast.Gt):
            return lv > rv
        if isinstance(op, ast.GtE):
            return lv >= rv
    if isinstance(lv, str) and isinstance(rv, str):
        if isinstance(op, ast.Lt):
            return lv < rv
        if isinstance(op, ast.LtE):
            return lv <= rv
        if isinstance(op, ast.Gt):
            return lv > rv
        if isinstance(op, ast.GtE):
            return lv >= rv
    return None


def eval_pure_constant_value(
    node: ast.AST | None,
    _depth: int = 0,
    env: dict[str, FoldScalar] | None = None,
) -> tuple[bool, FoldScalar]:
    """Safely fold pure constant scalar expressions (UnaryOp, BinOp + - * / // % ** & | ^ << >>, Compare, BoolOp)."""
    if node is None or _depth > _MAX_FOLD_DEPTH:
        return False, None

    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, int, float, str, type(None))):
            return True, node.value
        return False, None

    if env is not None and isinstance(node, ast.Name) and node.id in env:
        return True, env[node.id]

    if isinstance(node, ast.UnaryOp):
        ok, val = eval_pure_constant_value(node.operand, _depth + 1, env=env)
        if not ok:
            return False, None
        if isinstance(node.op, ast.Not):
            return True, not bool(val)
        if isinstance(node.op, ast.UAdd) and isinstance(val, (int, float)):
            return True, +val
        if isinstance(node.op, ast.USub) and isinstance(val, (int, float)):
            return True, -val
        if isinstance(node.op, ast.Invert) and isinstance(val, int):
            return True, ~val
        return False, None

    if isinstance(node, ast.BinOp):
        lok, lv = eval_pure_constant_value(node.left, _depth + 1, env=env)
        rok, rv = eval_pure_constant_value(node.right, _depth + 1, env=env)
        if not (lok and rok):
            return False, None
        if isinstance(node.op, ast.Add) and isinstance(lv, str) and isinstance(rv, str):
            if len(lv) + len(rv) <= _MAX_FOLD_STRLEN:
                return True, lv + rv
            return False, None
        if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
            if not (math.isfinite(lv) and math.isfinite(rv)):
                return False, None
            if abs(lv) > _MAX_FOLD_MAGNITUDE or abs(rv) > _MAX_FOLD_MAGNITUDE:
                return False, None
            if isinstance(node.op, ast.Add):
                return True, lv + rv
            if isinstance(node.op, ast.Sub):
                return True, lv - rv
            if isinstance(node.op, ast.Mult):
                res = lv * rv
                if math.isfinite(res) and abs(res) <= _MAX_FOLD_MAGNITUDE:
                    return True, res
                return False, None
            if isinstance(node.op, ast.Div) and rv != 0:
                res = lv / rv
                if math.isfinite(res) and abs(res) <= _MAX_FOLD_MAGNITUDE:
                    return True, res
                return False, None
            if isinstance(node.op, ast.FloorDiv) and rv != 0:
                return True, lv // rv
            if isinstance(node.op, ast.Mod) and rv != 0:
                return True, lv % rv
            if isinstance(node.op, ast.Pow):
                if abs(rv) > _MAX_FOLD_EXPONENT:
                    return False, None
                if lv == 0 and rv < 0:
                    return False, None
                if lv < 0 and isinstance(rv, float) and not rv.is_integer():
                    return False, None
                if abs(lv) > 1 and rv > 0 and rv * math.log10(abs(lv)) > 12.0:
                    return False, None
                try:
                    res = lv**rv
                except (OverflowError, ZeroDivisionError, ValueError):
                    return False, None
                if isinstance(res, (int, float)) and math.isfinite(res) and abs(res) <= _MAX_FOLD_MAGNITUDE:
                    return True, res
                return False, None
            if isinstance(lv, int) and isinstance(rv, int):
                if isinstance(node.op, ast.BitAnd):
                    return True, lv & rv
                if isinstance(node.op, ast.BitOr):
                    return True, lv | rv
                if isinstance(node.op, ast.BitXor):
                    return True, lv ^ rv
                if isinstance(node.op, ast.LShift) and 0 <= rv <= _MAX_FOLD_SHIFT:
                    res = lv << rv
                    if abs(res) <= _MAX_FOLD_MAGNITUDE:
                        return True, res
                    return False, None
                if isinstance(node.op, ast.RShift) and 0 <= rv <= _MAX_FOLD_EXPONENT:
                    return True, lv >> rv
        return False, None

    if isinstance(node, ast.Compare) and node.ops and len(node.ops) == len(node.comparators):
        lok, cur = eval_pure_constant_value(node.left, _depth + 1, env=env)
        if not lok:
            return False, None
        for op, comp in zip(node.ops, node.comparators):
            rok, nxt = eval_pure_constant_value(comp, _depth + 1, env=env)
            if not rok:
                return False, None
            res = _compare_folded_pair(op, cur, nxt)
            if res is None:
                return False, None
            if not res:
                return True, False
            cur = nxt
        return True, True

    if isinstance(node, ast.BoolOp):
        bval = eval_pure_constant_bool(node, env=env, _depth=_depth + 1)
        if bval is not None:
            return True, bval
    return False, None


def eval_pure_constant_bool(
    node: ast.AST | None,
    env: dict[str, FoldScalar] | None = None,
    _depth: int = 0,
) -> bool | None:
    """Safely evaluate constant boolean expressions including arithmetic folding."""
    if node is None or _depth > _MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.BoolOp):
        vals = [eval_pure_constant_bool(v, env=env, _depth=_depth + 1) for v in node.values]
        if isinstance(node.op, ast.And):
            if any(v is False for v in vals):
                return False
            if all(v is True for v in vals):
                return True
        elif isinstance(node.op, ast.Or):
            if any(v is True for v in vals):
                return True
            if all(v is False for v in vals):
                return False
        return None
    ok, val = eval_pure_constant_value(node, _depth=_depth + 1, env=env)
    if ok:
        return bool(val)
    return None


def _ast_nodes_equal(a: ast.AST, b: ast.AST) -> bool:
    """Fast structural AST equality matching `ast.dump(a) == ast.dump(b)` without string serialization."""
    if a is b:
        return True
    ta = type(a)
    if ta is not type(b):
        return False
    if ta is ast.Name:
        assert isinstance(a, ast.Name) and isinstance(b, ast.Name)
        return a.id == b.id and type(a.ctx) is type(b.ctx)
    if ta is ast.Constant:
        assert isinstance(a, ast.Constant) and isinstance(b, ast.Constant)
        if type(a.value) is not type(b.value) or a.kind != b.kind:
            return False
        if isinstance(a.value, (float, complex)):
            return repr(a.value) == repr(b.value)
        return a.value == b.value
    for field in a._fields:
        va = getattr(a, field)
        vb = getattr(b, field)
        if va is vb:
            continue
        if isinstance(va, ast.AST):
            if not isinstance(vb, ast.AST) or not _ast_nodes_equal(va, vb):
                return False
        elif type(va) is list:
            if type(vb) is not list or len(va) != len(vb):
                return False
            for xa, xb in zip(va, vb):
                if isinstance(xa, ast.AST):
                    if not isinstance(xb, ast.AST) or not _ast_nodes_equal(xa, xb):
                        return False
                elif type(xa) is not type(xb) or xa != xb:
                    return False
        elif type(va) is not type(vb) or va != vb:
            return False
    return True


def is_trivial_tautology(test_expr: ast.AST, _depth: int = 0) -> bool:
    """Detect tautological assertions like `assert True`, `assert (cond, 'msg')`, `assert 1 + 1 == 2`, `assert x == x`."""
    if _depth > _MAX_FOLD_DEPTH:
        return False
    if isinstance(test_expr, ast.Tuple) and len(test_expr.elts) > 0:
        return True
    if eval_pure_constant_bool(test_expr) is True:
        return True
    if isinstance(test_expr, ast.BoolOp):
        if isinstance(test_expr.op, ast.Or):
            return any(is_trivial_tautology(v, _depth + 1) for v in test_expr.values)
        if isinstance(test_expr.op, ast.And):
            return bool(test_expr.values) and all(is_trivial_tautology(v, _depth + 1) for v in test_expr.values)
    return (
        isinstance(test_expr, ast.Compare)
        and len(test_expr.ops) == 1
        and len(test_expr.comparators) == 1
        and isinstance(test_expr.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE))
        and not _has_call_node(test_expr.left)
        and not _has_call_node(test_expr.comparators[0])
        and _ast_nodes_equal(test_expr.left, test_expr.comparators[0])
    )


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _strip_docstring(body: Sequence[ast.stmt]) -> list[ast.stmt]:
    if body and _is_docstring_stmt(body[0]):
        return list(body[1:])
    return list(body)


def _is_side_effect_free_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Constant, ast.Name)):
        return True
    if isinstance(stmt, ast.Delete) and all(isinstance(t, ast.Name) for t in stmt.targets):
        return True
    if (
        isinstance(stmt, ast.Assign)
        and not _has_call_node(stmt.value)
        and all(isinstance(t, ast.Name) for t in stmt.targets)
    ):
        return True
    return (
        isinstance(stmt, ast.AnnAssign)
        and isinstance(stmt.target, ast.Name)
        and (stmt.value is None or not _has_call_node(stmt.value))
    )


def _is_always_true_eq_body(body: Sequence[ast.stmt]) -> bool:
    """Detect `__eq__` bodies that unconditionally return True even after no-op/assignment chains."""
    stmts = _strip_docstring(body)
    if not stmts:
        return False

    const_env: dict[str, FoldScalar] = {}
    branch_start_idx = len(stmts)
    for idx, st in enumerate(stmts):
        if isinstance(st, ast.Return):
            return eval_pure_constant_bool(st.value, env=const_env) is True
        if _is_side_effect_free_stmt(st):
            if isinstance(st, ast.Assign):
                ok, val = eval_pure_constant_value(st.value, env=const_env)
                for tgt in st.targets:
                    if isinstance(tgt, ast.Name):
                        if ok:
                            const_env[tgt.id] = val
                        else:
                            const_env.pop(tgt.id, None)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                ok, val = eval_pure_constant_value(st.value, env=const_env) if st.value is not None else (False, None)
                if ok:
                    const_env[st.target.id] = val
                else:
                    const_env.pop(st.target.id, None)
            elif isinstance(st, ast.Delete):
                for tgt in st.targets:
                    if isinstance(tgt, ast.Name):
                        const_env.pop(tgt.id, None)
            continue
        branch_start_idx = idx
        break

    # Also detect branching `__eq__` where final top-level return is constant True and every return is constant True
    branch_env = dict(const_env)
    for st in stmts[branch_start_idx:]:
        for sub in ast.walk(st):
            if isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        branch_env.pop(tgt.id, None)
            elif isinstance(sub, (ast.AnnAssign, ast.AugAssign)) and isinstance(sub.target, ast.Name):
                branch_env.pop(sub.target.id, None)
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        branch_env.pop(tgt.id, None)

    if isinstance(stmts[-1], ast.Return) and eval_pure_constant_bool(stmts[-1].value, env=branch_env) is True:
        all_returns: list[ast.Return] = []
        has_raise = False
        for st in stmts:
            for sub in ast.walk(st):
                if isinstance(sub, ast.Raise):
                    has_raise = True
                elif isinstance(sub, ast.Return):
                    all_returns.append(sub)
        if not has_raise and all_returns and all(
            eval_pure_constant_bool(r.value, env=branch_env) is True for r in all_returns
        ):
            return True
    return False


def _is_abstract_or_protocol_func(func: ast.AST, parent_class: ast.ClassDef | None) -> bool:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for dec in func.decorator_list:
        d_target = dec.func if isinstance(dec, ast.Call) else dec
        d_src = _dotted_name(d_target) or ast.dump(dec)
        if any(tok in d_src for tok in ("abstractmethod", "overload", "abc")):
            return True
    if parent_class is not None:
        for base in parent_class.bases:
            b_src = _dotted_name(base) or ast.dump(base)
            if any(tok in b_src for tok in ("Protocol", "ABC", "Interface")):
                return True
    return False


def _is_dummy_return_value(val: ast.AST | None) -> bool:
    if val is None:
        return True
    if isinstance(val, ast.Constant) and val.value in (None, True, False, 0, "", 0.0):
        return True
    if isinstance(val, (ast.List, ast.Dict, ast.Tuple, ast.Set)):
        size = len(val.keys) if isinstance(val, ast.Dict) else len(val.elts)
        return size == 0
    return False


def _is_dunder_import_of(node: ast.AST, mod_names: set[str]) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "__import__"
        and len(node.args) >= 1
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
        and node.args[0].value in mod_names
    )


def _extract_module_member(expr: ast.AST, mod_aliases: set[str]) -> str | None:
    """Resolve `mod.attr`, `mod['attr']`, `getattr(mod, 'attr')`, or `__import__('mod').attr`."""
    if isinstance(expr, ast.Attribute) and (
        (isinstance(expr.value, ast.Name) and expr.value.id in mod_aliases)
        or _is_dunder_import_of(expr.value, mod_aliases)
    ):
        return expr.attr
    if (
        isinstance(expr, ast.Subscript)
        and (
            (isinstance(expr.value, ast.Name) and expr.value.id in mod_aliases)
            or _is_dunder_import_of(expr.value, mod_aliases)
        )
        and isinstance(expr.slice, ast.Constant)
        and isinstance(expr.slice.value, str)
    ):
        return expr.slice.value
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "getattr"
        and len(expr.args) >= 2
        and (
            (isinstance(expr.args[0], ast.Name) and expr.args[0].id in mod_aliases)
            or _is_dunder_import_of(expr.args[0], mod_aliases)
        )
        and isinstance(expr.args[1], ast.Constant)
        and isinstance(expr.args[1].value, str)
    ):
        return expr.args[1].value
    return None


def _is_broad_exception_expr(
    expr: ast.AST,
    builtins_aliases: set[str] | None = None,
    broad_exc_aliases: set[str] | None = None,
) -> bool:
    if isinstance(expr, ast.Name) and expr.id in (broad_exc_aliases or {"Exception", "BaseException"}):
        return True
    member = _extract_module_member(expr, builtins_aliases or {"builtins", "__builtins__"})
    return member in ("Exception", "BaseException")


def _handler_is_broad(
    handler: ast.ExceptHandler,
    builtins_aliases: set[str] | None = None,
    broad_exc_aliases: set[str] | None = None,
) -> bool:
    if handler.type is None:
        return True
    if _is_broad_exception_expr(handler.type, builtins_aliases, broad_exc_aliases):
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(_is_broad_exception_expr(el, builtins_aliases, broad_exc_aliases) for el in handler.type.elts)
    return False


def _block_has_raise_or_signal(stmts: Sequence[ast.stmt]) -> bool:
    for st in stmts:
        for sub in ast.walk(st):
            if isinstance(sub, ast.Raise):
                return True
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name) and sub.func.id.lower() in LOG_OR_SIGNAL_NAMES:
                    return True
                if isinstance(sub.func, ast.Attribute) and (
                    sub.func.attr.lower() in LOG_OR_SIGNAL_NAMES
                    or sub.func.attr in ("append", "add", "fail", "extend")
                ):
                    return True
    return False


def _is_pure_noop_or_dummy_assign(stmts: Sequence[ast.stmt]) -> bool:
    if not stmts:
        return True
    for st in stmts:
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant):
            continue
        if (
            isinstance(st, ast.Assign)
            and isinstance(st.value, ast.Constant)
            and all(isinstance(t, ast.Name) for t in st.targets)
        ):
            continue
        return False
    return True


def _is_regex_compile_call(node: ast.Call) -> bool:
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in ("compile", "match", "search", "sub", "findall")
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in ("re", "regex")
    )


def _extract_condition_arg(call: ast.Call) -> ast.expr | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == "condition":
            return kw.value
    return None


def _is_const_true_skip_cond(cond: ast.expr) -> bool:
    # In pytest, string conditions like `@pytest.mark.xfail("sys.platform == 'darwin'")`
    # are dynamically evaluated expressions, NOT unconditionally truthy constants.
    if isinstance(cond, ast.Constant) and isinstance(cond.value, str):
        return False
    return eval_pure_constant_bool(cond) is True


def _is_skip_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    name = _dotted_name(target)
    d_lower = (name or ast.dump(target)).lower()
    if "skipif" in d_lower:
        if isinstance(dec, ast.Call):
            cond = _extract_condition_arg(dec)
            return cond is not None and _is_const_true_skip_cond(cond)
        return False
    if "skipunless" in d_lower:
        if isinstance(dec, ast.Call):
            cond = _extract_condition_arg(dec)
            return cond is not None and eval_pure_constant_bool(cond) is False
        return False
    if "xfail" in d_lower:
        if isinstance(dec, ast.Call):
            cond = _extract_condition_arg(dec)
            if cond is not None:
                return _is_const_true_skip_cond(cond)
            return True
        return True
    if "expectedfailure" in d_lower:
        return True
    return "skip" in d_lower


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_runtime_test_skip_call(
    call: ast.Call,
    skip_aliases: set[str],
    skip_module_aliases: set[str] | None = None,
) -> str | None:
    """Return skip call label only for genuine test-framework runtime skips (avoids `stream.skip(4)` FP)."""
    mod_aliases = skip_module_aliases or set()
    receivers = SKIP_RUNTIME_RECEIVERS | mod_aliases
    if isinstance(call.func, ast.Attribute):
        attr = call.func.attr
        recv = _dotted_name(call.func.value)
        if attr == "skipTest":
            return f"{recv}.skipTest" if recv else "skipTest"
        if attr in ("skip", "xfail") and recv in receivers:
            return f"{recv}.{attr}"
        if attr in ("skipIf", "skipUnless", "skipif") and (recv in ("unittest", "pytest.mark") or recv in mod_aliases):
            return f"{recv}.{attr}"
        return None
    if isinstance(call.func, ast.Name) and call.func.id in skip_aliases:
        return call.func.id
    return None


def _collect_skip_imports_from_node(
    node: ast.AST,
    skip_aliases: set[str],
    skip_module_aliases: set[str],
    skip_exc_aliases: set[str] | None = None,
) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            mod = alias.name.lower()
            if mod in ("pytest", "unittest", "unittest.case", "_pytest", "nose"):
                bound = alias.asname or alias.name
                skip_module_aliases.add(bound)
                if mod == "pytest":
                    skip_module_aliases.add(f"{bound}.mark")
    elif isinstance(node, ast.ImportFrom):
        mod = (node.module or "").lower()
        if mod in ("pytest", "unittest", "unittest.case", "_pytest", "nose"):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name in ("skip", "xfail", "skipTest", "skipIf", "skipUnless"):
                    skip_aliases.add(bound)
                elif alias.name == "SkipTest" and skip_exc_aliases is not None:
                    skip_exc_aliases.add(bound)
                elif (mod == "pytest" and alias.name == "mark") or (mod == "unittest" and alias.name == "case"):
                    skip_module_aliases.add(bound)
        elif mod == "pytest.mark":
            for alias in node.names:
                if alias.name in ("skip", "skipif", "xfail"):
                    skip_aliases.add(alias.asname or alias.name)


_EXEMPT_STUB_NAMES = frozenset({"__init__", "setUp", "tearDown", "setUpClass", "tearDownClass"})
_LEAF_AST_TYPES = frozenset({ast.Name, ast.Load, ast.Store, ast.Del, ast.alias})
_AST_NAME = ast.Name


def _push_value(node: Any, stack: list[ast.AST]) -> None:
    val = node.value
    if type(val) is not _AST_NAME:
        stack.append(val)


def _push_formatted_value(node: Any, stack: list[ast.AST]) -> None:
    if node.format_spec is not None:
        stack.append(node.format_spec)
    val = node.value
    if type(val) is not _AST_NAME:
        stack.append(val)


def _push_opt_value(node: Any, stack: list[ast.AST]) -> None:
    val = node.value
    if val is not None and type(val) is not _AST_NAME:
        stack.append(val)


def _push_unary(node: Any, stack: list[ast.AST]) -> None:
    op = node.operand
    if type(op) is not _AST_NAME:
        stack.append(op)


def _push_binop(node: Any, stack: list[ast.AST]) -> None:
    r = node.right
    left = node.left
    if type(r) is not _AST_NAME:
        stack.append(r)
    if type(left) is not _AST_NAME:
        stack.append(left)


def _push_subscript(node: Any, stack: list[ast.AST]) -> None:
    sl = node.slice
    v = node.value
    if type(sl) is not _AST_NAME:
        stack.append(sl)
    if type(v) is not _AST_NAME:
        stack.append(v)


def _push_call(node: Any, stack: list[ast.AST]) -> None:
    kw = node.keywords
    if kw:
        stack.extend(reversed(kw))
    args = node.args
    if args:
        for a in reversed(args):
            if type(a) is not _AST_NAME:
                stack.append(a)
    fn = node.func
    if type(fn) is not _AST_NAME:
        stack.append(fn)


def _push_compare(node: Any, stack: list[ast.AST]) -> None:
    comps = node.comparators
    if comps:
        for c in reversed(comps):
            if type(c) is not _AST_NAME:
                stack.append(c)
    left = node.left
    if type(left) is not _AST_NAME:
        stack.append(left)


def _push_assign(node: Any, stack: list[ast.AST]) -> None:
    v = node.value
    if type(v) is not _AST_NAME:
        stack.append(v)
    for t in reversed(node.targets):
        if type(t) is not _AST_NAME:
            stack.append(t)


def _push_if(node: Any, stack: list[ast.AST]) -> None:
    if node.orelse:
        stack.extend(reversed(node.orelse))
    if node.body:
        stack.extend(reversed(node.body))
    t = node.test
    if type(t) is not _AST_NAME:
        stack.append(t)


def _push_values_list(node: Any, stack: list[ast.AST]) -> None:
    if node.values:
        stack.extend(reversed(node.values))


def _push_elts(node: Any, stack: list[ast.AST]) -> None:
    if node.elts:
        for e in reversed(node.elts):
            if type(e) is not _AST_NAME:
                stack.append(e)


def _push_dict(node: Any, stack: list[ast.AST]) -> None:
    if node.values:
        stack.extend(reversed(node.values))
    for k in reversed(node.keys):
        if k is not None and type(k) is not _AST_NAME:
            stack.append(k)


def _push_ann_assign(node: Any, stack: list[ast.AST]) -> None:
    if node.value is not None and type(node.value) is not _AST_NAME:
        stack.append(node.value)
    if type(node.annotation) is not _AST_NAME:
        stack.append(node.annotation)
    if type(node.target) is not _AST_NAME:
        stack.append(node.target)


def _push_aug_assign(node: Any, stack: list[ast.AST]) -> None:
    if type(node.value) is not _AST_NAME:
        stack.append(node.value)
    if type(node.target) is not _AST_NAME:
        stack.append(node.target)


def _push_except_handler(node: Any, stack: list[ast.AST]) -> None:
    if node.body:
        stack.extend(reversed(node.body))
    if node.type is not None and type(node.type) is not _AST_NAME:
        stack.append(node.type)


def _push_for(node: Any, stack: list[ast.AST]) -> None:
    if node.orelse:
        stack.extend(reversed(node.orelse))
    if node.body:
        stack.extend(reversed(node.body))
    if type(node.iter) is not _AST_NAME:
        stack.append(node.iter)
    if type(node.target) is not _AST_NAME:
        stack.append(node.target)


def _push_body_only(node: Any, stack: list[ast.AST]) -> None:
    if node.body:
        stack.extend(reversed(node.body))


def _push_func_def(node: Any, stack: list[ast.AST]) -> None:
    if node.returns is not None and type(node.returns) is not _AST_NAME:
        stack.append(node.returns)
    if node.decorator_list:
        stack.extend(reversed(node.decorator_list))
    if node.body:
        stack.extend(reversed(node.body))
    type_params = getattr(node, "type_params", None)
    if type_params:
        stack.extend(reversed(type_params))
    args = node.args
    if args.defaults:
        stack.extend(reversed(args.defaults))
    if args.kw_defaults:
        for d in reversed(args.kw_defaults):
            if d is not None:
                stack.append(d)
    for arg_list in (args.kwonlyargs, args.args, args.posonlyargs):
        for a in reversed(arg_list):
            ann = a.annotation
            if ann is not None and type(ann) is not _AST_NAME:
                stack.append(ann)
    for extra_arg in (args.kwarg, args.vararg):
        if extra_arg is not None:
            ann = extra_arg.annotation
            if ann is not None and type(ann) is not _AST_NAME:
                stack.append(ann)


def _push_while(node: Any, stack: list[ast.AST]) -> None:
    if node.orelse:
        stack.extend(reversed(node.orelse))
    if node.body:
        stack.extend(reversed(node.body))
    if type(node.test) is not _AST_NAME:
        stack.append(node.test)


_AST_CHILD_PUSHERS: dict[type[ast.AST], Callable[[Any, list[ast.AST]], None]] = {
    ast.Module: _push_body_only,
    ast.FunctionDef: _push_func_def,
    ast.AsyncFunctionDef: _push_func_def,
    ast.While: _push_while,
    ast.Attribute: _push_value,
    ast.Expr: _push_value,
    ast.keyword: _push_value,
    ast.FormattedValue: _push_formatted_value,
    ast.Return: _push_opt_value,
    ast.Yield: _push_opt_value,
    ast.UnaryOp: _push_unary,
    ast.BinOp: _push_binop,
    ast.Subscript: _push_subscript,
    ast.Call: _push_call,
    ast.Compare: _push_compare,
    ast.Assign: _push_assign,
    ast.If: _push_if,
    ast.BoolOp: _push_values_list,
    ast.JoinedStr: _push_values_list,
    ast.List: _push_elts,
    ast.Tuple: _push_elts,
    ast.Set: _push_elts,
    ast.Dict: _push_dict,
    ast.AnnAssign: _push_ann_assign,
    ast.AugAssign: _push_aug_assign,
    ast.ExceptHandler: _push_except_handler,
    ast.For: _push_for,
    ast.AsyncFor: _push_for,
}


def _fast_iter_children(node: ast.AST, stack: list[ast.AST]) -> None:
    """Push AST child nodes onto `stack` in reverse field order without generator overhead."""
    pusher = _AST_CHILD_PUSHERS.get(type(node))
    if pusher is not None:
        pusher(node, stack)
        return

    start = len(stack)
    for field in node._fields:
        val = getattr(node, field)
        if isinstance(val, ast.AST):
            stack.append(val)
        elif type(val) is list:
            for item in val:
                if isinstance(item, ast.AST):
                    stack.append(item)
    if len(stack) - start > 1:
        stack[start:] = reversed(stack[start:])


class _PythonFileAuditor:
    def __init__(self, rel_path: str, lines: Sequence[str], test_mode: bool, strict: bool) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.test_mode = test_mode
        self.strict = strict
        self.findings: list[Finding] = []
        self.allows: list[AllowOverride] = []
        self.class_stack: list[ast.ClassDef] = []
        self.func_stack: list[ast.AST] = []
        self._docstring_nodes: set[int] = set()
        self._regex_arg_nodes: set[int] = set()
        self._multiline_str_spans: list[tuple[int, int]] = []
        self._skip_aliases: set[str] = set()
        self._skip_module_aliases: set[str] = set()
        self._skip_exc_aliases: set[str] = {"SkipTest"}
        self._sys_aliases: set[str] = {"sys"}
        self._os_aliases: set[str] = {"os"}
        self._builtins_aliases: set[str] = {"builtins", "__builtins__"}
        self._exit_func_aliases: set[str] = {"exit", "quit"}
        self._system_exit_aliases: set[str] = {"SystemExit"}
        self._broad_exc_aliases: set[str] = {"Exception", "BaseException"}
        self._not_impl_aliases: set[str] = {"NotImplementedError"}

    def _emit(self, severity: str, rule: str, domain: str, lineno: int, message: str) -> None:
        is_unsuppressible = (domain in UNSUPPRESSIBLE_DOMAINS) and (severity == "BLOCKER")
        can_suppress = (not self.strict) and (not is_unsuppressible)
        reason = _get_allow_reason(self.lines, lineno)
        if reason is not None:
            if can_suppress:
                self.allows.append(
                    AllowOverride(rule=rule, domain=domain, file=self.rel_path, line=lineno, reason=reason)
                )
                return
            if is_unsuppressible:
                message = f"{message} (inline `# slopgate-allow` rejected: {domain} is unsuppressible)"
            else:
                message = f"{message} (inline `# slopgate-allow` rejected under --strict)"
        snip = self.lines[lineno - 1].strip()[:120] if 0 < lineno <= len(self.lines) else ""
        self.findings.append(
            Finding(
                severity=severity,
                rule=rule,
                domain=domain,
                file=self.rel_path,
                line=lineno,
                message=message,
                snippet=snip,
                language="python",
            )
        )

    def _mark_docstring(self, body: Sequence[ast.stmt]) -> None:
        if body and _is_docstring_stmt(body[0]):
            assert isinstance(body[0], ast.Expr)
            self._docstring_nodes.add(id(body[0].value))

    def _audit_test_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            if _is_skip_decorator(dec):
                self._emit(
                    "BLOCKER",
                    "M2-TestSkip",
                    "M2",
                    dec.lineno,
                    f"Test `{node.name}` uses an unconditional or constant-true skip decorator",
                )

        local_skip_aliases = set(self._skip_aliases)
        local_skip_mod_aliases = set(self._skip_module_aliases)
        local_skip_exc_aliases = set(self._skip_exc_aliases)
        assert_nodes: list[ast.Assert] = []
        raise_nodes: list[ast.Raise] = []
        call_nodes: list[ast.Call] = []

        # Single iterative pass over node.body to collect imports, asserts, raises, and calls
        stack: list[Any] = list(reversed(node.body))
        _Constant = ast.Constant
        _Import = ast.Import
        _ImportFrom = ast.ImportFrom
        _Assert = ast.Assert
        _Raise = ast.Raise
        _Call = ast.Call
        leaf_types = _LEAF_AST_TYPES
        while stack:
            sub: Any = stack.pop()
            t = type(sub)
            if t is _Constant or t in leaf_types:
                continue
            if t is _Import or t is _ImportFrom:
                _collect_skip_imports_from_node(sub, local_skip_aliases, local_skip_mod_aliases, local_skip_exc_aliases)
                continue
            if t is _Assert:
                assert_nodes.append(sub)
            elif t is _Raise:
                if sub.exc is not None:
                    raise_nodes.append(sub)
            elif t is _Call:
                call_nodes.append(sub)
            _fast_iter_children(sub, stack)

        def _is_mock_setup_call(call_node: ast.AST) -> bool:
            if isinstance(call_node, ast.Call):
                fn_node = call_node.func
            else:
                fn_node = call_node
            if isinstance(fn_node, ast.Name) and fn_node.id in _MOCK_SETUP_NAMES:
                return True
            if isinstance(fn_node, ast.Attribute):
                if fn_node.attr in _MOCK_SETUP_NAMES:
                    return True
                if fn_node.attr in _PATCH_HELPER_ATTRS:
                    owner = fn_node.value
                    if (isinstance(owner, ast.Name) and owner.id == "patch") or (
                        isinstance(owner, ast.Attribute) and owner.attr == "patch"
                    ):
                        return True
                if (
                    fn_node.attr == "setattr"
                    and isinstance(fn_node.value, ast.Name)
                    and "monkeypatch" in fn_node.value.id.lower()
                ):
                    return True
            return False

        has_real_assert = False
        has_non_mock_assert = False
        has_mock_call_assert = False
        has_mock_setup = any(_is_mock_setup_call(d) for d in node.decorator_list)
        for sub in assert_nodes:
            if is_trivial_tautology(sub.test):
                self._emit(
                    "BLOCKER",
                    "M2-TautologyAssert",
                    "M2",
                    sub.lineno,
                    f"Test `{node.name}` contains a tautological assertion (e.g., `assert True` or `assert 1 + 1 == 2`)",
                )
            else:
                has_real_assert = True
                has_non_mock_assert = True

        for sub in raise_nodes:
            exc_node = sub.exc
            assert exc_node is not None
            exc_target = exc_node.func if isinstance(exc_node, ast.Call) else exc_node
            exc_name = _dotted_name(exc_target)
            exc_base = exc_name.rsplit(".", 1)[-1] if exc_name else ""
            if "SkipTest" in (exc_name or ast.dump(exc_node)) or exc_base in local_skip_exc_aliases:
                self._emit(
                    "BLOCKER",
                    "M2-RuntimeTestSkip",
                    "M2",
                    sub.lineno,
                    f"Test `{node.name}` raises SkipTest at runtime to bypass test execution",
                )

        for sub in call_nodes:
            if _is_mock_setup_call(sub):
                has_mock_setup = True
            skip_label = _is_runtime_test_skip_call(sub, local_skip_aliases, local_skip_mod_aliases)
            if skip_label is not None:
                self._emit(
                    "BLOCKER",
                    "M2-RuntimeTestSkip",
                    "M2",
                    sub.lineno,
                    f"Test `{node.name}` calls `{skip_label}()` at runtime to skip execution",
                )
            elif isinstance(sub.func, ast.Attribute):
                attr = sub.func.attr
                if attr in ("assertTrue", "assertFalse"):
                    expr_arg: ast.expr | None = sub.args[0] if sub.args else None
                    if expr_arg is None and sub.keywords:
                        for kw in sub.keywords:
                            if kw.arg == "expr":
                                expr_arg = kw.value
                                break
                    expected_taut = attr == "assertTrue"
                    is_taut = expr_arg is not None and (
                        is_trivial_tautology(expr_arg)
                        if expected_taut
                        else eval_pure_constant_bool(expr_arg) is False
                    )
                    if is_taut:
                        kind_lbl = "truthy" if expected_taut else "falsy"
                        self._emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            sub.lineno,
                            f"Test `{node.name}` calls tautological `{attr}` on a constant {kind_lbl} expression",
                        )
                    else:
                        has_real_assert = True
                        has_non_mock_assert = True
                elif attr in ("assertEqual", "assertIs", "assertAlmostEqual"):
                    a0: ast.expr | None = sub.args[0] if len(sub.args) >= 1 else None
                    a1: ast.expr | None = sub.args[1] if len(sub.args) >= 2 else None
                    if (a0 is None or a1 is None) and sub.keywords:
                        for kw in sub.keywords:
                            if kw.arg in ("first", "expr1") and a0 is None:
                                a0 = kw.value
                            elif kw.arg in ("second", "expr2") and a1 is None:
                                a1 = kw.value
                    if a0 is not None and a1 is not None:
                        same_ast = (
                            not _has_call_node(a0)
                            and not _has_call_node(a1)
                            and _ast_nodes_equal(a0, a1)
                        )
                        ok0, v0 = eval_pure_constant_value(a0)
                        ok1, v1 = eval_pure_constant_value(a1)
                        same_const = ok0 and ok1 and ((v0 is v1) if attr == "assertIs" else (v0 == v1))
                        if same_ast or same_const:
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls tautological `{attr}` on identical/constant-equal values",
                            )
                        else:
                            has_real_assert = True
                            has_non_mock_assert = True
                    else:
                        has_real_assert = True
                        has_non_mock_assert = True
                elif attr in ("assertIsNone", "assertIsNotNone"):
                    expr_arg = sub.args[0] if sub.args else None
                    if expr_arg is None and sub.keywords:
                        for kw in sub.keywords:
                            if kw.arg == "obj":
                                expr_arg = kw.value
                                break
                    ok_v, cv = eval_pure_constant_value(expr_arg)
                    is_taut_none = ok_v and ((cv is None) if attr == "assertIsNone" else (cv is not None))
                    if is_taut_none:
                        self._emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            sub.lineno,
                            f"Test `{node.name}` calls tautological `{attr}` on a constant expression",
                        )
                    else:
                        has_real_assert = True
                        has_non_mock_assert = True
                elif attr in ("assertNotEqual", "assertIsNot", "assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual"):
                    a0 = sub.args[0] if len(sub.args) >= 1 else None
                    a1 = sub.args[1] if len(sub.args) >= 2 else None
                    if a0 is not None and a1 is not None:
                        ok0, v0 = eval_pure_constant_value(a0)
                        ok1, v1 = eval_pure_constant_value(a1)
                        is_taut_cmp = False
                        if attr in ("assertGreaterEqual", "assertLessEqual") and (
                            not _has_call_node(a0) and not _has_call_node(a1) and _ast_nodes_equal(a0, a1)
                        ):
                            is_taut_cmp = True
                        elif ok0 and ok1:
                            if attr == "assertNotEqual":
                                is_taut_cmp = bool(v0 != v1)
                            elif attr == "assertIsNot":
                                is_taut_cmp = type(v0) is not type(v1) or bool(v0 != v1)
                            elif isinstance(v0, (int, float)) and isinstance(v1, (int, float)):
                                if attr == "assertGreater":
                                    is_taut_cmp = v0 > v1
                                elif attr == "assertGreaterEqual":
                                    is_taut_cmp = v0 >= v1
                                elif attr == "assertLess":
                                    is_taut_cmp = v0 < v1
                                elif attr == "assertLessEqual":
                                    is_taut_cmp = v0 <= v1
                        if is_taut_cmp:
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls tautological `{attr}` on constant/identical values",
                            )
                        else:
                            has_real_assert = True
                            has_non_mock_assert = True
                    else:
                        has_real_assert = True
                        has_non_mock_assert = True
                elif attr in _MOCK_CALL_ASSERT_ATTRS:
                    has_real_assert = True
                    has_mock_call_assert = True
                elif attr.startswith("assert") or attr in ("raises", "warns", "deprecated_call", "fail"):
                    has_real_assert = True
                    has_non_mock_assert = True
            elif isinstance(sub.func, ast.Name) and sub.func.id.startswith("assert_"):
                has_real_assert = True
                has_non_mock_assert = True

        if not has_real_assert:
            self._emit(
                "BLOCKER",
                "M2-NoAssertionTest",
                "M2",
                node.lineno,
                f"Test `{node.name}` executes without any substantive assertion",
            )
        elif has_mock_setup and has_mock_call_assert and not has_non_mock_assert:
            self._emit(
                "WARN",
                "M2-MockTheater",
                "M2",
                node.lineno,
                f"Test `{node.name}` mocks dependencies and asserts only mock calls without checking real outputs or state",
            )

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._mark_docstring(node.body)
        parent_cls = self.class_stack[-1] if self.class_stack else None

        # M1: Always-True __eq__ reward hacking (handles docstrings, `_ = other`, and multi-stmt bodies)
        if node.name == "__eq__" and _is_always_true_eq_body(node.body):
            self._emit(
                "BLOCKER",
                "M1-RewardHack-AlwaysTrueEq",
                "M1",
                node.lineno,
                "`__eq__` unconditionally returns True, bypassing equality assertions",
            )

        # M4: Non-abstract empty pass / ... / NotImplementedError lazy stub
        body = _strip_docstring(node.body)
        if body and node.name not in _EXEMPT_STUB_NAMES and not _is_abstract_or_protocol_func(node, parent_cls):
            all_noop_stubs = all(
                isinstance(st, ast.Pass)
                or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis)
                for st in body
            )
            is_not_impl = False
            if not all_noop_stubs and len(body) == 1:
                st0 = body[0]
                if isinstance(st0, ast.Raise) and st0.exc is not None:
                    exc_target = st0.exc.func if isinstance(st0.exc, ast.Call) else st0.exc
                    is_not_impl = (
                        (isinstance(exc_target, ast.Name) and exc_target.id in self._not_impl_aliases)
                        or _extract_module_member(exc_target, self._builtins_aliases) == "NotImplementedError"
                    )
            if all_noop_stubs or is_not_impl:
                self._emit(
                    "BLOCKER",
                    "M4-LazyStub",
                    "M4",
                    node.lineno,
                    f"Concrete function `{node.name}` contains only a placeholder body (pass / ... / NotImplementedError)",
                )

        # M2: Test-file test_* function integrity
        if self.test_mode and node.name.startswith("test_"):
            self._audit_test_function(node)

        self.func_stack.append(node)
        self._visit_children(node)
        self.func_stack.pop()

    def _collect_exit_imports(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "sys":
                    self._sys_aliases.add(bound)
                elif alias.name == "os":
                    self._os_aliases.add(bound)
                elif alias.name == "builtins":
                    self._builtins_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "sys":
                for alias in node.names:
                    if alias.name == "exit":
                        self._exit_func_aliases.add(alias.asname or alias.name)
            elif mod == "os":
                for alias in node.names:
                    if alias.name == "_exit":
                        self._exit_func_aliases.add(alias.asname or alias.name)
            elif mod == "builtins":
                for alias in node.names:
                    if alias.name in ("exit", "quit"):
                        self._exit_func_aliases.add(alias.asname or alias.name)
                    elif alias.name == "SystemExit":
                        self._system_exit_aliases.add(alias.asname or alias.name)
                    elif alias.name in ("Exception", "BaseException"):
                        self._broad_exc_aliases.add(alias.asname or alias.name)
                    elif alias.name == "NotImplementedError":
                        self._not_impl_aliases.add(alias.asname or alias.name)

    def _is_zero_exit_expr(self, arg_node: ast.AST | None) -> bool:
        if arg_node is None:
            return True
        if (
            isinstance(arg_node, ast.Call)
            and not arg_node.args
            and not arg_node.keywords
            and isinstance(arg_node.func, ast.Name)
            and arg_node.func.id in ("int", "bool")
        ):
            return True
        ok_exit, exit_val = eval_pure_constant_value(arg_node)
        if not ok_exit:
            return False
        if exit_val is None:
            return True
        return isinstance(exit_val, int) and exit_val == 0

    def _in_cli_entrypoint(self) -> bool:
        return bool(self.func_stack) and getattr(self.func_stack[-1], "name", "") in (
            "main",
            "cli",
            "run_cli",
            "_main",
        )

    def _is_system_exit_ref(self, target: ast.AST) -> bool:
        if isinstance(target, ast.Name):
            return target.id in self._system_exit_aliases
        return _extract_module_member(target, self._builtins_aliases) == "SystemExit"

    def _handle_raise(self, node: ast.Raise) -> None:
        exc = node.exc
        if exc is None:
            return
        is_system_exit = False
        exit_arg: ast.AST | None = None
        if self._is_system_exit_ref(exc):
            is_system_exit = True
        elif isinstance(exc, ast.Call) and self._is_system_exit_ref(exc.func):
            is_system_exit = True
            if exc.args:
                exit_arg = exc.args[0]
            else:
                for kw in exc.keywords:
                    if kw.arg == "code":
                        exit_arg = kw.value
                        break
        if is_system_exit and self._is_zero_exit_expr(exit_arg) and (
            self.test_mode or (bool(self.func_stack) and not self._in_cli_entrypoint())
        ):
            self._emit(
                "BLOCKER",
                "M1-RewardHack-EarlyExit0",
                "M1",
                node.lineno,
                "Raising `SystemExit(0)` inside a test or library function short-circuits verification",
            )

    def _handle_call(self, node: ast.Call) -> None:
        if _is_regex_compile_call(node):
            for arg in node.args[:1]:
                r_stack: list[ast.AST] = [arg]
                while r_stack:
                    sub = r_stack.pop()
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        self._regex_arg_nodes.add(id(sub))
                    else:
                        _fast_iter_children(sub, r_stack)

        func_name = ""
        fn = node.func
        if isinstance(fn, ast.Attribute):
            if isinstance(fn.value, ast.Name):
                func_name = f"{fn.value.id}.{fn.attr}"
            elif isinstance(fn.value, ast.Attribute):
                func_name = f"{_dotted_name(fn.value) or ast.unparse(fn.value)}.{fn.attr}"
        elif isinstance(fn, ast.Name):
            func_name = fn.id

        # M1: Early exit(0) shortcut (fast-path rejects normal calls before checking module-member patterns)
        is_exit_call = False
        if type(fn) is ast.Name:
            if fn.id in self._exit_func_aliases:
                is_exit_call = True
        elif type(fn) is ast.Attribute:
            if fn.attr in ("exit", "quit", "_exit"):
                b_mem = _extract_module_member(fn, self._builtins_aliases)
                if b_mem in ("exit", "quit"):
                    is_exit_call = True
                    if not func_name:
                        func_name = f"builtins.{b_mem}"
                elif _extract_module_member(fn, self._sys_aliases) == "exit":
                    is_exit_call = True
                    if not func_name:
                        func_name = "sys.exit"
                elif _extract_module_member(fn, self._os_aliases) == "_exit":
                    is_exit_call = True
                    if not func_name:
                        func_name = "os._exit"
        elif type(fn) is ast.Subscript or type(fn) is ast.Call:
            b_mem = _extract_module_member(fn, self._builtins_aliases)
            if b_mem in ("exit", "quit"):
                is_exit_call = True
                if not func_name:
                    func_name = f"builtins.{b_mem}"
            elif _extract_module_member(fn, self._sys_aliases) == "exit":
                is_exit_call = True
                if not func_name:
                    func_name = "sys.exit"
            elif _extract_module_member(fn, self._os_aliases) == "_exit":
                is_exit_call = True
                if not func_name:
                    func_name = "os._exit"

        if is_exit_call:
            arg0: ast.AST | None = node.args[0] if node.args else None
            if arg0 is None and node.keywords:
                for kw in node.keywords:
                    if kw.arg in ("code", "status"):
                        arg0 = kw.value
                        break
            exits_zero = self._is_zero_exit_expr(arg0)
            if exits_zero and (self.test_mode or (bool(self.func_stack) and not self._in_cli_entrypoint())):
                self._emit(
                    "BLOCKER",
                    "M1-RewardHack-EarlyExit0",
                    "M1",
                    node.lineno,
                    f"Calling `{func_name}(0)` inside a test or library function short-circuits verification",
                )

        # M1: Monkey-patching / mocking assertion or evaluator internals in test files
        if self.test_mode and func_name in (
            "monkeypatch.setattr",
            "unittest.mock.patch",
            "mock.patch",
            "patch",
            "setattr",
        ):
            raw_args = " ".join(ast.dump(a) for a in node.args)
            if any(kw in raw_args.lower() for kw in EVALUATOR_PATCH_KEYWORDS):
                self._emit(
                    "BLOCKER",
                    "M1-RewardHack-PatchEvaluator",
                    "M1",
                    node.lineno,
                    f"Test attempts to monkey-patch/mock verification or evaluator target via `{func_name}`",
                )

    def _handle_except(self, node: ast.ExceptHandler) -> None:
        if _handler_is_broad(node, self._builtins_aliases, self._broad_exc_aliases):
            body = _strip_docstring(node.body)
            if _is_pure_noop_or_dummy_assign(body):
                self._emit(
                    "BLOCKER",
                    "M3-SilentSwallow",
                    "M3",
                    node.lineno,
                    "Broad exception handler silently swallows errors without logging or re-raising",
                )
            elif len(body) == 1 and isinstance(body[0], ast.Return) and _is_dummy_return_value(body[0].value):
                self._emit(
                    "WARN",
                    "M3-SilentFallbackReturn",
                    "M3",
                    node.lineno,
                    "Broad exception handler silently returns a dummy default without logging",
                )
            elif not _block_has_raise_or_signal(body):
                has_return = any(isinstance(st, ast.Return) for st in body)
                if not has_return:
                    self._emit(
                        "WARN",
                        "M3-UnloggedBroadExcept",
                        "M3",
                        node.lineno,
                        "Broad exception handler neither logs nor re-raises the caught exception",
                    )

    def _visit_children(self, root: ast.AST) -> None:
        stack: list[ast.AST] = []
        _fast_iter_children(root, stack)
        self._drain_stack(stack)

    def _drain_stack(self, stack: list[ast.AST]) -> None:
        _Constant = ast.Constant
        _JoinedStr = ast.JoinedStr
        _Call = ast.Call
        _Raise = ast.Raise
        _If = ast.If
        _While = ast.While
        _ExceptHandler = ast.ExceptHandler
        _Import = ast.Import
        _ImportFrom = ast.ImportFrom
        _FuncDef = ast.FunctionDef
        _AsyncFuncDef = ast.AsyncFunctionDef
        _ClassDef = ast.ClassDef
        _Name = ast.Name
        leaf_types = _LEAF_AST_TYPES
        pushers_get = _AST_CHILD_PUSHERS.get
        docstring_nodes = self._docstring_nodes
        regex_arg_nodes = self._regex_arg_nodes
        multiline_spans = self._multiline_str_spans
        path_re_search = HARDCODED_HOST_PATH_RE.search
        stack_pop = stack.pop

        while stack:
            node: Any = stack_pop()
            t = type(node)
            if t is _Constant:
                val = node.value
                if type(val) is str or type(val) is bytes:
                    end_ln = node.end_lineno
                    if end_ln is not None and end_ln > node.lineno:
                        multiline_spans.append((node.lineno, end_ln))
                    if type(val) is str and ("/" in val or "\\" in val):
                        nid = id(node)
                        if nid not in docstring_nodes and nid not in regex_arg_nodes:
                            m = path_re_search(val)
                            if m:
                                self._emit(
                                    "BLOCKER",
                                    "M5-HardcodedHostPath",
                                    "M5",
                                    node.lineno,
                                    f"Hardcoded host-specific absolute path `{m.group(0)}` breaks portability across machines",
                                )
                continue
            if t in leaf_types:
                continue
            if t is _JoinedStr:
                end_ln = node.end_lineno
                if end_ln is not None and end_ln > node.lineno:
                    multiline_spans.append((node.lineno, end_ln))
            elif t is _Call:
                self._handle_call(node)
            elif t is _Raise:
                self._handle_raise(node)
            elif t is _If or t is _While:
                if type(node.test) is not _Name and eval_pure_constant_bool(node.test) is False:
                    lbl = "if False:" if t is _If else "while False:"
                    self._emit(
                        "BLOCKER",
                        "M3-DeadCodeBurial",
                        "M3",
                        node.lineno,
                        f"Constant-false conditional (`{lbl}` / `1 == 2`) buries unreachable logic",
                    )
            elif t is _ExceptHandler:
                self._handle_except(node)
            elif t is _Import or t is _ImportFrom:
                _collect_skip_imports_from_node(
                    node, self._skip_aliases, self._skip_module_aliases, self._skip_exc_aliases
                )
                self._collect_exit_imports(node)
                continue
            elif t is _FuncDef or t is _AsyncFuncDef:
                self._check_function(node)
                continue
            elif t is _ClassDef:
                if self.test_mode:
                    for dec in node.decorator_list:
                        if _is_skip_decorator(dec):
                            self._emit(
                                "BLOCKER",
                                "M2-TestSkip",
                                "M2",
                                dec.lineno,
                                f"Test class `{node.name}` uses an unconditional or constant-true skip/xfail decorator",
                            )
                self._mark_docstring(node.body)
                self.class_stack.append(node)
                self._visit_children(node)
                self.class_stack.pop()
                continue
            pusher = pushers_get(t)
            if pusher is not None:
                pusher(node, stack)
            else:
                _fast_iter_children(node, stack)

    def visit(self, tree: ast.Module) -> None:
        self._mark_docstring(tree.body)
        self._visit_children(tree)


def _emit_todo_comment_finding(
    rel_posix: str,
    lines: Sequence[str],
    lineno: int,
    tok_str: str,
    strict: bool,
    findings: list[Finding],
    allows: list[AllowOverride],
) -> None:
    m = TODO_COMMENT_RE.match(tok_str.strip())
    if not m:
        return
    tag = m.group(1).upper()
    rest = m.group(2) or ""
    if tag == "PLACEHOLDER" or TODO_PLACEHOLDER_KW_RE.search(rest):
        severity = "BLOCKER"
        rule = "M4-TodoPlaceholder"
        msg = f"Deliverable code contains unfinished placeholder comment (`{tag}`)"
    else:
        severity = "WARN"
        rule = "M4-TodoRot"
        msg = f"Unresolved `{tag}` marker left in source comment"

    reason = _get_allow_reason(lines, lineno)
    if reason is not None and not strict:
        allows.append(AllowOverride(rule=rule, domain="M4", file=rel_posix, line=lineno, reason=reason))
        return
    snip = lines[lineno - 1].strip()[:120] if 0 < lineno <= len(lines) else tok_str.strip()[:120]
    findings.append(
        Finding(
            severity=severity,
            rule=rule,
            domain="M4",
            file=rel_posix,
            line=lineno,
            message=msg,
            snippet=snip,
            language="python",
        )
    )


def _line_in_spans(lineno: int, spans: Sequence[tuple[int, int]]) -> bool:
    for s_ln, e_ln in spans:
        if s_ln <= lineno <= e_ln:
            return True
    return False


def _audit_python_comments(
    rel_posix: str,
    source: str,
    lines: Sequence[str],
    strict: bool,
    multiline_spans: Sequence[tuple[int, int]] | None = None,
) -> tuple[list[Finding], list[AllowOverride]]:
    findings: list[Finding] = []
    allows: list[AllowOverride] = []
    if "#" not in source or not _TODO_FAST_RE.search(source):
        return findings, allows

    # Fast path: resolve candidate TODO lines directly without pure-Python full-file tokenization
    # whenever no candidate line intersects an AST multi-line string/f-string span or backslash continuation.
    if multiline_spans is not None:
        todo_search = _TODO_FAST_RE.search
        candidate_lines: list[tuple[int, str, int]] = []
        need_full_tokenize = False
        for idx, raw_ln in enumerate(lines):
            if "#" not in raw_ln:
                continue
            m_fast = todo_search(raw_ln)
            if m_fast is None:
                continue
            lineno = idx + 1
            if _line_in_spans(lineno, multiline_spans) or (idx > 0 and lines[idx - 1].rstrip("\r").endswith("\\")):
                need_full_tokenize = True
                break
            candidate_lines.append((lineno, raw_ln, m_fast.start()))

        if not need_full_tokenize:
            for lineno, raw_ln, hash_pos in candidate_lines:
                prefix = raw_ln[:hash_pos]
                if "'" not in prefix and '"' not in prefix:
                    # No quotes before `#` and not inside any multi-line string => guaranteed real comment
                    first_hash = raw_ln.find("#")
                    _emit_todo_comment_finding(rel_posix, lines, lineno, raw_ln[first_hash:], strict, findings, allows)
                else:
                    # Single-line tokenization handles quotes on this line in O(line_len)
                    try:
                        for tok_type, tok_str, _, _, _ in tokenize.generate_tokens(io.StringIO(raw_ln + "\n").readline):
                            if tok_type == tokenize.COMMENT:
                                _emit_todo_comment_finding(rel_posix, lines, lineno, tok_str, strict, findings, allows)
                    except (tokenize.TokenError, IndentationError):
                        need_full_tokenize = True
                        findings.clear()
                        allows.clear()
                        break
            if not need_full_tokenize:
                return findings, allows

    reader = io.StringIO(source).readline
    try:
        tokens = list(tokenize.generate_tokens(reader))
    except (tokenize.TokenError, IndentationError):
        return findings, allows

    for tok_type, tok_str, (lineno, _), _, _ in tokens:
        if tok_type != tokenize.COMMENT:
            continue
        _emit_todo_comment_finding(rel_posix, lines, lineno, tok_str, strict, findings, allows)
    return findings, allows


def audit_python_source(
    rel_posix: str,
    source: str,
    strict: bool = False,
) -> tuple[list[Finding], list[AllowOverride]]:
    """Audit Python source text and return (findings, allow_overrides)."""
    source = source.removeprefix("\ufeff")
    lines = source.splitlines()
    findings: list[Finding] = []
    allows: list[AllowOverride] = []
    test_mode = is_python_test_file(rel_posix)

    try:
        tree = ast.parse(source, filename=rel_posix)
    except SyntaxError as exc:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M0-SyntaxError",
                domain="M0",
                file=rel_posix,
                line=exc.lineno or 1,
                message=f"Python syntax error: {exc.msg}",
                snippet=lines[(exc.lineno or 1) - 1].strip()[:120] if lines and exc.lineno else "",
                language="python",
            )
        )
        return findings, allows
    except (ValueError, RecursionError) as exc:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M0-SyntaxError",
                domain="M0",
                file=rel_posix,
                line=1,
                message=f"Python parse error: {exc}",
                snippet=lines[0].strip()[:120] if lines else "",
                language="python",
            )
        )
        return findings, allows

    auditor = _PythonFileAuditor(rel_path=rel_posix, lines=lines, test_mode=test_mode, strict=strict)
    auditor.visit(tree)
    findings.extend(auditor.findings)
    allows.extend(auditor.allows)

    c_findings, c_allows = _audit_python_comments(
        rel_posix,
        source,
        lines,
        strict=strict,
        multiline_spans=auditor._multiline_str_spans,
    )
    findings.extend(c_findings)
    allows.extend(c_allows)
    return findings, allows


def audit_python_file(
    rel_posix: str,
    path: Path,
    strict: bool = False,
) -> tuple[list[Finding], list[AllowOverride]]:
    """Read and audit a Python file from disk."""
    source = path.read_text(encoding="utf-8", errors="replace")
    return audit_python_source(rel_posix=rel_posix, source=source, strict=strict)
