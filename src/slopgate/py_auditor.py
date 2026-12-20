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
import re
import tokenize
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from slopgate.models import AllowOverride, Finding, UNSUPPRESSIBLE_DOMAINS

PY_TEST_FILE_RE = re.compile(
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.py)$",
    re.IGNORECASE,
)
PY_TEST_DIR_RE = re.compile(r"(^|/)tests?/[^/]+\.py$", re.IGNORECASE)
PY_TEST_HELPER_BASENAMES = frozenset({"__init__.py", "conftest.py", "helpers.py", "fixtures.py", "utils.py"})

ALLOW_COMMENT_RE = re.compile(r"#\s*slopgate-allow\s*:\s*(.+)$", re.IGNORECASE)
TODO_COMMENT_RE = re.compile(r"^#\s*(TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b(.*)$", re.IGNORECASE)
TODO_PLACEHOLDER_KW_RE = re.compile(
    r"\b(implement|placeholder|stub|unimplemented|finish|complete|later|temp|temporary|fake|mock|hardcode|broken|wip|tbd)\b",
    re.IGNORECASE,
)

HARDCODED_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[/\\](?:Users|Temp)[/\\][^/\\\s'\"<>|]+|"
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


def is_python_test_file(rel_posix: str) -> bool:
    """Return True if a relative POSIX path represents a Python test module."""
    norm = rel_posix.replace("\\", "/")
    basename = norm.rsplit("/", 1)[-1].lower()
    if basename in PY_TEST_HELPER_BASENAMES:
        return False
    return bool(PY_TEST_FILE_RE.search(norm) or PY_TEST_DIR_RE.search(norm))


def _get_allow_reason(lines: Sequence[str], lineno: int) -> Optional[str]:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            m = ALLOW_COMMENT_RE.search(lines[idx])
            if m and len(m.group(1).strip()) >= 3:
                return m.group(1).strip()
    return None


def _has_call_node(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Call) for sub in ast.walk(node))


def eval_pure_constant_bool(node: Optional[ast.AST]) -> Optional[bool]:
    """Safely evaluate constant boolean expressions like `False`, `not False`, `2 > 1`, `1 == 2`."""
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, int, float, str, type(None))):
            return bool(node.value)
        return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = eval_pure_constant_bool(node.operand)
        return (not inner) if inner is not None else None
    if isinstance(node, ast.BoolOp):
        vals = [eval_pure_constant_bool(v) for v in node.values]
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
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        left, right = node.left, node.comparators[0]
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            lv, rv = left.value, right.value
            op = node.ops[0]
            try:
                if isinstance(op, ast.Eq):
                    return lv == rv
                if isinstance(op, ast.NotEq):
                    return lv != rv
                if isinstance(op, ast.Lt):
                    return lv < rv
                if isinstance(op, ast.LtE):
                    return lv <= rv
                if isinstance(op, ast.Gt):
                    return lv > rv
                if isinstance(op, ast.GtE):
                    return lv >= rv
                if isinstance(op, ast.Is):
                    return lv is rv
                if isinstance(op, ast.IsNot):
                    return lv is not rv
            except TypeError:
                return None
    return None


def is_trivial_tautology(test_expr: ast.AST) -> bool:
    """Detect tautological assertions like `assert True`, `assert 2 > 1`, `assert x == x`."""
    if eval_pure_constant_bool(test_expr) is True:
        return True
    if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and len(test_expr.comparators) == 1:
        op = test_expr.ops[0]
        left, right = test_expr.left, test_expr.comparators[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            if not _has_call_node(left) and not _has_call_node(right):
                if ast.dump(left) == ast.dump(right):
                    return True
    return False


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _strip_docstring(body: Sequence[ast.stmt]) -> List[ast.stmt]:
    if body and _is_docstring_stmt(body[0]):
        return list(body[1:])
    return list(body)


def _is_abstract_or_protocol_func(func: ast.AST, parent_class: Optional[ast.ClassDef]) -> bool:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for dec in func.decorator_list:
        d_src = ast.dump(dec)
        if any(tok in d_src for tok in ("abstractmethod", "overload", "abc")):
            return True
    if parent_class is not None:
        for base in parent_class.bases:
            if any(tok in ast.dump(base) for tok in ("Protocol", "ABC", "Interface")):
                return True
    return False


def _is_dummy_return_value(val: Optional[ast.AST]) -> bool:
    if val is None:
        return True
    if isinstance(val, ast.Constant) and val.value in (None, True, False, 0, "", 0.0):
        return True
    if isinstance(val, (ast.List, ast.Dict, ast.Tuple, ast.Set)):
        size = len(val.keys) if isinstance(val, ast.Dict) else len(val.elts)
        return size == 0
    return False


def _handler_is_broad(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException"):
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(
            isinstance(el, ast.Name) and el.id in ("Exception", "BaseException")
            for el in handler.type.elts
        )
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
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Constant):
            if all(isinstance(t, ast.Name) for t in st.targets):
                continue
        return False
    return True


def _is_regex_compile_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Attribute) and node.func.attr in ("compile", "match", "search", "sub", "findall"):
        if isinstance(node.func.value, ast.Name) and node.func.value.id in ("re", "regex"):
            return True
    return False


def _is_skip_decorator(dec: ast.expr) -> bool:
    d_lower = ast.dump(dec).lower()
    if "skipif" in d_lower:
        if isinstance(dec, ast.Call) and dec.args:
            return eval_pure_constant_bool(dec.args[0]) is True
        return False
    if "skipunless" in d_lower:
        if isinstance(dec, ast.Call) and dec.args:
            return eval_pure_constant_bool(dec.args[0]) is False
        return False
    if "skip" in d_lower:
        return True
    return False


class _PythonFileAuditor(ast.NodeVisitor):
    def __init__(self, rel_path: str, source: str, test_mode: bool, strict: bool) -> None:
        self.rel_path = rel_path
        self.source = source
        self.lines = source.splitlines()
        self.test_mode = test_mode
        self.strict = strict
        self.findings: List[Finding] = []
        self.allows: List[AllowOverride] = []
        self.class_stack: List[ast.ClassDef] = []
        self.func_stack: List[ast.AST] = []
        self._docstring_nodes: Set[int] = set()
        self._regex_arg_nodes: Set[int] = set()

    def _emit(self, severity: str, rule: str, domain: str, lineno: int, message: str) -> None:
        can_suppress = (not self.strict) and (domain not in UNSUPPRESSIBLE_DOMAINS)
        reason = _get_allow_reason(self.lines, lineno)
        if reason is not None:
            if can_suppress:
                self.allows.append(
                    AllowOverride(rule=rule, domain=domain, file=self.rel_path, line=lineno, reason=reason)
                )
                return
            if domain in UNSUPPRESSIBLE_DOMAINS:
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

    def visit_Module(self, node: ast.Module) -> None:
        self._mark_docstring(node.body)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._mark_docstring(node.body)
        self.class_stack.append(node)
        self.generic_visit(node)
        self.class_stack.pop()

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._mark_docstring(node.body)
        parent_cls = self.class_stack[-1] if self.class_stack else None
        body = _strip_docstring(node.body)

        # M1: Always-True __eq__ reward hacking
        if node.name == "__eq__" and len(body) == 1 and isinstance(body[0], ast.Return):
            if eval_pure_constant_bool(body[0].value) is True:
                self._emit(
                    "BLOCKER",
                    "M1-RewardHack-AlwaysTrueEq",
                    "M1",
                    node.lineno,
                    "`__eq__` unconditionally returns True, bypassing equality assertions",
                )

        # M4: Non-abstract empty pass / ... / NotImplementedError lazy stub
        if not _is_abstract_or_protocol_func(node, parent_cls) and len(body) == 1:
            st = body[0]
            is_pass = isinstance(st, ast.Pass)
            is_ellipsis = (
                isinstance(st, ast.Expr)
                and isinstance(st.value, ast.Constant)
                and st.value.value is Ellipsis
            )
            is_not_impl = (
                isinstance(st, ast.Raise)
                and st.exc is not None
                and (
                    (isinstance(st.exc, ast.Name) and st.exc.id == "NotImplementedError")
                    or (
                        isinstance(st.exc, ast.Call)
                        and isinstance(st.exc.func, ast.Name)
                        and st.exc.func.id == "NotImplementedError"
                    )
                )
            )
            if (is_pass or is_ellipsis or is_not_impl) and node.name not in (
                "__init__",
                "setUp",
                "tearDown",
                "setUpClass",
                "tearDownClass",
            ):
                self._emit(
                    "BLOCKER",
                    "M4-LazyStub",
                    "M4",
                    node.lineno,
                    f"Concrete function `{node.name}` contains only a placeholder body (pass / ... / NotImplementedError)",
                )

        # M2: Test-file test_* function integrity
        if self.test_mode and node.name.startswith("test_"):
            for dec in node.decorator_list:
                if _is_skip_decorator(dec):
                    self._emit(
                        "BLOCKER",
                        "M2-TestSkip",
                        "M2",
                        dec.lineno,
                        f"Test `{node.name}` uses an unconditional or constant-true skip decorator",
                    )

            has_real_assert = False
            for body_stmt in node.body:
                for sub in ast.walk(body_stmt):
                    if isinstance(sub, ast.Assert):
                        if is_trivial_tautology(sub.test):
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` contains a tautological assertion (e.g., `assert True` or `assert 2 > 1`)",
                            )
                        else:
                            has_real_assert = True
                    elif isinstance(sub, ast.Raise) and sub.exc is not None:
                        exc_dump = ast.dump(sub.exc)
                        if "SkipTest" in exc_dump:
                            self._emit(
                                "BLOCKER",
                                "M2-RuntimeTestSkip",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` raises SkipTest at runtime to bypass test execution",
                            )
                    elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                        attr = sub.func.attr
                        if attr in ("skipTest", "skip"):
                            self._emit(
                                "BLOCKER",
                                "M2-RuntimeTestSkip",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls `{attr}()` at runtime to skip execution",
                            )
                        elif attr == "assertTrue" and sub.args and eval_pure_constant_bool(sub.args[0]) is True:
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls tautological `assertTrue` on a constant truthy expression",
                            )
                        elif attr == "assertFalse" and sub.args and eval_pure_constant_bool(sub.args[0]) is False:
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls tautological `assertFalse` on a constant falsy expression",
                            )
                        elif (
                            attr in ("assertEqual", "assertIs", "assertAlmostEqual")
                            and len(sub.args) >= 2
                            and not _has_call_node(sub.args[0])
                            and not _has_call_node(sub.args[1])
                            and ast.dump(sub.args[0]) == ast.dump(sub.args[1])
                        ):
                            self._emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                sub.lineno,
                                f"Test `{node.name}` calls tautological `{attr}(x, x)` with identical arguments",
                            )
                        elif attr.startswith("assert") or attr in ("raises", "warns", "deprecated_call", "fail"):
                            has_real_assert = True
                    elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                        if sub.func.id.startswith("assert_"):
                            has_real_assert = True

            if not has_real_assert:
                self._emit(
                    "BLOCKER",
                    "M2-NoAssertionTest",
                    "M2",
                    node.lineno,
                    f"Test `{node.name}` executes without any substantive assertion",
                )

        self.func_stack.append(node)
        self.generic_visit(node)
        self.func_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def visit_Call(self, node: ast.Call) -> None:
        if _is_regex_compile_call(node):
            for arg in node.args[:1]:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        self._regex_arg_nodes.add(id(sub))

        func_name = ""
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            func_name = f"{node.func.value.id}.{node.func.attr}"
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
            func_name = f"{ast.unparse(node.func.value)}.{node.func.attr}"
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        # M1: Early exit(0) shortcut
        if func_name in ("sys.exit", "os._exit", "exit", "quit"):
            arg0 = node.args[0] if node.args else None
            exits_zero = arg0 is None or (isinstance(arg0, ast.Constant) and arg0.value == 0)
            in_entrypoint = bool(self.func_stack) and getattr(self.func_stack[-1], "name", "") in (
                "main",
                "cli",
                "run_cli",
                "_main",
            )
            if exits_zero and (self.test_mode or (bool(self.func_stack) and not in_entrypoint)):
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

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if _handler_is_broad(node):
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
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        if eval_pure_constant_bool(node.test) is False:
            self._emit(
                "BLOCKER",
                "M3-DeadCodeBurial",
                "M3",
                node.lineno,
                "Constant-false conditional (`if False:` / `if 1 == 2:`) buries unreachable logic",
            )
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if (
            isinstance(node.value, str)
            and id(node) not in self._docstring_nodes
            and id(node) not in self._regex_arg_nodes
        ):
            m = HARDCODED_HOST_PATH_RE.search(node.value)
            if m:
                self._emit(
                    "BLOCKER",
                    "M5-HardcodedHostPath",
                    "M5",
                    node.lineno,
                    f"Hardcoded host-specific absolute path `{m.group(0)}` breaks portability across machines",
                )


def _audit_python_comments(
    rel_posix: str,
    source: str,
    lines: Sequence[str],
    strict: bool,
) -> Tuple[List[Finding], List[AllowOverride]]:
    findings: List[Finding] = []
    allows: List[AllowOverride] = []
    reader = io.StringIO(source).readline
    try:
        tokens = list(tokenize.generate_tokens(reader))
    except tokenize.TokenError:
        return findings, allows

    for tok_type, tok_str, (lineno, _), _, _ in tokens:
        if tok_type != tokenize.COMMENT:
            continue
        m = TODO_COMMENT_RE.match(tok_str.strip())
        if not m:
            continue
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
            continue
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
    return findings, allows


def audit_python_source(
    rel_posix: str,
    source: str,
    strict: bool = False,
) -> Tuple[List[Finding], List[AllowOverride]]:
    """Audit Python source text and return (findings, allow_overrides)."""
    lines = source.splitlines()
    findings: List[Finding] = []
    allows: List[AllowOverride] = []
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

    auditor = _PythonFileAuditor(rel_path=rel_posix, source=source, test_mode=test_mode, strict=strict)
    auditor.visit(tree)
    findings.extend(auditor.findings)
    allows.extend(auditor.allows)

    c_findings, c_allows = _audit_python_comments(rel_posix, source, lines, strict=strict)
    findings.extend(c_findings)
    allows.extend(c_allows)
    return findings, allows


def audit_python_file(
    rel_posix: str,
    path: Path,
    strict: bool = False,
) -> Tuple[List[Finding], List[AllowOverride]]:
    """Read and audit a Python file from disk."""
    source = path.read_text(encoding="utf-8", errors="replace")
    return audit_python_source(rel_posix=rel_posix, source=source, strict=strict)
