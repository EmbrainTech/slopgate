"""Diff-scoped Adversarial Sabotage Engine (`slopgate sabotage`).

Breaks freshly written production code on purpose in an isolated shadow workspace
and re-runs the test suite. If tests still exit 0 after SlopGate guts a function
body (`S1-LOBOTOMY`) or flips guards/conditions/operators (`S2..S7`), the tests
are exposed as theater.

Safety & isolation guarantees:
  - Never mutates a single byte of the live working tree (even on Ctrl-C / SIGKILL).
  - Runs every mutant inside an ephemeral shadow workspace with junctions/symlinks
    for read-only dependency folders (`node_modules`, `.venv`, `venv`, `env`, `.tox`),
    verifying every link is unlinked and zero reparse points remain BEFORE `shutil.rmtree`.
  - Prepends shadow package roots (including non-`src/` packages) to `PYTHONPATH`,
    remaps inherited live `PYTHONPATH` entries into the shadow sandbox, and sets
    `PYTHONDONTWRITEBYTECODE=1` to prevent stale `.pyc` or editable-install leaks.
  - Executes test commands strictly via `shell=False` (`parse_verify_command`) and
    Win32 Job Objects / POSIX process groups (`_run_subprocess_tree`).
"""
from __future__ import annotations

import ast
import concurrent.futures
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from slopgate import __version__
from slopgate.diff_guard import (
    _clean_git_path,
    _collect_name_status_with_base,
    _collect_unified_diff_with_base,
    _run_git,
    _validate_diff_base,
    find_git_root,
    is_any_test_file,
)
from slopgate.js_ts_auditor import (
    JS_TS_EXTENSIONS,
    JsToken,
    _build_line_starts,
    tokenize_js_ts,
)
from slopgate.models import (
    SCHEMA_VERSION,
    MutantResult,
    MutantSpec,
    SabotageReport,
    compute_sabotage_proof_sha256,
    compute_tree_sha256,
)
from slopgate.runner import (
    FAILED_TESTS_RE,
    NO_TESTS_RE,
    _build_clean_env,
    _format_cmd_display,
    _normalize_allowed_roots,
    _resolve_executable,
    _run_subprocess_tree,
    _strip_ansi,
    detect_test_summary,
    parse_verify_command,
)
from slopgate.scanner import _FILE_ATTRIBUTE_REPARSE_POINT, _safe_entry_mode, collect_files

SUPPORTED_SABOTAGE_EXTS = frozenset({".py"}) | JS_TS_EXTENSIONS

SHADOW_SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".slopgate-state",
    "coverage",
    ".next",
    ".nuxt",
})

SHADOW_LINK_DIRS = frozenset({
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".tox",
})

_DIFF_BATCH_SIZE = 80
_HUNK_ADDED_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")
_NO_SABOTAGE_RE = re.compile(r"(?:#|//|/\*)\s*slopgate-no-sabotage\b", re.IGNORECASE)
_TRY_STAR_CLS: tuple[type[Any], ...] = (getattr(ast, "TryStar"),) if hasattr(ast, "TryStar") else ()
_MATCH_CLS: tuple[type[Any], ...] = (getattr(ast, "Match"),) if hasattr(ast, "Match") else ()

_JS_CONTROL_KEYWORDS = frozenset({
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "with",
    "else",
    "do",
    "try",
    "finally",
    "class",
    "interface",
    "enum",
    "namespace",
    "type",
    "constructor",
})

_JS_STMT_START_KEYWORDS = frozenset({
    "if",
    "for",
    "while",
    "switch",
    "try",
    "const",
    "let",
    "var",
    "return",
    "throw",
    "function",
    "class",
    "break",
    "continue",
    "export",
    "import",
    "case",
    "default",
})

_JS_COMPARE_FLIPS: dict[str, str] = {
    "===": "!==",
    "!==": "===",
    "==": "!=",
    "!=": "==",
    "<=": ">",
    ">=": "<",
}

_JS_LOGIC_FLIPS: dict[str, str] = {
    "&&": "||",
    "||": "&&",
}


def _lang_for_ext(ext: str) -> str:
    low = ext.lower()
    if low == ".py":
        return "python"
    if low in (".ts", ".tsx", ".mts", ".cts"):
        return "typescript"
    return "javascript"


def _rel_posix_strict(path: Path, root: Path) -> str | None:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def _make_diff_preview(file_rel: str, line: int, before_text: str, after_text: str) -> str:
    b_lines = [ln.rstrip() for ln in before_text.splitlines() if ln.strip()][:3]
    a_lines = [ln.rstrip() for ln in after_text.splitlines() if ln.strip()][:2]
    out = [f"@@ {file_rel}:{line} @@"]
    for bl in b_lines:
        out.append(f"- {bl[:110]}")
    if len(before_text.splitlines()) > 3:
        out.append(f"- ... ({len(before_text.splitlines()) - 3} more line(s))")
    for al in a_lines:
        out.append(f"+ {al[:110]}")
    return "\n".join(out)


def _line_byte_offsets(source_bytes: bytes) -> list[int]:
    """Return 0-indexed byte offsets of the start of each 1-based line."""
    starts = [0]
    pos = 0
    for raw_line in source_bytes.splitlines(keepends=True):
        pos += len(raw_line)
        starts.append(pos)
    return starts


def _node_byte_span(node: ast.AST, line_starts: Sequence[int], total_len: int) -> tuple[int, int] | None:
    lineno = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    end_lineno = getattr(node, "end_lineno", None)
    end_col = getattr(node, "end_col_offset", None)
    if lineno is None or col is None or end_lineno is None or end_col is None:
        return None
    if lineno < 1 or end_lineno < 1 or lineno >= len(line_starts) or end_lineno >= len(line_starts):
        return None
    start = line_starts[lineno - 1] + col
    end = line_starts[end_lineno - 1] + end_col
    if start < 0 or end > total_len or start >= end:
        return None
    return start, end


def _stmt_start_node(stmt: ast.stmt) -> ast.AST:
    """Return the earliest AST node of a statement (including leading decorators)."""
    decs = getattr(stmt, "decorator_list", None)
    if decs:
        return decs[0]
    return stmt


def _mask_py_comments(segment: bytes) -> bytes:
    """Replace Python `# ...` comment bytes with spaces while preserving exact byte offsets."""
    if b"#" not in segment:
        return segment
    out = bytearray(segment)
    in_comment = False
    for idx, b in enumerate(out):
        if in_comment:
            if b in (10, 13):  # \n or \r
                in_comment = False
            else:
                out[idx] = 32  # space
        elif b == 35:  # '#'
            in_comment = True
            out[idx] = 32
    return bytes(out)


def _is_main_or_type_checking_guard(test: ast.AST) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
        left = test.left
        right = test.comparators[0]
        if isinstance(left, ast.Name) and left.id == "__name__":
            if isinstance(right, ast.Constant) and right.value == "__main__":
                return True
        if isinstance(right, ast.Name) and right.id == "__name__":
            if isinstance(left, ast.Constant) and left.value == "__main__":
                return True
    return False


def _is_abstract_or_overload(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        name = ""
        if isinstance(dec, ast.Name):
            name = dec.id
        elif isinstance(dec, ast.Attribute):
            name = dec.attr
        elif isinstance(dec, ast.Call):
            if isinstance(dec.func, ast.Name):
                name = dec.func.id
            elif isinstance(dec.func, ast.Attribute):
                name = dec.func.attr
        if name in ("abstractmethod", "overload", "abstractclassmethod", "abstractstaticmethod"):
            return True
    return False


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_placeholder_body(stmts: Sequence[ast.stmt]) -> bool:
    if len(stmts) != 1:
        return False
    only = stmts[0]
    if isinstance(only, ast.Pass):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    if isinstance(only, ast.Raise):
        exc = only.exc
        if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
            return True
        if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) and exc.func.id == "NotImplementedError":
            return True
    return False


def _direct_function_traits(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, bool, bool]:
    """Return `(has_yield, has_non_none_return, has_only_none_return)` for direct function body."""
    has_yield = False
    has_return = False
    has_non_none_return = False

    stack: list[ast.AST] = list(fn.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(cur, (ast.Yield, ast.YieldFrom)):
            has_yield = True
        elif isinstance(cur, ast.Return):
            has_return = True
            if cur.value is not None and not (isinstance(cur.value, ast.Constant) and cur.value.value is None):
                has_non_none_return = True
        stack.extend(ast.iter_child_nodes(cur))

    return has_yield, has_non_none_return, (has_return and not has_non_none_return)


def _try_splice_python(source_bytes: bytes, start: int, end: int, replacement: bytes) -> bytes | None:
    mutated = source_bytes[:start] + replacement + source_bytes[end:]
    if mutated == source_bytes:
        return None
    try:
        ast.parse(mutated.decode("utf-8"))
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return None
    return mutated


def _is_string_or_bytes_node(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    return False


def _flip_py_compare_bytes(segment: bytes, op: ast.cmpop) -> tuple[bytes, str] | None:
    """Replace the comparison operator inside `segment` (skipping `# ...` comments)."""
    code_only = _mask_py_comments(segment)
    mapping: list[tuple[type[ast.cmpop], bytes, bytes, str]] = [
        (ast.Eq, b"==", b"!=", "== -> !="),
        (ast.NotEq, b"!=", b"==", "!= -> =="),
        (ast.LtE, b"<=", b">", "<= -> >"),
        (ast.GtE, b">=", b"<", ">= -> <"),
        (ast.Lt, b"<", b">=", "< -> >="),
        (ast.Gt, b">", b"<=", "> -> <="),
    ]
    for cls, src_op, dst_op, label in mapping:
        if isinstance(op, cls):
            idx = code_only.find(src_op)
            if idx >= 0:
                return segment[:idx] + dst_op + segment[idx + len(src_op) :], label
            return None
    if isinstance(op, ast.IsNot):
        m = re.search(rb"\bis\s+not\b", code_only)
        if m:
            return segment[: m.start()] + b"is" + segment[m.end() :], "is not -> is"
    elif isinstance(op, ast.Is):
        m = re.search(rb"\bis\b", code_only)
        if m:
            return segment[: m.start()] + b"is not" + segment[m.end() :], "is -> is not"
    elif isinstance(op, ast.NotIn):
        m = re.search(rb"\bnot\s+in\b", code_only)
        if m:
            return segment[: m.start()] + b"in" + segment[m.end() :], "not in -> in"
    elif isinstance(op, ast.In):
        m = re.search(rb"\bin\b", code_only)
        if m:
            return segment[: m.start()] + b"not in" + segment[m.end() :], "in -> not in"
    return None


def generate_python_mutants(
    file_rel: str,
    source: str,
    *,
    target_lines: set[int] | None = None,
    mode: str = "all",
) -> list[MutantSpec]:
    """Generate syntax-validated Python AST surgical mutants for a production file."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    source_bytes = source.encode("utf-8")
    total_len = len(source_bytes)
    line_starts = _line_byte_offsets(source_bytes)
    raw_lines = source_bytes.splitlines()

    def line_opted_out(lineno: int) -> bool:
        if 1 <= lineno <= len(raw_lines):
            return bool(_NO_SABOTAGE_RE.search(raw_lines[lineno - 1].decode("utf-8", errors="replace")))
        return False

    def line_in_scope(lineno: int, end_lineno: int | None = None) -> bool:
        if target_lines is None:
            return True
        hi = end_lineno if end_lineno is not None else lineno
        return any(lineno <= ln <= hi for ln in target_lines)

    specs: list[MutantSpec] = []
    seen_payloads: set[bytes] = set()
    single_stmt_lobotomy_lines: set[int] = set()

    def add_mutant(
        operator: str,
        line: int,
        symbol: str,
        description: str,
        start: int,
        end: int,
        replacement: bytes,
        priority: int,
    ) -> bool:
        if line_opted_out(line):
            return False
        mutated = _try_splice_python(source_bytes, start, end, replacement)
        if mutated is None or mutated in seen_payloads:
            return False
        seen_payloads.add(mutated)
        before_txt = source_bytes[start:end].decode("utf-8", errors="replace")
        after_txt = replacement.decode("utf-8", errors="replace")
        specs.append(
            MutantSpec(
                mutant_id="",
                operator=operator,
                file=file_rel,
                line=line,
                symbol=symbol,
                language="python",
                description=description,
                diff_preview=_make_diff_preview(file_rel, line, before_txt, after_txt),
                priority=priority,
                mutated_bytes=mutated,
            )
        )
        return True

    def visit_block(stmts: Sequence[ast.stmt], symbol: str, *, in_class: bool = False) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                visit_block(stmt.body, stmt.name, in_class=True)
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_sym = f"{symbol}.{stmt.name}" if in_class and symbol != "<module>" else stmt.name
                _process_function(stmt, fn_sym)
                continue
            if mode != "lobotomy":
                _visit_stmt_surgical(stmt, symbol)

    def _process_function(fn: ast.FunctionDef | ast.AsyncFunctionDef, fn_sym: str) -> None:
        if _is_abstract_or_overload(fn):
            return
        body = list(fn.body)
        if body and _is_docstring_stmt(body[0]):
            body = body[1:]
        if not body or _is_placeholder_body(body):
            return

        fn_end = fn.end_lineno or fn.lineno
        if line_in_scope(fn.lineno, fn_end) and not line_opted_out(fn.lineno):
            first_node = _stmt_start_node(body[0])
            first_span = _node_byte_span(first_node, line_starts, total_len)
            last_span = _node_byte_span(body[-1], line_starts, total_len)
            if first_span is not None and last_span is not None:
                first_lineno = getattr(first_node, "lineno", body[0].lineno)
                first_col = getattr(first_node, "col_offset", body[0].col_offset)
                indent_bytes = b" " * first_col
                line_start_byte = line_starts[first_lineno - 1]
                prefix = source_bytes[line_start_byte : first_span[0]]
                if prefix.strip() == b"":
                    indent_bytes = prefix
                has_yield, has_non_none_ret, has_only_none_ret = _direct_function_traits(fn)
                if has_yield:
                    if first_lineno == fn.lineno:
                        repl = b"return; yield"
                    else:
                        repl = b"return\n" + indent_bytes + b"yield"
                    desc = f"gutted generator `{fn_sym}()` to empty yield"
                elif fn.name == "__init__" or (not has_non_none_ret and not has_only_none_ret):
                    repl = b"pass"
                    desc = f"gutted body of `{fn_sym}()` to `pass`"
                elif has_only_none_ret:
                    repl = b'return "__SLOPGATE_LOBOTOMY__"'
                    desc = f"gutted body of `{fn_sym}()` to sentinel return"
                else:
                    repl = b"return None"
                    desc = f"gutted body of `{fn_sym}()` to `return None`"

                if add_mutant(
                    "S1-LOBOTOMY",
                    fn.lineno,
                    fn_sym,
                    desc,
                    first_span[0],
                    last_span[1],
                    repl,
                    priority=1,
                ):
                    if len(body) == 1 and isinstance(body[0], ast.Return):
                        single_stmt_lobotomy_lines.add(body[0].lineno)

        if mode != "lobotomy":
            for inner_stmt in body:
                _visit_stmt_surgical(inner_stmt, fn_sym)

    def _visit_expr_surgical(expr: ast.AST, symbol: str) -> None:
        if isinstance(expr, ast.Lambda):
            return
        line = getattr(expr, "lineno", 0)
        end_line = getattr(expr, "end_lineno", line)

        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and line_in_scope(line, end_line):
            left_span = _node_byte_span(expr.left, line_starts, total_len)
            right_span = _node_byte_span(expr.comparators[0], line_starts, total_len)
            if left_span is not None and right_span is not None and left_span[1] < right_span[0]:
                mid_bytes = source_bytes[left_span[1] : right_span[0]]
                flipped = _flip_py_compare_bytes(mid_bytes, expr.ops[0])
                if flipped is not None:
                    new_mid, op_label = flipped
                    add_mutant(
                        "S4-FLIP-COMPARE",
                        line,
                        symbol,
                        f"flipped comparison ({op_label}) in `{symbol}`",
                        left_span[1],
                        right_span[0],
                        new_mid,
                        priority=4,
                    )

        elif isinstance(expr, ast.BoolOp) and len(expr.values) >= 2 and line_in_scope(line, end_line):
            s0 = _node_byte_span(expr.values[0], line_starts, total_len)
            s1 = _node_byte_span(expr.values[1], line_starts, total_len)
            if s0 is not None and s1 is not None and s0[1] < s1[0]:
                mid = source_bytes[s0[1] : s1[0]]
                mid_code = _mask_py_comments(mid)
                if isinstance(expr.op, ast.And):
                    m = re.search(rb"\band\b", mid_code)
                    if m:
                        new_mid = mid[: m.start()] + b"or" + mid[m.end() :]
                        add_mutant(
                            "S5-FLIP-LOGIC",
                            line,
                            symbol,
                            f"flipped boolean `and` -> `or` in `{symbol}`",
                            s0[1],
                            s1[0],
                            new_mid,
                            priority=5,
                        )
                elif isinstance(expr.op, ast.Or):
                    m = re.search(rb"\bor\b", mid_code)
                    if m:
                        new_mid = mid[: m.start()] + b"and" + mid[m.end() :]
                        add_mutant(
                            "S5-FLIP-LOGIC",
                            line,
                            symbol,
                            f"flipped boolean `or` -> `and` in `{symbol}`",
                            s0[1],
                            s1[0],
                            new_mid,
                            priority=5,
                        )

        elif isinstance(expr, ast.Constant) and type(expr.value) is bool and line_in_scope(line, end_line):
            span = _node_byte_span(expr, line_starts, total_len)
            if span is not None:
                repl = b"False" if expr.value else b"True"
                add_mutant(
                    "S5-FLIP-LOGIC",
                    line,
                    symbol,
                    f"flipped boolean `{expr.value}` -> `{not expr.value}` in `{symbol}`",
                    span[0],
                    span[1],
                    repl,
                    priority=5,
                )

        elif isinstance(expr, ast.BinOp) and line_in_scope(line, end_line):
            if not (_is_string_or_bytes_node(expr.left) or _is_string_or_bytes_node(expr.right)):
                ls = _node_byte_span(expr.left, line_starts, total_len)
                rs = _node_byte_span(expr.right, line_starts, total_len)
                if ls is not None and rs is not None and ls[1] < rs[0]:
                    mid = source_bytes[ls[1] : rs[0]]
                    mid_code = _mask_py_comments(mid)
                    arith_map: list[tuple[type[ast.operator], bytes, bytes, str]] = [
                        (ast.Add, b"+", b"-", "+ -> -"),
                        (ast.Sub, b"-", b"+", "- -> +"),
                        (ast.Mult, b"*", b"/", "* -> /"),
                        (ast.Div, b"/", b"*", "/ -> *"),
                    ]
                    for op_cls, src_b, dst_b, lbl in arith_map:
                        if isinstance(expr.op, op_cls):
                            idx = mid_code.find(src_b)
                            if idx >= 0:
                                new_mid = mid[:idx] + dst_b + mid[idx + len(src_b) :]
                                add_mutant(
                                    "S7-BREAK-ARITH",
                                    line,
                                    symbol,
                                    f"mutated arithmetic ({lbl}) in `{symbol}`",
                                    ls[1],
                                    rs[0],
                                    new_mid,
                                    priority=7,
                                )
                            break

        for child in ast.iter_child_nodes(expr):
            _visit_expr_surgical(child, symbol)

    def _visit_stmt_surgical(stmt: ast.stmt, symbol: str) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _process_function(stmt, f"{symbol}.{stmt.name}" if symbol != "<module>" else stmt.name)
            return

        if isinstance(stmt, ast.ClassDef):
            visit_block(stmt.body, f"{symbol}.{stmt.name}" if symbol != "<module>" else stmt.name, in_class=True)
            return

        if isinstance(stmt, ast.If):
            if _is_main_or_type_checking_guard(stmt.test):
                return
            if line_in_scope(stmt.test.lineno, stmt.test.end_lineno):
                tspan = _node_byte_span(stmt.test, line_starts, total_len)
                if tspan is not None:
                    orig_test = source_bytes[tspan[0] : tspan[1]]
                    add_mutant(
                        "S2-NEGATE-BRANCH",
                        stmt.lineno,
                        symbol,
                        f"inverted `if` condition in `{symbol}`",
                        tspan[0],
                        tspan[1],
                        b"not (" + orig_test + b")",
                        priority=2,
                    )
            _visit_expr_surgical(stmt.test, symbol)
            for s in stmt.body:
                _visit_stmt_surgical(s, symbol)
            for s in stmt.orelse:
                _visit_stmt_surgical(s, symbol)
            return

        if isinstance(stmt, ast.Raise):
            if line_in_scope(stmt.lineno, stmt.end_lineno):
                span = _node_byte_span(stmt, line_starts, total_len)
                if span is not None:
                    add_mutant(
                        "S3-BREAK-GUARD",
                        stmt.lineno,
                        symbol,
                        f"removed `raise` validation guard in `{symbol}`",
                        span[0],
                        span[1],
                        b"pass",
                        priority=3,
                    )
            return

        if isinstance(stmt, ast.Return):
            if (
                stmt.value is not None
                and not (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
                and stmt.lineno not in single_stmt_lobotomy_lines
                and line_in_scope(stmt.lineno, stmt.end_lineno)
            ):
                span = _node_byte_span(stmt, line_starts, total_len)
                if span is not None:
                    add_mutant(
                        "S6-DROP-RETURN",
                        stmt.lineno,
                        symbol,
                        f"dropped return value (`return None`) in `{symbol}`",
                        span[0],
                        span[1],
                        b"return None",
                        priority=6,
                    )
            if stmt.value is not None:
                _visit_expr_surgical(stmt.value, symbol)
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            if isinstance(stmt, ast.While):
                _visit_expr_surgical(stmt.test, symbol)
            for s in stmt.body:
                _visit_stmt_surgical(s, symbol)
            for s in stmt.orelse:
                _visit_stmt_surgical(s, symbol)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for s in stmt.body:
                _visit_stmt_surgical(s, symbol)
            return

        if isinstance(stmt, (ast.Try, *_TRY_STAR_CLS)):
            for s in stmt.body:
                _visit_stmt_surgical(s, symbol)
            for handler in stmt.handlers:
                for s in handler.body:
                    _visit_stmt_surgical(s, symbol)
            for s in stmt.orelse:
                _visit_stmt_surgical(s, symbol)
            for s in stmt.finalbody:
                _visit_stmt_surgical(s, symbol)
            return

        if _MATCH_CLS and isinstance(stmt, _MATCH_CLS):
            for case in getattr(stmt, "cases", ()):
                if getattr(case, "guard", None) is not None:
                    _visit_expr_surgical(case.guard, symbol)
                for s in getattr(case, "body", ()):
                    _visit_stmt_surgical(s, symbol)
            return

        if isinstance(stmt, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            val = getattr(stmt, "value", None)
            if val is not None:
                _visit_expr_surgical(val, symbol)
            return

        if isinstance(stmt, ast.Expr) and not _is_docstring_stmt(stmt):
            _visit_expr_surgical(stmt.value, symbol)

    visit_block(tree.body, "<module>")
    return specs


def _find_matching_delim(tokens: Sequence[JsToken], open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching delimiter while respecting template-literal `${` interpolation braces."""
    depth = 0
    for idx in range(open_idx, len(tokens)):
        tok = tokens[idx]
        if tok.kind == "PUNCT":
            if tok.value == open_ch or (open_ch == "{" and tok.value == "${"):
                depth += 1
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return idx
    return -1


def _skip_ts_return_type_to_body(tokens: Sequence[JsToken], start_idx: int) -> int:
    """Given token index right after `)` in a JS/TS function/method, return index of body `{` or -1."""
    n = len(tokens)
    k = start_idx
    if k >= n:
        return -1
    if tokens[k].kind == "PUNCT" and tokens[k].value == "{":
        return k
    if not (tokens[k].kind == "PUNCT" and tokens[k].value == ":"):
        return -1
    k += 1
    while k < n:
        tk = tokens[k]
        if tk.kind == "PUNCT":
            if tk.value in (";", "=>", "="):
                return -1
            if tk.value == "<":
                cg = _find_matching_delim(tokens, k, "<", ">")
                k = (cg + 1) if cg > k else (k + 1)
                continue
            if tk.value == "(":
                cp = _find_matching_delim(tokens, k, "(", ")")
                k = (cp + 1) if cp > k else (k + 1)
                continue
            if tk.value == "[":
                cs = _find_matching_delim(tokens, k, "[", "]")
                k = (cs + 1) if cs > k else (k + 1)
                continue
            if tk.value == "{":
                cb = _find_matching_delim(tokens, k, "{", "}")
                if (
                    cb > k
                    and cb + 1 < n
                    and tokens[cb + 1].kind == "PUNCT"
                    and tokens[cb + 1].value in ("{", "|", "&", "[")
                ):
                    k = cb + 1
                    continue
                return k
        k += 1
    return -1


def _find_js_stmt_end(tokens: Sequence[JsToken], start_idx: int) -> int:
    """Find the inclusive end token index of a JS/TS `throw` or `return` statement (depth & ASI aware)."""
    n = len(tokens)
    depth_paren = 0
    depth_brace = 0
    depth_brack = 0
    start_line = tokens[start_idx].line
    idx = start_idx + 1
    while idx < n:
        tok = tokens[idx]
        if tok.kind == "PUNCT":
            if tok.value == "(":
                depth_paren += 1
            elif tok.value == ")":
                if depth_paren == 0:
                    return -1
                depth_paren -= 1
            elif tok.value in ("{", "${"):
                depth_brace += 1
            elif tok.value == "}":
                if depth_brace == 0:
                    return idx - 1 if idx > start_idx + 1 else -1
                depth_brace -= 1
            elif tok.value == "[":
                depth_brack += 1
            elif tok.value == "]":
                if depth_brack == 0:
                    return -1
                depth_brack -= 1
            elif tok.value == ";" and depth_paren == 0 and depth_brace == 0 and depth_brack == 0:
                return idx
        elif (
            depth_paren == 0
            and depth_brace == 0
            and depth_brack == 0
            and tok.line > start_line
            and tok.kind == "IDENT"
            and tok.value in _JS_STMT_START_KEYWORDS
        ):
            # ASI statement boundary on a new line
            return idx - 1 if idx > start_idx + 1 else -1
        idx += 1
    return -1


def generate_js_ts_mutants(
    file_rel: str,
    source: str,
    *,
    target_lines: set[int] | None = None,
    mode: str = "all",
) -> list[MutantSpec]:
    """Generate lexer-aware JS/TS surgical mutants without corrupting strings/comments/regexes."""
    code_tokens, _ = tokenize_js_ts(source)
    if not code_tokens:
        return []

    line_starts = _build_line_starts(source)
    text_lines = source.splitlines()
    lang = _lang_for_ext(Path(file_rel).suffix)

    def tok_char_span(tok: JsToken) -> tuple[int, int] | None:
        if tok.line < 1 or tok.line > len(line_starts):
            return None
        start = line_starts[tok.line - 1] + (tok.col - 1)
        end = start + len(tok.value)
        if start < 0 or end > len(source) or source[start:end] != tok.value:
            return None
        return start, end

    def line_opted_out(lineno: int) -> bool:
        if 1 <= lineno <= len(text_lines):
            return bool(_NO_SABOTAGE_RE.search(text_lines[lineno - 1]))
        return False

    def line_in_scope(lineno: int, end_lineno: int | None = None) -> bool:
        if target_lines is None:
            return True
        hi = end_lineno if end_lineno is not None else lineno
        return any(lineno <= ln <= hi for ln in target_lines)

    specs: list[MutantSpec] = []
    seen_payloads: set[bytes] = set()
    n = len(code_tokens)

    def add_char_mutant(
        operator: str,
        line: int,
        symbol: str,
        description: str,
        start: int,
        end: int,
        replacement: str,
        priority: int,
    ) -> None:
        if line_opted_out(line):
            return
        mutated_str = source[:start] + replacement + source[end:]
        mutated_bytes = mutated_str.encode("utf-8")
        if mutated_str == source or mutated_bytes in seen_payloads:
            return
        seen_payloads.add(mutated_bytes)
        specs.append(
            MutantSpec(
                mutant_id="",
                operator=operator,
                file=file_rel,
                line=line,
                symbol=symbol,
                language=lang,
                description=description,
                diff_preview=_make_diff_preview(file_rel, line, source[start:end], replacement),
                priority=priority,
                mutated_bytes=mutated_bytes,
            )
        )

    # Phase 1: Function, arrow-function, and class/object method lobotomies (S1-LOBOTOMY)
    fn_spans: list[tuple[int, int, str]] = []
    i = 0
    while i < n:
        tok = code_tokens[i]
        # Pattern A: function foo(...)[: RetType] { ... }
        if tok.kind == "IDENT" and tok.value == "function":
            j = i + 1
            if j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "*":
                j += 1
            fn_name = "<anonymous>"
            if j < n and code_tokens[j].kind == "IDENT":
                fn_name = code_tokens[j].value
                j += 1
            if j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "<":
                close_g = _find_matching_delim(code_tokens, j, "<", ">")
                if close_g > j:
                    j = close_g + 1
            if j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "(":
                close_p = _find_matching_delim(code_tokens, j, "(", ")")
                if close_p > j:
                    body_open = _skip_ts_return_type_to_body(code_tokens, close_p + 1)
                    if body_open != -1:
                        close_b = _find_matching_delim(code_tokens, body_open, "{", "}")
                        if close_b > body_open + 1:
                            fn_spans.append((body_open, close_b, fn_name))
                            if line_in_scope(tok.line, code_tokens[close_b].line):
                                open_s = tok_char_span(code_tokens[body_open])
                                close_s = tok_char_span(code_tokens[close_b])
                                if open_s is not None and close_s is not None:
                                    add_char_mutant(
                                        "S1-LOBOTOMY",
                                        tok.line,
                                        fn_name,
                                        f"gutted body of `{fn_name}()` to `return undefined;`",
                                        open_s[0],
                                        close_s[1],
                                        "{ return undefined; }",
                                        priority=1,
                                    )
                            i = body_open + 1
                            continue

        # Pattern B: arrow function `(...) => { ... }`
        if tok.kind == "PUNCT" and tok.value == "=>" and i + 1 < n:
            nxt = code_tokens[i + 1]
            if nxt.kind == "PUNCT" and nxt.value == "{":
                close_b = _find_matching_delim(code_tokens, i + 1, "{", "}")
                if close_b > i + 2:
                    fn_name = "<arrow>"
                    back = i - 1
                    if back >= 0 and code_tokens[back].kind == "PUNCT" and code_tokens[back].value == ")":
                        depth = 0
                        while back >= 0:
                            if code_tokens[back].kind == "PUNCT":
                                if code_tokens[back].value == ")":
                                    depth += 1
                                elif code_tokens[back].value == "(":
                                    depth -= 1
                                    if depth == 0:
                                        break
                            back -= 1
                        back -= 1
                    if back >= 0 and code_tokens[back].kind == "IDENT" and code_tokens[back].value == "async":
                        back -= 1
                    if back >= 1 and code_tokens[back].kind == "PUNCT" and code_tokens[back].value == "=":
                        if code_tokens[back - 1].kind == "IDENT":
                            fn_name = code_tokens[back - 1].value
                    fn_spans.append((i + 1, close_b, fn_name))
                    if line_in_scope(tok.line, code_tokens[close_b].line):
                        open_s = tok_char_span(nxt)
                        close_s = tok_char_span(code_tokens[close_b])
                        if open_s is not None and close_s is not None:
                            add_char_mutant(
                                "S1-LOBOTOMY",
                                tok.line,
                                fn_name,
                                f"gutted arrow function `{fn_name}()` to `return undefined;`",
                                open_s[0],
                                close_s[1],
                                "{ return undefined; }",
                                priority=1,
                            )
                    i += 2
                    continue

        # Pattern C: class / object method `name(...)[: RetType] { ... }` (excluding constructor)
        if (
            tok.kind == "IDENT"
            and tok.value not in _JS_CONTROL_KEYWORDS
            and tok.value not in ("function", "return", "new", "typeof", "void", "delete", "throw", "await", "yield")
        ):
            prev_t = code_tokens[i - 1] if i > 0 else None
            valid_method_prefix = prev_t is None or (
                (prev_t.kind == "PUNCT" and prev_t.value in ("{", "}", ";", ",", "*"))
                or (
                    prev_t.kind == "IDENT"
                    and prev_t.value
                    in ("async", "static", "public", "private", "protected", "override", "get", "set", "readonly")
                )
            )
            if valid_method_prefix:
                j = i + 1
                if j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "<":
                    close_g = _find_matching_delim(code_tokens, j, "<", ">")
                    if close_g > j:
                        j = close_g + 1
                if j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "(":
                    close_p = _find_matching_delim(code_tokens, j, "(", ")")
                    if close_p > j:
                        body_open = _skip_ts_return_type_to_body(code_tokens, close_p + 1)
                        if body_open != -1:
                            close_b = _find_matching_delim(code_tokens, body_open, "{", "}")
                            if close_b > body_open + 1:
                                fn_spans.append((body_open, close_b, tok.value))
                                if line_in_scope(tok.line, code_tokens[close_b].line):
                                    open_s = tok_char_span(code_tokens[body_open])
                                    close_s = tok_char_span(code_tokens[close_b])
                                    if open_s is not None and close_s is not None:
                                        add_char_mutant(
                                            "S1-LOBOTOMY",
                                            tok.line,
                                            tok.value,
                                            f"gutted method `{tok.value}()` to `return undefined;`",
                                            open_s[0],
                                            close_s[1],
                                            "{ return undefined; }",
                                            priority=1,
                                        )
                                i = body_open + 1
                                continue

        i += 1

    if mode == "lobotomy":
        return specs

    def enclosing_symbol(tok_idx: int) -> str:
        chosen = "<module>"
        best_len = n + 1
        for start_idx, end_idx, name in fn_spans:
            if start_idx < tok_idx < end_idx and (end_idx - start_idx) < best_len:
                chosen = name
                best_len = end_idx - start_idx
        return chosen

    # Phase 2: Surgical JS/TS operators
    for idx, tok in enumerate(code_tokens):
        if not line_in_scope(tok.line):
            continue
        sym = enclosing_symbol(idx)
        prev_tok = code_tokens[idx - 1] if idx > 0 else None
        next_tok = code_tokens[idx + 1] if idx + 1 < n else None

        if tok.kind == "PUNCT" and tok.value in _JS_COMPARE_FLIPS:
            span = tok_char_span(tok)
            if span is not None:
                dst = _JS_COMPARE_FLIPS[tok.value]
                add_char_mutant(
                    "S4-FLIP-COMPARE",
                    tok.line,
                    sym,
                    f"flipped comparison `{tok.value}` -> `{dst}` in `{sym}`",
                    span[0],
                    span[1],
                    dst,
                    priority=4,
                )
        elif tok.kind == "PUNCT" and tok.value in _JS_LOGIC_FLIPS:
            span = tok_char_span(tok)
            if span is not None:
                dst = _JS_LOGIC_FLIPS[tok.value]
                add_char_mutant(
                    "S5-FLIP-LOGIC",
                    tok.line,
                    sym,
                    f"flipped logic `{tok.value}` -> `{dst}` in `{sym}`",
                    span[0],
                    span[1],
                    dst,
                    priority=5,
                )
        elif tok.kind == "IDENT" and tok.value in ("true", "false"):
            if prev_tok is not None and prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
                continue
            if next_tok is not None and next_tok.kind == "PUNCT" and next_tok.value == ":":
                continue
            span = tok_char_span(tok)
            if span is not None:
                dst = "false" if tok.value == "true" else "true"
                add_char_mutant(
                    "S5-FLIP-LOGIC",
                    tok.line,
                    sym,
                    f"flipped boolean `{tok.value}` -> `{dst}` in `{sym}`",
                    span[0],
                    span[1],
                    dst,
                    priority=5,
                )
        elif tok.kind == "IDENT" and tok.value == "throw":
            if prev_tok is not None and prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
                continue
            if next_tok is not None and next_tok.kind == "PUNCT" and next_tok.value == ":":
                continue
            end_idx = _find_js_stmt_end(code_tokens, idx)
            if end_idx > idx:
                s0 = tok_char_span(tok)
                s1 = tok_char_span(code_tokens[end_idx])
                if s0 is not None and s1 is not None:
                    has_semi = code_tokens[end_idx].kind == "PUNCT" and code_tokens[end_idx].value == ";"
                    repl = "/* slopgate-sabotaged */;" if has_semi else "/* slopgate-sabotaged */"
                    add_char_mutant(
                        "S3-BREAK-GUARD",
                        tok.line,
                        sym,
                        f"removed `throw` guard in `{sym}`",
                        s0[0],
                        s1[1],
                        repl,
                        priority=3,
                    )
        elif tok.kind == "IDENT" and tok.value == "return":
            if prev_tok is not None and prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
                continue
            if next_tok is not None and next_tok.kind == "PUNCT" and next_tok.value in (":", ";", "}"):
                continue
            if next_tok is None or next_tok.line > tok.line:
                continue
            if next_tok.kind == "IDENT" and next_tok.value in ("undefined", "null"):
                continue
            end_idx = _find_js_stmt_end(code_tokens, idx)
            if end_idx > idx:
                s0 = tok_char_span(tok)
                s1 = tok_char_span(code_tokens[end_idx])
                if s0 is not None and s1 is not None:
                    has_semi = code_tokens[end_idx].kind == "PUNCT" and code_tokens[end_idx].value == ";"
                    repl = "return undefined;" if has_semi else "return undefined"
                    add_char_mutant(
                        "S6-DROP-RETURN",
                        tok.line,
                        sym,
                        f"dropped return value (`return undefined;`) in `{sym}`",
                        s0[0],
                        s1[1],
                        repl,
                        priority=6,
                    )

    return specs


def _parse_changed_lines_from_diff(raw_diff: str) -> dict[str, set[int]]:
    """Parse `git diff -U0` stdout into `{rel_posix: {added_or_modified_1based_lines}}` using header state."""
    changed: dict[str, set[int]] = {}
    cur_path: str | None = None
    in_header = False
    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            cur_path = None
            in_header = True
            continue
        if in_header and line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                cur_path = None
                continue
            cleaned = _clean_git_path(target)
            if cleaned.startswith("b/"):
                cleaned = cleaned[2:]
            cur_path = cleaned
            changed.setdefault(cur_path, set())
            continue
        if line.startswith("@@"):
            in_header = False
            if cur_path is not None:
                m = _HUNK_ADDED_RE.match(line)
                if m:
                    start = int(m.group(1))
                    count = int(m.group(2)) if m.group(2) is not None else 1
                    if count > 0:
                        changed[cur_path].update(range(start, start + count))
    return changed


def _collect_git_diff_batched(
    git_root: Path,
    base_args: Sequence[str],
    rel_paths: Sequence[str],
) -> str:
    chunks: list[str] = []
    for offset in range(0, len(rel_paths), _DIFF_BATCH_SIZE):
        batch = rel_paths[offset : offset + _DIFF_BATCH_SIZE]
        if len(base_args) == 1 and not base_args[0].startswith("-"):
            cmd = ["-c", "diff.noprefix=false", "diff", "-U0", "--no-color", "--end-of-options", base_args[0], "--", *batch]
        else:
            cmd = ["-c", "diff.noprefix=false", "diff", *base_args, "-U0", "--no-color", "--", *batch]
        proc = _run_git(cmd, cwd=git_root)
        if proc is not None and proc.returncode == 0 and proc.stdout:
            chunks.append(proc.stdout)
    return "\n".join(chunks)


def collect_sabotage_targets(
    root: Path,
    targets: Sequence[Path],
    *,
    diff_only: bool = False,
    diff_base: str | None = None,
) -> tuple[dict[Path, set[int] | None], str]:
    """Resolve production files and eligible 1-based lines to sabotage."""
    safe_base = _validate_diff_base(diff_base)
    root_resolved = root.resolve()
    git_root = find_git_root(root_resolved)

    explicit_files: set[Path] = set()
    explicit_dirs: list[Path] = []
    for t in targets:
        rp = t.resolve()
        if not rp.is_relative_to(root_resolved):
            raise ValueError(f"Target path `{rp}` is outside repository root `{root_resolved}`")
        if rp.is_file():
            explicit_files.add(rp)
        elif rp.is_dir() and rp != root_resolved:
            explicit_dirs.append(rp)

    def _matches_explicit_scope(fp: Path) -> bool:
        if not explicit_files and not explicit_dirs:
            return True
        if fp in explicit_files:
            return True
        return any(fp.is_relative_to(d) for d in explicit_dirs)

    use_git_diff = diff_only or safe_base is not None
    if use_git_diff:
        if git_root is None:
            raise ValueError(f"Git repository not found for diff-scoped sabotage at `{root_resolved}`")
        if safe_base is not None:
            # Fail-closed when an explicit diff-base cannot be resolved (e.g. shallow clone)
            probe = _run_git(["diff", "--name-status", "--end-of-options", safe_base], cwd=git_root)
            if probe is None or probe.returncode != 0:
                detail = (probe.stderr.strip() if probe is not None else "git unavailable")[:160]
                raise ValueError(f"Invalid or unreachable git diff-base `{safe_base}`: {detail}")
        entries, base_args = _collect_name_status_with_base(git_root, diff_base=safe_base)
        changed_prod_rels: list[str] = []
        for status, new_path, _ in entries:
            if status.startswith("D"):
                continue
            if is_any_test_file(new_path):
                continue
            if Path(new_path).suffix.lower() not in SUPPORTED_SABOTAGE_EXTS:
                continue
            changed_prod_rels.append(new_path)

        line_map: dict[Path, set[int] | None] = {}
        if changed_prod_rels:
            raw_diff = _collect_git_diff_batched(git_root, base_args, changed_prod_rels)
            parsed = _parse_changed_lines_from_diff(raw_diff)
            for rel, lines in parsed.items():
                if not lines:
                    continue
                fp = (git_root / rel).resolve()
                if not fp.is_file() or not fp.is_relative_to(root_resolved):
                    continue
                if not _matches_explicit_scope(fp):
                    continue
                line_map[fp] = lines

        # Also include untracked new production source files when diffing working tree
        if safe_base is None:
            proc_untracked = _run_git(["ls-files", "--others", "--exclude-standard"], cwd=git_root)
            if proc_untracked is not None and proc_untracked.returncode == 0:
                for raw_rel in proc_untracked.stdout.splitlines():
                    rel = _clean_git_path(raw_rel)
                    if not rel or is_any_test_file(rel):
                        continue
                    if Path(rel).suffix.lower() not in SUPPORTED_SABOTAGE_EXTS:
                        continue
                    fp = (git_root / rel).resolve()
                    if not fp.is_file() or not fp.is_relative_to(root_resolved):
                        continue
                    if not _matches_explicit_scope(fp):
                        continue
                    line_map.setdefault(fp, None)

        return line_map, "git-diff"

    # Explicit target files or directories
    _, all_files = collect_files(targets)
    explicit_map: dict[Path, set[int] | None] = {}
    for fp in all_files:
        if fp.suffix.lower() not in SUPPORTED_SABOTAGE_EXTS:
            continue
        rel = _rel_posix_strict(fp, root_resolved)
        if rel is None or is_any_test_file(rel):
            continue
        explicit_map[fp] = None
    return explicit_map, "explicit"


def _select_mutants(candidates: Sequence[MutantSpec], max_mutants: int) -> list[MutantSpec]:
    """Deterministically rank mutants: all lobotomies first, then round-robin across files."""
    if max_mutants <= 0:
        return []
    ordered = sorted(candidates, key=lambda m: (m.priority, m.file, m.line, m.operator, m.description))
    lobotomies = [m for m in ordered if m.operator == "S1-LOBOTOMY"]
    surgical = [m for m in ordered if m.operator != "S1-LOBOTOMY"]

    selected: list[MutantSpec] = []
    for m in lobotomies:
        if len(selected) >= max_mutants:
            break
        selected.append(m)

    if len(selected) < max_mutants and surgical:
        by_file: dict[str, list[MutantSpec]] = {}
        for m in surgical:
            by_file.setdefault(m.file, []).append(m)
        file_keys = sorted(by_file.keys())
        idx_map = {fk: 0 for fk in file_keys}
        while len(selected) < max_mutants:
            progressed = False
            for fk in file_keys:
                pos = idx_map[fk]
                bucket = by_file[fk]
                if pos < len(bucket):
                    selected.append(bucket[pos])
                    idx_map[fk] = pos + 1
                    progressed = True
                    if len(selected) >= max_mutants:
                        break
            if not progressed:
                break

    numbered: list[MutantSpec] = []
    for idx, m in enumerate(selected, start=1):
        numbered.append(
            MutantSpec(
                mutant_id=f"M{idx:02d}",
                operator=m.operator,
                file=m.file,
                line=m.line,
                symbol=m.symbol,
                language=m.language,
                description=m.description,
                diff_preview=m.diff_preview,
                priority=m.priority,
                mutated_bytes=m.mutated_bytes,
            )
        )
    return numbered


def _link_directory_safe(src_dir: Path, dst_dir: Path) -> bool:
    """Create a directory junction (Windows) or symlink (POSIX) to avoid copying heavy dep dirs."""
    try:
        real_src = Path(os.path.realpath(str(src_dir)))
        if not real_src.is_dir():
            return False
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(real_src), str(dst_dir))
            return True
        os.symlink(str(real_src), str(dst_dir), target_is_directory=True)
        return True
    except (OSError, AttributeError):
        return False


def _has_any_reparse_or_symlink(root_dir: Path) -> bool:
    """Return True if any symlink or Windows reparse point/junction remains inside `root_dir`."""
    stack: list[str] = [str(root_dir)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            return True
                        is_junc = getattr(entry, "is_junction", None)
                        if is_junc is not None and is_junc():
                            return True
                        st = entry.stat(follow_symlinks=False)
                        if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                            return True
                        if stat.S_ISLNK(st.st_mode):
                            return True
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(entry.path)
                    except OSError:
                        return True
        except OSError:
            return True
    return False


class _ShadowWorkspace:
    """Ephemeral isolated copy of a repository with fail-safe junction/symlink cleanup."""

    def __init__(self, source_root: Path, slot_id: int) -> None:
        self.source_root = source_root.resolve()
        self.root = Path(tempfile.mkdtemp(prefix=f"slopgate_sab_{slot_id}_")).resolve()
        self._linked_dirs: list[Path] = []
        try:
            self._populate()
        except BaseException:
            self.cleanup()
            raise

    def _populate(self) -> None:
        stack: list[tuple[Path, Path]] = [(self.source_root, self.root)]
        while stack:
            cur_src, cur_dst = stack.pop()
            try:
                entries = list(os.scandir(cur_src))
            except OSError:
                continue
            for entry in entries:
                name = entry.name
                src_p = Path(entry.path)
                dst_p = cur_dst / name

                # Allow read-only dep folders even when the host dir itself is a symlink/junction (e.g. pnpm/shared venv)
                if name in SHADOW_LINK_DIRS:
                    if _link_directory_safe(src_p, dst_p):
                        self._linked_dirs.append(dst_p)
                    continue

                mode = _safe_entry_mode(entry)
                if mode is None:
                    continue
                if stat.S_ISDIR(mode):
                    if name in SHADOW_SKIP_DIRS:
                        continue
                    dst_p.mkdir(parents=True, exist_ok=True)
                    stack.append((src_p, dst_p))
                elif stat.S_ISREG(mode):
                    try:
                        shutil.copy2(src_p, dst_p)
                    except OSError:
                        continue

    def cleanup(self) -> None:
        # Unlink all directory junctions/symlinks FIRST; abort rmtree if ANY link survives (Win32 Py3.10 safety!)
        unlink_failed = False
        remaining: list[Path] = []
        for link_p in reversed(self._linked_dirs):
            if not os.path.lexists(link_p):
                continue
            try:
                if os.name == "nt":
                    os.rmdir(link_p)
                else:
                    os.unlink(link_p)
            except OSError as exc:
                unlink_failed = True
                remaining.append(link_p)
                sys.stderr.write(f"[slopgate-sabotage] link cleanup warning for {link_p}: {exc}\n")
            if os.path.lexists(link_p):
                unlink_failed = True
                remaining.append(link_p)
        self._linked_dirs = remaining

        if unlink_failed or _has_any_reparse_or_symlink(self.root):
            sys.stderr.write(
                f"[slopgate-sabotage] aborting rmtree for {self.root}: active symlink/junction could not be unlinked\n"
            )
            return

        def _handle_readonly(func: Any, path: str, _exc_info: Any) -> None:
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
                func(path)
            except OSError as exc:
                sys.stderr.write(f"[slopgate-sabotage] readonly cleanup warning for {path}: {exc}\n")

        try:
            shutil.rmtree(self.root, onerror=_handle_readonly)
        except OSError as exc:
            sys.stderr.write(f"[slopgate-sabotage] shadow cleanup warning for {self.root}: {exc}\n")


def _discover_python_package_roots(source_root: Path, scanned_paths: Sequence[Path]) -> list[Path]:
    """Return relative package-root directories (e.g. `src`, `lib`, `packages/a/src`) for scanned `.py` files."""
    src_root = source_root.resolve()
    rel_roots: list[Path] = []
    seen: set[Path] = set()
    for fp in scanned_paths:
        if fp.suffix.lower() != ".py":
            continue
        cur = fp.resolve().parent
        while cur != src_root and cur.is_relative_to(src_root) and (cur / "__init__.py").is_file():
            cur = cur.parent
        if cur.is_relative_to(src_root):
            rel = cur.relative_to(src_root)
            if rel not in seen:
                seen.add(rel)
                rel_roots.append(rel)
    return rel_roots


def _build_shadow_env(
    shadow_root: Path,
    *,
    source_root: Path,
    extra_rel_py_roots: Sequence[Path] = (),
    clean_env: bool,
    tmp_clean_dir: str | None,
) -> dict[str, str]:
    env = _build_clean_env(tmp_clean_dir) if (clean_env and tmp_clean_dir is not None) else os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SLOPGATE_SABOTAGE"] = "1"
    env.setdefault("PYTHONIOENCODING", "utf-8")
    py_entries: list[str] = []

    def _add_py_entry(p_str: str) -> None:
        if p_str and p_str not in py_entries:
            py_entries.append(p_str)

    for rel_r in extra_rel_py_roots:
        cand = (shadow_root / rel_r).resolve()
        if cand.is_dir():
            _add_py_entry(str(cand))
    src_dir = shadow_root / "src"
    if src_dir.is_dir():
        _add_py_entry(str(src_dir))
    _add_py_entry(str(shadow_root))

    # Remap inherited PYTHONPATH entries inside live source_root into shadow_root
    live_root_resolved = source_root.resolve()
    existing_pp = env.get("PYTHONPATH", "").strip()
    if existing_pp:
        for entry in existing_pp.split(os.pathsep):
            e_strip = entry.strip()
            if not e_strip:
                continue
            remapped = False
            try:
                ep = Path(e_strip).resolve()
                if ep == live_root_resolved or ep.is_relative_to(live_root_resolved):
                    rel_part = ep.relative_to(live_root_resolved)
                    _add_py_entry(str((shadow_root / rel_part).resolve()))
                    remapped = True
            except (OSError, ValueError):
                remapped = False
            if not remapped:
                _add_py_entry(e_strip)
    env["PYTHONPATH"] = os.pathsep.join(py_entries)
    return env


def _evaluate_shadow_run(
    exec_argv: list[str],
    shadow_root: Path,
    env: dict[str, str],
    timeout_secs: float,
) -> tuple[int, str, bool, float]:
    t0 = time.perf_counter()
    exit_code, out_s, err_s, timed_out = _run_subprocess_tree(
        exec_argv,
        cwd=shadow_root,
        env=env,
        timeout_secs=timeout_secs,
    )
    elapsed = round(time.perf_counter() - t0, 3)
    combined = (out_s + "\n" + err_s).strip()
    return exit_code, combined, timed_out, elapsed


def run_sabotage(
    targets: Sequence[Path],
    cmd: str | Sequence[str],
    *,
    cwd: Path | None = None,
    diff_only: bool = False,
    diff_base: str | None = None,
    mode: str = "all",
    max_mutants: int = 24,
    min_kill_rate: float = 0.80,
    fail_on_survivor: bool = False,
    allow_lobotomy: bool = False,
    workers: int = 2,
    clean_env: bool = False,
    min_tests: int = 1,
    timeout_secs: int = 60,
    max_total_seconds: float | None = None,
    allow_unparsed_runner: bool = False,
    allowed_root: Path | Sequence[Path] | None = None,
    proof_out: Path | None = None,
    svg_out: Path | None = None,
) -> SabotageReport:
    """Run diff-scoped adversarial sabotage in isolated shadow workspaces."""
    from slopgate.svg_card import render_sabotage_svg

    t_start = time.perf_counter()
    deadline = (t_start + float(max_total_seconds)) if max_total_seconds is not None else None
    cmd_display = _format_cmd_display(cmd)
    raw_targets = list(targets) if targets else [Path(".")]
    if cwd is not None:
        root = cwd.resolve()
        target_list = [(root / t).resolve() if not t.is_absolute() else t.resolve() for t in raw_targets]
    else:
        target_list = [t.resolve() for t in raw_targets]
        if len(target_list) == 1 and target_list[0].is_dir():
            root = target_list[0]
        else:
            git_cand = find_git_root(target_list[0])
            cwd_cand = Path.cwd().resolve()
            if git_cand is not None and all(t.is_relative_to(git_cand) for t in target_list):
                root = git_cand
            elif all(t.is_relative_to(cwd_cand) for t in target_list):
                root = cwd_cand
            else:
                dirs = [t if t.is_dir() else t.parent for t in target_list]
                try:
                    root = Path(os.path.commonpath([str(d) for d in dirs]))
                except ValueError:
                    root = dirs[0]
    target_label = ", ".join((_rel_posix_strict(t, root) or t.as_posix()) if t != root else "." for t in target_list)
    ts_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _baseline_fail(err_msg: str, *, elapsed: float = 0.0) -> SabotageReport:
        proof_sha = compute_sabotage_proof_sha256("", "BASELINE_FAILED", cmd_display, mode, 0.0, [])
        return SabotageReport(
            schema_version=SCHEMA_VERSION,
            tool_version=__version__,
            target=target_label,
            cmd=cmd_display,
            mode=mode,
            scope="git-diff" if (diff_only or diff_base is not None) else "explicit",
            timestamp_utc=ts_utc,
            verdict="BASELINE_FAILED",
            baseline_passed=False,
            baseline_seconds=elapsed,
            baseline_tests_passed=None,
            baseline_framework="unknown",
            baseline_error=err_msg,
            total_mutants=0,
            killed_count=0,
            timeout_count=0,
            survived_count=0,
            error_count=0,
            lobotomy_survived_count=0,
            kill_rate=0.0,
            min_kill_rate=min_kill_rate,
            elapsed_seconds=round(time.perf_counter() - t_start, 3),
            source_tree_sha256="",
            proof_sha256=proof_sha,
            results=[],
        )

    roots = _normalize_allowed_roots(allowed_root)
    if roots is not None and not any(root.is_relative_to(r) for r in roots):
        return _baseline_fail(f"Working directory `{root}` is outside allowed workspace root(s)")

    try:
        argv = parse_verify_command(cmd)
    except ValueError as exc:
        return _baseline_fail(str(exc))

    try:
        target_map, scope = collect_sabotage_targets(
            root,
            target_list,
            diff_only=diff_only,
            diff_base=diff_base,
        )
    except ValueError as exc:
        return _baseline_fail(str(exc))

    raw_bytes_by_rel: dict[str, bytes] = {}
    all_candidates: list[MutantSpec] = []
    scanned_paths = sorted(target_map.keys(), key=lambda p: p.as_posix())
    for fp in scanned_paths:
        rel = _rel_posix_strict(fp, root)
        if rel is None:
            continue
        try:
            raw = fp.read_bytes()
        except OSError:
            continue
        raw_bytes_by_rel[rel] = raw
        text = raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace")
        t_lines = target_map[fp]
        if fp.suffix.lower() == ".py":
            all_candidates.extend(generate_python_mutants(rel, text, target_lines=t_lines, mode=mode))
        elif fp.suffix.lower() in JS_TS_EXTENSIONS:
            all_candidates.extend(generate_js_ts_mutants(rel, text, target_lines=t_lines, mode=mode))

    tree_sha = compute_tree_sha256(
        root,
        scanned_paths,
        raw_bytes_cache={
            p: raw_bytes_by_rel[rel]
            for p in scanned_paths
            for rel in (_rel_posix_strict(p, root),)
            if rel is not None and rel in raw_bytes_by_rel
        },
    )
    selected = _select_mutants(all_candidates, max_mutants=max_mutants)
    extra_py_roots = _discover_python_package_roots(root, scanned_paths)

    if not selected:
        proof_sha = compute_sabotage_proof_sha256(tree_sha, "NO_MUTANTS", cmd_display, mode, 1.0, [])
        report = SabotageReport(
            schema_version=SCHEMA_VERSION,
            tool_version=__version__,
            target=target_label,
            cmd=cmd_display,
            mode=mode,
            scope=scope,
            timestamp_utc=ts_utc,
            verdict="NO_MUTANTS",
            baseline_passed=True,
            baseline_seconds=0.0,
            baseline_tests_passed=None,
            baseline_framework="unknown",
            baseline_error="",
            total_mutants=0,
            killed_count=0,
            timeout_count=0,
            survived_count=0,
            error_count=0,
            lobotomy_survived_count=0,
            kill_rate=1.0,
            min_kill_rate=min_kill_rate,
            elapsed_seconds=round(time.perf_counter() - t_start, 3),
            source_tree_sha256=tree_sha,
            proof_sha256=proof_sha,
            results=[],
        )
        if proof_out is not None:
            proof_out.parent.mkdir(parents=True, exist_ok=True)
            proof_out.write_text(report.to_json(indent=2) + "\n", encoding="utf-8")
        if svg_out is not None:
            svg_out.parent.mkdir(parents=True, exist_ok=True)
            svg_out.write_text(render_sabotage_svg(report), encoding="utf-8")
        return report

    tmp_clean_ctx: tempfile.TemporaryDirectory[str] | None = (
        tempfile.TemporaryDirectory(prefix="slopgate_sab_clean_") if clean_env else None
    )
    slots: list[_ShadowWorkspace] = []
    try:
        slot0 = _ShadowWorkspace(root, 0)
        slots.append(slot0)
        base_env = _build_shadow_env(
            slot0.root,
            source_root=root,
            extra_rel_py_roots=extra_py_roots,
            clean_env=clean_env,
            tmp_clean_dir=tmp_clean_ctx.name if tmp_clean_ctx is not None else None,
        )
        try:
            exec_argv = _resolve_executable(argv, base_env, cwd=slot0.root)
        except ValueError as exc:
            return _baseline_fail(str(exc))

        base_exit, base_combined, base_to, base_elapsed = _evaluate_shadow_run(
            exec_argv,
            slot0.root,
            base_env,
            timeout_secs=float(timeout_secs),
        )
        base_clean = _strip_ansi(base_combined)
        base_passed_cnt, base_fw = detect_test_summary(base_clean)

        if base_to:
            return _baseline_fail(f"Baseline test command timed out after {timeout_secs}s", elapsed=base_elapsed)
        if base_exit != 0:
            tail = base_combined[-300:] if base_combined else f"exit={base_exit}"
            return _baseline_fail(f"Baseline test command failed (exit={base_exit}): {tail}", elapsed=base_elapsed)
        if FAILED_TESTS_RE.search(base_clean):
            return _baseline_fail("Baseline exited 0 despite test failure markers in output", elapsed=base_elapsed)
        if NO_TESTS_RE.search(base_clean) or (base_passed_cnt is not None and base_passed_cnt < min_tests):
            return _baseline_fail(
                f"Baseline executed insufficient tests (passed={base_passed_cnt}, min_tests={min_tests})",
                elapsed=base_elapsed,
            )
        if base_passed_cnt is None and not allow_unparsed_runner:
            return _baseline_fail(
                "Baseline exited 0 without recognized test-runner pass count (pass --allow-unparsed-runner to override)",
                elapsed=base_elapsed,
            )

        mutant_timeout = max(5.0, min(float(timeout_secs), base_elapsed * 4.0 + 3.0))
        num_workers = max(1, min(int(workers), len(selected), 8))
        for idx in range(1, num_workers):
            slots.append(_ShadowWorkspace(root, idx))

        slot_queues: list[list[MutantSpec]] = [[] for _ in range(num_workers)]
        for idx, spec in enumerate(selected):
            slot_queues[idx % num_workers].append(spec)

        def _run_slot_worker(slot_idx: int) -> list[MutantResult]:
            ws = slots[slot_idx]
            w_env = _build_shadow_env(
                ws.root,
                source_root=root,
                extra_rel_py_roots=extra_py_roots,
                clean_env=clean_env,
                tmp_clean_dir=tmp_clean_ctx.name if tmp_clean_ctx is not None else None,
            )
            w_exec_argv = _resolve_executable(argv, w_env, cwd=ws.root)
            ws_real = Path(os.path.realpath(str(ws.root)))
            out_results: list[MutantResult] = []
            slot_corrupted = False

            for spec in slot_queues[slot_idx]:
                if slot_corrupted:
                    out_results.append(
                        MutantResult(
                            mutant_id=spec.mutant_id,
                            operator=spec.operator,
                            file=spec.file,
                            line=spec.line,
                            symbol=spec.symbol,
                            language=spec.language,
                            description=spec.description,
                            diff_preview=spec.diff_preview,
                            status="ERROR",
                            exit_code=2,
                            elapsed_seconds=0.0,
                            output_tail="Aborted: shadow slot restore failed on an earlier mutant",
                        )
                    )
                    continue

                if deadline is not None and time.perf_counter() >= deadline:
                    out_results.append(
                        MutantResult(
                            mutant_id=spec.mutant_id,
                            operator=spec.operator,
                            file=spec.file,
                            line=spec.line,
                            symbol=spec.symbol,
                            language=spec.language,
                            description=spec.description,
                            diff_preview=spec.diff_preview,
                            status="ERROR",
                            exit_code=124,
                            elapsed_seconds=0.0,
                            output_tail="Aborted: overall sabotage wall-clock budget exceeded",
                        )
                    )
                    continue

                target_file = ws.root / Path(*spec.file.split("/"))
                orig_bytes = raw_bytes_by_rel[spec.file]
                mutated_written = False
                try:
                    real_target = Path(os.path.realpath(str(target_file)))
                    if (
                        not target_file.is_file()
                        or target_file.is_symlink()
                        or not real_target.is_relative_to(ws_real)
                    ):
                        raise OSError(f"Shadow target `{spec.file}` is missing or resolves outside shadow sandbox")
                    try:
                        os.chmod(target_file, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        sys.stderr.write(f"[slopgate-sabotage] chmod skipped for {spec.file}\n")
                    target_file.write_bytes(spec.mutated_bytes)
                    mutated_written = True
                    run_timeout = mutant_timeout
                    if deadline is not None:
                        rem = max(1.0, deadline - time.perf_counter())
                        run_timeout = min(run_timeout, rem)
                    m_exit, m_combined, m_to, m_elapsed = _evaluate_shadow_run(
                        w_exec_argv,
                        ws.root,
                        w_env,
                        timeout_secs=run_timeout,
                    )
                    m_clean = _strip_ansi(m_combined)
                    if m_to:
                        status = "TIMEOUT"
                    elif m_exit != 0 or FAILED_TESTS_RE.search(m_clean):
                        status = "KILLED"
                    elif NO_TESTS_RE.search(m_clean):
                        status = "KILLED"
                    else:
                        status = "SURVIVED"
                    out_results.append(
                        MutantResult(
                            mutant_id=spec.mutant_id,
                            operator=spec.operator,
                            file=spec.file,
                            line=spec.line,
                            symbol=spec.symbol,
                            language=spec.language,
                            description=spec.description,
                            diff_preview=spec.diff_preview,
                            status=status,
                            exit_code=m_exit,
                            elapsed_seconds=m_elapsed,
                            output_tail=m_combined[-400:],
                        )
                    )
                except OSError as exc:
                    out_results.append(
                        MutantResult(
                            mutant_id=spec.mutant_id,
                            operator=spec.operator,
                            file=spec.file,
                            line=spec.line,
                            symbol=spec.symbol,
                            language=spec.language,
                            description=spec.description,
                            diff_preview=spec.diff_preview,
                            status="ERROR",
                            exit_code=2,
                            elapsed_seconds=0.0,
                            output_tail=str(exc),
                        )
                    )
                finally:
                    if mutated_written:
                        try:
                            target_file.write_bytes(orig_bytes)
                        except OSError as exc:
                            slot_corrupted = True
                            sys.stderr.write(f"[slopgate-sabotage] shadow restore failed for {spec.file}: {exc}\n")
            return out_results

        collected_results: list[MutantResult] = []
        if num_workers == 1:
            collected_results.extend(_run_slot_worker(0))
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_workers) as pool:
                futs = [pool.submit(_run_slot_worker, idx) for idx in range(num_workers)]
                for fut in futs:
                    collected_results.extend(fut.result())

        order_index = {m.mutant_id: i for i, m in enumerate(selected)}
        collected_results.sort(key=lambda r: order_index.get(r.mutant_id, 999999))

        killed_cnt = sum(1 for r in collected_results if r.status == "KILLED")
        timeout_cnt = sum(1 for r in collected_results if r.status == "TIMEOUT")
        survived_cnt = sum(1 for r in collected_results if r.status == "SURVIVED")
        error_cnt = sum(1 for r in collected_results if r.status == "ERROR")
        lobotomy_survived_cnt = sum(
            1 for r in collected_results if r.status == "SURVIVED" and r.operator == "S1-LOBOTOMY"
        )
        effective_total = killed_cnt + timeout_cnt + survived_cnt

        # Fail-closed when all mutants errored (never claim kill_rate=1.0 / PASS on unverified code!)
        if effective_total == 0 and error_cnt > 0:
            kill_rate = 0.0
            failed = True
        else:
            kill_rate = (killed_cnt + timeout_cnt) / effective_total if effective_total > 0 else 1.0
            failed = (
                (lobotomy_survived_cnt > 0 and not allow_lobotomy)
                or (fail_on_survivor and survived_cnt > 0)
                or (effective_total > 0 and kill_rate < min_kill_rate)
            )
        verdict = "FAIL" if failed else "PASS"

        res_dicts = [r.to_dict() for r in collected_results]
        proof_sha = compute_sabotage_proof_sha256(
            tree_sha,
            verdict,
            cmd_display,
            mode,
            kill_rate,
            res_dicts,
        )
        report = SabotageReport(
            schema_version=SCHEMA_VERSION,
            tool_version=__version__,
            target=target_label,
            cmd=cmd_display,
            mode=mode,
            scope=scope,
            timestamp_utc=ts_utc,
            verdict=verdict,
            baseline_passed=True,
            baseline_seconds=base_elapsed,
            baseline_tests_passed=base_passed_cnt,
            baseline_framework=base_fw,
            baseline_error="",
            total_mutants=len(collected_results),
            killed_count=killed_cnt,
            timeout_count=timeout_cnt,
            survived_count=survived_cnt,
            error_count=error_cnt,
            lobotomy_survived_count=lobotomy_survived_cnt,
            kill_rate=round(kill_rate, 4),
            min_kill_rate=min_kill_rate,
            elapsed_seconds=round(time.perf_counter() - t_start, 3),
            source_tree_sha256=tree_sha,
            proof_sha256=proof_sha,
            results=collected_results,
        )
        if proof_out is not None:
            proof_out.parent.mkdir(parents=True, exist_ok=True)
            proof_out.write_text(report.to_json(indent=2) + "\n", encoding="utf-8")
        if svg_out is not None:
            svg_out.parent.mkdir(parents=True, exist_ok=True)
            svg_out.write_text(render_sabotage_svg(report), encoding="utf-8")
        return report
    finally:
        for ws in slots:
            ws.cleanup()
        if tmp_clean_ctx is not None:
            tmp_clean_ctx.cleanup()
