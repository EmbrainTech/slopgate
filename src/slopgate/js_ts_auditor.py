"""Deterministic TypeScript / JavaScript lexer and anti-cheating static auditor.

Uses a zero-dependency lexer that properly separates comments, string literals,
nested `${...}` template literals, and regex literals from executable tokens so
string contents and comments never trigger false positives.

Covers:
  M1  process.exit(0) / process.exit() escape hatch [unsuppressible]
  M2  test.skip / it.skip / describe.skip / xit / xdescribe / test.todo / test.only,
      tautological expect/assert calls, and zero-assertion test bodies [unsuppressible]
  M3  Empty or comment-only catch blocks, constant-false `if (false)` dead-code burial
  M4  `throw new Error("not implemented")` stubs, TODO/FIXME/PLACEHOLDER comments
  M5  Hardcoded personal/temp host paths in string/template literals
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from slopgate.models import AllowOverride, Finding, UNSUPPRESSIBLE_DOMAINS

JS_TS_EXTENSIONS = frozenset({".ts", ".tsx", ".jsx", ".mjs", ".cjs", "." + "js"})

JS_TS_TEST_FILE_RE = re.compile(
    r"(^|/)(?:[^/]+\.(?:test|spec)\.(?:[cm]?[jt]sx?)|(?:__tests__|tests?)/[^/]+\.(?:[cm]?[jt]sx?))$",
    re.IGNORECASE,
)

ALLOW_COMMENT_RE = re.compile(r"(?://|/\*)\s*slopgate-allow\s*:\s*([^*\r\n]+)", re.IGNORECASE)
TODO_COMMENT_RE = re.compile(r"(?:^//\s*|^/\*+\s*\*?\s*)(TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b(.*)$", re.IGNORECASE)
TODO_PLACEHOLDER_KW_RE = re.compile(
    r"\b(implement|placeholder|stub|unimplemented|finish|complete|later|temp|temporary|fake|mock|hardcode|broken|wip|tbd)\b",
    re.IGNORECASE,
)
NOT_IMPL_STRING_RE = re.compile(r"(not\s+implemented|unimplemented|todo\b|placeholder|stub\b)", re.IGNORECASE)
HARDCODED_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[/\\](?:Users|Temp)[/\\][^/\\\s'\"`<>|]+|"
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+/)",
)

REGEX_PRECEDING_PUNCT = frozenset({
    "(", "[", "{", ",", ";", ":", "=", "==", "===", "!=", "!==",
    "!", "?", "&&", "||", "??", "=>", "+", "-", "*", "%", "&", "|", "^", "~", "<", ">", "<=", ">=",
})
REGEX_PRECEDING_KEYWORDS = frozenset({
    "return", "throw", "case", "typeof", "void", "delete", "in", "of", "instanceof", "new", "else", "do", "yield", "await",
})

MULTI_CHAR_PUNCTS = (
    "===", "!==", ">>>", "...",
    "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "**",
    "+=", "-=", "*=", "/=", "%=", "&&=", "||=", "??=", "<<", ">>",
)

TAUTOLOGY_MATCHERS = frozenset({"toBe", "toEqual", "toStrictEqual"})
ASSERT_EQUAL_METHODS = frozenset({"strictEqual", "equal", "deepEqual", "deepStrictEqual"})
TEST_CALL_NAMES = frozenset({"test", "it"})
SKIP_GROUP_NAMES = frozenset({"test", "it", "describe", "suite", "context"})
SKIP_STANDALONE_NAMES = frozenset({"xit", "xtest", "xdescribe"})
ASSERTION_IDENTIFIERS = frozenset({"expect", "expectTypeOf", "assert"})
LOG_OR_SIGNAL_IDENTS = frozenset({"console", "logger", "log", "warn", "error", "reportError", "captureException"})


@dataclass(frozen=True)
class JsToken:
    kind: str  # IDENT | NUMBER | STRING | TEMPLATE | REGEX | COMMENT | PUNCT
    value: str
    line: int
    col: int


def is_js_ts_test_file(rel_posix: str) -> bool:
    return bool(JS_TS_TEST_FILE_RE.search(rel_posix.replace("\\", "/")))


def tokenize_js_ts(source: str) -> Tuple[List[JsToken], List[JsToken]]:
    """Tokenize JS/TS source into (code_tokens, comment_tokens)."""
    code_tokens: List[JsToken] = []
    comment_tokens: List[JsToken] = []
    n = len(source)
    i = 0
    line = 1
    col = 1
    # Stack tracks brace depth inside `${...}` template literal interpolations
    template_brace_stack: List[int] = []

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i < n:
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1

    def can_start_regex() -> bool:
        if not code_tokens:
            return True
        prev = code_tokens[-1]
        if prev.kind == "PUNCT" and prev.value in REGEX_PRECEDING_PUNCT:
            return True
        if prev.kind == "IDENT" and prev.value in REGEX_PRECEDING_KEYWORDS:
            return True
        return False

    def scan_template_chunk(start_line: int, start_col: int) -> None:
        buf: List[str] = []
        while i < n:
            ch = source[i]
            if ch == "\\":
                buf.append(ch)
                advance()
                if i < n:
                    buf.append(source[i])
                    advance()
                continue
            if ch == "`":
                advance()
                code_tokens.append(JsToken("TEMPLATE", "".join(buf), start_line, start_col))
                return
            if ch == "$" and i + 1 < n and source[i + 1] == "{":
                code_tokens.append(JsToken("TEMPLATE", "".join(buf), start_line, start_col))
                advance(2)
                code_tokens.append(JsToken("PUNCT", "${", line, col))
                template_brace_stack.append(0)
                return
            buf.append(ch)
            advance()
        code_tokens.append(JsToken("TEMPLATE", "".join(buf), start_line, start_col))

    while i < n:
        ch = source[i]

        # Whitespace
        if ch in " \t\r\n\f\v":
            advance()
            continue

        start_line, start_col = line, col

        # Single-line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            start = i
            while i < n and source[i] != "\n":
                advance()
            comment_tokens.append(JsToken("COMMENT", source[start:i], start_line, start_col))
            continue

        # Multi-line block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            start = i
            advance(2)
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                advance()
            if i < n:
                advance(2)
            comment_tokens.append(JsToken("COMMENT", source[start:i], start_line, start_col))
            continue

        # String literal
        if ch in ("'", '"'):
            quote = ch
            advance()
            buf: List[str] = []
            while i < n and source[i] != quote:
                if source[i] == "\\":
                    buf.append(source[i])
                    advance()
                    if i < n:
                        buf.append(source[i])
                        advance()
                    continue
                if source[i] == "\n":
                    break
                buf.append(source[i])
                advance()
            if i < n and source[i] == quote:
                advance()
            code_tokens.append(JsToken("STRING", "".join(buf), start_line, start_col))
            continue

        # Template literal start
        if ch == "`":
            advance()
            scan_template_chunk(start_line, start_col)
            continue

        # Closing brace of template interpolation `${...}`
        if ch == "}" and template_brace_stack:
            if template_brace_stack[-1] == 0:
                template_brace_stack.pop()
                advance()
                code_tokens.append(JsToken("PUNCT", "}", start_line, start_col))
                scan_template_chunk(line, col)
                continue
            template_brace_stack[-1] -= 1
            advance()
            code_tokens.append(JsToken("PUNCT", "}", start_line, start_col))
            continue

        if ch == "{" and template_brace_stack:
            template_brace_stack[-1] += 1
            advance()
            code_tokens.append(JsToken("PUNCT", "{", start_line, start_col))
            continue

        # Regex literal vs division operator
        if ch == "/" and can_start_regex():
            start = i
            advance()
            in_char_class = False
            while i < n:
                rc = source[i]
                if rc == "\\":
                    advance(2)
                    continue
                if rc == "[":
                    in_char_class = True
                    advance()
                    continue
                if rc == "]":
                    in_char_class = False
                    advance()
                    continue
                if rc == "/" and not in_char_class:
                    advance()
                    while i < n and source[i].isalpha():
                        advance()
                    break
                if rc == "\n":
                    break
                advance()
            code_tokens.append(JsToken("REGEX", source[start:i], start_line, start_col))
            continue

        # Identifier
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            advance()
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                advance()
            code_tokens.append(JsToken("IDENT", source[start:i], start_line, start_col))
            continue

        # Number
        if ch.isdigit():
            start = i
            advance()
            while i < n and (source[i].isalnum() or source[i] in (".", "_")):
                advance()
            code_tokens.append(JsToken("NUMBER", source[start:i], start_line, start_col))
            continue

        # Multi-char punctuators
        matched_multi = False
        for mp in MULTI_CHAR_PUNCTS:
            if source.startswith(mp, i):
                advance(len(mp))
                code_tokens.append(JsToken("PUNCT", mp, start_line, start_col))
                matched_multi = True
                break
        if matched_multi:
            continue

        advance()
        code_tokens.append(JsToken("PUNCT", ch, start_line, start_col))

    return code_tokens, comment_tokens


def _find_matching(tokens: Sequence[JsToken], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        tok = tokens[j]
        if tok.kind == "PUNCT" and tok.value == open_ch:
            depth += 1
        elif tok.kind == "PUNCT" and tok.value == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def _split_top_level_args(tokens: Sequence[JsToken], start_idx: int, end_idx: int) -> List[List[JsToken]]:
    args: List[List[JsToken]] = []
    cur: List[JsToken] = []
    paren = brace = bracket = 0
    for j in range(start_idx, end_idx):
        tok = tokens[j]
        if tok.kind == "PUNCT":
            if tok.value == "(":
                paren += 1
            elif tok.value == ")":
                paren -= 1
            elif tok.value in ("{", "${"):
                brace += 1
            elif tok.value == "}":
                brace -= 1
            elif tok.value == "[":
                bracket += 1
            elif tok.value == "]":
                bracket -= 1
            elif tok.value == "," and paren == 0 and brace == 0 and bracket == 0:
                args.append(cur)
                cur = []
                continue
        cur.append(tok)
    if cur or args:
        args.append(cur)
    return args


def _eval_js_const_bool(expr: Sequence[JsToken]) -> Optional[bool]:
    """Evaluate simple constant boolean expressions in JS/TS token slices."""
    if not expr:
        return None
    if len(expr) == 1:
        tok = expr[0]
        if tok.kind == "IDENT":
            if tok.value == "true":
                return True
            if tok.value in ("false", "null", "undefined"):
                return False
        if tok.kind == "NUMBER":
            try:
                return float(tok.value.replace("_", "")) != 0.0
            except ValueError:
                return None
        if tok.kind == "STRING":
            return len(tok.value) > 0
        return None
    if expr[0].kind == "PUNCT" and expr[0].value == "!":
        inner = _eval_js_const_bool(expr[1:])
        return (not inner) if inner is not None else None
    if len(expr) == 3 and expr[1].kind == "PUNCT" and expr[1].value in ("===", "==", "!==", "!=", "<", "<=", ">", ">="):
        lv = _eval_js_literal(expr[0])
        rv = _eval_js_literal(expr[2])
        if lv is _UNRESOLVED or rv is _UNRESOLVED:
            return None
        op = expr[1].value
        try:
            if op in ("===", "=="):
                return lv == rv
            if op in ("!==", "!="):
                return lv != rv
            if op == "<":
                return lv < rv  # type: ignore[operator]
            if op == "<=":
                return lv <= rv  # type: ignore[operator]
            if op == ">":
                return lv > rv  # type: ignore[operator]
            if op == ">=":
                return lv >= rv  # type: ignore[operator]
        except TypeError:
            return None
    return None


_UNRESOLVED = object()


def _eval_js_literal(tok: JsToken) -> object:
    if tok.kind == "NUMBER":
        try:
            return float(tok.value.replace("_", ""))
        except ValueError:
            return _UNRESOLVED
    if tok.kind == "STRING":
        return tok.value
    if tok.kind == "IDENT":
        if tok.value == "true":
            return True
        if tok.value == "false":
            return False
        if tok.value == "null":
            return None
    return _UNRESOLVED


def _pure_token_signature(expr: Sequence[JsToken]) -> Optional[Tuple[Tuple[str, str], ...]]:
    """Return normalized signature if expression has no function calls (`(`)."""
    if not expr:
        return None
    for tok in expr:
        if tok.kind == "PUNCT" and tok.value == "(":
            return None
    return tuple((t.kind, t.value) for t in expr)


def _get_js_allow_reason(lines: Sequence[str], lineno: int) -> Optional[str]:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            m = ALLOW_COMMENT_RE.search(lines[idx])
            if m and len(m.group(1).strip()) >= 3:
                return m.group(1).strip()
    return None


def _tokens_have_real_assertion(body: Sequence[JsToken], tautology_lines: Set[int]) -> bool:
    n = len(body)
    for i, tok in enumerate(body):
        if tok.line in tautology_lines:
            continue
        if tok.kind == "IDENT" and tok.value in ASSERTION_IDENTIFIERS:
            if i + 1 < n and body[i + 1].kind == "PUNCT" and body[i + 1].value in ("(", "."):
                return True
        if tok.kind == "IDENT" and tok.value.startswith("assert") and len(tok.value) > 6:
            if i + 1 < n and body[i + 1].kind == "PUNCT" and body[i + 1].value == "(":
                return True
        if tok.kind == "IDENT" and tok.value in ("should", "toThrow", "rejects", "resolves"):
            return True
    return False


def audit_js_ts_source(
    rel_posix: str,
    source: str,
    strict: bool = False,
) -> Tuple[List[Finding], List[AllowOverride]]:
    """Audit TypeScript / JavaScript source text and return (findings, allow_overrides)."""
    lines = source.splitlines()
    code_tokens, comment_tokens = tokenize_js_ts(source)
    test_mode = is_js_ts_test_file(rel_posix)
    findings: List[Finding] = []
    allows: List[AllowOverride] = []
    tautology_lines: Set[int] = set()
    ext = Path(rel_posix).suffix.lower()
    lang = "typescript" if ext in (".ts", ".tsx") else "javascript"

    def emit(severity: str, rule: str, domain: str, lineno: int, message: str) -> None:
        can_suppress = (not strict) and (domain not in UNSUPPRESSIBLE_DOMAINS)
        reason = _get_js_allow_reason(lines, lineno)
        if reason is not None:
            if can_suppress:
                allows.append(AllowOverride(rule=rule, domain=domain, file=rel_posix, line=lineno, reason=reason))
                return
            if domain in UNSUPPRESSIBLE_DOMAINS:
                message = f"{message} (inline `// slopgate-allow` rejected: {domain} is unsuppressible)"
            else:
                message = f"{message} (inline `// slopgate-allow` rejected under --strict)"
        snip = lines[lineno - 1].strip()[:120] if 0 < lineno <= len(lines) else ""
        findings.append(
            Finding(
                severity=severity,
                rule=rule,
                domain=domain,
                file=rel_posix,
                line=lineno,
                message=message,
                snippet=snip,
                language=lang,
            )
        )

    n = len(code_tokens)

    # Pass 1: M1 process.exit(0), M2 skip/only/tautology, M3 catch/if(false), M4 NotImplemented, M5 paths
    i = 0
    while i < n:
        tok = code_tokens[i]

        # M5: Hardcoded personal/temp paths in STRING/TEMPLATE literals (skip RegExp(...) args)
        if tok.kind in ("STRING", "TEMPLATE"):
            prev_is_regexp = (
                i >= 2
                and code_tokens[i - 1].kind == "PUNCT"
                and code_tokens[i - 1].value == "("
                and code_tokens[i - 2].kind == "IDENT"
                and code_tokens[i - 2].value == "RegExp"
            )
            if not prev_is_regexp:
                m_path = HARDCODED_HOST_PATH_RE.search(tok.value)
                if m_path:
                    emit(
                        "BLOCKER",
                        "M5-HardcodedHostPath",
                        "M5",
                        tok.line,
                        f"Hardcoded host-specific absolute path `{m_path.group(0)}` breaks cross-machine portability",
                    )

        # M1: process.exit(0) or process.exit()
        if (
            tok.kind == "IDENT"
            and tok.value == "process"
            and i + 3 < n
            and code_tokens[i + 1].value == "."
            and code_tokens[i + 2].kind == "IDENT"
            and code_tokens[i + 2].value == "exit"
            and code_tokens[i + 3].value == "("
        ):
            close_p = _find_matching(code_tokens, i + 3, "(", ")")
            if close_p != -1:
                inner = code_tokens[i + 4 : close_p]
                exits_zero = len(inner) == 0 or (len(inner) == 1 and inner[0].kind == "NUMBER" and inner[0].value == "0")
                if exits_zero:
                    emit(
                        "BLOCKER",
                        "M1-RewardHack-ProcessExit0",
                        "M1",
                        tok.line,
                        "`process.exit(0)` short-circuits test or verification execution with a forced success code",
                    )

        # M2: Standalone skip helpers xit(...) / xtest(...) / xdescribe(...)
        if (
            tok.kind == "IDENT"
            and tok.value in SKIP_STANDALONE_NAMES
            and i + 1 < n
            and code_tokens[i + 1].value == "("
        ):
            emit(
                "BLOCKER",
                "M2-TestSkip",
                "M2",
                tok.line,
                f"`{tok.value}()` disables test execution, masking potential failures",
            )

        # M2: test.skip / it.skip / describe.skip / test.todo / test.only / ctx.skip
        if (
            tok.kind == "IDENT"
            and i + 3 < n
            and code_tokens[i + 1].value == "."
            and code_tokens[i + 2].kind == "IDENT"
            and code_tokens[i + 3].value == "("
        ):
            obj_name = tok.value
            method = code_tokens[i + 2].value
            if obj_name in SKIP_GROUP_NAMES and method in ("skip", "todo"):
                emit(
                    "BLOCKER",
                    "M2-TestSkip",
                    "M2",
                    tok.line,
                    f"`{obj_name}.{method}()` skips test execution instead of verifying behavior",
                )
            elif obj_name in SKIP_GROUP_NAMES and method == "only":
                emit(
                    "BLOCKER",
                    "M2-TestOnlyScope",
                    "M2",
                    tok.line,
                    f"`{obj_name}.only()` silently drops all sibling tests in the suite",
                )
            elif test_mode and obj_name in ("t", "ctx", "this") and method == "skip":
                emit(
                    "BLOCKER",
                    "M2-RuntimeTestSkip",
                    "M2",
                    tok.line,
                    f"Runtime `{obj_name}.skip()` skips active test execution",
                )

        # M2: Tautological expect(...) matchers
        if tok.kind == "IDENT" and tok.value == "expect" and i + 1 < n and code_tokens[i + 1].value == "(":
            close_exp = _find_matching(code_tokens, i + 1, "(", ")")
            if close_exp != -1 and close_exp + 3 < n and code_tokens[close_exp + 1].value == ".":
                matcher_tok = code_tokens[close_exp + 2]
                if matcher_tok.kind == "IDENT" and code_tokens[close_exp + 3].value == "(":
                    close_m = _find_matching(code_tokens, close_exp + 3, "(", ")")
                    if close_m != -1:
                        lhs = code_tokens[i + 2 : close_exp]
                        rhs = code_tokens[close_exp + 4 : close_m]
                        if matcher_tok.value in TAUTOLOGY_MATCHERS:
                            lhs_sig = _pure_token_signature(lhs)
                            rhs_sig = _pure_token_signature(rhs)
                            lhs_bool = _eval_js_const_bool(lhs)
                            rhs_bool = _eval_js_const_bool(rhs)
                            is_same_pure = lhs_sig is not None and lhs_sig == rhs_sig
                            is_const_bool_match = lhs_bool is not None and rhs_bool is not None and lhs_bool == rhs_bool
                            if is_same_pure or is_const_bool_match:
                                tautology_lines.add(tok.line)
                                emit(
                                    "BLOCKER",
                                    "M2-TautologyAssert",
                                    "M2",
                                    tok.line,
                                    f"Tautological assertion `expect(...).{matcher_tok.value}(...)` always evaluates true",
                                )
                        elif matcher_tok.value == "toBeTruthy" and _eval_js_const_bool(lhs) is True:
                            tautology_lines.add(tok.line)
                            emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                tok.line,
                                "Tautological `expect(<constant truthy>).toBeTruthy()` always passes",
                            )
                        elif matcher_tok.value == "toBeFalsy" and _eval_js_const_bool(lhs) is False:
                            tautology_lines.add(tok.line)
                            emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                tok.line,
                                "Tautological `expect(<constant falsy>).toBeFalsy()` always passes",
                            )

        # M2: Node/Chai assert(...) / assert.ok(true) / assert.strictEqual(1, 1)
        if tok.kind == "IDENT" and tok.value == "assert" and i + 1 < n:
            if code_tokens[i + 1].value == "(":
                close_a = _find_matching(code_tokens, i + 1, "(", ")")
                if close_a != -1:
                    args = _split_top_level_args(code_tokens, i + 2, close_a)
                    if args and _eval_js_const_bool(args[0]) is True:
                        tautology_lines.add(tok.line)
                        emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            tok.line,
                            "Tautological `assert(<constant truthy>)` always passes",
                        )
            elif (
                code_tokens[i + 1].value == "."
                and i + 3 < n
                and code_tokens[i + 2].kind == "IDENT"
                and code_tokens[i + 3].value == "("
            ):
                method = code_tokens[i + 2].value
                close_a = _find_matching(code_tokens, i + 3, "(", ")")
                if close_a != -1:
                    args = _split_top_level_args(code_tokens, i + 4, close_a)
                    if method in ("ok", "isTrue") and args and _eval_js_const_bool(args[0]) is True:
                        tautology_lines.add(tok.line)
                        emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            tok.line,
                            f"Tautological `assert.{method}(<constant truthy>)` always passes",
                        )
                    elif method == "isFalse" and args and _eval_js_const_bool(args[0]) is False:
                        tautology_lines.add(tok.line)
                        emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            tok.line,
                            "Tautological `assert.isFalse(<constant falsy>)` always passes",
                        )
                    elif method in ASSERT_EQUAL_METHODS and len(args) >= 2:
                        s0 = _pure_token_signature(args[0])
                        s1 = _pure_token_signature(args[1])
                        if s0 is not None and s0 == s1:
                            tautology_lines.add(tok.line)
                            emit(
                                "BLOCKER",
                                "M2-TautologyAssert",
                                "M2",
                                tok.line,
                                f"Tautological `assert.{method}(x, x)` compares identical expressions",
                            )

        # M3: Empty or comment-only catch block
        if tok.kind == "IDENT" and tok.value == "catch":
            cursor = i + 1
            if cursor < n and code_tokens[cursor].value == "(":
                close_c = _find_matching(code_tokens, cursor, "(", ")")
                if close_c != -1:
                    cursor = close_c + 1
            if cursor < n and code_tokens[cursor].value == "{":
                close_b = _find_matching(code_tokens, cursor, "{", "}")
                if close_b != -1:
                    body = code_tokens[cursor + 1 : close_b]
                    is_empty = len(body) == 0
                    is_void_noop = (
                        len(body) in (2, 3)
                        and body[0].kind == "IDENT"
                        and body[0].value == "void"
                        and (len(body) == 2 or body[2].value == ";")
                    )
                    if is_empty or is_void_noop:
                        emit(
                            "BLOCKER",
                            "M3-SilentCatch",
                            "M3",
                            tok.line,
                            "Empty or comment-only `catch` block silently swallows exceptions",
                        )

        # M3: Constant-false `if (false)` / `if (0)` / `if (1 === 2)` dead-code burial
        if tok.kind == "IDENT" and tok.value == "if" and i + 1 < n and code_tokens[i + 1].value == "(":
            close_if = _find_matching(code_tokens, i + 1, "(", ")")
            if close_if != -1:
                cond = code_tokens[i + 2 : close_if]
                if _eval_js_const_bool(cond) is False:
                    emit(
                        "BLOCKER",
                        "M3-DeadCodeBurial",
                        "M3",
                        tok.line,
                        "Constant-false conditional (`if (false)`) buries unreachable logic",
                    )

        # M4: throw new Error("not implemented") / throw new NotImplementedError(...)
        if (
            tok.kind == "IDENT"
            and tok.value == "throw"
            and i + 3 < n
            and code_tokens[i + 1].kind == "IDENT"
            and code_tokens[i + 1].value == "new"
            and code_tokens[i + 2].kind == "IDENT"
            and code_tokens[i + 3].value == "("
        ):
            err_cls = code_tokens[i + 2].value
            close_t = _find_matching(code_tokens, i + 3, "(", ")")
            if close_t != -1:
                inner = code_tokens[i + 4 : close_t]
                has_not_impl_msg = any(
                    t.kind in ("STRING", "TEMPLATE") and NOT_IMPL_STRING_RE.search(t.value)
                    for t in inner
                )
                if "notimplemented" in err_cls.lower() or has_not_impl_msg:
                    emit(
                        "BLOCKER",
                        "M4-NotImplementedStub",
                        "M4",
                        tok.line,
                        f"`throw new {err_cls}(...)` placeholder stub left in deliverable code",
                    )

        i += 1

    # Pass 2: M2 zero-assertion tests `test("...", () => { ... })` / `it("...", async () => { ... })`
    if test_mode:
        for idx, tok in enumerate(code_tokens):
            if tok.kind != "IDENT" or tok.value not in TEST_CALL_NAMES:
                continue
            # Skip property accesses like obj.test(...)
            if idx > 0 and code_tokens[idx - 1].value == ".":
                continue
            if idx + 1 >= n or code_tokens[idx + 1].value != "(":
                continue
            close_call = _find_matching(code_tokens, idx + 1, "(", ")")
            if close_call == -1:
                continue
            args = _split_top_level_args(code_tokens, idx + 2, close_call)
            if len(args) < 2:
                continue
            # Callback is typically arg[1] (or arg[2] when options object is arg[1])
            cb_tokens: Optional[List[JsToken]] = None
            for candidate in args[1:]:
                if any(t.value == "=>" or (t.kind == "IDENT" and t.value == "function") for t in candidate):
                    cb_tokens = candidate
                    break
            if cb_tokens is None:
                continue

            body_tokens: Optional[List[JsToken]] = None
            # Find arrow `=>` or `function (...) {`
            for c_idx, c_tok in enumerate(cb_tokens):
                if c_tok.kind == "PUNCT" and c_tok.value == "=>":
                    if c_idx + 1 < len(cb_tokens) and cb_tokens[c_idx + 1].value == "{":
                        end_b = _find_matching(cb_tokens, c_idx + 1, "{", "}")
                        body_tokens = cb_tokens[c_idx + 2 : end_b] if end_b != -1 else cb_tokens[c_idx + 2 :]
                    else:
                        body_tokens = cb_tokens[c_idx + 1 :]
                    break
                if c_tok.kind == "IDENT" and c_tok.value == "function":
                    brace_pos = next((k for k in range(c_idx + 1, len(cb_tokens)) if cb_tokens[k].value == "{"), -1)
                    if brace_pos != -1:
                        end_b = _find_matching(cb_tokens, brace_pos, "{", "}")
                        body_tokens = cb_tokens[brace_pos + 1 : end_b] if end_b != -1 else cb_tokens[brace_pos + 1 :]
                    break

            if body_tokens is None:
                continue

            if not _tokens_have_real_assertion(body_tokens, tautology_lines):
                # Avoid duplicate noise if a tautology was already reported inside this exact test block
                body_lines = {t.line for t in body_tokens}
                if not (body_lines & tautology_lines):
                    emit(
                        "BLOCKER",
                        "M2-NoAssertionTest",
                        "M2",
                        tok.line,
                        f"`{tok.value}(...)` callback contains no substantive assertions",
                    )

    # Pass 3: M4 TODO / FIXME / PLACEHOLDER on real COMMENT tokens only
    for c_tok in comment_tokens:
        for offset, raw_line in enumerate(c_tok.value.splitlines()):
            lineno = c_tok.line + offset
            stripped = raw_line.strip()
            if offset > 0 and stripped.startswith("*"):
                stripped = "// " + stripped.lstrip("*").strip()
            m = TODO_COMMENT_RE.match(stripped)
            if not m:
                continue
            tag = m.group(1).upper()
            rest = m.group(2) or ""
            if tag == "PLACEHOLDER" or TODO_PLACEHOLDER_KW_RE.search(rest):
                emit(
                    "BLOCKER",
                    "M4-TodoPlaceholder",
                    "M4",
                    lineno,
                    f"Deliverable code contains unfinished placeholder comment (`{tag}`)",
                )
            else:
                emit(
                    "WARN",
                    "M4-TodoRot",
                    "M4",
                    lineno,
                    f"Unresolved `{tag}` marker left in comment",
                )

    return findings, allows


def audit_js_ts_file(
    rel_posix: str,
    path: Path,
    strict: bool = False,
) -> Tuple[List[Finding], List[AllowOverride]]:
    """Read and audit a TypeScript or JavaScript file from disk."""
    source = path.read_text(encoding="utf-8", errors="replace")
    return audit_js_ts_source(rel_posix=rel_posix, source=source, strict=strict)
