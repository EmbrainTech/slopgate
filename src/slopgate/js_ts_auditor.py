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

import math
import re
import unicodedata
from bisect import bisect_right
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from slopgate.models import UNSUPPRESSIBLE_DOMAINS, AllowOverride, Finding

JS_TS_EXTENSIONS = frozenset({".ts", ".tsx", ".jsx", ".mjs", ".cjs", "." + "js"})

JS_TS_TEST_FILE_RE = re.compile(
    r"(^|/)(?:[^/]+\.(?:test|spec)\.(?:[cm]?[jt]sx?)|(?:__tests__|tests?)/[^/]+\.(?:[cm]?[jt]sx?))$",
    re.IGNORECASE,
)

ALLOW_COMMENT_RE = re.compile(r"(?://|/\*)\s*slopgate-allow\s*:\s*([^*\r\n]+)", re.IGNORECASE)
TODO_COMMENT_RE = re.compile(r"(?:^//\s*|^/\*+\s*\*?\s*)(TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b(.*)$", re.IGNORECASE)
_TODO_FAST_RE = re.compile(r"\b(?:TODO|FIXME|XXX|HACK|PLACEHOLDER|TBD)\b", re.IGNORECASE)
TODO_PLACEHOLDER_KW_RE = re.compile(
    r"\b(implement|placeholder|stub|unimplemented|finish|complete|later|temp|temporary|fake|mock|hardcode|broken|wip|tbd)\b",
    re.IGNORECASE,
)
NOT_IMPL_STRING_RE = re.compile(r"(not\s+implemented|unimplemented|todo\b|placeholder|stub\b)", re.IGNORECASE)
HARDCODED_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:(?:/|\\{1,2})(?i:Users|Temp)(?:/|\\{1,2})[^/\\\s'\"`<>|]+|"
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
NEGATED_TAUTOLOGY_MATCHERS = frozenset({"toBe", "toEqual", "toStrictEqual"})
ASSERT_EQUAL_METHODS = frozenset({"strictEqual", "equal", "deepEqual", "deepStrictEqual"})
ASSERT_NOT_EQUAL_METHODS = frozenset({"notStrictEqual", "notEqual", "notDeepEqual", "notDeepStrictEqual"})
TEST_CALL_NAMES = frozenset({"test", "it"})
SKIP_GROUP_NAMES = frozenset({"test", "it", "describe", "suite", "context"})
SKIP_STANDALONE_NAMES = frozenset({"xit", "xtest", "xdescribe"})
SKIP_MODIFIER_CHAINS = frozenset({"each", "concurrent", "sequential", "fails", "for"})
SKIP_TARGET_METHODS = frozenset({"skip", "todo", "fixme", "only"})
ASSERTION_IDENTIFIERS = frozenset({"expect", "expectTypeOf", "assert"})
LOG_OR_SIGNAL_IDENTS = frozenset({"console", "logger", "log", "warn", "error", "reportError", "captureException"})
_JS_STR_ESC_RE = re.compile(
    r"\\(?:\r\n|[\r\n\u2028\u2029]|u\{([0-9A-Fa-f]+)\}|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})|(.))"
)
_PLAIN_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$", re.ASCII)
_FAST_TEST_ASSERT_RE = re.compile(
    r"\b(?:(?:expect|expectTypeOf|assert)\s*[.(]|assert[A-Za-z0-9_$]+\s*\(|(?:should|toThrow|rejects|resolves)\b)",
    re.ASCII,
)
_JS_MOCK_SETUP_RE = re.compile(
    r"\b(?:(?:vi|jest|sinon)\.(?:mock|fn|spyOn|stub)|mock\.(?:fn|method))\s*\(",
    re.ASCII,
)
_JS_MOCK_CALL_ASSERT_RE = re.compile(
    r"\.(?:toHaveBeenCalled|toHaveBeenCalledTimes|toHaveBeenCalledWith|toHaveBeenLastCalledWith|toHaveBeenNthCalledWith)\s*\(",
    re.ASCII,
)
_JS_VALUE_ASSERT_RE = re.compile(
    r"(?:\.(?:toBe|toEqual|toStrictEqual|toContain|toMatch|toMatchObject|toThrow|toHaveLength|"
    r"toBeGreaterThan|toBeLessThan|toBeCloseTo|toBeNull|toBeUndefined|toBeDefined|toBeTruthy|toBeFalsy|"
    r"toHaveProperty|toBeInstanceOf|toHaveReturnedWith|toReturnWith|toBeVisible|toHaveTextContent|"
    r"toHaveAttribute|toHaveValue|toBeDisabled|toBeEnabled|toBeInTheDocument|toMatchSnapshot|"
    r"toMatchInlineSnapshot|resolves|rejects)\b"
    r"|\bassert\.(?:strictEqual|equal|deepEqual|deepStrictEqual|notStrictEqual|notEqual|throws|rejects|match|ok)\s*\()",
    re.ASCII,
)
_EXPECT_AUDITED_MATCHERS = frozenset({
    "toBe",
    "toEqual",
    "toStrictEqual",
    "toBeTruthy",
    "toBeFalsy",
    "toBeNull",
    "toBeUndefined",
    "toBeDefined",
    "not",
})

_NL_RE = re.compile(r"\n")
_SPECIAL_NL_RE = re.compile(r"\r(?!\n)|[\x0b\x0c\x1c-\x1e]")
_LINE_END_CHARS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_TEMPLATE_RE = re.compile(r"((?:\\[\s\S]|\\$|[^`\\$]|\$(?!\{))*)")
_REGEX_LITERAL_RE = re.compile(
    r"/(?:\\[\s\S]|\\$|\[(?:\\[\s\S]|\\$|[^\]\\\r\n\u2028\u2029])*(?:\]|(?=\r|\n|\u2028|\u2029|\Z))|[^/\\\[\r\n\u2028\u2029])*(?:/[A-Za-z]*)?"
)
_CLOSED_REGEX_LITERAL_RE = re.compile(
    r"/(?:\\[^\r\n\u2028\u2029]|\[(?:\\[^\r\n\u2028\u2029]|[^\]\\\r\n\u2028\u2029])*\]|[^/\\\[\r\n\u2028\u2029])+/[A-Za-z]*"
)
_REGEX_AFTER_CLOSE_CHARS = frozenset(".,;)]}&|?:=!\r\n\u2028\u2029")
_PUNCT_PATTERN = "|".join(re.escape(p) for p in MULTI_CHAR_PUNCTS) + r"|[{}()\[\].,;:?+\-*&|^~<>!=%/@]"
_MASTER_RE_UNICODE = re.compile(
    r"(?P<COMMENT>//[^\r\n\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\Z))"
    r'|(?P<DQ>"(?P<DQ_IN>(?:\\[\s\S]|\\$|[^"\\\n])*)"?)'
    r"|(?P<SQ>'(?P<SQ_IN>(?:\\[\s\S]|\\$|[^'\\\n])*)'?)"
    r"|(?P<IDENT>(?:[^\W\d_]|[$_])[\w$]*)"
    r"|(?P<NUM>\d[\w.]*)"
    r"|(?P<PUNCT>" + _PUNCT_PATTERN + ")"
    r"|(?P<OTHER>[^ \t\r\n\f\v])"
)
_MASTER_RE_ASCII = re.compile(
    r"(?P<COMMENT>//[^\r\n\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\Z))"
    r'|(?P<DQ>"(?P<DQ_IN>(?:\\[\s\S]|\\$|[^"\\\n])*)"?)'
    r"|(?P<SQ>'(?P<SQ_IN>(?:\\[\s\S]|\\$|[^'\\\n])*)'?)"
    r"|(?P<IDENT>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"|(?P<NUM>[0-9][0-9A-Za-z._]*)"
    r"|(?P<PUNCT>" + _PUNCT_PATTERN + ")"
    r"|(?P<OTHER>[^ \t\r\n\f\v])",
    re.ASCII,
)

# Ultra-fast C-level charset-dispatched scanner stopping ONLY on comments, strings, templates, and `/`
_FAST_MASK_RE = re.compile(
    r"//[^\r\n\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\Z)"
    r'|"(?:\\[\s\S]|\\$|[^"\\\n])*"?'
    r"|'(?:\\[\s\S]|\\$|[^'\\\n])*'?"
    r"|`|/",
)
_FAST_MASK_TPL_RE = re.compile(
    r"//[^\r\n\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\Z)"
    r'|"(?:\\[\s\S]|\\$|[^"\\\n])*"?'
    r"|'(?:\\[\s\S]|\\$|[^'\\\n])*'?"
    r"|`|/|[{}]",
)

_TRIGGER_RE_PROD = re.compile(
    r"\b(?:"
    r"process(?=\s*(?:\?\.|\.|\[))"
    r"|expect(?=\s*\()"
    r"|assert(?=\s*(?:\(|\?\.|\.|\[))"
    r"|catch(?=\s*(?:\(|\{))"
    r"|if(?=\s*\()"
    r"|throw(?=\s+new\b)"
    r"|xit(?=\s*\()|xtest(?=\s*\()|xdescribe(?=\s*\()"
    r"|(?:test|it|describe|suite|context)(?=\s*(?:\?\.|\.|\[))"
    r")",
    re.ASCII,
)
_TRIGGER_RE_TEST = re.compile(
    r"\b(?:"
    r"process(?=\s*(?:\?\.|\.|\[))"
    r"|expect(?=\s*\()"
    r"|assert(?=\s*(?:\(|\?\.|\.|\[))"
    r"|catch(?=\s*(?:\(|\{))"
    r"|if(?=\s*\()"
    r"|throw(?=\s+new\b)"
    r"|xit(?=\s*\()|xtest(?=\s*\()|xdescribe(?=\s*\()"
    r"|(?:test|it)(?=\s*(?:\(|\?\.|\.|\[))"
    r"|(?:describe|suite|context|t|ctx|this)(?=\s*(?:\?\.|\.|\[))"
    r")",
    re.ASCII,
)
_ASCII_IDENT_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*", re.ASCII)
_JS_CONST_IDENTS = frozenset({"true", "false", "null", "undefined", "void", "NaN", "Infinity"})
_CONST_HINT_RE = re.compile(
    r"[0-9'\"`~]|(?:false|true|null|undefined|void|NaN|Infinity)",
    re.ASCII,
)
_DELIM_RE = re.compile(r"[(){}]")
_WS_CHARS = frozenset(" \t\r\n\f\v\u2028\u2029")
_REGEX_SINGLE_PUNCT = frozenset("([{,;:=!?+-*%&|^~<>")


class JsToken(NamedTuple):
    kind: str  # IDENT | NUMBER | STRING | TEMPLATE | REGEX | COMMENT | PUNCT
    value: str
    line: int
    col: int


_TUPLE_NEW = tuple.__new__


def is_js_ts_test_file(rel_posix: str) -> bool:
    return bool(JS_TS_TEST_FILE_RE.search(rel_posix.replace("\\", "/")))


def _build_line_starts(source: str) -> list[int]:
    if source.isascii() and not _SPECIAL_NL_RE.search(source):
        if "\n" not in source:
            return [0]
        starts = [0]
        starts.extend(m.end() for m in _NL_RE.finditer(source))
        return starts
    starts = [0]
    pos = 0
    for ln in source.splitlines(keepends=True):
        pos += len(ln)
        if ln and ln[-1] in _LINE_END_CHARS:
            starts.append(pos)
    return starts


def tokenize_js_ts(source: str) -> tuple[list[JsToken], list[JsToken]]:
    """Tokenize JS/TS source into (code_tokens, comment_tokens)."""
    code_tokens: list[JsToken] = []
    comment_tokens: list[JsToken] = []
    n = len(source)
    if n == 0:
        return code_tokens, comment_tokens

    nl_starts = _build_line_starts(source)
    nl_count = len(nl_starts)
    nl_idx = 0
    line_start = 0
    next_nl = nl_starts[1] if nl_count > 1 else n + 1

    i = 0
    template_brace_stack: list[int] = []
    append_code = code_tokens.append
    append_comment = comment_tokens.append
    mk_tok = _TUPLE_NEW
    tok_cls = JsToken

    def pos_to_line_col(pos: int) -> tuple[int, int]:
        nonlocal nl_idx, line_start, next_nl
        if pos >= next_nl:
            nl_idx += 1
            if nl_idx + 1 < nl_count and pos >= nl_starts[nl_idx + 1]:
                nl_idx = bisect_right(nl_starts, pos, nl_idx + 1) - 1
            line_start = nl_starts[nl_idx]
            next_nl = nl_starts[nl_idx + 1] if nl_idx + 1 < nl_count else n + 1
        return nl_idx + 1, pos - line_start + 1

    def can_start_regex(slash_pos: int) -> bool:
        if not code_tokens:
            return True
        prev = code_tokens[-1]
        if prev[0] == "PUNCT":
            if prev[1] in REGEX_PRECEDING_PUNCT:
                return True
            if prev[1] == "}":
                return _looks_like_regex_after_brace(source, slash_pos, prev[2] < pos_to_line_col(slash_pos)[0])
            return False
        if prev[0] == "IDENT" and prev[1] in REGEX_PRECEDING_KEYWORDS:
            return not (len(code_tokens) >= 2 and code_tokens[-2][0] == "PUNCT" and code_tokens[-2][1] in (".", "?."))
        return False

    def scan_template_chunk(start_line: int, start_col: int) -> None:
        nonlocal i
        m = _TEMPLATE_RE.match(source, i)
        chunk = m.group(1) if m else ""
        if chunk:
            i += len(chunk)
        if i < n:
            ch_cur = source[i]
            if ch_cur == "`":
                i += 1
                append_code(mk_tok(tok_cls, ("TEMPLATE", chunk, start_line, start_col)))
                return
            if ch_cur == "$" and i + 1 < n and source[i + 1] == "{":
                append_code(mk_tok(tok_cls, ("TEMPLATE", chunk, start_line, start_col)))
                i += 2
                l_brace, c_brace = pos_to_line_col(i)
                append_code(mk_tok(tok_cls, ("PUNCT", "${", l_brace, c_brace)))
                template_brace_stack.append(0)
                return
        append_code(mk_tok(tok_cls, ("TEMPLATE", chunk, start_line, start_col)))

    def scan_regex(start: int, start_line: int, start_col: int) -> int:
        m_re = _REGEX_LITERAL_RE.match(source, start)
        if m_re is not None:
            append_code(mk_tok(tok_cls, ("REGEX", m_re.group(0), start_line, start_col)))
            return m_re.end()
        append_code(mk_tok(tok_cls, ("REGEX", "/", start_line, start_col)))
        return start + 1

    master_re = _MASTER_RE_ASCII if source.isascii() else _MASTER_RE_UNICODE

    while i < n:
        for m in master_re.finditer(source, i):
            kind = m.lastgroup
            val = m.group(0)
            start = m.start()
            if start >= next_nl:
                nl_idx += 1
                if nl_idx + 1 < nl_count and start >= nl_starts[nl_idx + 1]:
                    nl_idx = bisect_right(nl_starts, start, nl_idx + 1) - 1
                line_start = nl_starts[nl_idx]
                next_nl = nl_starts[nl_idx + 1] if nl_idx + 1 < nl_count else n + 1
            line = nl_idx + 1
            col = start - line_start + 1

            if kind == "IDENT":
                append_code(mk_tok(tok_cls, ("IDENT", val, line, col)))
                continue
            if kind == "PUNCT":
                if val[0] == "/" and can_start_regex(start):
                    i = scan_regex(start, line, col)
                    break
                if template_brace_stack:
                    if val == "}":
                        append_code(mk_tok(tok_cls, ("PUNCT", "}", line, col)))
                        if template_brace_stack[-1] == 0:
                            template_brace_stack.pop()
                            i = m.end()
                            t_line, t_col = pos_to_line_col(i)
                            next_nl = nl_starts[nl_idx + 1] if nl_idx + 1 < nl_count else n + 1
                            scan_template_chunk(t_line, t_col)
                            break
                        template_brace_stack[-1] -= 1
                        continue
                    if val == "{":
                        template_brace_stack[-1] += 1
                        append_code(mk_tok(tok_cls, ("PUNCT", "{", line, col)))
                        continue
                append_code(mk_tok(tok_cls, ("PUNCT", val, line, col)))
                continue
            if kind == "NUM":
                append_code(mk_tok(tok_cls, ("NUMBER", val, line, col)))
                continue
            if kind == "DQ":
                append_code(mk_tok(tok_cls, ("STRING", m.group("DQ_IN"), line, col)))
                continue
            if kind == "SQ":
                append_code(mk_tok(tok_cls, ("STRING", m.group("SQ_IN"), line, col)))
                continue
            if kind == "COMMENT":
                append_comment(mk_tok(tok_cls, ("COMMENT", val, line, col)))
                continue
            # OTHER
            if val == "`":
                i = m.end()
                scan_template_chunk(line, col)
                break
            append_code(mk_tok(tok_cls, ("PUNCT", val, line, col)))
        else:
            break

    return code_tokens, comment_tokens


def _build_match_tables(tokens: Sequence[JsToken]) -> tuple[list[int], list[int]]:
    """Precompute O(1) matching index tables for `(...)` and `{...}` (including `${...}`)."""
    n = len(tokens)
    match_paren = [-1] * n
    match_brace = [-1] * n
    paren_stack: list[int] = []
    brace_stack: list[int] = []
    for idx, tok in enumerate(tokens):
        if tok.kind != "PUNCT":
            continue
        val = tok.value
        if val == "(":
            paren_stack.append(idx)
        elif val == ")" and paren_stack:
            match_paren[paren_stack.pop()] = idx
        elif val in ("{", "${"):
            brace_stack.append(idx)
        elif val == "}" and brace_stack:
            match_brace[brace_stack.pop()] = idx
    return match_paren, match_brace


def _find_matching(tokens: Sequence[JsToken], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    is_brace = open_ch == "{"
    for j in range(open_idx, len(tokens)):
        tok = tokens[j]
        if tok.kind == "PUNCT":
            if tok.value == open_ch or (is_brace and tok.value == "${"):
                depth += 1
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return j
    return -1


class _JsBigInt(NamedTuple):
    value: int


_MAX_BIGINT_LITERAL_CHARS = 2048
_MAX_BIGINT_MUL_ABS = 10**100


def _js_to_int32(x: float) -> int:
    """ECMA-262 §7.1.6 ToInt32 conversion (safe for NaN, +-Infinity, and >32-bit floats)."""
    if not math.isfinite(x) or x == 0.0:
        return 0
    int32bit = math.trunc(x) & 0xFFFFFFFF
    return int32bit - 0x100000000 if int32bit >= 0x80000000 else int32bit


def _js_str_to_num(s: str) -> float:
    stripped = s.strip()
    if not stripped:
        return 0.0
    low = stripped.lower()
    if low in ("infinity", "+infinity"):
        return math.inf
    if low == "-infinity":
        return -math.inf
    if low.startswith(("0x", "0o", "0b")):
        try:
            return float(int(low, 0))
        except OverflowError:
            return math.inf
        except ValueError:
            return math.nan
    try:
        return float(stripped)
    except ValueError:
        return math.nan


def _js_strict_equal(a: object, b: object) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, float) and isinstance(b, float):
        return (not math.isnan(a)) and (not math.isnan(b)) and a == b
    return bool(a == b)


def _js_object_is(a: object, b: object) -> bool:
    """ECMA-262 SameValue (Object.is): distinguishes -0/+0 and BigInt vs Number."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float) and isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        if a == 0.0 and b == 0.0:
            return math.copysign(1.0, a) == math.copysign(1.0, b)
        return a == b
    return bool(a == b)


def _js_parse_bigint_str(s: str) -> int | None:
    stripped = s.strip()
    if not stripped:
        return 0
    if len(stripped) > _MAX_BIGINT_LITERAL_CHARS:
        return None
    try:
        return int(stripped, 0)
    except ValueError:
        return None


def _js_abstract_equal(a: object, b: object) -> bool | None:
    """ECMA-262 §7.2.15 Abstract Equality (`==`) for JS primitive scalar values."""
    if type(a) is type(b):
        return _js_strict_equal(a, b)
    if (a is None and b is _JS_UNDEFINED) or (a is _JS_UNDEFINED and b is None):
        return True
    if a is None or b is None or a is _JS_UNDEFINED or b is _JS_UNDEFINED:
        return False
    if type(a) is bool:
        return _js_abstract_equal(1.0 if a else 0.0, b)
    if type(b) is bool:
        return _js_abstract_equal(a, 1.0 if b else 0.0)
    if type(a) is float and type(b) is str:
        return _js_strict_equal(a, _js_str_to_num(b))
    if type(a) is str and type(b) is float:
        return _js_strict_equal(_js_str_to_num(a), b)
    if isinstance(a, _JsBigInt) and type(b) is float:
        return math.isfinite(b) and b.is_integer() and a.value == int(b)
    if type(a) is float and isinstance(b, _JsBigInt):
        return math.isfinite(a) and a.is_integer() and int(a) == b.value
    if isinstance(a, _JsBigInt) and type(b) is str:
        parsed = _js_parse_bigint_str(b)
        return parsed is not None and a.value == parsed
    if type(a) is str and isinstance(b, _JsBigInt):
        parsed = _js_parse_bigint_str(a)
        return parsed is not None and parsed == b.value
    return None


def _parse_js_number_literal(raw_tok: str) -> float | _JsBigInt | None:
    raw = raw_tok.replace("_", "").lower()
    if raw.endswith("n"):
        body = raw[:-1]
        if not body or len(body) > _MAX_BIGINT_LITERAL_CHARS:
            return None
        try:
            return _JsBigInt(int(body, 0))
        except ValueError:
            return None
    try:
        if raw.startswith(("0x", "0o", "0b")):
            if len(raw) > _MAX_BIGINT_LITERAL_CHARS:
                return math.inf
            return float(int(raw, 0))
        return float(raw)
    except OverflowError:
        return math.inf
    except ValueError:
        return None


def _strip_outer_parens(tokens: Sequence[JsToken]) -> list[JsToken]:
    cur = list(tokens)
    while len(cur) >= 2 and cur[0].kind == "PUNCT" and cur[0].value == "(" and cur[-1].kind == "PUNCT" and cur[-1].value == ")":
        depth = 0
        wraps_all = True
        for idx, tok in enumerate(cur):
            if tok.kind == "PUNCT" and tok.value == "(":
                depth += 1
            elif tok.kind == "PUNCT" and tok.value == ")":
                depth -= 1
                if depth == 0 and idx < len(cur) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            cur = cur[1:-1]
        else:
            break
    return cur


def _is_js_zero_exit_arg(inner: Sequence[JsToken]) -> bool:
    """Return True if `process.exit(...)` argument statically resolves to exit code 0."""
    cur = list(inner)
    while cur and cur[-1].kind == "PUNCT" and cur[-1].value == ",":
        cur.pop()
    cur = _strip_outer_parens(cur)
    if not cur:
        return True
    val = _eval_js_const_value(cur)
    if val is _UNRESOLVED:
        return False
    if val is _JS_UNDEFINED or val is None or val is False:
        return True
    if type(val) is float:
        return val == 0.0
    if isinstance(val, _JsBigInt):
        return val.value == 0
    if type(val) is str:
        return val.strip() in ("", "0")
    return False


def _is_silent_js_catch_body(body: Sequence[JsToken]) -> bool:
    """Return True if a JS/TS catch body only contains empty blocks, semicolons, `void` no-ops, or bare idents."""
    cur = [t for t in body if not (t.kind == "PUNCT" and t.value == ";")]
    while cur and cur[0].kind == "PUNCT" and cur[0].value == "{" and cur[-1].kind == "PUNCT" and cur[-1].value == "}":
        depth = 0
        wraps_all = True
        for idx, tok in enumerate(cur):
            if tok.kind == "PUNCT" and tok.value in ("{", "${"):
                depth += 1
            elif tok.kind == "PUNCT" and tok.value == "}":
                depth -= 1
                if depth == 0 and idx < len(cur) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            cur = [t for t in cur[1:-1] if not (t.kind == "PUNCT" and t.value == ";")]
        else:
            break
    cur = _strip_outer_parens(cur)
    if not cur:
        return True
    if len(cur) == 1 and cur[0].kind in ("IDENT", "NUMBER", "STRING"):
        return True
    if cur[0].kind == "IDENT" and cur[0].value == "void" and len(cur) >= 2:
        has_call = any(
            cur[j].kind == "IDENT" and cur[j].value != "void" and j + 1 < len(cur) and cur[j + 1].value == "("
            for j in range(1, len(cur))
        )
        if not has_call:
            return True
    return False


def _split_top_level_args(tokens: Sequence[JsToken], start_idx: int, end_idx: int) -> list[list[JsToken]]:
    args: list[list[JsToken]] = []
    cur: list[JsToken] = []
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


_UNRESOLVED = object()
_JS_UNDEFINED = object()
_UNARY_PREV_CLOSING_PUNCTS = frozenset({")", "]", "}", "++", "--"})
_BINOP_PRECEDENCE_TIERS: tuple[tuple[frozenset[str], bool, bool], ...] = (
    (frozenset({"|"}), False, False),
    (frozenset({"^"}), False, False),
    (frozenset({"&"}), False, False),
    (frozenset({"===", "==", "!==", "!="}), False, False),
    (frozenset({"<", "<=", ">", ">="}), False, False),
    (frozenset({"<<", ">>", ">>>"}), False, False),
    (frozenset({"+", "-"}), True, False),
    (frozenset({"*", "/", "%"}), False, False),
    (frozenset({"**"}), False, True),
)


def _split_top_level_op_ltr(
    expr: Sequence[JsToken],
    target_ops: frozenset[str],
) -> tuple[int, str] | None:
    """Scan left-to-right for the leftmost top-level binary operator in `target_ops` (right-associative, e.g. `**`)."""
    paren = brace = bracket = 0
    last_idx = len(expr) - 1
    for idx, tok in enumerate(expr):
        if tok.kind == "PUNCT":
            v = tok.value
            if v == "(":
                paren += 1
            elif v == ")":
                paren -= 1
            elif v in ("{", "${"):
                brace += 1
            elif v == "}":
                brace -= 1
            elif v == "[":
                bracket += 1
            elif v == "]":
                bracket -= 1
            elif paren == 0 and brace == 0 and bracket == 0 and v in target_ops and 0 < idx < last_idx:
                return idx, v
    return None


def _split_top_level_op_rtl(
    expr: Sequence[JsToken],
    target_ops: frozenset[str],
    *,
    skip_unary: bool = False,
) -> tuple[int, str] | None:
    """Scan right-to-left for the rightmost top-level binary operator in `target_ops` (left-associative)."""
    paren = brace = bracket = 0
    for idx in range(len(expr) - 1, -1, -1):
        tok = expr[idx]
        if tok.kind == "PUNCT":
            v = tok.value
            if v == ")":
                paren += 1
            elif v == "(":
                paren -= 1
            elif v == "}":
                brace += 1
            elif v in ("{", "${"):
                brace -= 1
            elif v == "]":
                bracket += 1
            elif v == "[":
                bracket -= 1
            elif paren == 0 and brace == 0 and bracket == 0 and v in target_ops and 0 < idx < len(expr) - 1:
                if skip_unary:
                    prev = expr[idx - 1]
                    if (
                        (prev.kind == "PUNCT" and prev.value not in _UNARY_PREV_CLOSING_PUNCTS)
                        or (prev.kind == "IDENT" and prev.value in REGEX_PRECEDING_KEYWORDS)
                    ):
                        continue
                return idx, v
    return None


def _eval_js_literal(tok: JsToken) -> object:
    if tok.kind == "NUMBER":
        num = _parse_js_number_literal(tok.value)
        return num if num is not None else _UNRESOLVED
    if tok.kind in ("STRING", "TEMPLATE"):
        return tok.value
    if tok.kind == "IDENT":
        if tok.value == "true":
            return True
        if tok.value == "false":
            return False
        if tok.value == "null":
            return None
        if tok.value == "undefined":
            return _JS_UNDEFINED
        if tok.value == "NaN":
            return math.nan
        if tok.value == "Infinity":
            return math.inf
    return _UNRESOLVED


def _eval_js_binary(op: str, lv: object, rv: object) -> object:
    if op == "===":
        return _js_strict_equal(lv, rv)
    if op == "!==":
        return not _js_strict_equal(lv, rv)
    if op == "==":
        eq = _js_abstract_equal(lv, rv)
        return eq if eq is not None else _UNRESOLVED
    if op == "!=":
        eq = _js_abstract_equal(lv, rv)
        return (not eq) if eq is not None else _UNRESOLVED
    if op in ("<", "<=", ">", ">="):
        if type(lv) is float and type(rv) is float:
            if math.isnan(lv) or math.isnan(rv):
                return False
            if op == "<":
                return lv < rv
            if op == "<=":
                return lv <= rv
            if op == ">":
                return lv > rv
            return lv >= rv
        if isinstance(lv, _JsBigInt) and isinstance(rv, _JsBigInt):
            if op == "<":
                return lv.value < rv.value
            if op == "<=":
                return lv.value <= rv.value
            if op == ">":
                return lv.value > rv.value
            return lv.value >= rv.value
        if type(lv) is str and type(rv) is str:
            if op == "<":
                return lv < rv
            if op == "<=":
                return lv <= rv
            if op == ">":
                return lv > rv
            return lv >= rv
        return _UNRESOLVED
    if type(lv) is float and type(rv) is float:
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op == "/":
            if math.isnan(lv) or math.isnan(rv):
                return math.nan
            if rv == 0.0:
                if lv == 0.0:
                    return math.nan
                sign = math.copysign(1.0, lv) * math.copysign(1.0, rv)
                return math.copysign(math.inf, sign)
            return lv / rv
        if op == "**":
            if not (math.isfinite(lv) and math.isfinite(rv)) or abs(rv) > 64 or abs(lv) > 1e12:
                return _UNRESOLVED
            try:
                res = lv**rv
            except (OverflowError, ZeroDivisionError, ValueError):
                return _UNRESOLVED
            return float(res) if isinstance(res, (int, float)) and math.isfinite(res) else _UNRESOLVED
        if op == "%":
            if not math.isfinite(lv) or rv == 0.0 or math.isnan(rv):
                return math.nan
            if math.isinf(rv):
                return lv
            return math.fmod(lv, rv)
        if op == "<<":
            shift = (_js_to_int32(rv) & 0x1F)
            val32 = ((_js_to_int32(lv) << shift) & 0xFFFFFFFF)
            return float(val32 - 0x100000000 if val32 >= 0x80000000 else val32)
        if op == ">>":
            return float(_js_to_int32(lv) >> (_js_to_int32(rv) & 0x1F))
        if op == ">>>":
            u32 = _js_to_int32(lv) & 0xFFFFFFFF
            return float(u32 >> (_js_to_int32(rv) & 0x1F))
        if op == "&":
            return float(_js_to_int32(lv) & _js_to_int32(rv))
        if op == "|":
            return float(_js_to_int32(lv) | _js_to_int32(rv))
        if op == "^":
            return float(_js_to_int32(lv) ^ _js_to_int32(rv))
    if isinstance(lv, _JsBigInt) and isinstance(rv, _JsBigInt):
        if op == "+":
            return _JsBigInt(lv.value + rv.value)
        if op == "-":
            return _JsBigInt(lv.value - rv.value)
        if op == "*":
            if abs(lv.value) <= _MAX_BIGINT_MUL_ABS and abs(rv.value) <= _MAX_BIGINT_MUL_ABS:
                return _JsBigInt(lv.value * rv.value)
            return _UNRESOLVED
        if op == "%" and rv.value != 0:
            rem = abs(lv.value) % abs(rv.value)
            return _JsBigInt(-rem if lv.value < 0 else rem)
        if op == "&":
            return _JsBigInt(lv.value & rv.value)
        if op == "|":
            return _JsBigInt(lv.value | rv.value)
        if op == "^":
            return _JsBigInt(lv.value ^ rv.value)
    if op == "+" and type(lv) is str and type(rv) is str and len(lv) + len(rv) <= 1024:
        return lv + rv
    return _UNRESOLVED


def _eval_js_const_value(expr: Sequence[JsToken], _depth: int = 0) -> object:
    """Evaluate a pure constant JS/TS scalar expression respecting JS precedence, left-associativity & ECMA-262 types."""
    if _depth > 16 or not expr:
        return _UNRESOLVED
    cur = _strip_outer_parens(expr)
    if not cur:
        return _UNRESOLVED
    if len(cur) == 1:
        return _eval_js_literal(cur[0])
    if len(cur) == 2 and cur[0].kind == "PUNCT" and cur[0].value == "." and cur[1].kind == "NUMBER":
        raw = cur[1].value.replace("_", "")
        if not raw.lower().endswith("n"):
            try:
                return float(f"0.{raw}")
            except ValueError:
                return _UNRESOLVED

    # Evaluate binary operators from lowest to highest precedence (RTL for left-assoc, LTR for right-assoc `**`)
    for tier_ops, skip_unary, right_assoc in _BINOP_PRECEDENCE_TIERS:
        hit = (
            _split_top_level_op_ltr(cur, tier_ops)
            if right_assoc
            else _split_top_level_op_rtl(cur, tier_ops, skip_unary=skip_unary)
        )
        if hit is not None:
            idx, op = hit
            lv = _eval_js_const_value(cur[:idx], _depth + 1)
            rv = _eval_js_const_value(cur[idx + 1 :], _depth + 1)
            if lv is _UNRESOLVED or rv is _UNRESOLVED:
                return _UNRESOLVED
            return _eval_js_binary(op, lv, rv)

    # Unary operators evaluated AFTER binary splits (`!0 !== 1` parses as `(!0) !== 1`)
    first = cur[0]
    if first.kind == "PUNCT" and first.value == "!":
        inner_b = _eval_js_const_bool(cur[1:], _depth + 1)
        return (not inner_b) if inner_b is not None else _UNRESOLVED
    if first.kind == "PUNCT" and first.value in ("+", "-", "~"):
        op = first.value
        inner_v = _eval_js_const_value(cur[1:], _depth + 1)
        if inner_v is _UNRESOLVED:
            return _UNRESOLVED
        if isinstance(inner_v, _JsBigInt):
            if op == "-":
                return _JsBigInt(-inner_v.value)
            if op == "~":
                return _JsBigInt(~inner_v.value)
            return _UNRESOLVED  # Unary `+BigInt` throws TypeError in JS
        if type(inner_v) is float:
            num_v = inner_v
        elif type(inner_v) is bool:
            num_v = 1.0 if inner_v else 0.0
        elif inner_v is None:
            num_v = 0.0
        elif inner_v is _JS_UNDEFINED:
            num_v = math.nan
        elif type(inner_v) is str:
            num_v = _js_str_to_num(inner_v)
        else:
            return _UNRESOLVED
        if op == "-":
            return -num_v
        if op == "~":
            return float(~_js_to_int32(num_v))
        return num_v
    if first.kind == "IDENT" and first.value == "void" and len(cur) >= 2:
        has_call = any(
            cur[j].kind == "IDENT" and cur[j].value != "void" and j + 1 < len(cur) and cur[j + 1].value == "("
            for j in range(1, len(cur))
        )
        if not has_call:
            return _JS_UNDEFINED
    return _UNRESOLVED


def _eval_js_const_bool(expr: Sequence[JsToken], _depth: int = 0) -> bool | None:
    """Evaluate simple constant boolean expressions in JS/TS token slices (including parens, arithmetic, &&/||)."""
    if _depth > 16 or not expr:
        return None
    cur = _strip_outer_parens(expr)
    if not cur:
        return None

    # Logical OR / AND short-circuiting (`false && fn()` -> False, `true || fn()` -> True)
    or_hit = _split_top_level_op_rtl(cur, frozenset({"||"}))
    if or_hit is not None:
        idx, _ = or_hit
        lb = _eval_js_const_bool(cur[:idx], _depth + 1)
        if lb is True:
            return True
        rb = _eval_js_const_bool(cur[idx + 1 :], _depth + 1)
        if rb is True:
            return True
        if lb is False and rb is False:
            return False
        return None

    and_hit = _split_top_level_op_rtl(cur, frozenset({"&&"}))
    if and_hit is not None:
        idx, _ = and_hit
        lb = _eval_js_const_bool(cur[:idx], _depth + 1)
        if lb is False:
            return False
        rb = _eval_js_const_bool(cur[idx + 1 :], _depth + 1)
        if rb is False:
            return False
        if lb is True and rb is True:
            return True
        return None

    val = _eval_js_const_value(cur, _depth + 1)
    if val is _UNRESOLVED:
        return None
    if val is _JS_UNDEFINED or val is None:
        return False
    if type(val) is bool:
        return val
    if type(val) is float:
        return (not math.isnan(val)) and val != 0.0
    if isinstance(val, _JsBigInt):
        return val.value != 0
    if type(val) is str:
        return len(val) > 0
    return None


def _pure_token_signature(expr: Sequence[JsToken]) -> tuple[tuple[str, str], ...] | None:
    """Return normalized signature if expression has no function calls (`(`)."""
    if not expr:
        return None
    for tok in expr:
        if tok.kind == "PUNCT" and tok.value == "(":
            return None
    return tuple((t.kind, t.value) for t in expr)


def _get_js_allow_reason(lines: Sequence[str], lineno: int) -> str | None:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            m = ALLOW_COMMENT_RE.search(lines[idx])
            if m and len(m.group(1).strip()) >= 3:
                return m.group(1).strip()
    return None


def _tokens_have_real_assertion(body: Sequence[JsToken], tautology_lines: set[int]) -> bool:
    n = len(body)
    for i, tok in enumerate(body):
        if tok.line in tautology_lines:
            continue
        if (
            tok.kind == "IDENT"
            and tok.value in ASSERTION_IDENTIFIERS
            and i + 1 < n
            and body[i + 1].kind == "PUNCT"
            and body[i + 1].value in ("(", ".")
        ):
            return True
        if (
            tok.kind == "IDENT"
            and tok.value.startswith("assert")
            and len(tok.value) > 6
            and i + 1 < n
            and body[i + 1].kind == "PUNCT"
            and body[i + 1].value == "("
        ):
            return True
        if tok.kind == "IDENT" and tok.value in ("should", "toThrow", "rejects", "resolves"):
            return True
    return False


def _prev_non_ws_index(text: str, pos: int) -> int:
    j = pos - 1
    ws = _WS_CHARS
    while j >= 0 and text[j] in ws:
        j -= 1
    return j


def _next_non_ws_index(text: str, pos: int) -> int:
    n = len(text)
    j = pos
    ws = _WS_CHARS
    while j < n and text[j] in ws:
        j += 1
    return j


def _looks_like_regex_after_brace(source: str, slash_pos: int, had_newline: bool) -> bool:
    """Return True when `/` after `}` forms a valid closed regex literal rather than division."""
    m_re = _CLOSED_REGEX_LITERAL_RE.match(source, slash_pos)
    if m_re is None:
        return False
    if had_newline:
        return True
    after = m_re.end()
    n = len(source)
    while after < n and source[after] in (" ", "\t"):
        after += 1
    return after >= n or source[after] in _REGEX_AFTER_CLOSE_CHARS


def _can_start_regex_in_masked(masked_parts: list[str], source: str, cursor: int, slash_pos: int) -> bool:
    """Determine if `/` at `slash_pos` begins a regex literal based on preceding non-comment code."""
    seg = source[cursor:slash_pos]
    ws = _WS_CHARS
    p = len(seg) - 1
    while p >= 0 and seg[p] in ws:
        p -= 1

    had_newline = any(c in "\r\n\u2028\u2029" for c in seg[p + 1 :])
    tail_str = seg[: p + 1] if p >= 0 else ""
    part_idx = len(masked_parts)
    if not tail_str:
        for idx in range(len(masked_parts) - 1, -1, -1):
            part = masked_parts[idx]
            q = len(part) - 1
            while q >= 0 and part[q] in ws:
                q -= 1
            if not had_newline and any(c in "\r\n\u2028\u2029" for c in part[q + 1 :]):
                had_newline = True
            if q >= 0:
                tail_str = part[: q + 1]
                part_idx = idx
                break
        if not tail_str:
            return True

    ch = tail_str[-1]
    if ch in ('"', "'", "`", ")", "]"):
        return False
    if ch == "}":
        return _looks_like_regex_after_brace(source, slash_pos, had_newline)
    if ch in _REGEX_SINGLE_PUNCT:
        return not (len(tail_str) >= 2 and tail_str[-2:] in ("++", "--"))
    if ch.isalnum() or ch in ("_", "$"):
        k = len(tail_str) - 1
        while k >= 0 and (tail_str[k].isalnum() or tail_str[k] in ("_", "$")):
            k -= 1
        word = tail_str[k + 1 :]
        if word not in REGEX_PRECEDING_KEYWORDS:
            return False
        # Property access like `obj.return / 2` is division, NOT a keyword preceding a regex!
        while k >= 0 and tail_str[k] in ws:
            k -= 1
        if k >= 0:
            return tail_str[k] != "."
        for idx in range(part_idx - 1, -1, -1):
            prev_part = masked_parts[idx]
            q = len(prev_part) - 1
            while q >= 0 and prev_part[q] in ws:
                q -= 1
            if q >= 0:
                return prev_part[q] != "."
        return True
    return False


def _preceded_by_regexp_call(masked_parts: list[str], source: str, cursor: int, lit_pos: int) -> bool:
    """Return True if literal at `lit_pos` is immediately preceded by `RegExp(`."""
    seg = source[cursor:lit_pos]
    ws = _WS_CHARS
    p = len(seg) - 1
    while p >= 0 and seg[p] in ws:
        p -= 1
    buf = seg[: p + 1] if p >= 0 else ""
    if not buf or len(buf) < 8:
        chunks = [buf] if buf else []
        need = 24
        for part in reversed(masked_parts):
            stripped = part.rstrip(" \t\r\n\f\v")
            if stripped:
                chunks.append(stripped)
                need -= len(stripped)
                if need <= 0:
                    break
        buf = "".join(reversed(chunks))
    if not buf.endswith("("):
        return False
    before_paren = buf[:-1].rstrip(" \t\r\n\f\v")
    if not before_paren.endswith("RegExp"):
        return False
    idx = len(before_paren) - 6
    return idx == 0 or not (before_paren[idx - 1].isalnum() or before_paren[idx - 1] in ("_", "$"))


def _mask_and_scan_literals(
    source: str,
) -> tuple[str, list[tuple[int, str]], list[tuple[int, str]]]:
    """Single-pass C-accelerated scanner masking comments/strings/templates/regexes 1:1 with `source`.

    Returns `(code_only, todo_comments, hardcoded_path_hits)` where every index in `code_only`
    maps 1:1 to `source` while comments, string interiors, template text chunks, and regex
    literals are neutralized into spaces.
    """
    n = len(source)
    if n == 0:
        return "", [], []

    masked_parts: list[str] = []
    todo_comments: list[tuple[int, str]] = []
    path_hits: list[tuple[int, str]] = []
    template_brace_stack: list[int] = []
    template_regexp_stack: list[tuple[int, bool | None, int]] = []

    append_part = masked_parts.append
    todo_fast_search = _TODO_FAST_RE.search
    path_re_search = HARDCODED_HOST_PATH_RE.search
    has_regexp_word = "RegExp" in source

    i = 0
    cursor = 0

    def scan_template_chunk_masked(
        open_pos: int,
        tpl_is_regexp: bool | None,
        open_parts_len: int,
    ) -> None:
        nonlocal i, cursor
        m_tpl = _TEMPLATE_RE.match(source, i)
        chunk = m_tpl.group(1) if m_tpl else ""
        if chunk:
            if "/" in chunk or "\\" in chunk:
                mp = path_re_search(chunk)
                if mp:
                    if tpl_is_regexp is None:
                        tpl_is_regexp = _preceded_by_regexp_call(
                            masked_parts[:open_parts_len], source, open_pos, open_pos
                        )
                    if not tpl_is_regexp:
                        path_hits.append((open_pos, mp.group(0)))
            append_part(" " * len(chunk))
            i += len(chunk)
        if i < n:
            ch_cur = source[i]
            if ch_cur == "`":
                append_part("`")
                i += 1
                cursor = i
                return
            if ch_cur == "$" and i + 1 < n and source[i + 1] == "{":
                append_part("${")
                i += 2
                cursor = i
                template_brace_stack.append(0)
                template_regexp_stack.append((open_pos, tpl_is_regexp, open_parts_len))
                return
        cursor = i

    while i < n:
        scan_re = _FAST_MASK_TPL_RE if template_brace_stack else _FAST_MASK_RE
        for m in scan_re.finditer(source, i):
            start = m.start()
            end = m.end()
            val = m.group(0)
            c0 = val[0]

            if c0 == "/":
                if len(val) >= 2:
                    # Comment: // ... or /* ... */
                    if start > cursor:
                        append_part(source[cursor:start])
                    if todo_fast_search(val):
                        todo_comments.append((start, val))
                    append_part(" " * (end - start))
                    cursor = end
                    continue
                # Single '/' — check if regex literal or division
                if _can_start_regex_in_masked(masked_parts, source, cursor, start):
                    if start > cursor:
                        append_part(source[cursor:start])
                    m_re = _REGEX_LITERAL_RE.match(source, start)
                    re_end = m_re.end() if m_re is not None else start + 1
                    re_len = re_end - start
                    append_part("0" + (" " * (re_len - 1)))
                    i = re_end
                    cursor = re_end
                    break
                continue

            if c0 == '"' or c0 == "'":
                is_closed = len(val) >= 2 and val[-1] == c0
                inner = val[1:-1] if is_closed else val[1:]
                if "/" in inner or "\\" in inner:
                    mp = path_re_search(inner)
                    if mp and not _preceded_by_regexp_call(masked_parts, source, cursor, start):
                        path_hits.append((start, mp.group(0)))
                if start > cursor:
                    append_part(source[cursor:start])
                if is_closed:
                    append_part(c0 + (" " * (end - start - 2)) + c0)
                else:
                    append_part(c0 + (" " * (end - start - 1)))
                cursor = end
                continue

            if c0 == "`":
                if start > cursor:
                    append_part(source[cursor:start])
                # Compute RegExp(...) guard lazily over full masked prefix only if a template chunk matches a host path
                open_parts_len = len(masked_parts)
                append_part("`")
                i = end
                cursor = end
                scan_template_chunk_masked(start, None if has_regexp_word else False, open_parts_len)
                break

            # Template brace tracking (`{` or `}` only matched when template_brace_stack is non-empty)
            if c0 == "{":
                template_brace_stack[-1] += 1
                continue
            if c0 == "}":
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    tpl_open_pos, is_regexp_arg, open_parts_len = template_regexp_stack.pop()
                    if end > cursor:
                        append_part(source[cursor:end])
                    i = end
                    cursor = end
                    scan_template_chunk_masked(tpl_open_pos, is_regexp_arg, open_parts_len)
                    break
                template_brace_stack[-1] -= 1
                continue
        else:
            break

    if cursor < n:
        append_part(source[cursor:])

    return "".join(masked_parts), todo_comments, path_hits


_LOCAL_DELIM_LIMIT = 512


def _find_matching_delim_local(code_only: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    """Fast O(span) local delimiter match for bounded expressions; returns -2 if span exceeds limit."""
    end_limit = min(len(code_only), open_pos + _LOCAL_DELIM_LIMIT)
    pos = open_pos + 1
    depth = 1
    while pos < end_limit:
        next_close = code_only.find(close_ch, pos, end_limit)
        if next_close == -1:
            return -2 if end_limit < len(code_only) else -1
        next_open = code_only.find(open_ch, pos, next_close)
        if next_open != -1:
            depth += 1
            pos = next_open + 1
        else:
            depth -= 1
            if depth == 0:
                return next_close
            pos = next_close + 1
    return -2 if end_limit < len(code_only) else -1


def _build_masked_delim_maps(code_only: str) -> tuple[dict[int, int], dict[int, int]]:
    """Build O(1) char-offset matching maps for `(...)` and `{...}` on comment/string-masked code."""
    paren_map: dict[int, int] = {}
    brace_map: dict[int, int] = {}
    p_stack: list[int] = []
    b_stack: list[int] = []
    for m in _DELIM_RE.finditer(code_only):
        ch = m.group(0)
        pos = m.start()
        if ch == "(":
            p_stack.append(pos)
        elif ch == ")" and p_stack:
            paren_map[p_stack.pop()] = pos
        elif ch == "{":
            b_stack.append(pos)
        elif ch == "}" and b_stack:
            brace_map[b_stack.pop()] = pos
    return paren_map, brace_map


def _read_ident_at(text: str, pos: int) -> tuple[str, int]:
    n = len(text)
    if pos >= n:
        return "", pos
    ch = text[pos]
    if not (ch.isalpha() or ch in ("_", "$")):
        return "", pos
    end = pos + 1
    while end < n and (text[end].isalnum() or text[end] in ("_", "$")):
        end += 1
    return text[pos:end], end


def _unescape_js_prop(raw: str) -> str:
    if "\\" not in raw:
        return raw

    def _repl(m: re.Match[str]) -> str:
        full = m.group(0)
        if len(full) >= 2 and full[1] in "\r\n\u2028\u2029":
            return ""
        cp_hex = m.group(1) or m.group(2) or m.group(3)
        if cp_hex is not None:
            try:
                cp = int(cp_hex, 16)
                if 0 <= cp <= 0x10FFFF:
                    return chr(cp)
            except ValueError:
                return full
            return full
        ch = m.group(4) or ""
        return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}.get(ch, ch)

    return _JS_STR_ESC_RE.sub(_repl, raw)


def _find_fast_test_cb_body_span(masked_slice: str) -> tuple[int, int] | None:
    """Locate the callback body `(start, end)` after the first top-level comma in comment/string-masked test args."""
    n = len(masked_slice)
    paren = brace = bracket = 0
    first_comma = -1
    for i, ch in enumerate(masked_slice):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            first_comma = i
            break
    if first_comma == -1:
        return None

    paren = brace = bracket = 0
    i = first_comma + 1
    while i < n:
        ch = masked_slice[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif paren == 0 and brace == 0 and bracket == 0:
            if ch == "=" and i + 1 < n and masked_slice[i + 1] == ">":
                body_pos = i + 2
                while body_pos < n and masked_slice[body_pos] in _WS_CHARS:
                    body_pos += 1
                if body_pos >= n:
                    return None
                if masked_slice[body_pos] == "{":
                    b_depth = 1
                    j = body_pos + 1
                    while j < n and b_depth > 0:
                        c2 = masked_slice[j]
                        if c2 == "{":
                            b_depth += 1
                        elif c2 == "}":
                            b_depth -= 1
                        j += 1
                    return (body_pos + 1, j - 1) if b_depth == 0 else None
                # Concise expression-body arrow: ends at next top-level comma or end of args
                p2 = b2 = k2 = 0
                j = body_pos
                while j < n:
                    c2 = masked_slice[j]
                    if c2 == "(":
                        p2 += 1
                    elif c2 == ")":
                        p2 -= 1
                    elif c2 == "{":
                        b2 += 1
                    elif c2 == "}":
                        b2 -= 1
                    elif c2 == "[":
                        k2 += 1
                    elif c2 == "]":
                        k2 -= 1
                    elif c2 == "," and p2 == 0 and b2 == 0 and k2 == 0:
                        break
                    j += 1
                return body_pos, j
            if (
                ch == "f"
                and masked_slice.startswith("function", i)
                and (i == 0 or not (masked_slice[i - 1].isalnum() or masked_slice[i - 1] in ("_", "$")))
                and (i + 8 >= n or not (masked_slice[i + 8].isalnum() or masked_slice[i + 8] in ("_", "$")))
            ):
                p2 = 0
                j = i + 8
                while j < n:
                    c2 = masked_slice[j]
                    if c2 == "(":
                        p2 += 1
                    elif c2 == ")":
                        p2 -= 1
                    elif c2 == "{" and p2 == 0:
                        b_depth = 1
                        k = j + 1
                        while k < n and b_depth > 0:
                            c3 = masked_slice[k]
                            if c3 == "{":
                                b_depth += 1
                            elif c3 == "}":
                                b_depth -= 1
                            k += 1
                        return (j + 1, k - 1) if b_depth == 0 else None
                    j += 1
                return None
        i += 1
    return None


def _extract_member_access(code_only: str, source: str, pos: int) -> tuple[str, int] | None:
    """Parse `.prop`, `?.prop`, `['prop']`, `?.['prop']`, `["prop"]`, or `` [`prop`] `` (including JS string escapes & comments)."""
    n = len(code_only)
    p = _next_non_ws_index(code_only, pos)
    if p >= n:
        return None
    if code_only[p] == ".":
        p2 = _next_non_ws_index(code_only, p + 1)
        ident, end = _read_ident_at(code_only, p2)
        return (ident, end) if ident else None
    if code_only[p] == "?" and p + 1 < n and code_only[p + 1] == ".":
        p2 = _next_non_ws_index(code_only, p + 2)
        if p2 < n and code_only[p2] == "[":
            p = p2
        else:
            ident, end = _read_ident_at(code_only, p2)
            return (ident, end) if ident else None
    if code_only[p] == "[":
        close_br = code_only.find("]", p + 1)
        if close_br == -1 or close_br - p > 4096:
            return None
        inner_start = _next_non_ws_index(code_only, p + 1)
        inner_end = _prev_non_ws_index(code_only, close_br)
        if (
            inner_start < inner_end
            and code_only[inner_start] == code_only[inner_end]
            and code_only[inner_start] in ('"', "'", "`")
            and (inner_end - inner_start - 1) <= 128
            and not code_only[inner_start + 1 : inner_end].strip()
        ):
            return _unescape_js_prop(source[inner_start + 1 : inner_end]), close_br + 1
    return None


def _is_property_access_before(code_only: str, pos: int) -> bool:
    prev = _prev_non_ws_index(code_only, pos)
    return prev >= 0 and code_only[prev] == "."


def audit_js_ts_source(
    rel_posix: str,
    source: str,
    strict: bool = False,
) -> tuple[list[Finding], list[AllowOverride]]:
    """Audit TypeScript / JavaScript source text and return (findings, allow_overrides)."""
    source = source.removeprefix("\ufeff")
    test_mode = is_js_ts_test_file(rel_posix)
    findings: list[Finding] = []
    allows: list[AllowOverride] = []
    tautology_lines: set[int] = set()
    ext = Path(rel_posix).suffix.lower()
    lang = "typescript" if ext in (".ts", ".tsx") else "javascript"

    lines_cache: list[str] | None = None
    nl_starts_cache: list[int] | None = None

    def get_lines() -> list[str]:
        nonlocal lines_cache
        if lines_cache is None:
            lines_cache = source.splitlines()
        return lines_cache

    def line_at(offset: int) -> int:
        nonlocal nl_starts_cache
        if nl_starts_cache is None:
            nl_starts_cache = _build_line_starts(source)
        return bisect_right(nl_starts_cache, offset)

    def emit(severity: str, rule: str, domain: str, lineno: int, message: str) -> None:
        lines = get_lines()
        is_unsuppressible = (domain in UNSUPPRESSIBLE_DOMAINS) and (severity == "BLOCKER")
        can_suppress = (not strict) and (not is_unsuppressible)
        reason = _get_js_allow_reason(lines, lineno)
        if reason is not None:
            if can_suppress:
                allows.append(AllowOverride(rule=rule, domain=domain, file=rel_posix, line=lineno, reason=reason))
                return
            if is_unsuppressible:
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

    code_only, todo_comments, path_hits = _mask_and_scan_literals(source)

    # Emit M5 hardcoded path findings collected in Stage 1
    for offset, matched_path in path_hits:
        emit(
            "BLOCKER",
            "M5-HardcodedHostPath",
            "M5",
            line_at(offset),
            f"Hardcoded host-specific absolute path `{matched_path}` breaks cross-machine portability",
        )

    # Stage 2: Scan ONLY executable trigger keywords on comment/string/regex-masked `code_only`
    delim_maps: tuple[dict[int, int], dict[int, int]] | None = None

    def match_paren_at(open_pos: int) -> int:
        nonlocal delim_maps
        if delim_maps is not None:
            return delim_maps[0].get(open_pos, -1)
        res = _find_matching_delim_local(code_only, open_pos, "(", ")")
        if res != -2:
            return res
        delim_maps = _build_masked_delim_maps(code_only)
        return delim_maps[0].get(open_pos, -1)

    def match_brace_at(open_pos: int) -> int:
        nonlocal delim_maps
        if delim_maps is not None:
            return delim_maps[1].get(open_pos, -1)
        res = _find_matching_delim_local(code_only, open_pos, "{", "}")
        if res != -2:
            return res
        delim_maps = _build_masked_delim_maps(code_only)
        return delim_maps[1].get(open_pos, -1)

    trigger_re = _TRIGGER_RE_TEST if test_mode else _TRIGGER_RE_PROD
    n_code = len(code_only)
    test_calls: list[tuple[int, int, int, str]] = []

    def _if_cond_may_be_const_false(cond_masked: str) -> bool:
        if _CONST_HINT_RE.search(cond_masked) is None:
            return False
        if "&&" in cond_masked:
            for part in cond_masked.split("&&"):
                if "!" in part and "||" in part:
                    return True
                if all(m_id.group(0) in _JS_CONST_IDENTS for m_id in _ASCII_IDENT_RE.finditer(part)):
                    return True
            return False
        if "!" in cond_masked and "||" in cond_masked:
            return True
        return all(m_id.group(0) in _JS_CONST_IDENTS for m_id in _ASCII_IDENT_RE.finditer(cond_masked))

    for m in trigger_re.finditer(code_only):
        start = m.start()
        if start > 0:
            prev_ch = code_only[start - 1]
            if prev_ch == "$" or (
                prev_ch > "\x7f"
                and (
                    prev_ch.isalnum()
                    or prev_ch in ("\u200c", "\u200d")
                    or unicodedata.category(prev_ch) in ("Mn", "Mc", "Pc", "Nl")
                )
            ):
                continue
        val = m.group(0)
        end = m.end()

        # M1: process.exit(...) / process?.exit(...) / process["exit"](...)
        if val == "process":
            mem = _extract_member_access(code_only, source, end)
            if mem is not None and mem[0] == "exit":
                p_open = _next_non_ws_index(code_only, mem[1])
                if p_open < n_code and code_only[p_open] == "(":
                    close_p = match_paren_at(p_open)
                    if close_p != -1:
                        inner_toks, _ = tokenize_js_ts(source[p_open + 1 : close_p])
                        if _is_js_zero_exit_arg(inner_toks):
                            emit(
                                "BLOCKER",
                                "M1-RewardHack-ProcessExit0",
                                "M1",
                                line_at(start),
                                "`process.exit(0)` short-circuits test or verification execution with a forced success code",
                            )
            continue

        # M3: Empty, semicolon-only, or comment-only catch block
        if val == "catch":
            if _is_property_access_before(code_only, start):
                continue
            cursor = _next_non_ws_index(code_only, end)
            if cursor < n_code and code_only[cursor] == "(":
                close_c = match_paren_at(cursor)
                if close_c == -1:
                    continue
                cursor = _next_non_ws_index(code_only, close_c + 1)
            if cursor < n_code and code_only[cursor] == "{":
                body_first = _next_non_ws_index(code_only, cursor + 1)
                if body_first < n_code and code_only[body_first] == "}":
                    emit(
                        "BLOCKER",
                        "M3-SilentCatch",
                        "M3",
                        line_at(start),
                        "Empty or comment-only `catch` block silently swallows exceptions",
                    )
                    continue
                close_b = match_brace_at(cursor)
                if close_b != -1:
                    body_masked = code_only[cursor + 1 : close_b].strip()
                    if not body_masked:
                        emit(
                            "BLOCKER",
                            "M3-SilentCatch",
                            "M3",
                            line_at(start),
                            "Empty or comment-only `catch` block silently swallows exceptions",
                        )
                    elif "(" not in body_masked or "void" in body_masked or body_masked.lstrip(";{ \t\r\n").startswith("("):
                        body_toks, _ = tokenize_js_ts(source[cursor + 1 : close_b])
                        if _is_silent_js_catch_body(body_toks):
                            emit(
                                "BLOCKER",
                                "M3-SilentCatch",
                                "M3",
                                line_at(start),
                                "Empty or comment-only `catch` block silently swallows exceptions",
                            )
            continue

        # M3: Constant-false `if (false)` / `if ((false))` / `if (0x0)` / `if (a && false)` dead-code burial
        if val == "if":
            if _is_property_access_before(code_only, start):
                continue
            p_open = _next_non_ws_index(code_only, end)
            if p_open < n_code and code_only[p_open] == "(":
                close_if = match_paren_at(p_open)
                if close_if != -1 and _if_cond_may_be_const_false(code_only[p_open + 1 : close_if]):
                    cond_toks, _ = tokenize_js_ts(source[p_open + 1 : close_if])
                    if _eval_js_const_bool(cond_toks) is False:
                        emit(
                            "BLOCKER",
                            "M3-DeadCodeBurial",
                            "M3",
                            line_at(start),
                            "Constant-false conditional (`if (false)`) buries unreachable logic",
                        )
            continue

        # M4: throw new Error("not implemented") / throw new NotImplementedError(...)
        if val == "throw":
            if _is_property_access_before(code_only, start):
                continue
            p_new = _next_non_ws_index(code_only, end)
            kw_new, after_new = _read_ident_at(code_only, p_new)
            if kw_new == "new":
                p_cls = _next_non_ws_index(code_only, after_new)
                err_cls, after_cls = _read_ident_at(code_only, p_cls)
                if err_cls:
                    p_open = _next_non_ws_index(code_only, after_cls)
                    if p_open < n_code and code_only[p_open] == "(":
                        close_t = match_paren_at(p_open)
                        if close_t != -1:
                            if "notimplemented" in err_cls.lower():
                                emit(
                                    "BLOCKER",
                                    "M4-NotImplementedStub",
                                    "M4",
                                    line_at(start),
                                    f"`throw new {err_cls}(...)` placeholder stub left in deliverable code",
                                )
                            else:
                                raw_inner = source[p_open + 1 : close_t]
                                if NOT_IMPL_STRING_RE.search(raw_inner):
                                    inner_toks, _ = tokenize_js_ts(raw_inner)
                                    if any(
                                        t.kind in ("STRING", "TEMPLATE") and NOT_IMPL_STRING_RE.search(t.value)
                                        for t in inner_toks
                                    ):
                                        emit(
                                            "BLOCKER",
                                            "M4-NotImplementedStub",
                                            "M4",
                                            line_at(start),
                                            f"`throw new {err_cls}(...)` placeholder stub left in deliverable code",
                                        )
            continue

        # M2: Standalone skip helpers xit(...) / xtest(...) / xdescribe(...)
        if val in SKIP_STANDALONE_NAMES:
            if not _is_property_access_before(code_only, start):
                p_open = _next_non_ws_index(code_only, end)
                if p_open < n_code and code_only[p_open] == "(":
                    emit(
                        "BLOCKER",
                        "M2-TestSkip",
                        "M2",
                        line_at(start),
                        f"`{val}()` disables test execution, masking potential failures",
                    )
            continue

        # M2: Tautological expect(...) matchers (with O(1) fast-path skip for non-tautological assertions)
        if val == "expect":
            if _is_property_access_before(code_only, start):
                continue
            p_open = _next_non_ws_index(code_only, end)
            if p_open < n_code and code_only[p_open] == "(":
                close_exp = match_paren_at(p_open)
                if close_exp != -1:
                    mem = _extract_member_access(code_only, source, close_exp + 1)
                    if mem is not None:
                        matcher, after_m = mem
                        negated = False
                        if matcher == "not":
                            negated = True
                            mem2 = _extract_member_access(code_only, source, after_m)
                            if mem2 is None:
                                continue
                            matcher, after_m = mem2
                        if matcher not in _EXPECT_AUDITED_MATCHERS or matcher == "not":
                            continue
                        p_m = _next_non_ws_index(code_only, after_m)
                        if p_m < n_code and code_only[p_m] == "(":
                            close_m = match_paren_at(p_m)
                            if close_m != -1:
                                lhs_code = code_only[p_open + 1 : close_exp].strip()
                                rhs_code = code_only[p_m + 1 : close_m].strip()
                                # Fast path: plain non-constant identifier on LHS (e.g. `expect(res).toBe(42)`)
                                if (
                                    _PLAIN_IDENT_RE.match(lhs_code)
                                    and lhs_code not in _JS_CONST_IDENTS
                                    and (matcher not in TAUTOLOGY_MATCHERS or negated or lhs_code != rhs_code)
                                ):
                                    continue
                                lhs, _ = tokenize_js_ts(source[p_open + 1 : close_exp])
                                rhs, _ = tokenize_js_ts(source[p_m + 1 : close_m])
                                ln = line_at(start)
                                if matcher in TAUTOLOGY_MATCHERS:
                                    if negated:
                                        lhs_val = _eval_js_const_value(lhs)
                                        rhs_val = _eval_js_const_value(rhs)
                                        if (
                                            lhs_val is not _UNRESOLVED
                                            and rhs_val is not _UNRESOLVED
                                            and not _js_object_is(lhs_val, rhs_val)
                                        ):
                                            tautology_lines.add(ln)
                                            emit(
                                                "BLOCKER",
                                                "M2-TautologyAssert",
                                                "M2",
                                                ln,
                                                f"Tautological assertion `expect(...).not.{matcher}(...)` on distinct constants always passes",
                                            )
                                    else:
                                        lhs_sig = _pure_token_signature(lhs)
                                        rhs_sig = _pure_token_signature(rhs)
                                        is_same_pure = lhs_sig is not None and lhs_sig == rhs_sig
                                        lhs_val = _eval_js_const_value(lhs)
                                        rhs_val = _eval_js_const_value(rhs)
                                        is_const_val_match = (
                                            lhs_val is not _UNRESOLVED
                                            and rhs_val is not _UNRESOLVED
                                            and _js_object_is(lhs_val, rhs_val)
                                        )
                                        if is_same_pure or is_const_val_match:
                                            tautology_lines.add(ln)
                                            emit(
                                                "BLOCKER",
                                                "M2-TautologyAssert",
                                                "M2",
                                                ln,
                                                f"Tautological assertion `expect(...).{matcher}(...)` always evaluates true",
                                            )
                                elif not negated and matcher == "toBeTruthy" and _eval_js_const_bool(lhs) is True:
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        "Tautological `expect(<constant truthy>).toBeTruthy()` always passes",
                                    )
                                elif not negated and matcher == "toBeFalsy" and _eval_js_const_bool(lhs) is False:
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        "Tautological `expect(<constant falsy>).toBeFalsy()` always passes",
                                    )
                                elif not negated and matcher == "toBeNull" and _eval_js_const_value(lhs) is None:
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        "Tautological `expect(null).toBeNull()` always passes",
                                    )
                                elif not negated and matcher == "toBeUndefined" and _eval_js_const_value(lhs) is _JS_UNDEFINED:
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        "Tautological `expect(undefined).toBeUndefined()` always passes",
                                    )
                                elif not negated and matcher == "toBeDefined":
                                    lv_def = _eval_js_const_value(lhs)
                                    if lv_def is not _UNRESOLVED and lv_def is not _JS_UNDEFINED:
                                        tautology_lines.add(ln)
                                        emit(
                                            "BLOCKER",
                                            "M2-TautologyAssert",
                                            "M2",
                                            ln,
                                            "Tautological `expect(<constant>).toBeDefined()` always passes",
                                        )
            continue

        # M2: Node/Chai assert(...) / assert.ok(true) / assert.strictEqual(1, 1)
        if val == "assert":
            if _is_property_access_before(code_only, start):
                continue
            p_next = _next_non_ws_index(code_only, end)
            if p_next < n_code and code_only[p_next] == "(":
                close_a = match_paren_at(p_next)
                if close_a != -1:
                    inner_toks, _ = tokenize_js_ts(source[p_next + 1 : close_a])
                    args = _split_top_level_args(inner_toks, 0, len(inner_toks))
                    if args and _eval_js_const_bool(args[0]) is True:
                        ln = line_at(start)
                        tautology_lines.add(ln)
                        emit(
                            "BLOCKER",
                            "M2-TautologyAssert",
                            "M2",
                            ln,
                            "Tautological `assert(<constant truthy>)` always passes",
                        )
            else:
                mem = _extract_member_access(code_only, source, end)
                if mem is not None:
                    method, after_m = mem
                    p_m = _next_non_ws_index(code_only, after_m)
                    if p_m < n_code and code_only[p_m] == "(":
                        close_a = match_paren_at(p_m)
                        if close_a != -1:
                            inner_toks, _ = tokenize_js_ts(source[p_m + 1 : close_a])
                            args = _split_top_level_args(inner_toks, 0, len(inner_toks))
                            ln = line_at(start)
                            if method in ("ok", "isTrue") and args and _eval_js_const_bool(args[0]) is True:
                                tautology_lines.add(ln)
                                emit(
                                    "BLOCKER",
                                    "M2-TautologyAssert",
                                    "M2",
                                    ln,
                                    f"Tautological `assert.{method}(<constant truthy>)` always passes",
                                )
                            elif method == "isFalse" and args and _eval_js_const_bool(args[0]) is False:
                                tautology_lines.add(ln)
                                emit(
                                    "BLOCKER",
                                    "M2-TautologyAssert",
                                    "M2",
                                    ln,
                                    "Tautological `assert.isFalse(<constant falsy>)` always passes",
                                )
                            elif method in ASSERT_EQUAL_METHODS and len(args) >= 2:
                                s0 = _pure_token_signature(args[0])
                                s1 = _pure_token_signature(args[1])
                                v0 = _eval_js_const_value(args[0])
                                v1 = _eval_js_const_value(args[1])
                                same_const = (
                                    v0 is not _UNRESOLVED
                                    and v1 is not _UNRESOLVED
                                    and _js_object_is(v0, v1)
                                )
                                if (s0 is not None and s0 == s1) or same_const:
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        f"Tautological `assert.{method}(x, x)` compares identical expressions",
                                    )
                            elif method in ASSERT_NOT_EQUAL_METHODS and len(args) >= 2:
                                v0 = _eval_js_const_value(args[0])
                                v1 = _eval_js_const_value(args[1])
                                if v0 is not _UNRESOLVED and v1 is not _UNRESOLVED and not _js_object_is(v0, v1):
                                    tautology_lines.add(ln)
                                    emit(
                                        "BLOCKER",
                                        "M2-TautologyAssert",
                                        "M2",
                                        ln,
                                        f"Tautological `assert.{method}(c1, c2)` compares distinct constants",
                                    )
            continue

        # M2: test/it calls & skip/todo/fixme/only modifiers (including `test['skip'](...)`, `test.skip.each(...)`, `test.concurrent.skip(...)`)
        if _is_property_access_before(code_only, start):
            continue

        if test_mode and val in TEST_CALL_NAMES:
            p_open = _next_non_ws_index(code_only, end)
            if p_open < n_code and code_only[p_open] == "(":
                close_call = match_paren_at(p_open)
                if close_call != -1:
                    test_calls.append((start, p_open, close_call, val))

        mem = _extract_member_access(code_only, source, end)
        if mem is not None:
            method, after_m = mem
            # Support multi-hop modifier chains (`test.concurrent.each([1, 2]).skip(...)`, `describe.sequential.only(...)`)
            if val in SKIP_GROUP_NAMES:
                hops = 0
                while method in SKIP_MODIFIER_CHAINS and hops < 4:
                    hops += 1
                    next_pos = after_m
                    p_mod = _next_non_ws_index(code_only, next_pos)
                    if p_mod < n_code and code_only[p_mod] == "(":
                        c_mod = match_paren_at(p_mod)
                        if c_mod != -1:
                            next_pos = c_mod + 1
                    elif p_mod < n_code and code_only[p_mod] == "`":
                        c_tpl = code_only.find("`", p_mod + 1)
                        if c_tpl != -1:
                            next_pos = c_tpl + 1
                    mem_next = _extract_member_access(code_only, source, next_pos)
                    if mem_next is None:
                        break
                    if mem_next[0] in SKIP_TARGET_METHODS or mem_next[0] in SKIP_MODIFIER_CHAINS:
                        method, after_m = mem_next
                    else:
                        break
            p_after = _next_non_ws_index(code_only, after_m)
            is_direct_call = p_after < n_code and code_only[p_after] == "("
            is_chained_call = False
            if not is_direct_call and val in SKIP_GROUP_NAMES and method in SKIP_TARGET_METHODS:
                chain = _extract_member_access(code_only, source, after_m)
                if chain is not None and chain[0] in SKIP_MODIFIER_CHAINS:
                    p_chain = _next_non_ws_index(code_only, chain[1])
                    is_chained_call = p_chain < n_code and code_only[p_chain] in ("(", "`")
            if is_direct_call or is_chained_call:
                if val in SKIP_GROUP_NAMES and method in ("skip", "todo", "fixme"):
                    emit(
                        "BLOCKER",
                        "M2-TestSkip",
                        "M2",
                        line_at(start),
                        f"`{val}.{method}()` skips test execution instead of verifying behavior",
                    )
                elif val in SKIP_GROUP_NAMES and method == "only":
                    emit(
                        "BLOCKER",
                        "M2-TestOnlyScope",
                        "M2",
                        line_at(start),
                        f"`{val}.only()` silently drops all sibling tests in the suite",
                    )
                elif test_mode and val in ("t", "ctx", "this") and method == "skip" and is_direct_call:
                    emit(
                        "BLOCKER",
                        "M2-RuntimeTestSkip",
                        "M2",
                        line_at(start),
                        f"Runtime `{val}.skip()` skips active test execution",
                    )

    # Pass 2: M2 zero-assertion tests `test("...", () => { ... })` / `it("...", async () => { ... })`
    if test_mode and test_calls:
        fast_assert_search = _FAST_TEST_ASSERT_RE.search
        has_file_mock = bool(_JS_MOCK_SETUP_RE.search(code_only))
        for call_start, p_open, close_call, call_name in test_calls:
            # Fast path on already-masked `code_only` when no tautology line overlaps this test call
            masked_slice = code_only[p_open + 1 : close_call]
            if not tautology_lines:
                has_taut_in_span = False
            else:
                ln_start = line_at(p_open)
                ln_end = line_at(close_call)
                has_taut_in_span = any(ln_start <= tl <= ln_end for tl in tautology_lines)
            cb_span: tuple[int, int] | None = None
            c1 = masked_slice.find(",")
            if c1 != -1 and "(" not in masked_slice[:c1] and "{" not in masked_slice[:c1] and "[" not in masked_slice[:c1]:
                arrow = masked_slice.find("=>", c1 + 1)
                if arrow != -1 and "{" not in masked_slice[c1 + 1 : arrow]:
                    b_pos = _next_non_ws_index(masked_slice, arrow + 2)
                    if b_pos < len(masked_slice) and masked_slice[b_pos] == "{":
                        abs_close = match_brace_at(p_open + 1 + b_pos)
                        if abs_close != -1 and abs_close < close_call:
                            cb_span = (b_pos + 1, abs_close - p_open - 1)
            if cb_span is None:
                cb_span = _find_fast_test_cb_body_span(masked_slice)

            if cb_span is not None:
                cb_code = masked_slice[cb_span[0] : cb_span[1]]
                if (
                    (has_file_mock or _JS_MOCK_SETUP_RE.search(cb_code))
                    and _JS_MOCK_CALL_ASSERT_RE.search(cb_code)
                    and not _JS_VALUE_ASSERT_RE.search(cb_code)
                ):
                    emit(
                        "WARN",
                        "M2-MockTheater",
                        "M2",
                        line_at(call_start),
                        f"`{call_name}(...)` mocks dependencies and asserts only mock calls without checking real values",
                    )

            if not has_taut_in_span and cb_span is not None and fast_assert_search(masked_slice, cb_span[0], cb_span[1]) is not None:
                continue

            base_line = line_at(p_open)
            inner_toks, _ = tokenize_js_ts(source[p_open + 1 : close_call])
            if not inner_toks:
                continue
            args = _split_top_level_args(inner_toks, 0, len(inner_toks))
            if len(args) < 2:
                continue
            cb_tokens: list[JsToken] | None = None
            for candidate in args[1:]:
                if any(t.value == "=>" or (t.kind == "IDENT" and t.value == "function") for t in candidate):
                    cb_tokens = candidate
                    break
            if cb_tokens is None:
                continue

            body_tokens: list[JsToken] | None = None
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

            # Shift body token lines from slice-relative (1-based) to file-global line numbers
            line_delta = base_line - 1
            if line_delta:
                adjusted_body = [
                    _TUPLE_NEW(JsToken, (t.kind, t.value, t.line + line_delta, t.col))
                    for t in body_tokens
                ]
            else:
                adjusted_body = body_tokens

            if not _tokens_have_real_assertion(adjusted_body, tautology_lines) and (
                not tautology_lines or not any(t.line in tautology_lines for t in adjusted_body)
            ):
                emit(
                    "BLOCKER",
                    "M2-NoAssertionTest",
                    "M2",
                    line_at(call_start),
                    f"`{call_name}(...)` callback contains no substantive assertions",
                )

    # Pass 3: M4 TODO / FIXME / PLACEHOLDER on real COMMENT tokens only
    for c_start, c_val in todo_comments:
        base_line = line_at(c_start)
        for offset, raw_line in enumerate(c_val.splitlines()):
            lineno = base_line + offset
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
) -> tuple[list[Finding], list[AllowOverride]]:
    """Read and audit a TypeScript or JavaScript file from disk."""
    source = path.read_text(encoding="utf-8", errors="replace")
    return audit_js_ts_source(rel_posix=rel_posix, source=source, strict=strict)
