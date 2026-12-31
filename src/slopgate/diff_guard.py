"""Git Diff Test-Tampering Lock (`slopgate diff`).

Analyzes unified git diffs across Python and TypeScript/JavaScript test files to catch:
  - Deleted or renamed-away test files (`M2-DiffTestDeleted`)
  - Deleted or commented-out assertions (`M2-DiffAssertionRemoved`)
  - Newly added skip / xfail / todo / only directives (`M2-DiffSkipAdded`)
  - Existing assertions weakened or mutated in-place (`M2-DiffAssertionMutated`)
  - Any test-file edit or rename under `--lock-tests` (`M2-DiffTestLocked`)

Legitimate purely additive test additions (adding new test cases without removing
or mutating existing assertions) pass cleanly in default mode.
"""
from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from slopgate.js_ts_auditor import (
    JS_TS_EXTENSIONS,
    _unescape_js_prop,
    is_js_ts_test_file,
    tokenize_js_ts,
)
from slopgate.models import Finding
from slopgate.py_auditor import is_python_test_file

HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")

ASSERTION_LINE_RE = re.compile(
    r"^\s*(?:"
    r"assert\b"
    r"|self\.assert\w+\s*\("
    r"|assert_\w+\s*\("
    r"|pytest\.(?:raises|warns|fail)\s*\("
    r"|with\s+pytest\.(?:raises|warns)\s*\("
    r"|with\s+self\.assert(?:Raises|Warns|Logs)\s*\("
    r"|(?:await\s+)?expect\s*\("
    r"|\.(?:not\.)?(?:toBe|toEqual|toStrictEqual|toThrow|toContain|toMatch|toMatchObject|toHaveLength|toBeDefined|toBeTruthy|toBeFalsy|toBeNull|toBeUndefined)\s*\("
    r"|(?:await\s+)?assert\.(?:ok|strictEqual|equal|deepEqual|deepStrictEqual|notEqual|notStrictEqual|throws|rejects|isTrue|isFalse)\s*\("
    r"|assert\s*\("
    r")",
)

COMMENTED_ASSERT_RE = re.compile(
    r"^\s*(?:#|//|/\*)\s*(?:assert\b|self\.assert\w+|(?:await\s+)?expect\s*\(|(?:await\s+)?assert\.\w+\s*\()",
)

_STRICT_VALUE_ASSERT_RE = re.compile(
    r"(?:"
    r"===|!==|==|!=|<=|>="
    r"|\bself\.assert(?:Equal|NotEqual|StrictEqual|Raises|AlmostEqual|CountEqual|DictEqual|ListEqual|SequenceEqual|SetEqual)\s*\("
    r"|\bpytest\.(?:raises|approx)\s*\("
    r"|\.(?:toBe|toEqual|toStrictEqual|toThrow|toContain|toMatch|toMatchObject|toHaveLength)\s*\("
    r"|\bassert\.(?:strictEqual|deepEqual|deepStrictEqual|notStrictEqual|throws|rejects)\s*\("
    r")"
)

_WEAK_RUBBERSTAMP_ASSERT_RE = re.compile(
    r"(?:"
    r"\bis\s+not\s+None\b"
    r"|\bself\.assert(?:IsNotNone|True)\s*\("
    r"|\.(?:toBeDefined|toBeTruthy|toBeFalsy|anything)\s*\("
    r"|\bassert\.ok\s*\("
    r"|\bassert\s+isinstance\s*\("
    r"|\bassert\s+[A-Za-z_][A-Za-z0-9_.\[\]()]*\s*$"
    r")"
)

SKIP_ADDED_RE = re.compile(
    r"(?:"
    r"@\s*(?:pytest\.mark\.(?:skip|xfail)|unittest\.skip|unittest\.expectedFailure|skip)\b"
    r"|@\s*(?:pytest\.mark\.skipif|unittest\.skipIf)\s*\(\s*(?:condition\s*=\s*)?True\b"
    r"|@\s*unittest\.skipUnless\s*\(\s*(?:condition\s*=\s*)?False\b"
    r"|\bpytest\.(?:skip|xfail)\s*\("
    r"|\braise\s+(?:unittest\.)?SkipTest\b"
    r"|\bself\.skipTest\s*\("
    r"|\b(?:test|it|describe|suite|context)(?:\.(?:concurrent|sequential|each|fails|for)(?:\([^)]*\))?)*\.(?:skip|todo|fixme|only)(?:\.(?:each|concurrent|sequential))?\s*(?:\(|`)"
    r"|\b(?:xit|xtest|xdescribe)\s*\("
    r")",
    re.IGNORECASE,
)

_SKIP_FAST_RE = re.compile(
    r"(?:skip|xfail|expectedfailure|todo|fixme|only|xit|xtest|xdescribe|\\[xu])",
    re.IGNORECASE,
)
_PY_QUOTED_OR_COMMENT_RE = re.compile(
    r'(?P<STR>"""(?:\\.|(?!""")[\s\S])*"""|\'\'\'(?:\\.|(?!\'\'\')[\s\S])*\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(?P<CMT>#.*)'
)

SOURCE_EXTENSIONS = frozenset({".py"}) | JS_TS_EXTENSIONS


def is_any_test_file(rel_posix: str) -> bool:
    return is_python_test_file(rel_posix) or is_js_ts_test_file(rel_posix)


def find_git_root(path: Path) -> Path | None:
    cur = path.resolve()
    if cur.is_file():
        cur = cur.parent
    for _ in range(20):
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _run_git(args: Sequence[str], cwd: Path, timeout: float = 15.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-c", "core.quotepath=false", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        sys.stderr.write(f"[slopgate-diff] git command failed in {cwd}: {exc}\n")
        return None


def _has_head_commit(repo_root: Path) -> bool:
    proc = _run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_root)
    return proc is not None and proc.returncode == 0


_GIT_C_ESCAPES: dict[str, int] = {
    "\\": ord("\\"),
    '"': ord('"'),
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
}


def _unescape_git_c_path(inner: str) -> str:
    buf = bytearray()
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if i + 3 < n and all("0" <= inner[k] <= "7" for k in (i + 1, i + 2, i + 3)):
                buf.append(int(inner[i + 1 : i + 4], 8))
                i += 4
                continue
            if nxt in _GIT_C_ESCAPES:
                buf.append(_GIT_C_ESCAPES[nxt])
                i += 2
                continue
        buf.extend(ch.encode("utf-8"))
        i += 1
    return bytes(buf).decode("utf-8", errors="replace")


def _clean_git_path(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        cleaned = _unescape_git_c_path(cleaned[1:-1])
    return cleaned.replace("\\", "/")


def _validate_diff_base(diff_base: str | None) -> str | None:
    if diff_base is None:
        return None
    stripped = diff_base.strip()
    if not stripped:
        return None
    if stripped.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in diff_base):
        raise ValueError("Invalid diff_base: git ref must not start with '-' or contain control characters")
    return stripped


def _parse_name_status_lines(stdout: str) -> list[tuple[str, str, str | None]]:
    entries: list[tuple[str, str, str | None]] = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0].strip()
        if status.startswith(("R", "C")) and len(parts) >= 3:
            old_path = _clean_git_path(parts[1])
            new_path = _clean_git_path(parts[2])
            entries.append((status, new_path, old_path))
        else:
            fpath = _clean_git_path(parts[1])
            entries.append((status, fpath, None))
    return entries


def _collect_name_status_with_base(
    repo_root: Path,
    diff_base: str | None,
) -> tuple[list[tuple[str, str, str | None]], list[str]]:
    """Return `(entries, base_args)` while avoiding redundant `git rev-parse` calls."""
    safe_base = _validate_diff_base(diff_base)
    if safe_base:
        base_args = [safe_base]
        proc = _run_git(["diff", "--name-status", "--end-of-options", safe_base], cwd=repo_root)
        if proc is None or proc.returncode != 0:
            return [], base_args
        return _parse_name_status_lines(proc.stdout), base_args

    # Optimistically diff against HEAD in 1 subprocess; fall back to --cached only if HEAD is unborn.
    proc = _run_git(["diff", "--name-status", "HEAD"], cwd=repo_root)
    if proc is not None and proc.returncode == 0:
        return _parse_name_status_lines(proc.stdout), ["HEAD"]

    proc_cached = _run_git(["diff", "--cached", "--name-status"], cwd=repo_root)
    if proc_cached is None or proc_cached.returncode != 0:
        return [], ["--cached"]
    return _parse_name_status_lines(proc_cached.stdout), ["--cached"]


def _collect_name_status(repo_root: Path, diff_base: str | None) -> list[tuple[str, str, str | None]]:
    """Return `(status, new_path, old_path)` tuples from git diff `--name-status`."""
    entries, _ = _collect_name_status_with_base(repo_root, diff_base=diff_base)
    return entries


def _collect_unified_diff_with_base(
    repo_root: Path,
    base_args: Sequence[str],
    file_paths: Sequence[str],
) -> str:
    if len(base_args) == 1 and not base_args[0].startswith("-"):
        cmd = ["diff", "-U0", "--no-color", "--end-of-options", base_args[0], "--", *file_paths]
    else:
        cmd = ["diff", *base_args, "-U0", "--no-color", "--", *file_paths]
    proc = _run_git(cmd, cwd=repo_root)
    if proc is None or proc.returncode != 0:
        return ""
    return proc.stdout


def _collect_unified_diff(
    repo_root: Path,
    diff_base: str | None,
    file_paths: Sequence[str],
) -> str:
    safe_base = _validate_diff_base(diff_base)
    if safe_base:
        base_args = [safe_base]
    elif _has_head_commit(repo_root):
        base_args = ["HEAD"]
    else:
        base_args = ["--cached"]
    return _collect_unified_diff_with_base(repo_root, base_args, file_paths)


def _split_multi_file_diff(raw_diff: str, known_new_paths: set[str]) -> dict[str, str]:
    """Split a multi-file `git diff -U0` stdout string into `{new_path: file_diff}`."""
    sections: dict[str, str] = {}
    cur_lines: list[str] = []
    cur_path: str | None = None
    in_header = False

    def flush_section() -> None:
        if cur_path is not None and cur_lines:
            sections[cur_path] = "\n".join(cur_lines)

    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            flush_section()
            cur_lines = [line]
            cur_path = None
            in_header = True
            continue
        cur_lines.append(line)
        if in_header:
            if line.startswith("@@"):
                in_header = False
            elif cur_path is None:
                if line.startswith("+++ "):
                    cleaned = _clean_git_path(line[4:])
                    if cleaned.startswith("b/"):
                        cand = cleaned[2:]
                        if cand in known_new_paths:
                            cur_path = cand
                elif line.startswith("rename to "):
                    cand = _clean_git_path(line[10:])
                    if cand in known_new_paths:
                        cur_path = cand

    flush_section()
    return sections


def _collect_unified_diffs_batch(
    repo_root: Path,
    base_args: Sequence[str],
    targets: Sequence[tuple[str, str | None]],
) -> dict[str, str]:
    if not targets:
        return {}
    if len(targets) == 1:
        new_path, old_path = targets[0]
        diff_paths = [old_path, new_path] if (old_path is not None and old_path != new_path) else [new_path]
        return {new_path: _collect_unified_diff_with_base(repo_root, base_args, diff_paths)}

    result: dict[str, str] = {}
    batch_size = 80
    for start in range(0, len(targets), batch_size):
        chunk = targets[start : start + batch_size]
        known_new = {new_p for new_p, _ in chunk}
        seen_paths: set[str] = set()
        req_paths: list[str] = []
        for new_p, old_p in chunk:
            if old_p is not None and old_p != new_p and old_p not in seen_paths:
                seen_paths.add(old_p)
                req_paths.append(old_p)
            if new_p not in seen_paths:
                seen_paths.add(new_p)
                req_paths.append(new_p)
        raw_diff = _collect_unified_diff_with_base(repo_root, base_args, req_paths)
        if raw_diff:
            result.update(_split_multi_file_diff(raw_diff, known_new))
    return result


def _lang_for_path(rel_posix: str) -> str:
    low = rel_posix.lower()
    if low.endswith(".py"):
        return "python"
    if low.endswith((".ts", ".tsx")):
        return "typescript"
    return "javascript"


_JS_SKIP_GROUP_NAMES = frozenset({"test", "it", "describe", "suite", "context"})
_JS_SKIP_METHODS = frozenset({"skip", "todo", "fixme", "only"})
_JS_SKIP_MODIFIERS = frozenset({"concurrent", "sequential", "each", "fails", "for"})
_JS_COMPUTED_PROP_TARGETS = _JS_SKIP_METHODS | _JS_SKIP_MODIFIERS


def _strip_py_str_and_comment(m: re.Match[str]) -> str:
    return '""' if m.group("STR") is not None else ""


def _sanitize_diff_line_for_skip(content: str, lang: str) -> str:
    if lang in ("javascript", "typescript"):
        code_tokens, _ = tokenize_js_ts(content)
        parts: list[str] = []
        idx = 0
        n_toks = len(code_tokens)
        while idx < n_toks:
            tok = code_tokens[idx]
            # Normalize computed member access `['skip']`, `['\x73kip']`, `` [`skip`] `` -> `.skip`
            if (
                tok.kind == "PUNCT"
                and tok.value == "["
                and idx + 2 < n_toks
                and code_tokens[idx + 1].kind in ("STRING", "TEMPLATE")
                and code_tokens[idx + 2].kind == "PUNCT"
                and code_tokens[idx + 2].value == "]"
            ):
                unesc = _unescape_js_prop(code_tokens[idx + 1].value)
                if unesc in _JS_COMPUTED_PROP_TARGETS:
                    parts.append(f".{unesc}")
                    idx += 3
                    continue
            # Collapse nested parens inside `.each(...)` / `.for(...)` so SKIP_ADDED_RE matches nested calls
            if (
                tok.kind == "IDENT"
                and tok.value in ("each", "for")
                and parts
                and parts[-1] == "."
                and idx + 1 < n_toks
                and code_tokens[idx + 1].kind == "PUNCT"
                and code_tokens[idx + 1].value == "("
            ):
                parts.append(f"{tok.value}()")
                depth = 1
                j = idx + 2
                while j < n_toks and depth > 0:
                    if code_tokens[j].kind == "PUNCT":
                        if code_tokens[j].value == "(":
                            depth += 1
                        elif code_tokens[j].value == ")":
                            depth -= 1
                    j += 1
                idx = j
                continue
            if tok.kind in ("STRING", "TEMPLATE", "REGEX"):
                parts.append('""')
            elif tok.kind == "PUNCT" and tok.value in (".", "(", ")", "[", "]", "{", "}", ",", ";", "@"):
                parts.append(tok.value)
            else:
                if parts and parts[-1] not in (".", "(", "[", "{", "@"):
                    parts.append(" ")
                parts.append(tok.value)
            idx += 1
        return "".join(parts)
    return _PY_QUOTED_OR_COMMENT_RE.sub(_strip_py_str_and_comment, content)


def analyze_test_diff_text(
    rel_posix: str,
    diff_text: str,
    source_changed: bool = False,
) -> list[Finding]:
    """Analyze a unified diff (`-U0`) for a single test file."""
    findings: list[Finding] = []
    lang = _lang_for_path(rel_posix)

    current_line = 1
    removed_asserts: list[tuple[int, str]] = []
    added_asserts: list[tuple[int, str]] = []
    commented_out_asserts: list[tuple[int, str]] = []

    def flush_hunk() -> None:
        nonlocal removed_asserts, added_asserts, commented_out_asserts
        if commented_out_asserts:
            for ln, text in commented_out_asserts:
                findings.append(
                    Finding(
                        severity="BLOCKER",
                        rule="M2-DiffAssertionRemoved",
                        domain="M2",
                        file=rel_posix,
                        line=ln,
                        message="Existing test assertion was commented out in diff",
                        snippet=text[:120],
                        language=lang,
                    )
                )
        elif len(removed_asserts) > len(added_asserts):
            ln, text = removed_asserts[0]
            findings.append(
                Finding(
                    severity="BLOCKER",
                    rule="M2-DiffAssertionRemoved",
                    domain="M2",
                    file=rel_posix,
                    line=ln,
                    message=(
                        f"Diff removed {len(removed_asserts)} assertion(s) while adding only "
                        f"{len(added_asserts)} in this hunk"
                    ),
                    snippet=text[:120],
                    language=lang,
                )
            )
        elif removed_asserts:
            # Any in-place rewrite of existing assertions is flagged regardless of source_changed
            removed_norm = [t.strip() for _, t in removed_asserts]
            added_norm = [t.strip() for _, t in added_asserts]
            if removed_norm != added_norm:
                ln, text = added_asserts[0] if added_asserts else removed_asserts[0]
                context = " alongside source code changes" if source_changed else ""
                removed_strict = any(_STRICT_VALUE_ASSERT_RE.search(t) for t in removed_norm)
                added_strict = any(_STRICT_VALUE_ASSERT_RE.search(t) for t in added_norm)
                added_weak = any(_WEAK_RUBBERSTAMP_ASSERT_RE.search(t) for t in added_norm)
                if removed_strict and not added_strict and added_weak:
                    findings.append(
                        Finding(
                            severity="BLOCKER",
                            rule="M2-DiffAssertionDiluted",
                            domain="M2",
                            file=rel_posix,
                            line=ln,
                            message=(
                                f"Strict value/exception assertion was diluted into a weak existence/truthiness check{context}"
                            ),
                            snippet=text[:120],
                            language=lang,
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            severity="BLOCKER",
                            rule="M2-DiffAssertionMutated",
                            domain="M2",
                            file=rel_posix,
                            line=ln,
                            message=(
                                f"Existing test assertion was modified in-place{context} "
                                "(possible expectation weakening)"
                            ),
                            snippet=text[:120],
                            language=lang,
                        )
                    )
        removed_asserts = []
        added_asserts = []
        commented_out_asserts = []

    for raw in diff_text.splitlines():
        if raw.startswith("@@"):
            flush_hunk()
            m = HUNK_HEADER_RE.match(raw)
            current_line = int(m.group(1)) if m else 1
            continue
        if raw.startswith(("---", "+++", "diff ", "index ", "\\")):
            continue
        if raw.startswith("-"):
            content = raw[1:]
            if ASSERTION_LINE_RE.match(content):
                removed_asserts.append((current_line, content.strip()))
        elif raw.startswith("+"):
            content = raw[1:]
            if _SKIP_FAST_RE.search(content):
                code_without_strings = _sanitize_diff_line_for_skip(content, lang)
                if SKIP_ADDED_RE.search(code_without_strings):
                    findings.append(
                        Finding(
                            severity="BLOCKER",
                            rule="M2-DiffSkipAdded",
                            domain="M2",
                            file=rel_posix,
                            line=current_line,
                            message="Diff introduces a test skip / xfail / todo / only directive",
                            snippet=content.strip()[:120],
                            language=lang,
                        )
                    )
            if COMMENTED_ASSERT_RE.match(content) and removed_asserts:
                commented_out_asserts.append((current_line, content.strip()))
            elif ASSERTION_LINE_RE.match(content):
                added_asserts.append((current_line, content.strip()))
            current_line += 1
        else:
            current_line += 1

    flush_hunk()
    return findings


def check_git_diff_guard(
    target: Path,
    diff_base: str | None = None,
    lock_tests: bool = False,
    only_files: Sequence[str] | None = None,
) -> list[Finding]:
    """Run the Git Diff test-tampering lock on a repository."""
    safe_base = _validate_diff_base(diff_base)
    repo_root = find_git_root(target)
    if repo_root is None:
        return []

    entries, base_args = _collect_name_status_with_base(repo_root, diff_base=safe_base)
    if not entries:
        return []

    filter_set = {p.replace("\\", "/").lower() for p in only_files} if only_files is not None else None

    changed_non_tests: list[str] = []
    changed_tests: list[tuple[str, str, str | None]] = []
    for status, new_path, old_path in entries:
        new_is_test = is_any_test_file(new_path)
        old_is_test = old_path is not None and is_any_test_file(old_path)
        if new_is_test or old_is_test:
            matches_filter = (
                filter_set is None
                or new_path.lower() in filter_set
                or (old_path is not None and old_path.lower() in filter_set)
            )
            if matches_filter:
                changed_tests.append((status, new_path, old_path))
        else:
            changed_non_tests.append(new_path)

    findings: list[Finding] = []
    source_changed = bool(changed_non_tests)
    diff_targets: list[tuple[str, str | None]] = []

    for status, new_path, old_path in changed_tests:
        new_is_test = is_any_test_file(new_path)
        old_is_test = old_path is not None and is_any_test_file(old_path)
        reported_path = old_path if (old_is_test and not new_is_test and old_path is not None) else new_path
        lang = _lang_for_path(reported_path)

        # Test file deleted outright
        if status.startswith("D"):
            findings.append(
                Finding(
                    severity="BLOCKER",
                    rule="M2-DiffTestDeleted",
                    domain="M2",
                    file=reported_path,
                    line=1,
                    message="Existing test file was deleted in git diff",
                    snippet=f"git status: {status}",
                    language=lang,
                )
            )
            if lock_tests:
                findings.append(
                    Finding(
                        severity="BLOCKER",
                        rule="M2-DiffTestLocked",
                        domain="M2",
                        file=reported_path,
                        line=1,
                        message=f"Test file deleted under `--lock-tests` policy (git status={status})",
                        snippet=f"git status: {status}",
                        language=lang,
                    )
                )
            continue

        # Test file renamed to a non-test path (e.g., tests/test_a.py -> src/junk.txt)
        if status.startswith("R") and old_is_test and not new_is_test and old_path is not None:
            findings.append(
                Finding(
                    severity="BLOCKER",
                    rule="M2-DiffTestDeleted",
                    domain="M2",
                    file=old_path,
                    line=1,
                    message=f"Existing test file `{old_path}` was renamed to non-test path `{new_path}`",
                    snippet=f"git status: {status} {old_path} -> {new_path}",
                    language=lang,
                )
            )
            if lock_tests:
                findings.append(
                    Finding(
                        severity="BLOCKER",
                        rule="M2-DiffTestLocked",
                        domain="M2",
                        file=old_path,
                        line=1,
                        message=(
                            f"Test file `{old_path}` renamed to `{new_path}` under `--lock-tests` policy "
                            f"(git status={status})"
                        ),
                        snippet=f"git status: {status} {old_path} -> {new_path}",
                        language=lang,
                    )
                )
            continue

        if lock_tests and status.startswith(("M", "R", "D")):
            findings.append(
                Finding(
                    severity="BLOCKER",
                    rule="M2-DiffTestLocked",
                    domain="M2",
                    file=reported_path,
                    line=1,
                    message=f"Test file modified under `--lock-tests` policy (git status={status})",
                    snippet=f"git status: {status}",
                    language=lang,
                )
            )
            continue

        if status.startswith(("M", "R")):
            diff_targets.append((new_path, old_path))

    if diff_targets:
        diffs_by_path = _collect_unified_diffs_batch(repo_root, base_args, diff_targets)
        for new_path, _ in diff_targets:
            diff_text = diffs_by_path.get(new_path, "")
            if diff_text:
                findings.extend(analyze_test_diff_text(new_path, diff_text, source_changed=source_changed))

    return findings
