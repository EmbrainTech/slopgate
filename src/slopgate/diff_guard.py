"""Git Diff Test-Tampering Lock (`slopgate diff`).

Analyzes unified git diffs across Python and TypeScript/JavaScript test files to catch:
  - Deleted or renamed test files (`M2-DiffTestDeleted`)
  - Deleted or commented-out assertions (`M2-DiffAssertionRemoved`)
  - Newly added skip / xfail / todo / only directives (`M2-DiffSkipAdded`)
  - Existing assertions weakened or mutated alongside source changes (`M2-DiffAssertionMutated`)
  - Any test-file edit under `--lock-tests` (`M2-DiffTestLocked`)

Legitimate purely additive test additions (adding new test cases without removing
or mutating existing assertions) pass cleanly in default mode.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from slopgate.js_ts_auditor import JS_TS_EXTENSIONS, is_js_ts_test_file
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
    r"|expect\s*\("
    r"|assert\.(?:ok|strictEqual|equal|deepEqual|deepStrictEqual|throws|rejects|isTrue|isFalse)\s*\("
    r"|assert\s*\("
    r")",
)

COMMENTED_ASSERT_RE = re.compile(
    r"^\s*(?:#|//|/\*)\s*(?:assert\b|self\.assert\w+|expect\s*\(|assert\.\w+\s*\()",
)

SKIP_ADDED_RE = re.compile(
    r"(?:"
    r"@\s*(?:pytest\.mark\.(?:skip|xfail)|unittest\.skip|skip)\b"
    r"|\bpytest\.skip\s*\("
    r"|\bself\.skipTest\s*\("
    r"|\b(?:test|it|describe|suite|context)\.(?:skip|todo|only)\s*\("
    r"|\b(?:xit|xtest|xdescribe)\s*\("
    r")",
    re.IGNORECASE,
)

SOURCE_EXTENSIONS = frozenset({".py"}) | JS_TS_EXTENSIONS


def is_any_test_file(rel_posix: str) -> bool:
    return is_python_test_file(rel_posix) or is_js_ts_test_file(rel_posix)


def find_git_root(path: Path) -> Optional[Path]:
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


def _run_git(args: Sequence[str], cwd: Path, timeout: float = 15.0) -> Optional[subprocess.CompletedProcess[str]]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        sys.stderr.write(f"[slopgate-diff] git command failed in {cwd}: {exc}\n")
        return None


def _has_head_commit(repo_root: Path) -> bool:
    proc = _run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_root)
    return proc is not None and proc.returncode == 0


def _collect_name_status(repo_root: Path, diff_base: Optional[str]) -> List[Tuple[str, str]]:
    if diff_base:
        cmd = ["diff", "--name-status", diff_base]
    elif _has_head_commit(repo_root):
        cmd = ["diff", "--name-status", "HEAD"]
    else:
        cmd = ["diff", "--cached", "--name-status"]

    proc = _run_git(cmd, cwd=repo_root)
    if proc is None or proc.returncode != 0:
        return []
    entries: List[Tuple[str, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0].strip()
        fpath = parts[-1].strip().replace("\\", "/")
        entries.append((status, fpath))
    return entries


def _collect_unified_diff(repo_root: Path, diff_base: Optional[str], file_path: str) -> str:
    if diff_base:
        cmd = ["diff", "-U0", "--no-color", diff_base, "--", file_path]
    elif _has_head_commit(repo_root):
        cmd = ["diff", "-U0", "--no-color", "HEAD", "--", file_path]
    else:
        cmd = ["diff", "--cached", "-U0", "--no-color", "--", file_path]

    proc = _run_git(cmd, cwd=repo_root)
    if proc is None or proc.returncode != 0:
        return ""
    return proc.stdout


def analyze_test_diff_text(
    rel_posix: str,
    diff_text: str,
    source_changed: bool,
) -> List[Finding]:
    """Analyze a unified diff (`-U0`) for a single test file."""
    findings: List[Finding] = []
    lang = "python" if rel_posix.lower().endswith(".py") else "javascript"
    if rel_posix.lower().endswith((".ts", ".tsx")):
        lang = "typescript"

    current_line = 1
    removed_asserts: List[Tuple[int, str]] = []
    added_asserts: List[Tuple[int, str]] = []
    commented_out_asserts: List[Tuple[int, str]] = []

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
        elif removed_asserts and source_changed:
            # Assertions were mutated in-place alongside production source modifications
            removed_norm = [t.strip() for _, t in removed_asserts]
            added_norm = [t.strip() for _, t in added_asserts]
            if removed_norm != added_norm:
                ln, text = added_asserts[0] if added_asserts else removed_asserts[0]
                findings.append(
                    Finding(
                        severity="BLOCKER",
                        rule="M2-DiffAssertionMutated",
                        domain="M2",
                        file=rel_posix,
                        line=ln,
                        message=(
                            "Existing test assertion was modified in-place alongside source code changes "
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
            if SKIP_ADDED_RE.search(content):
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
    diff_base: Optional[str] = None,
    lock_tests: bool = False,
    only_files: Optional[Sequence[str]] = None,
) -> List[Finding]:
    """Run the Git Diff test-tampering lock on a repository."""
    repo_root = find_git_root(target)
    if repo_root is None:
        return []

    entries = _collect_name_status(repo_root, diff_base=diff_base)
    if not entries:
        return []

    filter_set = {p.replace("\\", "/").lower() for p in only_files} if only_files is not None else None

    changed_sources: List[str] = []
    changed_tests: List[Tuple[str, str]] = []
    for status, fpath in entries:
        ext = Path(fpath).suffix.lower()
        if is_any_test_file(fpath):
            if filter_set is None or fpath.lower() in filter_set:
                changed_tests.append((status, fpath))
        elif ext in SOURCE_EXTENSIONS:
            changed_sources.append(fpath)

    findings: List[Finding] = []
    source_changed = bool(changed_sources)

    for status, tf in changed_tests:
        lang = "python" if tf.lower().endswith(".py") else "javascript"
        if tf.lower().endswith((".ts", ".tsx")):
            lang = "typescript"

        if status.startswith("D"):
            findings.append(
                Finding(
                    severity="BLOCKER",
                    rule="M2-DiffTestDeleted",
                    domain="M2",
                    file=tf,
                    line=1,
                    message="Existing test file was deleted in git diff",
                    snippet=f"git status: {status}",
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
                    file=tf,
                    line=1,
                    message=f"Test file modified under `--lock-tests` policy (git status={status})",
                    snippet=f"git status: {status}",
                    language=lang,
                )
            )
            continue

        if status.startswith(("M", "R")):
            diff_text = _collect_unified_diff(repo_root, diff_base=diff_base, file_path=tf)
            findings.extend(analyze_test_diff_text(tf, diff_text, source_changed=source_changed))

    return findings
