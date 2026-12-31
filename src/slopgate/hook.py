"""Native Coding Agent Stop Hook engine (`slopgate hook`) and project setup (`slopgate init`).

Supports Claude Code, Codex CLI, Cursor, and Gemini CLI stop-hook workflows:
  - Fast-path exits in milliseconds when no code files were edited
  - Loop-safe per-session/turn block counter prevents infinite retry loops
  - Detects static BLOCKERs across Python & JS/TS, Git test tampering, and
    unverified "all tests pass" claims without a post-edit passing test run
  - Fail-closed verification tracking with real runner whitelist and OpenAI/Anthropic result parsing
  - `slopgate init` safely writes, upgrades in-place, or previews (`--dry-run`) hook configurations
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from slopgate.diff_guard import (
    _clean_git_path,
    check_git_diff_guard,
    find_git_root,
    is_any_test_file,
)
from slopgate.js_ts_auditor import JS_TS_EXTENSIONS, audit_js_ts_file
from slopgate.models import Finding
from slopgate.py_auditor import audit_python_file
from slopgate.runner import _strip_ansi, parse_verify_command
from slopgate.sabotage import run_sabotage

AUDITED_CODE_EXTS = frozenset({".py"}) | JS_TS_EXTENSIONS

CLAIM_VERIFIED_RE = re.compile(
    r"(?:"
    r"all\s+tests\s+pass(?:ed|ing)?"
    r"|tests?\s+(?:are\s+)?(?:all\s+)?(?:passing|green)"
    r"|verified\s+by\s+running"
    r"|build\s+passes\s+and\s+tests\s+pass"
    r"|slopgate\s+pass(?:ed)?"
    r"|已实测通过|全部测试通过|测试全部通过"
    r")",
    re.IGNORECASE,
)

ABSTAIN_CLAIM_RE = re.compile(
    r"(?:not\s+(?:yet\s+)?tested|did\s+not\s+run\s+tests|unverified|unable\s+to\s+run|未实测|未验证|待验证)",
    re.IGNORECASE,
)

FAILED_CMD_OUTPUT_RE = re.compile(
    r"(?:"
    r"exited\s+with\s+(?:exit\s+)?code\s+[1-9]\d*"
    r"|exit\s+(?:code|status)\s*[:=]?\s*[1-9]\d*"
    r"|returncode\s*[:=]\s*[1-9]\d*"
    r"|VERDICT:\s*FAIL"
    r"|FAILED\s*\("
    r"|^FAILED\s+"
    r"|\b[1-9]\d*\s+failed\b"
    r"|Traceback\s+\(most recent call last\)"
    r"|\"ok\"\s*:\s*false"
    r"|no\s+tests\s+ran"
    r"|collected\s+0\s+items"
    r"|Ran\s+0\s+tests?"
    r"|\b0\s+passed\b"
    r"|ERROR\s+collecting\b"
    r")",
    re.IGNORECASE | re.MULTILINE,
)
_DESELECTED_RE = re.compile(r"\b\d+\s+deselected\b", re.IGNORECASE)
_ALL_SKIPPED_OR_XFAILED_RE = re.compile(r"\b[1-9]\d*\s+(?:skipped|xfailed)\b", re.IGNORECASE)
_NONZERO_PASSED_RE = re.compile(r"\b[1-9]\d*\s+passed\b", re.IGNORECASE)

DIRECT_VERIFY_RUNNERS = frozenset({
    "pytest",
    "py.test",
    "unittest",
    "vitest",
    "jest",
    "mocha",
    "ava",
    "tap",
    "playwright",
    "cypress",
    "ruff",
    "flake8",
    "pylint",
    "mypy",
    "pyright",
    "basedpyright",
    "ty",
    "tsc",
    "eslint",
    "biome",
    "oxlint",
    "slopgate",
    "ctest",
    "rspec",
    "phpunit",
    "nose",
    "nose2",
    "tox",
    "nox",
})

PYTHON_BIN_NAMES = frozenset({"python", "python3", "py", "python.exe", "python3.exe", "py.exe"})
PYTHON_VERIFY_MODULES = frozenset({
    "pytest",
    "unittest",
    "mypy",
    "ruff",
    "flake8",
    "pylint",
    "slopgate",
    "doctest",
    "compileall",
    "py_compile",
    "coverage",
    "tox",
    "nox",
    "nose",
    "nose2",
    "behave",
})
JS_PKG_MANAGERS = frozenset({"npm", "pnpm", "yarn", "bun", "deno"})
JS_VERIFY_SUBCMDS = frozenset({"test", "check", "lint", "typecheck", "build", "verify", "ci"})
JS_VERIFY_SCRIPT_TOKENS = frozenset({"test", "tests", "lint", "check", "build", "typecheck", "verify"})
CARGO_VERIFY_SUBCMDS = frozenset({"test", "check", "clippy", "build", "nextest"})
GO_VERIFY_SUBCMDS = frozenset({"test", "vet", "build"})
MAKE_VERIFY_TARGETS = frozenset({"test", "tests", "check", "lint", "build", "verify", "typecheck"})
JVM_BUILD_TOOLS = frozenset({"mvn", "mvnw", "gradle", "gradlew"})
JVM_VERIFY_SUBCMDS = frozenset({"test", "check", "verify", "build"})
DOTNET_VERIFY_SUBCMDS = frozenset({"test", "build"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
TEST_SCRIPT_NAME_RE = re.compile(r"^(?:test_.*|.*_test|tamer_gate|run_tests|run_pytest.*)\.py$", re.IGNORECASE)
_NOOP_FLAGS_CASE_SENSITIVE = frozenset({"-V", "-h", "-?"})
_NOOP_FLAGS_LOWER = frozenset({
    "--version",
    "--help",
    "--collect-only",
    "--co",
    "--fixtures",
    "--markers",
    "--setup-only",
    "--setup-plan",
    "--list-tests",
    "--show-only",
})
_EMPTY_FILTER_RE = re.compile(r"^_*(?:none|nothing|nomatch|no_match|never|false|empty)_*$", re.IGNORECASE)
_PSEUDO_SUCCESS_CMDS = frozenset({"true", ":", "echo", "printf", "write-output", "write-host", "rem", "$true"})

EDIT_TOOL_NAMES = frozenset({
    "write_file",
    "edit_file",
    "Write",
    "Edit",
    "MultiEdit",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "apply_patch",
})

SHELL_TOOL_NAMES = frozenset({
    "Bash",
    "run_command",
    "shell",
    "shell_exec",
    "execute_command",
    "terminal",
})

FAILED_STATUS_VALUES = frozenset({"ERROR", "FAILED", "FAIL", "TIMEOUT", "CANCELLED", "CANCELED"})


def _split_shell_segments_with_ops(cmd: str) -> list[tuple[str | None, str, str | None]]:
    """Split a shell command line into `(prev_op, segment, next_op)` tuples."""
    raw_items: list[tuple[str | None, str]] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    prev_op: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "\\" and in_double and i + 1 < n and os.name != "nt":
            cur.append(ch)
            cur.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in (";", "\n", "\r"):
                seg = "".join(cur).strip()
                if seg:
                    raw_items.append((prev_op, seg))
                cur = []
                prev_op = ";"
                i += 1
                continue
            if ch in ("&", "|"):
                op = ch + ch if (i + 1 < n and cmd[i + 1] == ch) else ch
                seg = "".join(cur).strip()
                if seg:
                    raw_items.append((prev_op, seg))
                cur = []
                prev_op = op
                i += len(op)
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        raw_items.append((prev_op, tail))

    out: list[tuple[str | None, str, str | None]] = []
    for idx, (pop, seg) in enumerate(raw_items):
        if idx + 1 < len(raw_items):
            nop = raw_items[idx + 1][0]
        elif not tail and prev_op == "&":
            nop = "&"
        else:
            nop = None
        out.append((pop, seg, nop))
    return out


def _split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command line into top-level segments separated by &&, ||, ;, |, or newlines."""
    return [seg for _, seg, _ in _split_shell_segments_with_ops(cmd)]


def _has_noop_or_info_flags(args: Sequence[str]) -> bool:
    for idx, arg in enumerate(args):
        if arg in _NOOP_FLAGS_CASE_SENSITIVE:
            return True
        low = arg.lower()
        if low in _NOOP_FLAGS_LOWER or low.startswith(("--collect-only=", "--help=", "--version=")):
            return True
        if arg == "-k" and idx + 1 < len(args):
            val = args[idx + 1].strip()
            if not val or _EMPTY_FILTER_RE.match(val):
                return True
        elif arg.startswith("-k") and len(arg) > 2:
            val = arg[2:].lstrip("=").strip()
            if not val or _EMPTY_FILTER_RE.match(val):
                return True
        elif low == "--filter" and idx + 1 < len(args):
            val = args[idx + 1].strip()
            if not val or _EMPTY_FILTER_RE.match(val):
                return True
        elif low.startswith("--filter="):
            val = arg.split("=", 1)[1].strip()
            if not val or _EMPTY_FILTER_RE.match(val):
                return True
    return False


def _segment_is_pseudo_success(tokens: Sequence[str]) -> bool:
    if not tokens:
        return False
    first_raw = tokens[0].lstrip("(")
    first = _normalize_exe_name(first_raw)
    if first in _PSEUDO_SUCCESS_CMDS:
        return True
    if first == "exit":
        if len(tokens) == 1:
            return True
        arg1 = tokens[1].rstrip(")")
        try:
            return int(arg1, 10) == 0
        except ValueError:
            return False
    low0 = first_raw.lower()
    if low0.startswith(("$lastexitcode", "$global:lastexitcode", "$script:lastexitcode", "$env:")):
        joined = " ".join(tokens).lower()
        return "=0" in joined.replace(" ", "") or "0" in [t.rstrip(")") for t in tokens[1:]]
    return False


def _tokenize_segment(segment: str) -> list[str]:
    try:
        tokens = shlex.split(segment, posix=(os.name != "nt"))
    except ValueError:
        tokens = segment.split()
    out: list[str] = []
    for tok in tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            out.append(tok[1:-1])
        else:
            out.append(tok)
    return out


def _normalize_exe_name(token: str) -> str:
    base = Path(token).name.lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _segment_is_verify_runner(tokens: Sequence[str], _depth: int = 0) -> bool:
    if not tokens or _depth > 4:
        return False
    idx = 0
    while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    if idx >= len(tokens):
        return False

    rem = list(tokens[idx:])
    exe = _normalize_exe_name(rem[0])

    # Unwrap common wrappers (`env`, `timeout`, `npx`, `uv run`, `poetry run`, `rtk-safe --`)
    if exe == "env":
        return _segment_is_verify_runner(rem[1:], _depth + 1)
    if exe in ("npx", "pnpx", "bunx"):
        rest = [t for t in rem[1:] if not t.startswith("-")]
        return _segment_is_verify_runner(rest, _depth + 1)
    if exe in ("uv", "poetry", "pdm", "pipenv") and len(rem) >= 3 and rem[1].lower() == "run":
        return _segment_is_verify_runner(rem[2:], _depth + 1)
    if exe == "rtk-safe" and "--" in rem:
        pos = rem.index("--")
        return _segment_is_verify_runner(rem[pos + 1 :], _depth + 1)

    if exe in DIRECT_VERIFY_RUNNERS:
        if _has_noop_or_info_flags(rem[1:]):
            return False
        return not (len(rem) >= 2 and rem[1].lower() in ("version", "help"))

    if exe in PYTHON_BIN_NAMES or exe.startswith("python3."):
        py_args = rem[1:]
        if _has_noop_or_info_flags(py_args):
            return False
        j = 0
        while j < len(py_args):
            arg = py_args[j]
            if arg in ("-c", "--command"):
                return False
            if arg == "-m" and j + 1 < len(py_args):
                mod = py_args[j + 1].split(".", 1)[0].lower()
                return mod in PYTHON_VERIFY_MODULES
            if arg in ("-X", "-W") and j + 1 < len(py_args):
                j += 2
                continue
            if arg.startswith("-"):
                j += 1
                continue
            return bool(TEST_SCRIPT_NAME_RE.match(Path(arg).name))
        return False

    if exe in JS_PKG_MANAGERS and len(rem) >= 2:
        if _has_noop_or_info_flags(rem[1:]):
            return False
        sub = rem[1].lower()
        if sub in JS_VERIFY_SUBCMDS:
            return True
        if sub == "run" and len(rem) >= 3:
            script_parts = [p for p in re.split(r"[:_\-./]+", rem[2].lower()) if p]
            return any(part in JS_VERIFY_SCRIPT_TOKENS for part in script_parts)
        return False

    if exe == "cargo" and len(rem) >= 2:
        return rem[1].lower() in CARGO_VERIFY_SUBCMDS and not _has_noop_or_info_flags(rem[2:])
    if exe == "go" and len(rem) >= 2:
        return rem[1].lower() in GO_VERIFY_SUBCMDS and not _has_noop_or_info_flags(rem[2:])
    if exe == "make" and len(rem) >= 2:
        return not _has_noop_or_info_flags(rem[1:]) and any(
            t.lower() in MAKE_VERIFY_TARGETS for t in rem[1:] if not t.startswith("-")
        )
    if exe in JVM_BUILD_TOOLS and len(rem) >= 2:
        return not _has_noop_or_info_flags(rem[1:]) and any(t.lower() in JVM_VERIFY_SUBCMDS for t in rem[1:])
    if exe == "dotnet" and len(rem) >= 2:
        return rem[1].lower() in DOTNET_VERIFY_SUBCMDS and not _has_noop_or_info_flags(rem[2:])
    return False


def is_real_verify_command(cmd: str) -> bool:
    """Return True only when command invokes a whitelisted test, build, or lint runner without failure masking."""
    cleaned = cmd.strip()
    if not cleaned:
        return False
    seg_ops = _split_shell_segments_with_ops(cleaned)
    tokenized = [_tokenize_segment(seg) for _, seg, _ in seg_ops]
    found_verify = False
    for idx, (prev_op, _, next_op) in enumerate(seg_ops):
        if not _segment_is_verify_runner(tokenized[idx]):
            continue
        # Reject OR-fallback failure masking or backgrounding (`pytest || true`, `pytest &`)
        if prev_op == "||" or next_op in ("||", "&"):
            return False
        # Reject dead short-circuit anywhere in preceding `&&` chain (`false && pytest`, `false && echo hi && pytest`)
        j = idx
        while j > 0 and seg_ops[j][0] == "&&":
            prev_toks = tokenized[j - 1]
            if prev_toks and _normalize_exe_name(prev_toks[0].lstrip("(")) == "false":
                return False
            j -= 1
        # Reject trailing failure masking (`;`, `|`, `&`, `||`) unless every following segment is itself a verify runner
        for k in range(idx + 1, len(tokenized)):
            op_before = seg_ops[k][0]
            if op_before in ("||", "&"):
                return False
            if op_before in (";", "|"):
                if not _segment_is_verify_runner(tokenized[k]):
                    return False
            elif _segment_is_pseudo_success(tokenized[k]):
                continue
        found_verify = True
    return found_verify


def _resolve_path(
    raw: str,
    base_dirs: Sequence[Path],
    parent_cache: dict[str, Path] | None = None,
) -> Path | None:
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned:
        return None
    p = Path(cleaned)
    if p.is_absolute():
        norm = Path(os.path.normpath(str(p)))
        if norm.suffix.lower() in AUDITED_CODE_EXTS:
            return norm.resolve()
        if parent_cache is not None:
            parent_str = str(norm.parent)
            resolved_parent = parent_cache.get(parent_str)
            if resolved_parent is None:
                resolved_parent = norm.parent.resolve()
                parent_cache[parent_str] = resolved_parent
            return resolved_parent / norm.name
        return norm.resolve()
    for base in base_dirs:
        cand = (base / p).resolve()
        if cand.exists():
            return cand
    if base_dirs:
        return (base_dirs[0] / p).resolve()
    return p.resolve()


def _extract_git_changed_code_files(cwd: Path) -> list[Path]:
    root = find_git_root(cwd)
    if root is None:
        return []
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "status", "--porcelain", "-uall"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        sys.stderr.write(f"[slopgate-hook] git status skipped: {exc}\n")
        return []
    if proc.returncode != 0:
        return []
    out: list[Path] = []
    for line in proc.stdout.splitlines():
        if len(line) < 4:
            continue
        rel = line[3:].strip()
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip()
        rel = _clean_git_path(rel)
        p = (root / rel).resolve()
        if p.is_file() and p.suffix.lower() in AUDITED_CODE_EXTS:
            out.append(p)
    return out


def _extract_text_content(raw_content: Any) -> str:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts: list[str] = []
        for item in raw_content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("content") or ""
                if isinstance(txt, str):
                    parts.append(txt)
        return "\n".join(parts)
    if isinstance(raw_content, dict):
        return json.dumps(raw_content, ensure_ascii=False)
    return ""


def _nonzero_exit_in_mapping(mapping: dict[str, Any]) -> bool:
    for key in ("exit_code", "exitCode", "returncode", "return_code"):
        val = mapping.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val != 0:
            return True
    return mapping.get("ok") is False


def _tool_result_failed(record: dict[str, Any], out_txt: str) -> bool:
    if record.get("is_error") or record.get("isError"):
        return True
    status = str(record.get("status") or "").strip().upper()
    if status in FAILED_STATUS_VALUES:
        return True
    if _nonzero_exit_in_mapping(record):
        return True
    meta = record.get("metadata")
    if isinstance(meta, dict) and _nonzero_exit_in_mapping(meta):
        return True
    stripped = out_txt.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict) and _nonzero_exit_in_mapping(parsed):
                return True
        except json.JSONDecodeError:
            pass
    clean_out = _strip_ansi(out_txt)
    if FAILED_CMD_OUTPUT_RE.search(clean_out):
        return True
    if _NONZERO_PASSED_RE.search(clean_out):
        return False
    return bool(_DESELECTED_RE.search(clean_out) or _ALL_SKIPPED_OR_XFAILED_RE.search(clean_out))


def _read_tail_lines(path: Path, max_lines: int = 2000, chunk_size: int = 65536) -> list[str]:
    """Read only the last `max_lines` lines from EOF without loading multi-megabyte transcripts into memory."""
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        file_size = fh.tell()
        if file_size == 0:
            return []
        if file_size <= chunk_size * 2:
            fh.seek(0)
            return fh.read().decode("utf-8", errors="replace").splitlines()[-max_lines:]
        chunks: list[bytes] = []
        pos = file_size
        nl_count = 0
        # Need max_lines + 1 newlines so even if EOF ends with \n we retain max_lines complete lines
        target_nl = max_lines + 1
        while pos > 0 and nl_count <= target_nl:
            read_len = min(chunk_size, pos)
            pos -= read_len
            fh.seek(pos)
            buf = fh.read(read_len)
            nl_count += buf.count(b"\n")
            chunks.append(buf)
        chunks.reverse()
        raw_bytes = b"".join(chunks)
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        return lines[-max_lines:]


def _parse_transcript_jsonl(
    transcript_path: Path,
    base_dirs: Sequence[Path],
) -> tuple[list[Path], int, int, str, str]:
    """Extract (edited_files, last_edit_step, last_pass_verify_step, final_text, turn_id)."""
    if not transcript_path.is_file():
        return [], -1, -1, "", "0"

    try:
        tail_lines = _read_tail_lines(transcript_path, max_lines=2000)
    except OSError as exc:
        sys.stderr.write(f"[slopgate-hook] failed reading transcript {transcript_path}: {exc}\n")
        return [], -1, -1, "", "0"

    # Scan backwards from EOF to locate the latest user turn BEFORE JSON-decoding earlier filler lines
    last_user_raw_idx = -1
    for raw_idx in range(len(tail_lines) - 1, -1, -1):
        ln = tail_lines[raw_idx]
        if '"user"' not in ln and '"USER_INPUT"' not in ln and "\\u" not in ln:
            continue
        st = ln.strip()
        if not st:
            continue
        try:
            cand = json.loads(st)
        except json.JSONDecodeError:
            continue
        if not isinstance(cand, dict):
            continue
        if (
            (cand.get("type") == "USER_INPUT" and cand.get("source") == "USER_EXPLICIT")
            or (cand.get("type") == "user" and not cand.get("isToolResult"))
            or (cand.get("role") == "user" and isinstance(cand.get("content"), str))
        ):
            last_user_raw_idx = raw_idx
            break

    slice_lines = tail_lines[last_user_raw_idx:] if last_user_raw_idx >= 0 else tail_lines
    turn_records: list[dict[str, Any]] = []
    for ln in slice_lines:
        st = ln.strip()
        if not st:
            continue
        try:
            obj = json.loads(st)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            turn_records.append(obj)

    if last_user_raw_idx >= 0 and turn_records:
        turn_seed = json.dumps(turn_records[0], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        turn_id = f"u-{hashlib.sha256(turn_seed.encode('utf-8', 'replace')).hexdigest()[:16]}"
    else:
        turn_id = str(len(turn_records))

    edited: list[Path] = []
    seen: set[str] = set()
    step = 0
    last_edit_step = -1
    last_pass_verify_step = -1
    final_text = ""

    pending_verify_order: dict[int, tuple[str | None, int]] = {}
    pending_by_id: dict[str, deque[int]] = {}
    pending_seq = 0
    non_verify_call_ids: set[str] = set()
    path_cache: dict[str, Path | None] = {}

    def record_edit(raw_path: str, cur_step: int) -> None:
        nonlocal last_edit_step
        if raw_path in path_cache:
            rp = path_cache[raw_path]
        else:
            rp = _resolve_path(raw_path, base_dirs)
            path_cache[raw_path] = rp
        if rp is None:
            return
        key = os.path.normcase(str(rp))
        if key not in seen:
            seen.add(key)
            edited.append(rp)
        if rp.suffix.lower() in AUDITED_CODE_EXTS:
            last_edit_step = cur_step

    def inspect_tool_call(name: str, args: dict[str, Any], cur_step: int, call_id: str | None) -> None:
        nonlocal pending_seq
        if name in EDIT_TOOL_NAMES:
            for k in ("file_path", "path", "Path", "TargetFile"):
                val = args.get(k)
                if isinstance(val, str) and val.strip():
                    record_edit(val, cur_step)
            if call_id:
                non_verify_call_ids.add(call_id)
            return
        if name in SHELL_TOOL_NAMES:
            cmd = str(args.get("command") or args.get("CommandLine") or args.get("cmd") or "").strip()
            if is_real_verify_command(cmd):
                seq = pending_seq
                pending_seq += 1
                pending_verify_order[seq] = (call_id, cur_step)
                if call_id:
                    bucket = pending_by_id.get(call_id)
                    if bucket is None:
                        pending_by_id[call_id] = deque([seq])
                    else:
                        bucket.append(seq)
                return
        if call_id:
            non_verify_call_ids.add(call_id)

    def resolve_verify_result(call_id: str | None, record: dict[str, Any], out_txt: str) -> None:
        nonlocal last_pass_verify_step
        if call_id and call_id in non_verify_call_ids:
            non_verify_call_ids.discard(call_id)
            return
        if not pending_verify_order:
            return

        if call_id:
            bucket = pending_by_id.get(call_id)
            if not bucket:
                return
            seq = bucket.popleft()
            if not bucket:
                pending_by_id.pop(call_id, None)
            item = pending_verify_order.pop(seq, None)
            if item is None:
                return
            _, p_step = item
        else:
            seq = next(iter(pending_verify_order))
            pid, p_step = pending_verify_order.pop(seq)
            if pid:
                bucket = pending_by_id.get(pid)
                if bucket:
                    try:
                        bucket.remove(seq)
                    except ValueError:
                        pass
                    if not bucket:
                        pending_by_id.pop(pid, None)

        if not _tool_result_failed(record, out_txt):
            last_pass_verify_step = max(last_pass_verify_step, p_step)

    for obj in turn_records:
        # OpenAI / Codex `role: "tool"` result record
        if obj.get("role") == "tool":
            call_id = str(obj.get("tool_call_id") or "").strip() or None
            out_txt = _extract_text_content(obj.get("content"))
            resolve_verify_result(call_id, obj, out_txt)
            continue

        # Generic / OpenAI transcript format (`tool_calls`)
        tcs = obj.get("tool_calls")
        if isinstance(tcs, list):
            step += 1
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else None
                t_name = str((fn_obj.get("name") if fn_obj else None) or tc.get("name") or "")
                t_args = (fn_obj.get("arguments") if fn_obj else None) or tc.get("args") or tc.get("input") or {}
                if isinstance(t_args, str):
                    try:
                        t_args = json.loads(t_args)
                    except json.JSONDecodeError:
                        t_args = {}
                call_id = str(tc.get("id") or "").strip() or None
                if isinstance(t_args, dict):
                    inspect_tool_call(t_name, t_args, step, call_id)

        # Claude Code / Anthropic message blocks (`message.content` / `content` list)
        raw_msg = obj.get("message")
        msg: dict[str, Any] = raw_msg if isinstance(raw_msg, dict) else obj
        content = msg.get("content")
        if isinstance(content, list):
            step += 1
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use":
                    b_in = block.get("input") if isinstance(block.get("input"), dict) else {}
                    call_id = str(block.get("id") or "").strip() or None
                    inspect_tool_call(str(block.get("name") or ""), b_in, step, call_id)
                elif btype == "tool_result":
                    call_id = str(block.get("tool_use_id") or "").strip() or None
                    out_txt = _extract_text_content(block.get("content"))
                    resolve_verify_result(call_id, block, out_txt)
                elif btype == "text" and isinstance(block.get("text"), str) and block["text"].strip():
                    final_text = block["text"]
        elif isinstance(content, str) and content.strip():
            if obj.get("type") == "GENERIC":
                resolve_verify_result(None, obj, content)
            elif obj.get("role") == "assistant" or obj.get("type") == "PLANNER_RESPONSE":
                final_text = content

    # Strictly Fail-Closed: unresolved pending_verify_steps are NEVER promoted to passed.
    return edited, last_edit_step, last_pass_verify_step, final_text, turn_id


def _state_file(state_dir: Path, session_id: str, turn_id: str) -> Path:
    key = hashlib.sha256(f"{session_id}:{turn_id}".encode()).hexdigest()[:16]
    return state_dir / f"hook_state_{key}.json"


def _read_block_count(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return int(data.get("blocks", 0))
    except (OSError, json.JSONDecodeError, ValueError):
        return 0


def _write_block_count(path: Path, count: int) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"blocks": count}), encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"[slopgate-hook] could not write state file {path}: {exc}\n")


def _audit_edited_files(
    code_files: Sequence[Path],
    strict: bool,
    check_diff: bool,
    *,
    verified_existing: bool = False,
) -> list[Finding]:
    blockers: list[Finding] = []
    touched_tests_by_root: dict[str, tuple[Path, set[str]]] = {}
    git_root_cache: dict[Path, Path | None] = {}

    for p in code_files:
        if not verified_existing and not p.is_file():
            continue
        resolved_p = p if verified_existing else p.resolve()
        ext = resolved_p.suffix.lower()
        parent_dir = resolved_p.parent
        if parent_dir in git_root_cache:
            root = git_root_cache[parent_dir]
        else:
            root = find_git_root(parent_dir)
            git_root_cache[parent_dir] = root
        try:
            rel = resolved_p.relative_to(root).as_posix() if root else resolved_p.name
        except ValueError:
            rel = resolved_p.name

        if ext == ".py":
            fs, _ = audit_python_file(rel, resolved_p, strict=strict)
            blockers.extend(f for f in fs if f.severity == "BLOCKER")
        elif ext in JS_TS_EXTENSIONS:
            fs, _ = audit_js_ts_file(rel, resolved_p, strict=strict)
            blockers.extend(f for f in fs if f.severity == "BLOCKER")

        if check_diff and root is not None and is_any_test_file(rel):
            rk = os.path.normcase(str(root))
            if rk not in touched_tests_by_root:
                touched_tests_by_root[rk] = (root, set())
            touched_tests_by_root[rk][1].add(rel)

    for root, rel_tests in touched_tests_by_root.values():
        diff_findings = check_git_diff_guard(root, only_files=sorted(rel_tests))
        blockers.extend(f for f in diff_findings if f.severity == "BLOCKER")

    return blockers


def decode_sabotage_cmd_b64(encoded: str) -> list[str]:
    """Decode a Base64url-encoded JSON argv list safely (cross-platform zero-injection transport)."""
    raw = encoded.strip()
    if not raw:
        raise ValueError("Empty --sabotage-cmd-b64 value")
    padding = "=" * (-len(raw) % 4)
    try:
        decoded = base64.urlsafe_b64decode((raw + padding).encode("ascii")).decode("utf-8")
        parsed = json.loads(decoded)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid --sabotage-cmd-b64 payload: {exc}") from exc
    if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) and x for x in parsed):
        raise ValueError("--sabotage-cmd-b64 must decode to a non-empty JSON string array")
    return parse_verify_command(parsed)


def encode_sabotage_cmd_b64(cmd: str | Sequence[str]) -> str:
    """Validate and encode a sabotage verification command as Base64url JSON argv."""
    argv = parse_verify_command(cmd)
    payload = json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def handle_stop_hook(
    payload: dict[str, Any],
    *,
    hook_format: str = "auto",
    strict: bool = False,
    git_changed: bool = False,
    max_blocks: int = 1,
    state_dir: Path | None = None,
    sabotage_cmd: str | Sequence[str] | None = None,
    sabotage_mode: str = "lobotomy",
    sabotage_max_mutants: int = 8,
) -> dict[str, Any]:
    """Evaluate a coding-agent Stop Hook JSON payload and return decision dict (or `{}` to allow)."""
    if os.environ.get("SLOPGATE_HOOK_BYPASS") == "1":
        return {}

    # Detect protocol style
    is_claude_payload = "stop_hook_active" in payload or "session_id" in payload
    resolved_format = ("claude" if is_claude_payload else "generic") if hook_format == "auto" else hook_format
    decision_word = "block" if resolved_format == "claude" else "continue"

    # Loop-protection flags emitted by agent runtimes
    if payload.get("stop_hook_active") is True or payload.get("continuationActive") is True:
        return {}
    if payload.get("fullyIdle") is False:
        return {}

    base_dirs: list[Path] = []
    base_dirs_seen: set[Path] = set()
    cwd_raw = str(payload.get("cwd") or "").strip()
    if cwd_raw:
        cwd_path = Path(cwd_raw).resolve()
        base_dirs.append(cwd_path)
        base_dirs_seen.add(cwd_path)
    for ws in payload.get("workspacePaths") or []:
        if isinstance(ws, str) and ws.strip():
            wp = Path(ws.strip()).resolve()
            if wp not in base_dirs_seen:
                base_dirs_seen.add(wp)
                base_dirs.append(wp)
    if not base_dirs:
        default_dir = Path.cwd().resolve()
        base_dirs.append(default_dir)
        base_dirs_seen.add(default_dir)

    edited_files: list[Path] = []
    last_edit_step = -1
    last_verify_step = -1
    final_text = str(payload.get("last_assistant_message") or payload.get("final_text") or "")
    turn_id = "0"

    transcript_raw = str(payload.get("transcript_path") or payload.get("transcriptPath") or "").strip()
    if transcript_raw:
        edited_files, last_edit_step, last_verify_step, t_text, turn_id = _parse_transcript_jsonl(
            Path(transcript_raw), base_dirs
        )
        if t_text and not final_text:
            final_text = t_text

    # Direct file list support (for lightweight integrations & tests)
    edited_seen: set[Path] = set(edited_files)
    direct_path_cache: dict[str, Path | None] = {}
    parent_resolve_cache: dict[str, Path] = {}
    for key in ("files", "edited_files"):
        raw_list = payload.get(key)
        if isinstance(raw_list, list):
            for item in raw_list:
                if isinstance(item, str):
                    if item in direct_path_cache:
                        rp = direct_path_cache[item]
                    else:
                        rp = _resolve_path(item, base_dirs, parent_cache=parent_resolve_cache)
                        direct_path_cache[item] = rp
                    if rp is not None and rp not in edited_seen:
                        edited_seen.add(rp)
                        edited_files.append(rp)
                        if last_edit_step < 0:
                            last_edit_step = 1

    if not edited_files and git_changed:
        edited_files = _extract_git_changed_code_files(base_dirs[0])

    code_files = [p for p in edited_files if p.suffix.lower() in AUDITED_CODE_EXTS and p.is_file()]
    if not code_files:
        return {}

    # Loop guard state check
    session_id = str(payload.get("session_id") or payload.get("conversationId") or base_dirs[0])
    resolved_state_dir = state_dir or (Path(tempfile.gettempdir()) / "slopgate_hook_state")
    sfile = _state_file(resolved_state_dir, session_id, turn_id)
    prev_blocks = _read_block_count(sfile)
    if prev_blocks >= max_blocks:
        return {}

    blockers = _audit_edited_files(code_files, strict=strict, check_diff=True, verified_existing=True)
    if blockers:
        _write_block_count(sfile, prev_blocks + 1)
        top_lines = "\n".join(f"  - [{f.rule}] {f.file}:{f.line} — {f.message}" for f in blockers[:6])
        extra = f"\n  - ... and {len(blockers) - 6} more BLOCKER(s)" if len(blockers) > 6 else ""
        return {
            "decision": decision_word,
            "reason": (
                f"[SlopGate Stop Hook] Blocked delivery: {len(blockers)} BLOCKER finding(s) in edited code:\n"
                f"{top_lines}{extra}\n"
                "Fix every blocker above, run the test suite and `slopgate scan`, then finish."
            ),
        }

    # Unverified "all tests passed" claim check
    if (
        last_edit_step >= 0
        and last_verify_step <= last_edit_step
        and final_text
        and CLAIM_VERIFIED_RE.search(final_text)
        and not ABSTAIN_CLAIM_RE.search(final_text)
    ):
        _write_block_count(sfile, prev_blocks + 1)
        names = ", ".join(p.name for p in code_files[:4])
        return {
            "decision": decision_word,
            "reason": (
                f"[SlopGate Stop Hook] You modified code ({names}) and claimed tests passed, "
                "but no passing test/verification run was observed after the final edit. "
                "Execute the verification command and inspect real output before concluding."
            ),
        }

    # Hostile Interrogator: optional shadow-sandbox sabotage on edited production files
    has_sab_cmd = (isinstance(sabotage_cmd, str) and bool(sabotage_cmd.strip())) or (
        isinstance(sabotage_cmd, Sequence) and not isinstance(sabotage_cmd, str) and bool(sabotage_cmd)
    )
    if has_sab_cmd and sabotage_cmd is not None:
        base_root = base_dirs[0]
        prod_files: list[Path] = []
        for p in code_files:
            try:
                rel_p = p.resolve().relative_to(base_root).as_posix()
            except ValueError:
                continue
            if not is_any_test_file(rel_p):
                prod_files.append(p)
        if prod_files:
            cmd_for_sab: str | list[str] = (
                sabotage_cmd.strip() if isinstance(sabotage_cmd, str) else [str(x) for x in sabotage_cmd]
            )
            use_diff = find_git_root(base_root) is not None
            sab_report = run_sabotage(
                prod_files,
                cmd_for_sab,
                cwd=base_root,
                diff_only=use_diff,
                mode=sabotage_mode,
                max_mutants=max(1, min(int(sabotage_max_mutants), 24)),
                workers=2,
                timeout_secs=30,
                max_total_seconds=90.0,
            )
            if sab_report.verdict == "BASELINE_FAILED":
                _write_block_count(sfile, prev_blocks + 1)
                return {
                    "decision": decision_word,
                    "reason": (
                        f"[SlopGate Hostile Stop Hook] BASELINE FAILED while verifying edited code with "
                        f"`{sab_report.cmd}`: {sab_report.baseline_error}\n"
                        "Fix the failing or zero-test verification command before stopping."
                    ),
                }
            if sab_report.verdict == "FAIL":
                _write_block_count(sfile, prev_blocks + 1)
                survivors = [r for r in sab_report.results if r.status == "SURVIVED"]
                details = "\n".join(
                    f"  - [{r.operator}] {r.file}:{r.line} `{r.symbol}` — {r.description}"
                    for r in survivors[:5]
                )
                extra_s = f"\n  - ... and {len(survivors) - 5} more surviving sabotage(s)" if len(survivors) > 5 else ""
                return {
                    "decision": decision_word,
                    "reason": (
                        f"[SlopGate Hostile Stop Hook] LIE DETECTED: SlopGate broke your edited code on purpose "
                        f"and `{sab_report.cmd}` STILL PASSED (exit 0). "
                        f"Kill rate: {sab_report.kill_rate * 100:.1f}% ({sab_report.survived_count} survived, "
                        f"{sab_report.lobotomy_survived_count} lobotomy):\n"
                        f"{details}{extra_s}\n"
                        "Your tests do not verify your edits. Write real behavioral assertions that kill every "
                        "surviving sabotage above before stopping."
                    ),
                }

    return {}


def run_hook_stdin(
    *,
    hook_format: str = "auto",
    strict: bool = False,
    git_changed: bool = False,
    max_blocks: int = 1,
    state_dir: Path | None = None,
    sabotage_cmd: str | Sequence[str] | None = None,
    sabotage_mode: str = "lobotomy",
    sabotage_max_mutants: int = 8,
) -> int:
    """Read Stop Hook JSON from stdin and emit JSON decision to stdout (fail-open)."""
    out: dict[str, Any] = {}
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip()
        payload = json.loads(raw) if raw else {}
        if isinstance(payload, dict):
            out = handle_stop_hook(
                payload,
                hook_format=hook_format,
                strict=strict,
                git_changed=git_changed,
                max_blocks=max_blocks,
                state_dir=state_dir,
                sabotage_cmd=sabotage_cmd,
                sabotage_mode=sabotage_mode,
                sabotage_max_mutants=sabotage_max_mutants,
            )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"[slopgate-hook] fail-open on input error: {exc}\n")
        out = {}

    sys.stdout.buffer.write((json.dumps(out, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


def _merge_stop_hook_json(existing: dict[str, Any], hook_cmd: str, style: str) -> dict[str, Any]:
    merged = copy.deepcopy(existing)
    if style == "cursor":
        hooks = list(merged.get("hooks") or []) if isinstance(merged.get("hooks"), list) else []
        updated = False
        for h in hooks:
            if isinstance(h, dict) and str(h.get("command") or "").startswith("slopgate hook"):
                h["event"] = "stop"
                h["command"] = hook_cmd
                updated = True
                break
        if not updated:
            hooks.append({"event": "stop", "command": hook_cmd})
        merged["hooks"] = hooks
        return merged

    hooks_obj = dict(merged.get("hooks") or {}) if isinstance(merged.get("hooks"), dict) else {}
    stop_list = list(hooks_obj.get("Stop") or []) if isinstance(hooks_obj.get("Stop"), list) else []
    updated = False
    has_sabotage = ("--sabotage-cmd-b64" in hook_cmd) or ("--sabotage-cmd" in hook_cmd)
    hook_timeout = 120 if has_sabotage else 15
    for item in stop_list:
        if not isinstance(item, dict):
            continue
        sub_hooks = item.get("hooks")
        if not isinstance(sub_hooks, list):
            continue
        for h in sub_hooks:
            if isinstance(h, dict) and str(h.get("command") or "").startswith("slopgate hook"):
                h["command"] = hook_cmd
                h["timeout"] = hook_timeout
                updated = True
                break
        if updated:
            break
    if not updated:
        stop_list.append(
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": hook_timeout,
                    }
                ]
            }
        )
    hooks_obj["Stop"] = stop_list
    merged["hooks"] = hooks_obj
    return merged


def init_project_hooks(
    project_dir: Path,
    target: str = "all",
    *,
    strict: bool = False,
    sabotage_cmd: str | None = None,
    dry_run: bool = False,
) -> list[dict[str, str]]:
    """Generate or upgrade Stop Hook config files for Claude Code, Codex CLI, Cursor, or Gemini CLI."""
    root = project_dir.resolve()
    targets = ["claude", "codex", "cursor", "gemini"] if target == "all" else [target]
    strict_flag = " --strict" if strict else ""
    sab_flag = ""
    if sabotage_cmd and sabotage_cmd.strip():
        encoded = encode_sabotage_cmd_b64(sabotage_cmd.strip())
        sab_flag = f" --sabotage-cmd-b64 {encoded}"
    actions: list[dict[str, str]] = []

    specs: dict[str, tuple[Path, str, str]] = {
        "claude": (
            root / ".claude" / "settings.json",
            f"slopgate hook --format claude --git-changed{strict_flag}{sab_flag}",
            "standard",
        ),
        "gemini": (
            root / ".gemini" / "settings.json",
            f"slopgate hook --format generic --git-changed{strict_flag}{sab_flag}",
            "standard",
        ),
        "cursor": (
            root / ".cursor" / "hooks.json",
            f"slopgate hook --format generic --git-changed{strict_flag}{sab_flag}",
            "cursor",
        ),
        "codex": (
            root / ".codex" / "slopgate-hook.json",
            f"slopgate hook --format generic --git-changed{strict_flag}{sab_flag}",
            "standard",
        ),
    }

    for tgt in targets:
        if tgt not in specs:
            raise ValueError(f"Unsupported init target: {tgt}")
        cfg_path, hook_cmd, style = specs[tgt]
        existing: dict[str, Any] = {}
        try:
            st = os.stat(cfg_path)
            cfg_existed = True
            cfg_is_file = stat.S_ISREG(st.st_mode)
        except OSError:
            cfg_existed = False
            cfg_is_file = False
        if cfg_is_file:
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"[slopgate-init] existing {cfg_path} unreadable, creating fresh config: {exc}\n")

        updated = _merge_stop_hook_json(existing, hook_cmd=hook_cmd, style=style)
        rendered = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
        status = "dry-run" if dry_run else ("updated" if cfg_existed else "created")
        if not dry_run:
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(rendered, encoding="utf-8")

        actions.append({
            "target": tgt,
            "path": str(cfg_path),
            "status": status,
            "content": rendered,
        })

    return actions
