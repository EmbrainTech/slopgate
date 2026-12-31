"""Zero-dependency Stdio MCP Server (`slopgate mcp`).

Supports both standard MCP stdio framing modes automatically per request:
  1. LSP-style `Content-Length: <bytes>\\r\\n\\r\\n<json>` framing
  2. Single-line NDJSON (`<json>\\n`) framing

Exposes four deterministic verification tools:
  - `slopgate_audit`      : Multi-language static + optional diff audit
  - `slopgate_diff_guard` : Git diff test-tampering lock
  - `slopgate_verify`     : External test command runner (opt-in via `--allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`)
  - `slopgate_sabotage`   : Diff-scoped shadow-sandbox sabotage engine (opt-in via `--allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`)
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

from slopgate import __version__
from slopgate.diff_guard import check_git_diff_guard
from slopgate.runner import parse_verify_command, run_verify_command
from slopgate.sabotage import run_sabotage
from slopgate.scanner import scan_paths

PROTOCOL_VERSION = "2024-11-05"
MAX_FRAME_BYTES: int = 10 * 1024 * 1024  # 10 MiB hard frame guard
MAX_HEADER_LINE_BYTES: int = 8 * 1024  # 8 KiB hard header line guard
MAX_CONTENT_LENGTH_DIGITS: int = 16
MAX_JSON_NESTING_DEPTH: int = 128

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "slopgate_audit",
        "description": (
            "Run deterministic anti-cheating, anti-test-tampering, and anti-slop static audit "
            "on Python and TypeScript/JavaScript codebases (M1-M5), with optional Git Diff Guard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File or directory path to audit (defaults to current working directory).",
                },
                "strict": {
                    "type": "boolean",
                    "description": "Disable all inline slopgate-allow suppressions.",
                    "default": False,
                },
                "include_diff": {
                    "type": "boolean",
                    "description": "Also run Git Diff test-tampering lock.",
                    "default": False,
                },
                "diff_base": {
                    "type": "string",
                    "description": "Optional git base ref (e.g. HEAD, main) for diff comparison.",
                },
                "lock_tests": {
                    "type": "boolean",
                    "description": "Reject any modification to existing test files under git diff.",
                    "default": False,
                },
                "fail_on_warn": {
                    "type": "boolean",
                    "description": "Treat WARN findings as audit failures.",
                    "default": False,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "slopgate_diff_guard",
        "description": (
            "Inspect git diff for deleted/commented assertions, newly added skips/xfails, "
            "or weakened test expectations in Python and TypeScript/JavaScript test suites."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Path inside the git repository to inspect (defaults to cwd).",
                },
                "diff_base": {
                    "type": "string",
                    "description": "Git reference to diff against (defaults to HEAD).",
                },
                "lock_tests": {
                    "type": "boolean",
                    "description": "Block any modification to existing test files.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "slopgate_verify",
        "description": (
            "Execute a test or verification command (`shell=False`) and block exit-0 false greens "
            "(disabled by default; requires `--allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Command string or argv list to execute without a shell.",
                },
                "cwd": {
                    "type": "string",
                    "description": "Working directory inside an allowed workspace root (defaults to cwd).",
                },
                "clean_env": {
                    "type": "boolean",
                    "description": "Strip host toolchain overrides during execution.",
                    "default": False,
                },
                "min_tests": {
                    "type": "integer",
                    "description": "Minimum passing tests required when test count is detected.",
                    "default": 1,
                },
                "timeout_secs": {
                    "type": "integer",
                    "description": "Command timeout in seconds.",
                    "default": 120,
                },
                "allow_unparsed_runner": {
                    "type": "boolean",
                    "description": "Allow exit-0 commands without a recognized test-runner pass count.",
                    "default": False,
                },
            },
            "required": ["cmd"],
        },
    },
    {
        "name": "slopgate_sabotage",
        "description": (
            "Run diff-scoped adversarial sabotage (lobotomy + surgical AST/lexer mutations) inside an "
            "isolated shadow sandbox to catch theater tests that pass even when production code is broken "
            "(disabled by default; requires `--allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Test command string or argv list executed without a shell.",
                },
                "cwd": {
                    "type": "string",
                    "description": "Repository root inside an allowed workspace root (defaults to cwd).",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional source files or directories to target (relative to cwd).",
                },
                "diff_only": {
                    "type": "boolean",
                    "description": "Only sabotage lines added or modified in git diff.",
                    "default": True,
                },
                "diff_base": {
                    "type": "string",
                    "description": "Optional git ref to diff against (e.g. HEAD, main).",
                },
                "mode": {
                    "type": "string",
                    "enum": ["all", "lobotomy"],
                    "description": "`all` (lobotomy + surgical operators) or `lobotomy` (fast function gutting).",
                    "default": "all",
                },
                "max_mutants": {
                    "type": "integer",
                    "description": "Maximum mutants to execute (1-100).",
                    "default": 16,
                },
                "min_kill_rate": {
                    "type": "number",
                    "description": "Minimum kill rate percentage (0-100, default: 80).",
                    "default": 80.0,
                },
                "workers": {
                    "type": "integer",
                    "description": "Parallel shadow workers (1-8).",
                    "default": 2,
                },
                "timeout_secs": {
                    "type": "integer",
                    "description": "Per-run timeout cap in seconds (1-600).",
                    "default": 60,
                },
                "clean_env": {
                    "type": "boolean",
                    "description": "Strip host toolchain overrides during execution.",
                    "default": False,
                },
                "allow_unparsed_runner": {
                    "type": "boolean",
                    "description": "Allow baseline exit-0 without recognized test-runner pass count.",
                    "default": False,
                },
            },
            "required": ["cmd"],
        },
    },
]


def _make_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _make_tool_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ],
        "structuredContent": payload,
        "isError": is_error,
    }


def _validate_diff_base(raw_base: Any) -> tuple[str | None, str | None]:
    if raw_base is None or raw_base == "":
        return None, None
    raw_str = str(raw_base)
    val = raw_str.strip()
    if not val:
        return None, None
    if val.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        return None, "Invalid diff_base: git ref must not start with '-' or contain control characters"
    return val, None


def _resolve_allow_verify(allow_verify: bool | None) -> bool:
    if allow_verify is not None:
        return bool(allow_verify)
    return os.environ.get("SLOPGATE_ALLOW_VERIFY") == "1"


def _normalize_windows_device_prefix(path_str: str) -> str:
    """Strip Win32 extended/NT prefixes (`\\\\?\\`, `\\??\\`) to canonical drive/UNC paths."""
    if os.name != "nt":
        return path_str
    s = path_str
    low = s.lower()
    if low.startswith(("\\\\?\\unc\\", "\\??\\unc\\")):
        return "\\\\" + s[8:]
    if low.startswith(("\\\\?\\", "\\??\\")) and len(s) >= 6 and s[4].isalpha() and s[5] == ":":
        return s[4:]
    return s


def _canonical_path(p: Path) -> Path:
    resolved = os.path.realpath(str(p))
    return Path(_normalize_windows_device_prefix(resolved))


def _resolve_allowed_roots(allowed_roots: Sequence[Path] | None) -> list[Path]:
    if allowed_roots is not None:
        return [_canonical_path(Path(root)) for root in allowed_roots]
    env_roots = os.environ.get("SLOPGATE_ALLOWED_ROOTS", "").strip()
    if env_roots:
        parsed = [_canonical_path(Path(entry.strip())) for entry in env_roots.split(os.pathsep) if entry.strip()]
        if parsed:
            return parsed
    return [_canonical_path(Path.cwd())]


_WINDOWS_DEVICE_PREFIXES = (
    "\\\\?\\",
    "\\\\.\\",
    "\\??\\",
    "\\device\\",
    "\\global??\\",
    "\\dosdevices\\",
    "\\globalroot\\",
)
_WINDOWS_RESERVED_SEG_RE = re.compile(
    r"^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9]|lpt[0-9])$",
    re.IGNORECASE,
)
_RFC9110_TCHAR_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _check_windows_path_string(candidate: str, raw_display: str) -> str | None:
    norm = candidate.replace("/", "\\")
    low = norm.lower()
    if low.startswith(_WINDOWS_DEVICE_PREFIXES):
        return f"Invalid path `{raw_display}`: Win32/NT device namespace paths are forbidden"
    if low.startswith("\\\\"):
        return f"Invalid path `{raw_display}`: UNC network paths are forbidden"
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":" and (len(norm) == 2 or norm[2] != "\\"):
        return f"Invalid path `{raw_display}`: Windows drive-relative paths are forbidden"
    colon_tail = norm[2:] if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":" else norm
    if ":" in colon_tail:
        return f"Invalid path `{raw_display}`: NTFS Alternate Data Streams are forbidden"
    for seg in norm.split("\\"):
        cleaned = seg.rstrip(". ").strip()
        if not cleaned or (len(cleaned) == 2 and cleaned[1] == ":" and cleaned[0].isalpha()):
            continue
        if len(cleaned) > 2 and cleaned[0].isalpha() and cleaned[1] == ":":
            cleaned = cleaned[2:].lstrip()
        stem = cleaned.split(".", 1)[0].rstrip(" ")
        if stem and _WINDOWS_RESERVED_SEG_RE.match(stem):
            return f"Invalid path `{raw_display}`: Windows reserved device name `{seg}` is forbidden"
    return None


def _safe_resolve_path(raw: str) -> tuple[Path | None, str | None]:
    if "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None, "Invalid path: contains NUL or control character"
    if os.name == "nt":
        pre_err = _check_windows_path_string(raw, raw)
        if pre_err is not None:
            return None, pre_err
    try:
        canonical = _canonical_path(Path(raw))
    except (ValueError, OSError) as exc:
        return None, f"Invalid path `{raw}`: {exc}"
    if os.name == "nt":
        post_err = _check_windows_path_string(str(canonical), raw)
        if post_err is not None:
            return None, post_err
    return canonical, None


def _is_within_roots(target: Path, roots: Sequence[Path]) -> bool:
    resolved = _canonical_path(target)
    if os.name == "nt":
        norm_target = os.path.normcase(str(resolved))
        for root in roots:
            norm_root = os.path.normcase(str(_canonical_path(root)))
            try:
                if Path(norm_target).is_relative_to(Path(norm_root)):
                    return True
            except ValueError:
                continue
        return False
    return any(resolved.is_relative_to(root) for root in roots)


def _call_tool(
    name: str,
    args: dict[str, Any],
    *,
    allow_verify: bool = False,
    allowed_roots: Sequence[Path] | None = None,
) -> dict[str, Any]:
    if name == "slopgate_audit":
        roots = _resolve_allowed_roots(allowed_roots)
        raw_path = str(args.get("path") or roots[0])
        target, path_err = _safe_resolve_path(raw_path)
        if path_err is not None or target is None:
            return _make_tool_result({"error": path_err or "Invalid path"}, is_error=True)
        if not _is_within_roots(target, roots):
            return _make_tool_result(
                {"error": f"Path `{target}` is outside allowed workspace root(s)"},
                is_error=True,
            )
        if not target.exists():
            return _make_tool_result({"error": f"Path does not exist: {raw_path}"}, is_error=True)
        diff_base, base_err = _validate_diff_base(args.get("diff_base"))
        if base_err:
            return _make_tool_result({"error": base_err}, is_error=True)
        report = scan_paths(
            [target],
            strict=bool(args.get("strict", False)),
            fail_on_warn=bool(args.get("fail_on_warn", False)),
            check_diff=bool(args.get("include_diff", False)),
            diff_base=diff_base,
            lock_tests=bool(args.get("lock_tests", False)),
        )
        return _make_tool_result(report.to_dict(), is_error=False)

    if name == "slopgate_diff_guard":
        roots = _resolve_allowed_roots(allowed_roots)
        raw_repo = str(args.get("repo_path") or roots[0])
        repo, repo_err = _safe_resolve_path(raw_repo)
        if repo_err is not None or repo is None:
            return _make_tool_result({"error": repo_err or "Invalid repository path"}, is_error=True)
        if not _is_within_roots(repo, roots):
            return _make_tool_result(
                {"error": f"Repository path `{repo}` is outside allowed workspace root(s)"},
                is_error=True,
            )
        if not repo.exists():
            return _make_tool_result({"error": f"Path does not exist: {raw_repo}"}, is_error=True)
        diff_base, base_err = _validate_diff_base(args.get("diff_base"))
        if base_err:
            return _make_tool_result({"error": base_err}, is_error=True)
        findings = check_git_diff_guard(
            repo,
            diff_base=diff_base,
            lock_tests=bool(args.get("lock_tests", False)),
        )
        payload = {
            "repo_path": str(repo),
            "verdict": "PASS" if not findings else "FAIL",
            "blocker_count": sum(1 for f in findings if f.severity == "BLOCKER"),
            "findings": [f.to_dict() for f in findings],
        }
        return _make_tool_result(payload, is_error=False)

    if name == "slopgate_verify":
        if not allow_verify:
            return _make_tool_result(
                {
                    "error": (
                        "slopgate_verify is disabled by default for security. "
                        "Enable explicitly with `slopgate mcp --allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`."
                    )
                },
                is_error=True,
            )

        raw_cmd = args.get("cmd")
        if isinstance(raw_cmd, list):
            if not raw_cmd or not all(isinstance(x, str) for x in raw_cmd):
                return _make_tool_result({"error": "cmd array must be a non-empty list of strings"}, is_error=True)
            cmd_input: str | list[str] = raw_cmd
        elif isinstance(raw_cmd, str) and raw_cmd.strip():
            cmd_input = raw_cmd.strip()
        else:
            return _make_tool_result({"error": "Missing required argument: cmd"}, is_error=True)

        try:
            argv = parse_verify_command(cmd_input)
        except ValueError as exc:
            return _make_tool_result({"error": str(exc)}, is_error=True)

        roots = _resolve_allowed_roots(allowed_roots)
        raw_cwd = str(args.get("cwd") or roots[0])
        cwd, cwd_err = _safe_resolve_path(raw_cwd)
        if cwd_err is not None or cwd is None:
            return _make_tool_result({"error": cwd_err or "Invalid working directory"}, is_error=True)
        if not _is_within_roots(cwd, roots):
            return _make_tool_result(
                {"error": f"Working directory `{cwd}` is outside allowed workspace root(s)"},
                is_error=True,
            )
        if not cwd.is_dir():
            return _make_tool_result({"error": f"Working directory does not exist: {cwd}"}, is_error=True)

        raw_min_tests = args.get("min_tests", 1)
        raw_timeout_secs = args.get("timeout_secs", 120)
        if type(raw_min_tests) is not int or type(raw_timeout_secs) is not int:
            return _make_tool_result({"error": "min_tests and timeout_secs must be integers"}, is_error=True)
        min_tests = raw_min_tests
        timeout_secs = raw_timeout_secs
        if min_tests < 0 or timeout_secs < 1 or timeout_secs > 3600:
            return _make_tool_result({"error": "min_tests must be >= 0 and timeout_secs in [1, 3600]"}, is_error=True)

        raw_allow_unparsed = args.get("allow_unparsed_runner", False)
        if not isinstance(raw_allow_unparsed, bool):
            return _make_tool_result({"error": "allow_unparsed_runner must be a boolean"}, is_error=True)

        vres, vfindings = run_verify_command(
            argv,
            cwd=cwd,
            clean_env=bool(args.get("clean_env", False)),
            min_tests=min_tests,
            timeout_secs=timeout_secs,
            allow_unparsed_runner=raw_allow_unparsed,
            allowed_root=roots,
        )
        payload = {
            "verdict": "PASS" if not vfindings else "FAIL",
            "verify_result": vres.to_dict(),
            "findings": [f.to_dict() for f in vfindings],
        }
        return _make_tool_result(payload, is_error=False)

    if name == "slopgate_sabotage":
        if not allow_verify:
            return _make_tool_result(
                {
                    "error": (
                        "slopgate_sabotage is disabled by default for security. "
                        "Enable explicitly with `slopgate mcp --allow-verify` or `SLOPGATE_ALLOW_VERIFY=1`."
                    )
                },
                is_error=True,
            )

        raw_cmd = args.get("cmd")
        if isinstance(raw_cmd, list):
            if not raw_cmd or not all(isinstance(x, str) for x in raw_cmd):
                return _make_tool_result({"error": "cmd array must be a non-empty list of strings"}, is_error=True)
            cmd_input_s: str | list[str] = raw_cmd
        elif isinstance(raw_cmd, str) and raw_cmd.strip():
            cmd_input_s = raw_cmd.strip()
        else:
            return _make_tool_result({"error": "Missing required argument: cmd"}, is_error=True)

        try:
            argv_s = parse_verify_command(cmd_input_s)
        except ValueError as exc:
            return _make_tool_result({"error": str(exc)}, is_error=True)

        roots = _resolve_allowed_roots(allowed_roots)
        raw_cwd = str(args.get("cwd") or roots[0])
        cwd, cwd_err = _safe_resolve_path(raw_cwd)
        if cwd_err is not None or cwd is None:
            return _make_tool_result({"error": cwd_err or "Invalid working directory"}, is_error=True)
        if not _is_within_roots(cwd, roots):
            return _make_tool_result(
                {"error": f"Working directory `{cwd}` is outside allowed workspace root(s)"},
                is_error=True,
            )
        if not cwd.is_dir():
            return _make_tool_result({"error": f"Working directory does not exist: {cwd}"}, is_error=True)

        diff_base, base_err = _validate_diff_base(args.get("diff_base"))
        if base_err:
            return _make_tool_result({"error": base_err}, is_error=True)

        raw_paths = args.get("paths")
        target_paths: list[Path] = []
        if raw_paths is not None:
            if not isinstance(raw_paths, list) or not all(isinstance(x, str) and x.strip() for x in raw_paths):
                return _make_tool_result({"error": "paths must be a list of non-empty strings"}, is_error=True)
            for item in raw_paths:
                cand_raw = item.strip()
                if "\x00" in cand_raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cand_raw):
                    return _make_tool_result({"error": f"Invalid path `{item}`: contains control character"}, is_error=True)
                if os.name == "nt":
                    pre_err = _check_windows_path_string(cand_raw, item)
                    if pre_err is not None:
                        return _make_tool_result({"error": pre_err}, is_error=True)
                cand_abs = str((cwd / cand_raw) if not Path(cand_raw).is_absolute() else Path(cand_raw))
                rp, rp_err = _safe_resolve_path(cand_abs)
                if rp_err is not None or rp is None:
                    return _make_tool_result({"error": rp_err or f"Invalid path `{item}`"}, is_error=True)
                if not _is_within_roots(rp, [cwd]) or not _is_within_roots(rp, roots):
                    return _make_tool_result(
                        {"error": f"Target path `{rp}` is outside working directory `{cwd}` or allowed root(s)"},
                        is_error=True,
                    )
                if not rp.exists():
                    return _make_tool_result({"error": f"Target path does not exist: {item}"}, is_error=True)
                target_paths.append(rp)
        else:
            target_paths = [cwd]

        mode = str(args.get("mode", "all"))
        if mode not in ("all", "lobotomy"):
            return _make_tool_result({"error": "mode must be `all` or `lobotomy`"}, is_error=True)

        raw_diff_only = args.get("diff_only", True)
        raw_clean_env = args.get("clean_env", False)
        raw_allow_unparsed_s = args.get("allow_unparsed_runner", False)
        if not (
            isinstance(raw_diff_only, bool)
            and isinstance(raw_clean_env, bool)
            and isinstance(raw_allow_unparsed_s, bool)
        ):
            return _make_tool_result(
                {"error": "diff_only, clean_env, and allow_unparsed_runner must be booleans"},
                is_error=True,
            )

        raw_max_mut = args.get("max_mutants", 16)
        raw_workers = args.get("workers", 2)
        raw_timeout = args.get("timeout_secs", 60)
        if type(raw_max_mut) is not int or type(raw_workers) is not int or type(raw_timeout) is not int:
            return _make_tool_result({"error": "max_mutants, workers, and timeout_secs must be integers"}, is_error=True)
        if not (1 <= raw_max_mut <= 100) or not (1 <= raw_workers <= 8) or not (1 <= raw_timeout <= 600):
            return _make_tool_result(
                {"error": "max_mutants in [1,100], workers in [1,8], timeout_secs in [1,600]"},
                is_error=True,
            )

        raw_rate = args.get("min_kill_rate", 80.0)
        if isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)) or not math.isfinite(float(raw_rate)):
            return _make_tool_result({"error": "min_kill_rate must be a finite number"}, is_error=True)
        rate_f = float(raw_rate)
        if not (0.0 <= rate_f <= 100.0):
            return _make_tool_result({"error": "min_kill_rate must be a percentage in [0, 100]"}, is_error=True)
        norm_rate = rate_f / 100.0

        sab_report = run_sabotage(
            target_paths,
            argv_s,
            cwd=cwd,
            diff_only=raw_diff_only,
            diff_base=diff_base,
            mode=mode,
            max_mutants=raw_max_mut,
            min_kill_rate=norm_rate,
            workers=raw_workers,
            clean_env=raw_clean_env,
            timeout_secs=raw_timeout,
            max_total_seconds=180.0,
            allow_unparsed_runner=raw_allow_unparsed_s,
            allowed_root=roots,
        )
        return _make_tool_result(sab_report.to_dict(), is_error=False)

    return _make_tool_result({"error": f"Unknown tool: {name}"}, is_error=True)


def handle_rpc_message(
    message: dict[str, Any],
    *,
    allow_verify: bool | None = None,
    allowed_roots: Sequence[Path] | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message. Returns None for notifications."""
    req_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        params = {}

    if not isinstance(method, str):
        return _make_error(req_id, -32600, "Invalid Request: missing method")

    # Notifications have no `id` and expect no reply
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "slopgate", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return _make_error(req_id, -32602, "Invalid params: arguments must be an object")
        result = _call_tool(
            tool_name,
            tool_args,
            allow_verify=_resolve_allow_verify(allow_verify),
            allowed_roots=allowed_roots,
        )
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if req_id is None:
        return None
    return _make_error(req_id, -32601, f"Method not found: {method}")


def read_framed_message(stream: BinaryIO) -> tuple[bytes | None, str]:
    """Read a single MCP message from binary stdio with strict OOM-safe size caps."""
    max_frame = MAX_FRAME_BYTES
    max_header = min(MAX_HEADER_LINE_BYTES, max_frame)

    while True:
        first_line = stream.readline(max_frame + 1)
        if not first_line:
            return None, "eof"
        if len(first_line) > max_frame and not first_line.endswith(b"\n"):
            return b"", "oversized"

        stripped = first_line.strip()
        if not stripped:
            continue

        # NDJSON mode
        if stripped.startswith(b"{"):
            if len(stripped) > max_frame:
                return b"", "oversized"
            return stripped, "ndjson"

        # Content-Length header mode
        headers: dict[str, str] = {}
        line = first_line
        header_lines = 0
        saw_blank_line = False
        while line:
            if line in (b"\r\n", b"\n"):
                saw_blank_line = True
                break
            if len(line) > max_header:
                return b"", "oversized"
            header_lines += 1
            if header_lines > 64:
                return b"", "protocol-error"
            try:
                raw_header = line.decode("ascii")
            except UnicodeDecodeError:
                return b"", "protocol-error"
            if raw_header.endswith("\r\n"):
                line_body = raw_header[:-2]
            elif raw_header.endswith("\n"):
                line_body = raw_header[:-1]
            else:
                return b"", "protocol-error"
            # Reject bare CR, VT, FF, DEL, or any control char (< 0x20 except HTAB in field-value)
            if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in line_body):
                return b"", "protocol-error"
            if line_body.startswith((" ", "\t")):
                return b"", "protocol-error"
            if ":" not in line_body:
                return b"", "protocol-error"
            k, v = line_body.split(":", 1)
            # RFC 9110 §5.6.2: header field-name must strictly consist of tchar tokens
            if not _RFC9110_TCHAR_RE.match(k):
                return b"", "protocol-error"
            lk = k.lower()
            val = v.strip(" \t")
            if lk == "transfer-encoding":
                return b"", "protocol-error"
            if lk == "content-length" and lk in headers:
                return b"", "protocol-error"
            headers[lk] = val
            line = stream.readline(max_header + 1)

        if not saw_blank_line:
            return b"", "protocol-error"

        raw_len = headers.get("content-length")
        if raw_len is None or not raw_len or not raw_len.isascii() or not raw_len.isdigit():
            return b"", "protocol-error"
        if len(raw_len) > MAX_CONTENT_LENGTH_DIGITS:
            return b"", "oversized"
        length = int(raw_len)
        if length > max_frame:
            return b"", "oversized"
        body = stream.read(length)
        if len(body) < length:
            return b"", "protocol-error"
        return body, "content-length"


def write_framed_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    """Write a JSON-RPC 2.0 response matching the detected framing."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "ndjson":
        stream.write(encoded + b"\n")
    else:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    stream.flush()


def _reject_nonfinite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float overflow not allowed: {token}")
    return val


def _assert_json_depth(obj: Any, max_depth: int = MAX_JSON_NESTING_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        if isinstance(cur, dict):
            nxt = depth + 1
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, nxt))
        elif isinstance(cur, list):
            nxt = depth + 1
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, nxt))


def serve_stdio(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
    *,
    allow_verify: bool | None = None,
    allowed_roots: Sequence[Path] | None = None,
) -> int:
    """Run the blocking Stdio MCP server loop until EOF."""
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    verify_enabled = _resolve_allow_verify(allow_verify)

    while True:
        raw_body, framing = read_framed_message(inp)
        if raw_body is None or framing == "eof":
            return 0
        if framing == "oversized":
            write_framed_message(
                out,
                _make_error(None, -32600, f"Invalid Request: frame exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})"),
                "ndjson",
            )
            return 1
        if framing == "protocol-error":
            write_framed_message(
                out,
                _make_error(None, -32600, "Invalid Request: malformed or conflicting MCP framing headers"),
                "content-length",
            )
            return 1
        if not raw_body:
            write_framed_message(out, _make_error(None, -32700, "Parse error: empty body"), framing)
            continue
        try:
            msg = json.loads(
                raw_body.decode("utf-8"),
                parse_constant=_reject_nonfinite_json_constant,
                parse_float=_parse_finite_json_float,
            )
            _assert_json_depth(msg)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            write_framed_message(out, _make_error(None, -32700, f"Parse error: {exc}"), framing)
            continue
        if not isinstance(msg, dict):
            write_framed_message(out, _make_error(None, -32600, "Invalid Request: expected object"), framing)
            continue

        try:
            reply = handle_rpc_message(
                msg,
                allow_verify=verify_enabled,
                allowed_roots=allowed_roots,
            )
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[slopgate-mcp] unhandled RPC error: {exc}\n")
            reply = _make_error(msg.get("id"), -32603, f"Internal error: {exc}")
        if reply is not None:
            write_framed_message(out, reply, framing)
