"""Zero-dependency Stdio MCP Server (`slopgate mcp`).

Supports both standard MCP stdio framing modes automatically per request:
  1. LSP-style `Content-Length: <bytes>\\r\\n\\r\\n<json>` framing
  2. Single-line NDJSON (`<json>\\n`) framing

Exposes three deterministic verification tools:
  - `slopgate_audit`      : Multi-language static + optional diff audit
  - `slopgate_diff_guard` : Git diff test-tampering lock
  - `slopgate_verify`     : External test command runner blocking 0-test false greens
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from slopgate import __version__
from slopgate.diff_guard import check_git_diff_guard
from slopgate.runner import run_verify_command
from slopgate.scanner import scan_paths

PROTOCOL_VERSION = "2024-11-05"
MAX_FRAME_BYTES = 10 * 1024 * 1024  # 10 MiB hard frame guard

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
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
            "Execute a test or verification command and block exit-0 false greens "
            "(such as `collected 0 items`, `Ran 0 tests`, or `0 passed`), with optional --clean-env isolation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {
                    "type": "string",
                    "description": "Shell command to execute (e.g. `python -m unittest discover -s tests`).",
                },
                "cwd": {
                    "type": "string",
                    "description": "Working directory for command execution (defaults to cwd).",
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
            },
            "required": ["cmd"],
        },
    },
]


def _make_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _make_tool_result(payload: Dict[str, Any], is_error: bool = False) -> Dict[str, Any]:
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


def _validate_diff_base(raw_base: Any) -> Tuple[Optional[str], Optional[str]]:
    if raw_base is None or raw_base == "":
        return None, None
    val = str(raw_base).strip()
    if val.startswith("-") or any(ch in val for ch in ("\x00", "\r", "\n")):
        return None, "Invalid diff_base: git ref must not start with '-' or contain control characters"
    return val, None


def _call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "slopgate_audit":
        raw_path = str(args.get("path") or ".")
        target = Path(raw_path).resolve()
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
        raw_repo = str(args.get("repo_path") or ".")
        repo = Path(raw_repo).resolve()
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
        cmd = str(args.get("cmd") or "").strip()
        if not cmd:
            return _make_tool_result({"error": "Missing required argument: cmd"}, is_error=True)
        cwd = Path(str(args.get("cwd") or ".")).resolve()
        if not cwd.is_dir():
            return _make_tool_result({"error": f"Working directory does not exist: {cwd}"}, is_error=True)
        try:
            min_tests = int(args.get("min_tests", 1))
            timeout_secs = int(args.get("timeout_secs", 120))
        except (TypeError, ValueError):
            return _make_tool_result({"error": "min_tests and timeout_secs must be integers"}, is_error=True)
        if min_tests < 0 or timeout_secs < 1 or timeout_secs > 3600:
            return _make_tool_result({"error": "min_tests must be >= 0 and timeout_secs in [1, 3600]"}, is_error=True)
        vres, vfindings = run_verify_command(
            cmd,
            cwd=cwd,
            clean_env=bool(args.get("clean_env", False)),
            min_tests=min_tests,
            timeout_secs=timeout_secs,
        )
        payload = {
            "verdict": "PASS" if not vfindings else "FAIL",
            "verify_result": vres.to_dict(),
            "findings": [f.to_dict() for f in vfindings],
        }
        return _make_tool_result(payload, is_error=False)

    return _make_tool_result({"error": f"Unknown tool: {name}"}, is_error=True)


def handle_rpc_message(message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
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
        result = _call_tool(tool_name, tool_args)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if req_id is None:
        return None
    return _make_error(req_id, -32601, f"Method not found: {method}")


def read_framed_message(stream: BinaryIO) -> Tuple[Optional[bytes], str]:
    """Read a single MCP message from binary stdio, auto-detecting Content-Length vs NDJSON."""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, "eof"
        stripped = first_line.strip()
        if not stripped:
            continue

        # NDJSON mode
        if stripped.startswith(b"{"):
            if len(stripped) > MAX_FRAME_BYTES:
                return b"", "ndjson"
            return stripped, "ndjson"

        # Content-Length header mode
        headers: Dict[str, str] = {}
        line = first_line
        header_lines = 0
        while line and line not in (b"\r\n", b"\n"):
            header_lines += 1
            if header_lines > 64:
                return b"", "content-length"
            decoded = line.decode("ascii", errors="replace").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                lk = k.strip().lower()
                val = v.strip()
                if lk == "content-length" and lk in headers and headers[lk] != val:
                    return b"", "content-length"
                headers[lk] = val
            line = stream.readline()

        raw_len = headers.get("content-length")
        if raw_len is None:
            return b"", "content-length"
        try:
            length = int(raw_len)
        except ValueError:
            return b"", "content-length"
        if length < 0 or length > MAX_FRAME_BYTES:
            return b"", "content-length"
        body = stream.read(length)
        return body, "content-length"


def write_framed_message(stream: BinaryIO, payload: Dict[str, Any], framing: str) -> None:
    """Write a JSON-RPC 2.0 response matching the detected framing."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "ndjson":
        stream.write(encoded + b"\n")
    else:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    stream.flush()


def serve_stdio(
    in_stream: Optional[BinaryIO] = None,
    out_stream: Optional[BinaryIO] = None,
) -> int:
    """Run the blocking Stdio MCP server loop until EOF."""
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        raw_body, framing = read_framed_message(inp)
        if raw_body is None or framing == "eof":
            return 0
        if not raw_body:
            write_framed_message(out, _make_error(None, -32700, "Parse error: empty body"), framing)
            continue
        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            write_framed_message(out, _make_error(None, -32700, f"Parse error: {exc}"), framing)
            continue
        if not isinstance(msg, dict):
            write_framed_message(out, _make_error(None, -32600, "Invalid Request: expected object"), framing)
            continue

        reply = handle_rpc_message(msg)
        if reply is not None:
            write_framed_message(out, reply, framing)
