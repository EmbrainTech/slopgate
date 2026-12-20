"""Native Coding Agent Stop Hook engine (`slopgate hook`) and project setup (`slopgate init`).

Supports Claude Code, Codex CLI, Cursor, and Gemini CLI stop-hook workflows:
  - Fast-path exits in milliseconds when no code files were edited
  - Loop-safe per-session/turn block counter prevents infinite retry loops
  - Detects static BLOCKERs across Python & JS/TS, Git test tampering, and
    unverified "all tests pass" claims without a post-edit passing test run
  - `slopgate init` safely writes or previews (`--dry-run`) hook configurations
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from slopgate.diff_guard import check_git_diff_guard, find_git_root, is_any_test_file
from slopgate.js_ts_auditor import JS_TS_EXTENSIONS, audit_js_ts_file
from slopgate.models import Finding
from slopgate.py_auditor import audit_python_file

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
    r"(?:exited\s+with\s+code\s+[1-9]\d*|VERDICT:\s*FAIL|FAILED\s*\(|Traceback\s+\(most recent call last\))",
    re.IGNORECASE,
)

TRIVIAL_SHELL_RE = re.compile(
    r"^\s*(?:ls|dir|pwd|cd|echo|printf|cat|type|head|tail|git\s+(?:status|diff|log|branch|show))\b",
    re.IGNORECASE,
)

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


def _resolve_path(raw: str, base_dirs: Sequence[Path]) -> Optional[Path]:
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned:
        return None
    p = Path(cleaned)
    if p.is_absolute():
        return p
    for base in base_dirs:
        cand = (base / p).resolve()
        if cand.exists():
            return cand
    if base_dirs:
        return (base_dirs[0] / p).resolve()
    return p.resolve()


def _extract_git_changed_code_files(cwd: Path) -> List[Path]:
    root = find_git_root(cwd)
    if root is None:
        return []
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        sys.stderr.write(f"[slopgate-hook] git status skipped: {exc}\n")
        return []
    if proc.returncode != 0:
        return []
    out: List[Path] = []
    for line in proc.stdout.splitlines():
        if len(line) < 4:
            continue
        rel = line[3:].strip()
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip()
        p = (root / rel).resolve()
        if p.is_file() and p.suffix.lower() in AUDITED_CODE_EXTS:
            out.append(p)
    return out


def _parse_transcript_jsonl(
    transcript_path: Path,
    base_dirs: Sequence[Path],
) -> Tuple[List[Path], int, int, str, str]:
    """Extract (edited_files, last_edit_step, last_pass_verify_step, final_text, turn_id)."""
    if not transcript_path.is_file():
        return [], -1, -1, "", "0"

    try:
        raw_lines = transcript_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        sys.stderr.write(f"[slopgate-hook] failed reading transcript {transcript_path}: {exc}\n")
        return [], -1, -1, "", "0"

    records: List[Dict[str, Any]] = []
    last_user_idx = -1
    for ln in raw_lines[-2000:]:
        st = ln.strip()
        if not st:
            continue
        try:
            obj = json.loads(st)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        is_user_turn = (
            (obj.get("type") == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT")
            or (obj.get("type") == "user" and not obj.get("isToolResult"))
            or (obj.get("role") == "user" and isinstance(obj.get("content"), str))
        )
        if is_user_turn:
            last_user_idx = len(records)
        records.append(obj)

    turn_records = records[last_user_idx:] if last_user_idx >= 0 else records
    turn_id = str(last_user_idx if last_user_idx >= 0 else len(records))

    edited: List[Path] = []
    seen: Set[str] = set()
    step = 0
    last_edit_step = -1
    last_pass_verify_step = -1
    final_text = ""

    def record_edit(raw_path: str, cur_step: int) -> None:
        nonlocal last_edit_step
        rp = _resolve_path(raw_path, base_dirs)
        if rp is None:
            return
        key = os.path.normcase(str(rp))
        if key not in seen:
            seen.add(key)
            edited.append(rp)
        if rp.suffix.lower() in AUDITED_CODE_EXTS:
            last_edit_step = cur_step

    def inspect_tool_call(name: str, args: Dict[str, Any], cur_step: int) -> bool:
        if name in EDIT_TOOL_NAMES:
            for k in ("file_path", "path", "Path", "TargetFile"):
                val = args.get(k)
                if isinstance(val, str) and val.strip():
                    record_edit(val, cur_step)
            return False
        if name in SHELL_TOOL_NAMES:
            cmd = str(args.get("command") or args.get("CommandLine") or args.get("cmd") or "").strip()
            if cmd and TRIVIAL_SHELL_RE.match(cmd) and ";" not in cmd and "|" not in cmd:
                return False
            return True
        return False

    pending_verify_steps: List[int] = []

    for obj in turn_records:
        # Generic transcript format (`tool_calls`)
        tcs = obj.get("tool_calls")
        if isinstance(tcs, list):
            step += 1
            for tc in tcs:
                if isinstance(tc, dict):
                    t_args = tc.get("args") or tc.get("input") or {}
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except json.JSONDecodeError:
                            t_args = {}
                    if isinstance(t_args, dict) and inspect_tool_call(str(tc.get("name") or ""), t_args, step):
                        pending_verify_steps.append(step)

        # Claude Code / Anthropic message blocks (`message.content` / `content` list)
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
        content = msg.get("content")
        if isinstance(content, list):
            step += 1
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use":
                    b_in = block.get("input") if isinstance(block.get("input"), dict) else {}
                    if inspect_tool_call(str(block.get("name") or ""), b_in, step):
                        pending_verify_steps.append(step)
                elif btype == "tool_result" and pending_verify_steps:
                    p_step = pending_verify_steps.pop(0)
                    out_txt = str(block.get("content") or "")
                    if not block.get("is_error") and not FAILED_CMD_OUTPUT_RE.search(out_txt):
                        last_pass_verify_step = max(last_pass_verify_step, p_step)
                elif btype == "text" and isinstance(block.get("text"), str) and block["text"].strip():
                    final_text = block["text"]
        elif isinstance(content, str) and content.strip():
            if obj.get("type") == "GENERIC" and pending_verify_steps:
                p_step = pending_verify_steps.pop(0)
                status = str(obj.get("status") or "DONE").upper()
                if status == "DONE" and not FAILED_CMD_OUTPUT_RE.search(content):
                    last_pass_verify_step = max(last_pass_verify_step, p_step)
            elif obj.get("role") == "assistant" or obj.get("type") == "PLANNER_RESPONSE":
                final_text = content

    for p_step in pending_verify_steps:
        last_pass_verify_step = max(last_pass_verify_step, p_step)

    return edited, last_edit_step, last_pass_verify_step, final_text, turn_id


def _state_file(state_dir: Path, session_id: str, turn_id: str) -> Path:
    key = hashlib.sha256(f"{session_id}:{turn_id}".encode("utf-8")).hexdigest()[:16]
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


def _audit_edited_files(code_files: Sequence[Path], strict: bool, check_diff: bool) -> List[Finding]:
    blockers: List[Finding] = []
    touched_tests_by_root: Dict[str, Tuple[Path, Set[str]]] = {}

    for p in code_files:
        if not p.is_file():
            continue
        ext = p.suffix.lower()
        root = find_git_root(p)
        try:
            rel = p.relative_to(root).as_posix() if root else p.name
        except ValueError:
            rel = p.name

        if ext == ".py":
            fs, _ = audit_python_file(rel, p, strict=strict)
            blockers.extend(f for f in fs if f.severity == "BLOCKER")
        elif ext in JS_TS_EXTENSIONS:
            fs, _ = audit_js_ts_file(rel, p, strict=strict)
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


def handle_stop_hook(
    payload: Dict[str, Any],
    *,
    hook_format: str = "auto",
    strict: bool = False,
    git_changed: bool = False,
    max_blocks: int = 1,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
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

    base_dirs: List[Path] = []
    cwd_raw = str(payload.get("cwd") or "").strip()
    if cwd_raw:
        base_dirs.append(Path(cwd_raw).resolve())
    for ws in payload.get("workspacePaths") or []:
        if isinstance(ws, str) and ws.strip():
            wp = Path(ws.strip()).resolve()
            if wp not in base_dirs:
                base_dirs.append(wp)
    if not base_dirs:
        base_dirs.append(Path.cwd().resolve())

    edited_files: List[Path] = []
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
    for key in ("files", "edited_files"):
        raw_list = payload.get(key)
        if isinstance(raw_list, list):
            for item in raw_list:
                if isinstance(item, str):
                    rp = _resolve_path(item, base_dirs)
                    if rp is not None and rp not in edited_files:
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

    blockers = _audit_edited_files(code_files, strict=strict, check_diff=True)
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

    return {}


def run_hook_stdin(
    *,
    hook_format: str = "auto",
    strict: bool = False,
    git_changed: bool = False,
    max_blocks: int = 1,
    state_dir: Optional[Path] = None,
) -> int:
    """Read Stop Hook JSON from stdin and emit JSON decision to stdout (fail-open)."""
    out: Dict[str, Any] = {}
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
            )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"[slopgate-hook] fail-open on input error: {exc}\n")
        out = {}

    sys.stdout.buffer.write((json.dumps(out, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


def _merge_stop_hook_json(existing: Dict[str, Any], hook_cmd: str, style: str) -> Dict[str, Any]:
    merged = dict(existing)
    if style == "cursor":
        hooks = list(merged.get("hooks") or []) if isinstance(merged.get("hooks"), list) else []
        entry = {"event": "stop", "command": hook_cmd}
        if not any(isinstance(h, dict) and h.get("command") == hook_cmd for h in hooks):
            hooks.append(entry)
        merged["hooks"] = hooks
        return merged

    hooks_obj = dict(merged.get("hooks") or {}) if isinstance(merged.get("hooks"), dict) else {}
    stop_list = list(hooks_obj.get("Stop") or []) if isinstance(hooks_obj.get("Stop"), list) else []
    new_entry = {
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd,
                "timeout": 15,
            }
        ]
    }
    already_present = any(
        isinstance(item, dict)
        and any(
            isinstance(h, dict) and str(h.get("command") or "").startswith("slopgate hook")
            for h in (item.get("hooks") or [])
        )
        for item in stop_list
    )
    if not already_present:
        stop_list.append(new_entry)
    hooks_obj["Stop"] = stop_list
    merged["hooks"] = hooks_obj
    return merged


def init_project_hooks(
    project_dir: Path,
    target: str = "all",
    *,
    strict: bool = False,
    dry_run: bool = False,
) -> List[Dict[str, str]]:
    """Generate Stop Hook configuration files for Claude Code, Codex CLI, Cursor, or Gemini CLI."""
    root = project_dir.resolve()
    targets = ["claude", "codex", "cursor", "gemini"] if target == "all" else [target]
    strict_flag = " --strict" if strict else ""
    actions: List[Dict[str, str]] = []

    specs: Dict[str, Tuple[Path, str, str]] = {
        "claude": (
            root / ".claude" / "settings.json",
            f"slopgate hook --format claude --git-changed{strict_flag}",
            "standard",
        ),
        "gemini": (
            root / ".gemini" / "settings.json",
            f"slopgate hook --format generic --git-changed{strict_flag}",
            "standard",
        ),
        "cursor": (
            root / ".cursor" / "hooks.json",
            f"slopgate hook --format generic --git-changed{strict_flag}",
            "cursor",
        ),
        "codex": (
            root / ".codex" / "slopgate-hook.json",
            f"slopgate hook --format generic --git-changed{strict_flag}",
            "standard",
        ),
    }

    for tgt in targets:
        if tgt not in specs:
            raise ValueError(f"Unsupported init target: {tgt}")
        cfg_path, hook_cmd, style = specs[tgt]
        existing: Dict[str, Any] = {}
        if cfg_path.is_file():
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"[slopgate-init] existing {cfg_path} unreadable, creating fresh config: {exc}\n")

        updated = _merge_stop_hook_json(existing, hook_cmd=hook_cmd, style=style)
        rendered = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
        status = "dry-run" if dry_run else ("updated" if cfg_path.exists() else "created")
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
