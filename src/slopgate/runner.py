"""External verification command executor with zero-test fake-green interception (`M6`)."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from slopgate.models import Finding, VerifyResult

FAILED_TESTS_RE = re.compile(
    r"(?m)(?:"
    r"^=+[^\n]*?\b[1-9]\d*\s+failed\b[^\n]*?=+\s*$"
    r"|^[ \t]*Tests:\s+[^\n]*?\b[1-9]\d*\s+failed\b"
    r"|^[ \t]*[1-9]\d*\s+failing(?:\s*\([^\n]*\))?\s*$"
    r"|^FAILED\s*\((?:failures|errors)="
    r"|^test result:\s*FAILED\."
    r"|^(?:#|\u2139)\s*fail\s+[1-9]\d*\s*$"
    r"|^ERROR\s+collecting\s+\S+"
    r"|^FAIL\s+\S+"
    r")",
)
_WINDOWS_RESERVED_DEVICE_RE = re.compile(
    r"^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9]|lpt[0-9])$",
    re.IGNORECASE,
)
_WINDOWS_EXEC_FORBIDDEN_PREFIXES = (
    "\\\\",
    "\\??\\",
    "\\device\\",
    "\\global??\\",
    "\\dosdevices\\",
    "\\globalroot\\",
)

NO_TESTS_RE = re.compile(
    r"(?:"
    r"no tests ran"
    r"|collected\s+0\s+items"
    r"|Ran\s+0\s+tests?"
    r"|\b0\s+passed\b"
    r"|\b0\s+passing\b"
    r"|No\s+test\s+files\s+found"
    r"|(?:#|\u2139)\s*tests\s+0\b"
    r"|test result:\s*ok\.\s*0\s+passed"
    r")",
    re.IGNORECASE,
)

FRAMEWORK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jest_vitest", re.compile(r"Tests:\s+[^\n]*?(\d+)\s+passed", re.IGNORECASE)),
    ("cargo", re.compile(r"test result:\s*ok\.\s*(\d+)\s+passed", re.IGNORECASE)),
    ("unittest", re.compile(r"Ran\s+(\d+)\s+test", re.IGNORECASE)),
    ("mocha", re.compile(r"(\d+)\s+passing", re.IGNORECASE)),
    ("node_test", re.compile(r"(?:#|\u2139)\s*pass\s+(\d+)", re.IGNORECASE)),
    ("pytest", re.compile(r"(\d+)\s+passed", re.IGNORECASE)),
]

CLEAN_ENV_PATH_TOKENS = ("nodejs", "nvm", "npm", "deno", "bun")
CLEAN_ENV_VAR_PREFIXES = ("NVM_", "NODE_")
_UNQUOTED_SHELL_META = frozenset({";", "|", "&", ">", "<"})
_BATCH_UNSAFE_CHARS = frozenset({"&", "|", ";", ">", "<", "`", "^", "%", "!", '"', "(", ")", "\r", "\n", "\x00"})
_ANSI_ESCAPE_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\)"
    r"|\x1b[PX^_][\s\S]*?(?:\x1b\\|\Z)"
    r"|[\x90\x98\x9e\x9f][\s\S]*?(?:\x9c|\x1b\\|\Z)"
    r"|\x1b[ -/]*[0-~]"
    r")"
)
_ANSI_TRIGGER_RE = re.compile(r"[\x1b\x9b\x9d\x90\x98\x9e\x9f]")


def _has_forbidden_shell_syntax(cmd: str) -> str | None:
    """Detect shell metacharacters, command substitution, or control characters."""
    if any(ch in cmd for ch in ("\x00", "\r", "\n")):
        return "control character (NUL/CR/LF)"
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "\\" and in_double and i + 1 < n and os.name != "nt":
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if ch == "`" and not in_single:
            return "backtick command substitution"
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(" and not in_single:
            return "$() command substitution"
        if not in_single and not in_double and ch in _UNQUOTED_SHELL_META:
            return f"shell metacharacter `{ch}`"
        i += 1
    if in_single or in_double:
        return "unterminated quote"
    return None


def _unquote_windows_token(token: str) -> str:
    """Strip outer matching quotes produced by `shlex.split(..., posix=False)` on Windows."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        inner = token[1:-1]
        if token[0] == '"':
            inner = inner.replace('\\"', '"')
        return inner
    return token


def parse_verify_command(cmd: str | Sequence[str]) -> list[str]:
    """Parse and validate a verification command into a safe `shell=False` argv list."""
    if isinstance(cmd, str):
        raw = cmd.strip()
        if not raw:
            raise ValueError("Verification command must not be empty")
        bad = _has_forbidden_shell_syntax(raw)
        if bad is not None:
            raise ValueError(f"Rejected unsafe verification command containing {bad}")
        is_posix = os.name != "nt"
        tokens = shlex.split(raw, posix=is_posix)
        if not is_posix:
            tokens = [_unquote_windows_token(tok) for tok in tokens]
        if not tokens or not tokens[0].strip():
            raise ValueError("Verification command parsed to an empty argument list")
        return tokens

    argv = [str(part) for part in cmd]
    if not argv or not argv[0].strip():
        raise ValueError("Verification command list must not be empty")
    for part in argv:
        if any(ch in part for ch in ("\x00", "\r", "\n")):
            raise ValueError("Verification command argument contains forbidden control characters")
    return argv


def _format_cmd_display(cmd: str | Sequence[str]) -> str:
    if isinstance(cmd, str):
        return cmd
    return " ".join(cmd)


def _normalize_allowed_roots(allowed_root: Path | Sequence[Path] | None) -> list[Path] | None:
    if allowed_root is None:
        return None
    if isinstance(allowed_root, Path):
        return [allowed_root.resolve()]
    return [Path(p).resolve() for p in allowed_root]


def _resolve_absolute_executable(exe_path: Path) -> str | None:
    if exe_path.is_file():
        return str(exe_path)
    if os.name == "nt":
        return shutil.which(str(exe_path), path="")
    return None


def _resolve_relative_executable(exe: str, exe_path: Path, env: dict[str, str], cwd: Path | None) -> str | None:
    if cwd is not None:
        cand = cwd / exe_path
        if cand.is_file():
            return str(cand.resolve())
        if os.name == "nt":
            pathext = [e.strip() for e in env.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e.strip()]
            pathext_lower = {e.lower() for e in pathext}
            if exe_path.suffix.lower() not in pathext_lower:
                for ext in pathext:
                    cand_ext = cand.with_name(cand.name + ext)
                    if cand_ext.is_file():
                        return str(cand_ext.resolve())
    if exe_path.is_file():
        return str(exe_path.resolve())
    search_path = env.get("PATH", "")
    if cwd is not None:
        search_path = f"{cwd}{os.pathsep}{search_path}" if search_path else str(cwd)
    return shutil.which(exe, path=search_path)


def _has_windows_ntfs_ads(path_str: str) -> bool:
    check = path_str[2:] if len(path_str) >= 2 and path_str[0].isalpha() and path_str[1] == ":" else path_str
    return ":" in check


def _is_windows_batch_path(resolved: str) -> bool:
    base = resolved
    if len(base) >= 2 and base[0].isalpha() and base[1] == ":":
        head, tail = base[:2], base[2:]
        base = head + tail.split(":", 1)[0]
    else:
        base = base.split(":", 1)[0]
    return base.rstrip(" .").lower().endswith((".cmd", ".bat"))


def _has_batch_unsafe_char(text: str, *, allow_quotes: bool = False) -> bool:
    """Detect batch metacharacters, ASCII control chars, or ANY non-ASCII char (codepage-independent WorstFit protection)."""
    if not text.isascii():
        return True
    unsafe = _BATCH_UNSAFE_CHARS - {'"'} if allow_quotes else _BATCH_UNSAFE_CHARS
    return any(ch in unsafe or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _is_unsafe_windows_batch_arg(arg: str) -> bool:
    if _has_batch_unsafe_char(arg):
        return True
    # CVE-2024-24576: trailing backslash on whitespace-bearing arg breaks quote closing in cmd.exe
    return bool(arg.endswith("\\") and any(ch in arg for ch in (" ", "\t")))


def _is_windows_forbidden_exec_path(path_str: str) -> str | None:
    norm = path_str.replace("/", "\\")
    low = norm.lower()
    if low.startswith(_WINDOWS_EXEC_FORBIDDEN_PREFIXES):
        return "Rejected Windows UNC or device-namespace executable path"
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":" and (len(norm) == 2 or norm[2] != "\\"):
        return f"Rejected Windows drive-relative executable path `{path_str}`"
    for seg in norm.split("\\"):
        cleaned = seg.rstrip(". ").strip()
        if not cleaned or (len(cleaned) == 2 and cleaned[1] == ":" and cleaned[0].isalpha()):
            continue
        if len(cleaned) > 2 and cleaned[0].isalpha() and cleaned[1] == ":":
            cleaned = cleaned[2:].lstrip()
        stem = cleaned.split(".", 1)[0].rstrip(" ")
        if stem and _WINDOWS_RESERVED_DEVICE_RE.match(stem):
            return f"Rejected Windows reserved device name executable `{seg}`"
    return None


def _resolve_executable(argv: list[str], env: dict[str, str], cwd: Path | None = None) -> list[str]:
    exe = argv[0]
    if os.name == "nt":
        bad_exec = _is_windows_forbidden_exec_path(exe)
        if bad_exec is not None:
            raise ValueError(bad_exec)
        if _has_windows_ntfs_ads(exe):
            raise ValueError("Rejected Windows executable path containing NTFS Alternate Data Stream")
    exe_path = Path(exe)
    resolved = (
        _resolve_absolute_executable(exe_path)
        if exe_path.is_absolute()
        else _resolve_relative_executable(exe, exe_path, env, cwd)
    )
    if resolved is None:
        resolved = exe

    if os.name == "nt":
        bad_res = _is_windows_forbidden_exec_path(resolved)
        if bad_res is not None:
            raise ValueError(bad_res)
        if _has_windows_ntfs_ads(resolved):
            raise ValueError("Rejected Windows executable path containing NTFS Alternate Data Stream")
        real_resolved = os.path.realpath(resolved) if os.path.exists(resolved) else resolved
        bad_real = _is_windows_forbidden_exec_path(real_resolved)
        if bad_real is not None:
            raise ValueError(bad_real)
        if _has_windows_ntfs_ads(real_resolved):
            raise ValueError("Rejected Windows executable path containing NTFS Alternate Data Stream")
        if _is_windows_batch_path(resolved) or _is_windows_batch_path(real_resolved):
            if _has_batch_unsafe_char(resolved) or _has_batch_unsafe_char(real_resolved):
                raise ValueError("Rejected unsafe Windows batch executable path")
            for arg in argv[1:]:
                if _is_unsafe_windows_batch_arg(arg):
                    raise ValueError("Rejected unsafe argument for Windows batch executable")
    return [resolved, *argv[1:]]


def _create_win32_kill_job() -> int | None:
    """Create a Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE for leak-free process-tree cleanup."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ok = k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
    if not ok:
        k32.CloseHandle(job)
        return None
    return int(job)


def _assign_win32_job(job: int, proc_handle: int) -> bool:
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    return bool(k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(proc_handle)))


_CREATE_SUSPENDED = 0x00000004
_CREATE_NO_WINDOW = 0x08000000


def _resume_win32_process(proc_handle: int) -> bool:
    import ctypes
    from ctypes import wintypes

    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess.restype = ctypes.c_long
    return int(ntdll.NtResumeProcess(wintypes.HANDLE(proc_handle))) == 0


def _terminate_win32_job(job: int | None) -> None:
    if not job:
        return
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateJobObject.restype = wintypes.BOOL
    k32.TerminateJobObject(wintypes.HANDLE(job), 124)


def _close_win32_job(job: int | None) -> None:
    if not job:
        return
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CloseHandle(wintypes.HANDLE(job))


def _system_taskkill_path() -> str:
    sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(sys_root, "System32", "taskkill.exe")


def _kill_process_tree(proc: subprocess.Popen[str], job: int | None) -> None:
    """Terminate the entire process tree without closing `job` (handle ownership stays in caller's finally)."""
    if os.name == "nt":
        if job:
            _terminate_win32_job(job)
        else:
            try:
                subprocess.run(
                    [_system_taskkill_path(), "/PID", str(proc.pid), "/T", "/F"],
                    capture_output=True,
                    timeout=5,
                    check=False,
                    creationflags=_CREATE_NO_WINDOW,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass


def _run_subprocess_tree(
    exec_argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_secs: float,
) -> tuple[int, str, str, bool]:
    """Execute command in an isolated process tree (Win32 CREATE_SUSPENDED + Job Object / POSIX PGID)."""
    job: int | None = _create_win32_kill_job() if os.name == "nt" else None
    try:
        if os.name == "nt":
            spawn_flags = _CREATE_NO_WINDOW | (_CREATE_SUSPENDED if job is not None else 0)
            proc = subprocess.Popen(
                exec_argv,
                cwd=str(cwd),
                env=env,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=spawn_flags,
            )
            if job is not None:
                proc_handle = getattr(proc, "_handle", None)
                if isinstance(proc_handle, int):
                    _assign_win32_job(job, proc_handle)
                    if not _resume_win32_process(proc_handle):
                        _kill_process_tree(proc, job)
                        raise OSError("Failed to resume Win32 verification process after job assignment")
                else:
                    _kill_process_tree(proc, job)
                    raise OSError("Missing Win32 process handle for CREATE_SUSPENDED child")
        else:
            proc = subprocess.Popen(
                exec_argv,
                cwd=str(cwd),
                env=env,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=True,
            )
        try:
            out_s, err_s = proc.communicate(timeout=timeout_secs)
            return int(proc.returncode or 0), out_s or "", err_s or "", False
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc, job)
            try:
                out_s, err_s = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                out_s, err_s = "", ""
            return 124, out_s or "", err_s or "", True
        except BaseException:
            _kill_process_tree(proc, job)
            raise
    finally:
        if job is not None:
            _close_win32_job(job)
            job = None


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text) if _ANSI_TRIGGER_RE.search(text) else text


def detect_test_summary(output: str) -> tuple[int | None, str]:
    """Parse test runner output to detect (passed_count, framework_name)."""
    cleaned = _strip_ansi(output)
    for framework, pat in FRAMEWORK_PATTERNS:
        m = pat.search(cleaned)
        if m:
            return int(m.group(1)), framework
    return None, "unknown"


def _build_clean_env(tmp_dir: str) -> dict[str, str]:
    env = os.environ.copy()
    orig_path = env.get("PATH", "").split(os.pathsep)
    cleaned_path = [
        entry
        for entry in orig_path
        if entry and not any(tok in entry.lower() for tok in CLEAN_ENV_PATH_TOKENS)
    ]
    env["PATH"] = os.pathsep.join(cleaned_path)
    for key in list(env.keys()):
        if key.upper().startswith(CLEAN_ENV_VAR_PREFIXES):
            env.pop(key, None)
    for pf_key in ("ProgramFiles", "ProgramFiles(x86)"):
        if pf_key in env:
            env[pf_key] = tmp_dir
    return env


def run_verify_command(
    cmd: str | Sequence[str],
    cwd: Path,
    clean_env: bool = False,
    min_tests: int = 1,
    timeout_secs: int = 120,
    allow_unparsed_runner: bool = False,
    allowed_root: Path | Sequence[Path] | None = None,
) -> tuple[VerifyResult, list[Finding]]:
    """Execute an external verification command safely (`shell=False`) and block false greens."""
    findings: list[Finding] = []
    cmd_display = _format_cmd_display(cmd)
    resolved_cwd = cwd.resolve()

    roots = _normalize_allowed_roots(allowed_root)
    if roots is not None and not any(resolved_cwd.is_relative_to(r) for r in roots):
        msg = f"Working directory `{resolved_cwd}` is outside allowed workspace root(s)"
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-UnsafeVerifyCommand",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=msg,
                snippet=cmd_display[:140],
                language="shell",
            )
        )
        return (
            VerifyResult(
                cmd=cmd_display,
                clean_env=clean_env,
                exit_code=2,
                elapsed_seconds=0.0,
                detected_tests_passed=None,
                framework="unknown",
                output_tail=msg,
            ),
            findings,
        )

    try:
        argv = parse_verify_command(cmd)
    except ValueError as exc:
        msg = str(exc)
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-UnsafeVerifyCommand",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=msg,
                snippet=cmd_display[:140],
                language="shell",
            )
        )
        return (
            VerifyResult(
                cmd=cmd_display,
                clean_env=clean_env,
                exit_code=2,
                elapsed_seconds=0.0,
                detected_tests_passed=None,
                framework="unknown",
                output_tail=msg,
            ),
            findings,
        )

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    env = os.environ.copy()

    t0 = time.perf_counter()
    timed_out = False
    exec_error: str | None = None
    stdout_text = ""
    stderr_text = ""
    exit_code = 1

    try:
        if clean_env:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="slopgate_clean_env_")
            env = _build_clean_env(tmp_ctx.name)

        exec_argv = _resolve_executable(argv, env, cwd=resolved_cwd)
        exit_code, stdout_text, stderr_text, timed_out = _run_subprocess_tree(
            exec_argv,
            cwd=resolved_cwd,
            env=env,
            timeout_secs=timeout_secs,
        )
    except ValueError as exc:
        exec_error = str(exc)
        exit_code = 2
        stderr_text = exec_error
    except OSError as exc:
        exit_code = 127
        stderr_text = str(exc)
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    elapsed = round(time.perf_counter() - t0, 3)
    combined = (stdout_text + "\n" + stderr_text).strip()
    clean_combined = _strip_ansi(combined)
    tail_line = combined.splitlines()[-1][:140] if combined else ""
    passed_count, framework = detect_test_summary(clean_combined)

    if exec_error is not None:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-UnsafeVerifyCommand",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=exec_error,
                snippet=cmd_display[:140],
                language="shell",
            )
        )
    elif timed_out:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-VerifyTimeout",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=f"Verification command timed out after {timeout_secs}s",
                snippet=tail_line,
                language="shell",
            )
        )
    elif NO_TESTS_RE.search(clean_combined) or (passed_count is not None and passed_count < min_tests):
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-ZeroTestsExecuted",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=(
                    f"Verification command executed insufficient tests "
                    f"(passed={passed_count}, min_tests={min_tests}, exit={exit_code}) — false green blocked"
                ),
                snippet=tail_line,
                language="shell",
            )
        )
    elif exit_code != 0:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-VerifyCmdFailed",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=f"Verification command exited with code {exit_code} (clean_env={clean_env})",
                snippet=tail_line,
                language="shell",
            )
        )
    elif FAILED_TESTS_RE.search(clean_combined):
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-VerifyCmdFailed",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=(
                    "Verification command exited 0 despite test failure markers in output — "
                    "swallowed-failure false green blocked"
                ),
                snippet=tail_line,
                language="shell",
            )
        )
    elif passed_count is None and not allow_unparsed_runner:
        findings.append(
            Finding(
                severity="BLOCKER",
                rule="M6-ZeroTestsExecuted",
                domain="M6",
                file="<verify-cmd>",
                line=0,
                message=(
                    "Verification command exited 0 without any recognized test-runner pass count "
                    f"(framework={framework}, min_tests={min_tests}) — fail-closed blocked "
                    "(pass --allow-unparsed-runner to override)"
                ),
                snippet=tail_line,
                language="shell",
            )
        )

    result = VerifyResult(
        cmd=cmd_display,
        clean_env=clean_env,
        exit_code=exit_code,
        elapsed_seconds=elapsed,
        detected_tests_passed=passed_count,
        framework=framework,
        output_tail=combined[-800:],
    )
    return result, findings
