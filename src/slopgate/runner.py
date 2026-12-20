"""External verification command executor with zero-test fake-green interception (`M6`)."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import List, Optional, Tuple

from slopgate.models import Finding, VerifyResult

NO_TESTS_RE = re.compile(
    r"(?:"
    r"no tests ran"
    r"|collected\s+0\s+items"
    r"|Ran\s+0\s+tests?"
    r"|\b0\s+passed\b"
    r"|\b0\s+passing\b"
    r"|No\s+test\s+files\s+found"
    r"|#\s*tests\s+0\b"
    r"|test result:\s*ok\.\s*0\s+passed"
    r")",
    re.IGNORECASE,
)

FRAMEWORK_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("jest_vitest", re.compile(r"Tests:\s+[^\n]*?(\d+)\s+passed", re.IGNORECASE)),
    ("cargo", re.compile(r"test result:\s*ok\.\s*(\d+)\s+passed", re.IGNORECASE)),
    ("unittest", re.compile(r"Ran\s+(\d+)\s+test", re.IGNORECASE)),
    ("mocha", re.compile(r"(\d+)\s+passing", re.IGNORECASE)),
    ("node_test", re.compile(r"#\s*pass\s+(\d+)", re.IGNORECASE)),
    ("pytest", re.compile(r"(\d+)\s+passed", re.IGNORECASE)),
]

CLEAN_ENV_PATH_TOKENS = ("nodejs", "nvm", "npm", "deno", "bun")
CLEAN_ENV_VAR_PREFIXES = ("NVM_", "NODE_")


def detect_test_summary(output: str) -> Tuple[Optional[int], str]:
    """Parse test runner output to detect (passed_count, framework_name)."""
    for framework, pat in FRAMEWORK_PATTERNS:
        m = pat.search(output)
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
    cmd: str,
    cwd: Path,
    clean_env: bool = False,
    min_tests: int = 1,
    timeout_secs: int = 120,
) -> Tuple[VerifyResult, List[Finding]]:
    """Execute an external verification command and guard against 0-test false greens."""
    findings: List[Finding] = []
    tmp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    env = os.environ.copy()

    t0 = time.perf_counter()
    timed_out = False
    stdout_text = ""
    stderr_text = ""
    exit_code = 1

    try:
        if clean_env:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="slopgate_clean_env_")
            env = _build_clean_env(tmp_ctx.name)

        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_secs,
        )
        exit_code = proc.returncode
        stdout_text = proc.stdout or ""
        stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        stdout_text = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr_text = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    elapsed = round(time.perf_counter() - t0, 3)
    combined = (stdout_text + "\n" + stderr_text).strip()
    tail_line = combined.splitlines()[-1][:140] if combined else ""
    passed_count, framework = detect_test_summary(combined)

    if timed_out:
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
    elif NO_TESTS_RE.search(combined) or (passed_count is not None and passed_count < min_tests):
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

    result = VerifyResult(
        cmd=cmd,
        clean_env=clean_env,
        exit_code=exit_code,
        elapsed_seconds=elapsed,
        detected_tests_passed=passed_count,
        framework=framework,
        output_tail=combined[-800:],
    )
    return result, findings
