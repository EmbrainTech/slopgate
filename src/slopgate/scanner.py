"""Unified multi-language scanner orchestrating Python AST, JS/TS lexer, Git Diff lock, and Verify runner."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from slopgate import __version__
from slopgate.diff_guard import check_git_diff_guard
from slopgate.js_ts_auditor import JS_TS_EXTENSIONS, audit_js_ts_file
from slopgate.models import (
    AllowOverride,
    AuditReport,
    Finding,
    ProofSummary,
    SCHEMA_VERSION,
    VerifyResult,
    build_dimensions,
    compute_grade,
    compute_proof_sha256,
    compute_tree_sha256,
)
from slopgate.py_auditor import audit_python_file

SKIP_DIR_NAMES = frozenset({
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".tox",
    ".next",
    ".nuxt",
    "coverage",
    ".slopgate-state",
})


def _resolve_common_root(targets: Sequence[Path]) -> Path:
    resolved = [t.resolve() for t in targets]
    dirs = [p if p.is_dir() else p.parent for p in resolved]
    if len(dirs) == 1:
        return dirs[0]
    try:
        return Path(os.path.commonpath([str(d) for d in dirs]))
    except ValueError:
        return Path.cwd().resolve()


def collect_files(targets: Sequence[Path]) -> Tuple[Path, List[Path]]:
    """Collect deduplicated, sorted files from one or more target paths."""
    root = _resolve_common_root(targets)
    collected: List[Path] = []
    seen: set[str] = set()

    for target in targets:
        resolved = target.resolve()
        if resolved.is_file():
            key = os.path.normcase(str(resolved))
            if key not in seen:
                seen.add(key)
                collected.append(resolved)
            continue
        if not resolved.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(resolved):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                key = os.path.normcase(str(fp))
                if key not in seen:
                    seen.add(key)
                    collected.append(fp)

    collected.sort(key=lambda p: p.as_posix())
    return root, collected


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def scan_paths(
    targets: Sequence[Path],
    *,
    strict: bool = False,
    fail_on_warn: bool = False,
    check_diff: bool = False,
    diff_base: Optional[str] = None,
    lock_tests: bool = False,
    verify_cmd: Optional[str] = None,
    verify_cwd: Optional[Path] = None,
    clean_env: bool = False,
    min_tests: int = 1,
    timeout_secs: int = 120,
    proof_out: Optional[Path] = None,
    svg_out: Optional[Path] = None,
) -> AuditReport:
    """Run full SlopGate static + diff + runtime verification across target paths."""
    from slopgate.runner import run_verify_command
    from slopgate.svg_card import render_scan_svg

    t0 = time.perf_counter()
    target_list = list(targets) if targets else [Path.cwd()]
    root, files = collect_files(target_list)

    all_findings: List[Finding] = []
    all_allows: List[AllowOverride] = []
    py_count = 0
    js_ts_count = 0

    for fp in files:
        ext = fp.suffix.lower()
        rel = _rel_posix(fp, root)
        if ext == ".py":
            py_count += 1
            fs, als = audit_python_file(rel, fp, strict=strict)
            all_findings.extend(fs)
            all_allows.extend(als)
        elif ext in JS_TS_EXTENSIONS:
            js_ts_count += 1
            fs, als = audit_js_ts_file(rel, fp, strict=strict)
            all_findings.extend(fs)
            all_allows.extend(als)

    if check_diff or diff_base is not None or lock_tests:
        all_findings.extend(
            check_git_diff_guard(root, diff_base=diff_base, lock_tests=lock_tests)
        )

    verify_res: Optional[VerifyResult] = None
    if verify_cmd:
        v_cwd = verify_cwd.resolve() if verify_cwd else root
        verify_res, v_findings = run_verify_command(
            verify_cmd,
            cwd=v_cwd,
            clean_env=clean_env,
            min_tests=min_tests,
            timeout_secs=timeout_secs,
        )
        all_findings.extend(v_findings)

    blockers = [f for f in all_findings if f.severity == "BLOCKER"]
    warns = [f for f in all_findings if f.severity == "WARN"]
    failed = bool(blockers) or (fail_on_warn and bool(warns))
    verdict = "FAIL" if failed else "PASS"
    grade = "F" if failed else compute_grade(len(blockers), len(warns), len(all_allows))

    dimensions = build_dimensions(all_findings, verify_executed=verify_res is not None)
    tree_sha = compute_tree_sha256(root, files)
    finding_dicts = [f.to_dict() for f in all_findings]
    allow_dicts = [a.to_dict() for a in all_allows]
    verify_dict = verify_res.to_dict() if verify_res is not None else None
    proof_sha = compute_proof_sha256(
        source_tree_sha256=tree_sha,
        verdict=verdict,
        blocker_count=len(blockers),
        warn_count=len(warns),
        findings=finding_dicts,
        verify_result=verify_dict,
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    target_label = ", ".join(t.as_posix() for t in target_list)
    summary = ProofSummary(
        schema_version=SCHEMA_VERSION,
        tool_version=__version__,
        target=target_label,
        timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        source_tree_sha256=tree_sha,
        verdict=verdict,
        grade=grade,
        files_scanned=py_count + js_ts_count,
        py_files=py_count,
        js_ts_files=js_ts_count,
        blocker_count=len(blockers),
        warn_count=len(warns),
        override_count=len(all_allows),
        elapsed_ms=elapsed_ms,
        dimensions=[d.to_dict() for d in dimensions],
        allow_overrides=allow_dicts,
        findings=finding_dicts,
        verify_result=verify_dict,
        proof_sha256=proof_sha,
    )

    if proof_out is not None:
        proof_out.parent.mkdir(parents=True, exist_ok=True)
        proof_out.write_text(summary.to_json(indent=2) + "\n", encoding="utf-8")

    if svg_out is not None:
        svg_out.parent.mkdir(parents=True, exist_ok=True)
        svg_out.write_text(render_scan_svg(summary), encoding="utf-8")

    return AuditReport(
        summary=summary,
        findings=all_findings,
        allow_overrides=all_allows,
        dimensions=dimensions,
        verify_result=verify_res,
    )
