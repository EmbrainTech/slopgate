"""Unified multi-language scanner orchestrating Python AST, JS/TS lexer, Git Diff lock, and Verify runner."""
from __future__ import annotations

import os
import stat
import time
from collections.abc import Sequence
from pathlib import Path

from slopgate import __version__
from slopgate.diff_guard import check_git_diff_guard
from slopgate.js_ts_auditor import JS_TS_EXTENSIONS, audit_js_ts_source
from slopgate.models import (
    SCHEMA_VERSION,
    AllowOverride,
    AuditReport,
    Finding,
    ProofSummary,
    VerifyResult,
    build_dimensions,
    compute_grade,
    compute_proof_sha256,
    compute_tree_sha256,
)
from slopgate.py_auditor import audit_python_source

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


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _safe_entry_mode(entry: os.DirEntry[str]) -> int | None:
    """Return `st_mode` for non-symlink/non-junction entries via a single stat call, else None."""
    try:
        if entry.is_symlink():
            return None
        is_junction = getattr(entry, "is_junction", None)
        if is_junction is not None and is_junction():
            return None
        st = entry.stat(follow_symlinks=False)
        if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            return None
        return mode
    except OSError:
        return None


def _walk_scandir(root_dir: Path, collected: list[Path], seen: set[str]) -> None:
    """Iterative `os.scandir` tree walk skipping `SKIP_DIR_NAMES`, symlinks, and NTFS junctions."""
    stack: list[str] = [str(root_dir)]
    normcase = os.path.normcase
    while stack:
        cur_dir = stack.pop()
        subdirs: list[str] = []
        file_paths: list[str] = []
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    name = entry.name
                    mode = _safe_entry_mode(entry)
                    if mode is None:
                        continue
                    if stat.S_ISDIR(mode):
                        if name not in SKIP_DIR_NAMES:
                            subdirs.append(entry.path)
                    elif stat.S_ISREG(mode):
                        file_paths.append(entry.path)
        except OSError:
            continue
        subdirs.sort(reverse=True)
        stack.extend(subdirs)
        file_paths.sort()
        for fpath in file_paths:
            key = normcase(fpath)
            if key not in seen:
                seen.add(key)
                collected.append(Path(fpath))


def collect_files(targets: Sequence[Path]) -> tuple[Path, list[Path]]:
    """Collect deduplicated, sorted files from one or more target paths."""
    root = _resolve_common_root(targets)
    collected: list[Path] = []
    seen: set[str] = set()

    for target in targets:
        resolved = target.resolve()
        try:
            st = os.stat(resolved)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            key = os.path.normcase(str(resolved))
            if key not in seen:
                seen.add(key)
                collected.append(resolved)
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        _walk_scandir(resolved, collected, seen)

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
    diff_base: str | None = None,
    lock_tests: bool = False,
    verify_cmd: str | None = None,
    verify_cwd: Path | None = None,
    clean_env: bool = False,
    min_tests: int = 1,
    timeout_secs: int = 120,
    allow_unparsed_runner: bool = False,
    proof_out: Path | None = None,
    svg_out: Path | None = None,
) -> AuditReport:
    """Run full SlopGate static + diff + runtime verification across target paths."""
    from slopgate.runner import run_verify_command
    from slopgate.svg_card import render_scan_svg

    t0 = time.perf_counter()
    target_list = list(targets) if targets else [Path.cwd()]
    root, files = collect_files(target_list)

    all_findings: list[Finding] = []
    all_allows: list[AllowOverride] = []
    py_count = 0
    js_ts_count = 0
    raw_bytes_cache: dict[Path, bytes] = {}

    for fp in files:
        ext = fp.suffix.lower()
        if ext == ".py":
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            py_count += 1
            rel = _rel_posix(fp, root)
            raw_bytes_cache[fp] = raw
            text = raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace")
            fs, als = audit_python_source(rel, text, strict=strict)
            all_findings.extend(fs)
            all_allows.extend(als)
        elif ext in JS_TS_EXTENSIONS:
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            js_ts_count += 1
            rel = _rel_posix(fp, root)
            raw_bytes_cache[fp] = raw
            text = raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace")
            fs, als = audit_js_ts_source(rel, text, strict=strict)
            all_findings.extend(fs)
            all_allows.extend(als)

    if check_diff or diff_base is not None or lock_tests:
        all_findings.extend(
            check_git_diff_guard(root, diff_base=diff_base, lock_tests=lock_tests)
        )

    verify_res: VerifyResult | None = None
    if verify_cmd:
        v_cwd = verify_cwd.resolve() if verify_cwd else root
        verify_res, v_findings = run_verify_command(
            verify_cmd,
            cwd=v_cwd,
            clean_env=clean_env,
            min_tests=min_tests,
            timeout_secs=timeout_secs,
            allow_unparsed_runner=allow_unparsed_runner,
        )
        all_findings.extend(v_findings)

    blockers = [f for f in all_findings if f.severity == "BLOCKER"]
    warns = [f for f in all_findings if f.severity == "WARN"]
    failed = bool(blockers) or (fail_on_warn and bool(warns))
    verdict = "FAIL" if failed else "PASS"
    grade = "F" if failed else compute_grade(len(blockers), len(warns), len(all_allows))

    dimensions = build_dimensions(all_findings, verify_executed=verify_res is not None)
    tree_sha = compute_tree_sha256(root, files, raw_bytes_cache=raw_bytes_cache)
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
