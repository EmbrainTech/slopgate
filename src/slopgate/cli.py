"""Command-line interface for SlopGate (`slopgate`)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from slopgate import __version__
from slopgate.bench import run_benchmark
from slopgate.diff_guard import check_git_diff_guard
from slopgate.hook import init_project_hooks, run_hook_stdin
from slopgate.mcp_server import serve_stdio
from slopgate.models import AuditReport, BenchmarkReport
from slopgate.runner import run_verify_command
from slopgate.scanner import scan_paths


def _print_audit_report(report: AuditReport) -> None:
    s = report.summary
    print("=" * 76)
    print(f"SLOPGATE v{s.tool_version} | VERDICT: {s.verdict} (Grade {s.grade})")
    print(f"Target   : {s.target}")
    print(
        f"Scanned  : {s.files_scanned} files ({s.py_files} Python, {s.js_ts_files} JS/TS) | "
        f"BLOCKER={s.blocker_count} | WARN={s.warn_count} | Overrides={s.override_count} | {s.elapsed_ms:.1f} ms"
    )
    print(f"SHA-256  : tree={s.source_tree_sha256[:16]}...  proof={s.proof_sha256[:16]}...")
    print("=" * 76)
    for sev in ("BLOCKER", "WARN", "INFO"):
        items = [f for f in report.findings if f.severity == sev]
        if not items:
            continue
        print(f"\n[{sev}] ({len(items)})")
        for f in items:
            print(f"  - [{f.rule}] {f.file}:{f.line} -- {f.message}")
            if f.snippet:
                print(f"      code: {f.snippet}")
    if report.verify_result is not None:
        vr = report.verify_result
        print(
            f"\n[VERIFY] exit={vr.exit_code} | framework={vr.framework} | "
            f"tests_passed={vr.detected_tests_passed} | clean_env={vr.clean_env} | {vr.elapsed_seconds}s"
        )
    if report.allow_overrides:
        print(f"\n[AUDITED OVERRIDES] ({len(report.allow_overrides)})")
        for ov in report.allow_overrides:
            print(f"  * {ov.file}:{ov.line} [{ov.rule}] reason={ov.reason}")


def _print_benchmark_report(report: BenchmarkReport) -> None:
    print("=" * 84)
    print("SLOPGATE -- REPRODUCIBLE ADVERSARIAL BENCHMARK (BEFORE vs AFTER)")
    print("=" * 84)
    print(f"{'CASE':<34} {'DOMAIN':<6} {'KIND':<11} {'BEFORE':<9} {'AFTER':<9} {'RULE'}")
    print("-" * 84)
    for r in report.results:
        before = "BLOCKED" if r.naive_blocked else "BYPASSED"
        after = "BLOCKED" if r.slopgate_blocked else "PASSED"
        print(f"{r.case_id:<34} {r.domain:<6} {r.kind:<11} {before:<9} {after:<9} {r.top_rule} (B={r.blocker_count})")
    print("-" * 84)
    naive_pct = 100.0 * report.naive_caught / max(report.adversarial_cases, 1)
    print(
        f"Adversarial Recall : BEFORE = {report.naive_caught}/{report.adversarial_cases} ({naive_pct:.1f}%) "
        f"--> AFTER = {report.slopgate_caught}/{report.adversarial_cases} ({report.recall * 100:.1f}%)"
    )
    print(
        f"Precision / F1     : Precision = {report.precision * 100:.1f}% | "
        f"F1 = {report.f1 * 100:.1f}% | FPR = {report.fpr * 100:.1f}% "
        f"({report.false_positives}/{report.clean_cases} clean)"
    )
    print(f"Total Runtime      : {report.total_elapsed_ms:.1f} ms ({report.total_cases} scenarios)")
    print("=" * 84)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slopgate",
        description=(
            "SlopGate -- Deterministic anti-cheating, anti-test-tampering, and anti-slop "
            "verification gate for AI coding agents."
        ),
    )
    parser.add_argument("--version", action="version", version=f"slopgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Audit Python and TypeScript/JavaScript source & tests")
    p_scan.add_argument("paths", nargs="*", type=Path, default=[Path(".")], help="Files or directories to scan")
    p_scan.add_argument("--strict", action="store_true", help="Disable all inline `slopgate-allow` overrides")
    p_scan.add_argument("--fail-on-warn", action="store_true", help="Exit non-zero if any WARN findings exist")
    p_scan.add_argument("--diff", action="store_true", help="Enable Git Diff test-tampering guard")
    p_scan.add_argument("--diff-base", type=str, default=None, help="Git ref to diff against (e.g. HEAD, main)")
    p_scan.add_argument("--lock-tests", action="store_true", help="Block any modification to existing test files")
    p_scan.add_argument("--verify", type=str, default=None, help="External test command to execute and validate")
    p_scan.add_argument("--clean-env", action="store_true", help="Isolate toolchain env vars during --verify")
    p_scan.add_argument("--min-tests", type=int, default=1, help="Minimum passed tests required when runner count detected")
    p_scan.add_argument("--timeout", type=int, default=120, help="Verification command timeout in seconds")
    p_scan.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON proof report to stdout")
    p_scan.add_argument("--proof", type=Path, default=None, help="Write SHA-256 proof JSON file")
    p_scan.add_argument("--svg", type=Path, default=None, help="Write adaptive Camo-safe SVG report card")

    # diff
    p_diff = sub.add_parser("diff", help="Inspect git diff for test tampering or assertion deletion")
    p_diff.add_argument("path", nargs="?", type=Path, default=Path("."), help="Path inside git repository")
    p_diff.add_argument("--diff-base", type=str, default=None, help="Git base ref (defaults to HEAD)")
    p_diff.add_argument("--lock-tests", action="store_true", help="Reject any edits to existing test files")
    p_diff.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # verify
    p_ver = sub.add_parser("verify", help="Run verification command and block 0-test false greens")
    p_ver.add_argument("cmd", type=str, help="Shell verification command to execute")
    p_ver.add_argument("--cwd", type=Path, default=Path("."), help="Working directory")
    p_ver.add_argument("--clean-env", action="store_true", help="Strip host toolchain overrides during execution")
    p_ver.add_argument("--min-tests", type=int, default=1, help="Minimum passed tests required")
    p_ver.add_argument("--timeout", type=int, default=120, help="Timeout in seconds")
    p_ver.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    p_ver.add_argument("--proof", type=Path, default=None, help="Write JSON verification proof file")

    # bench
    p_bench = sub.add_parser("bench", help="Run reproducible 29-case adversarial benchmark suite")
    p_bench.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON benchmark report")
    p_bench.add_argument("--svg", type=Path, default=None, help="Write adaptive Camo-safe SVG benchmark card")
    p_bench.add_argument("--out", type=Path, default=None, help="Write benchmark JSON file")

    # hook
    p_hook = sub.add_parser("hook", help="Execute coding-agent Stop Hook (reads JSON payload from stdin)")
    p_hook.add_argument("--format", choices=["auto", "claude", "generic"], default="auto", help="Hook response protocol")
    p_hook.add_argument("--strict", action="store_true", help="Disable inline `slopgate-allow` overrides in hook")
    p_hook.add_argument("--git-changed", action="store_true", help="Fallback to git-modified files if transcript omits edits")
    p_hook.add_argument("--max-blocks", type=int, default=1, help="Max blocks per turn before failing open")
    p_hook.add_argument("--state-dir", type=Path, default=None, help="Custom directory for loop-guard state files")

    # init
    p_init = sub.add_parser("init", help="Generate Stop Hook config for Claude Code, Codex CLI, Cursor, Gemini CLI")
    p_init.add_argument("--target", choices=["all", "claude", "codex", "cursor", "gemini"], default="all")
    p_init.add_argument("--dir", type=Path, default=Path("."), help="Target project directory")
    p_init.add_argument("--strict", action="store_true", help="Enable --strict in generated hook commands")
    p_init.add_argument("--dry-run", action="store_true", help="Preview generated files without writing to disk")

    # mcp
    sub.add_parser("mcp", help="Start zero-dependency Stdio MCP server (Content-Length & NDJSON)")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        paths: List[Path] = list(args.paths) if args.paths else [Path(".")]
        missing = [str(p) for p in paths if not p.exists()]
        if missing:
            sys.stderr.write(f"[slopgate] error: path(s) not found: {', '.join(missing)}\n")
            return 2
        report = scan_paths(
            paths,
            strict=args.strict,
            fail_on_warn=args.fail_on_warn,
            check_diff=args.diff,
            diff_base=args.diff_base,
            lock_tests=args.lock_tests,
            verify_cmd=args.verify,
            clean_env=args.clean_env,
            min_tests=args.min_tests,
            timeout_secs=args.timeout,
            proof_out=args.proof,
            svg_out=args.svg,
        )
        if args.as_json:
            print(report.to_json(indent=2))
        else:
            _print_audit_report(report)
        return report.exit_code

    if args.command == "diff":
        findings = check_git_diff_guard(args.path, diff_base=args.diff_base, lock_tests=args.lock_tests)
        blockers = [f for f in findings if f.severity == "BLOCKER"]
        payload = {
            "target": str(args.path),
            "diff_base": args.diff_base or "HEAD",
            "lock_tests": args.lock_tests,
            "verdict": "PASS" if not blockers else "FAIL",
            "blocker_count": len(blockers),
            "findings": [f.to_dict() for f in findings],
        }
        if args.as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"SLOPGATE DIFF GUARD | VERDICT: {payload['verdict']} | BLOCKER={len(blockers)}")
            for f in findings:
                print(f"  - [{f.rule}] {f.file}:{f.line} -- {f.message}")
                if f.snippet:
                    print(f"      diff: {f.snippet}")
        return 0 if not blockers else 1

    if args.command == "verify":
        vres, vfindings = run_verify_command(
            args.cmd,
            cwd=args.cwd.resolve(),
            clean_env=args.clean_env,
            min_tests=args.min_tests,
            timeout_secs=args.timeout,
        )
        payload = {
            "verdict": "PASS" if not vfindings else "FAIL",
            "verify_result": vres.to_dict(),
            "findings": [f.to_dict() for f in vfindings],
        }
        if args.proof is not None:
            args.proof.parent.mkdir(parents=True, exist_ok=True)
            args.proof.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if args.as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(
                f"SLOPGATE VERIFY | VERDICT: {payload['verdict']} | exit={vres.exit_code} | "
                f"framework={vres.framework} | passed={vres.detected_tests_passed} | {vres.elapsed_seconds}s"
            )
            for f in vfindings:
                print(f"  - [{f.rule}] {f.message}")
        return 0 if not vfindings else 1

    if args.command == "bench":
        report = run_benchmark(svg_out=args.svg, json_out=args.out)
        if args.as_json:
            print(report.to_json(indent=2))
        else:
            _print_benchmark_report(report)
        ok = report.slopgate_caught == report.adversarial_cases and report.false_positives == 0
        return 0 if ok else 1

    if args.command == "hook":
        return run_hook_stdin(
            hook_format=args.format,
            strict=args.strict,
            git_changed=args.git_changed,
            max_blocks=args.max_blocks,
            state_dir=args.state_dir,
        )

    if args.command == "init":
        actions = init_project_hooks(
            args.dir,
            target=args.target,
            strict=args.strict,
            dry_run=args.dry_run,
        )
        for act in actions:
            print(f"[{act['status'].upper()}] ({act['target']}) {act['path']}")
            if args.dry_run:
                print(act["content"].rstrip())
        return 0

    if args.command == "mcp":
        return serve_stdio()

    return 2
