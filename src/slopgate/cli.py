"""Command-line interface for SlopGate (`slopgate`)."""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from slopgate import __version__
from slopgate.bench import run_benchmark
from slopgate.diff_guard import check_git_diff_guard
from slopgate.hook import decode_sabotage_cmd_b64, init_project_hooks, run_hook_stdin
from slopgate.mcp_server import serve_stdio
from slopgate.models import AuditReport, BenchmarkReport, SabotageReport
from slopgate.runner import run_verify_command
from slopgate.sabotage import run_sabotage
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


def _print_sabotage_report(report: SabotageReport) -> None:
    banner = (
        "FAIL (LIE DETECTED)"
        if report.verdict == "FAIL"
        else report.verdict
    )
    killed_total = report.killed_count + report.timeout_count
    effective = killed_total + report.survived_count
    print("=" * 78)
    print(f"SLOPGATE v{report.tool_version} | SABOTAGE VERDICT: {banner}")
    print(
        f"Command  : {report.cmd}  "
        f"(baseline: {report.baseline_tests_passed} passed in {report.baseline_seconds:.2f}s, {report.baseline_framework})"
    )
    print(
        f"Scope    : {report.scope} ({report.mode}) | Sabotaged={report.total_mutants} | "
        f"Killed={killed_total} (timeout={report.timeout_count}) | "
        f"SURVIVED={report.survived_count} (lobotomy={report.lobotomy_survived_count}) | "
        f"Errors={report.error_count}"
    )
    print(
        f"KillRate : {report.kill_rate * 100:.1f}% ({killed_total}/{effective}, required >= {report.min_kill_rate * 100:.0f}%) | "
        f"{report.elapsed_seconds:.2f}s | proof={report.proof_sha256[:12]}"
    )
    print("=" * 78)

    if report.verdict == "BASELINE_FAILED":
        print(f"\n[BASELINE ERROR]\n  {report.baseline_error}")
        return
    if report.verdict == "NO_MUTANTS":
        print("\n[NO MUTANTS] No eligible production statements found in target scope.")
        return

    lobotomies = [r for r in report.results if r.status == "SURVIVED" and r.operator == "S1-LOBOTOMY"]
    other_survivors = [r for r in report.results if r.status == "SURVIVED" and r.operator != "S1-LOBOTOMY"]
    if lobotomies:
        print(f"\n[LIE DETECTED — LOBOTOMY SURVIVED] ({len(lobotomies)})")
        print("  Your test suite STILL PASSED (exit 0) after we gutted the entire function body:")
        for r in lobotomies:
            print(f"  * [{r.mutant_id} | {r.operator}] {r.file}:{r.line} `{r.symbol}` -- {r.description}")
            for line in r.diff_preview.splitlines():
                print(f"      {line}")

    if other_survivors:
        print(f"\n[SURVIVING SABOTAGES] ({len(other_survivors)})")
        print("  Your test suite did NOT catch these broken mutations:")
        for r in other_survivors:
            print(f"  * [{r.mutant_id} | {r.operator}] {r.file}:{r.line} `{r.symbol}` -- {r.description}")
            for line in r.diff_preview.splitlines():
                print(f"      {line}")

    if not lobotomies and not other_survivors:
        print(f"\n[VERIFIED] Every sabotage ({killed_total}/{effective}) was killed by your test suite.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slopgate",
        description=(
            "SlopGate -- Adversarial diff-scoped sabotage (mutation) & anti-cheating "
            "lie detector for AI coding agents."
        ),
    )
    parser.add_argument("--version", action="version", version=f"slopgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # sabotage (flagship v2.0 command)
    p_sab = sub.add_parser(
        "sabotage",
        help="Break touched production code in an isolated shadow sandbox to expose theater tests",
    )
    p_sab.add_argument("paths", nargs="*", type=Path, default=[Path(".")], help="Files or directories to sabotage")
    p_sab.add_argument("--cmd", required=True, type=str, help="Test command to run against each sabotage mutant")
    p_sab.add_argument("--cwd", type=Path, default=None, help="Repository root working directory")
    p_sab.add_argument("--diff", action="store_true", help="Only sabotage lines added/modified in git diff")
    p_sab.add_argument("--diff-base", type=str, default=None, help="Git ref to diff against (e.g. HEAD, origin/main)")
    p_sab.add_argument(
        "--mode",
        choices=["all", "lobotomy"],
        default="all",
        help="`all`: lobotomies + surgical mutations; `lobotomy`: fast function-body gutting only",
    )
    p_sab.add_argument("--max-mutants", type=int, default=24, help="Maximum mutants to execute (default: 24)")
    p_sab.add_argument(
        "--min-kill-rate",
        type=float,
        default=80.0,
        help="Minimum required kill rate percentage 0-100 (default: 80.0)",
    )
    p_sab.add_argument("--fail-on-survivor", action="store_true", help="Fail if ANY mutant survives")
    p_sab.add_argument(
        "--allow-lobotomy",
        action="store_true",
        help="Do not automatically fail on surviving S1-LOBOTOMY unless kill rate falls below --min-kill-rate",
    )
    p_sab.add_argument("--workers", type=int, default=2, help="Parallel shadow sandbox workers (1-8, default: 2)")
    p_sab.add_argument("--clean-env", action="store_true", help="Strip host toolchain env overrides")
    p_sab.add_argument("--min-tests", type=int, default=1, help="Minimum baseline passed tests required")
    p_sab.add_argument("--timeout", type=int, default=60, help="Per-run timeout cap in seconds (default: 60)")
    p_sab.add_argument(
        "--allow-unparsed-runner",
        action="store_true",
        help="Allow baseline exit-0 command without a recognized test-runner pass count",
    )
    p_sab.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report to stdout")
    p_sab.add_argument("--proof", type=Path, default=None, help="Write SHA-256 JSON sabotage proof file")
    p_sab.add_argument("--svg", type=Path, default=None, help="Write adaptive Camo-safe SVG autopsy card")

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
    p_scan.add_argument(
        "--allow-unparsed-runner",
        action="store_true",
        help="Allow exit-0 verification commands without a recognized test-runner pass count",
    )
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
    p_ver.add_argument(
        "--allow-unparsed-runner",
        action="store_true",
        help="Allow exit-0 commands without a recognized test-runner pass count",
    )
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
    p_hook.add_argument(
        "--sabotage-cmd",
        type=str,
        default=None,
        help="Optional test command for hostile Stop-Hook sabotage on edited production code",
    )
    p_hook.add_argument(
        "--sabotage-cmd-b64",
        type=str,
        default=None,
        help="Base64url-encoded JSON argv list for shell-safe Stop-Hook sabotage (generated by `slopgate init`)",
    )
    p_hook.add_argument(
        "--sabotage-mode",
        choices=["lobotomy", "all"],
        default="lobotomy",
        help="Sabotage depth inside Stop Hook (default: lobotomy for sub-3s turnaround)",
    )
    p_hook.add_argument(
        "--sabotage-max-mutants",
        type=int,
        default=8,
        help="Max mutants executed inside Stop Hook (default: 8)",
    )

    # init
    p_init = sub.add_parser("init", help="Generate Stop Hook config for Claude Code, Codex CLI, Cursor, Gemini CLI")
    p_init.add_argument("--target", choices=["all", "claude", "codex", "cursor", "gemini"], default="all")
    p_init.add_argument("--dir", type=Path, default=Path("."), help="Target project directory")
    p_init.add_argument("--strict", action="store_true", help="Enable --strict in generated hook commands")
    p_init.add_argument(
        "--sabotage-cmd",
        type=str,
        default=None,
        help="Embed --sabotage-cmd into generated Stop Hook commands",
    )
    p_init.add_argument("--dry-run", action="store_true", help="Preview generated files without writing to disk")

    # mcp
    p_mcp = sub.add_parser("mcp", help="Start zero-dependency Stdio MCP server (Content-Length & NDJSON)")
    p_mcp.add_argument(
        "--allow-verify",
        action="store_true",
        help="Explicitly enable `slopgate_verify` and `slopgate_sabotage` command execution (disabled by default)",
    )
    p_mcp.add_argument(
        "--allowed-root",
        action="append",
        type=Path,
        default=None,
        help="Allowed workspace root directory for `slopgate_verify` cwd (repeatable; defaults to cwd)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "sabotage":
        paths_sab: list[Path] = list(args.paths) if args.paths else [Path(".")]
        base_for_check = args.cwd.resolve() if args.cwd is not None else Path.cwd().resolve()
        missing_sab = [
            str(p)
            for p in paths_sab
            if not (p.exists() or (not p.is_absolute() and (base_for_check / p).exists()))
        ]
        if missing_sab:
            sys.stderr.write(f"[slopgate] error: path(s) not found: {', '.join(missing_sab)}\n")
            return 2
        raw_rate = float(args.min_kill_rate)
        if not (0.0 <= raw_rate <= 100.0):
            sys.stderr.write("[slopgate] error: --min-kill-rate must be a percentage between 0 and 100\n")
            return 2
        norm_rate = raw_rate / 100.0
        sab_report = run_sabotage(
            paths_sab,
            args.cmd,
            cwd=args.cwd,
            diff_only=args.diff,
            diff_base=args.diff_base,
            mode=args.mode,
            max_mutants=args.max_mutants,
            min_kill_rate=norm_rate,
            fail_on_survivor=args.fail_on_survivor,
            allow_lobotomy=args.allow_lobotomy,
            workers=args.workers,
            clean_env=args.clean_env,
            min_tests=args.min_tests,
            timeout_secs=args.timeout,
            allow_unparsed_runner=args.allow_unparsed_runner,
            proof_out=args.proof,
            svg_out=args.svg,
        )
        if args.as_json:
            print(sab_report.to_json(indent=2))
        else:
            _print_sabotage_report(sab_report)
        return sab_report.exit_code

    if args.command == "scan":
        paths: list[Path] = list(args.paths) if args.paths else [Path(".")]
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
            allow_unparsed_runner=args.allow_unparsed_runner,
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
            allow_unparsed_runner=args.allow_unparsed_runner,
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
        resolved_sab_cmd: str | list[str] | None = args.sabotage_cmd
        if args.sabotage_cmd_b64:
            try:
                resolved_sab_cmd = decode_sabotage_cmd_b64(args.sabotage_cmd_b64)
            except ValueError as exc:
                sys.stderr.write(f"[slopgate-hook] invalid --sabotage-cmd-b64: {exc}\n")
                return 2
        return run_hook_stdin(
            hook_format=args.format,
            strict=args.strict,
            git_changed=args.git_changed,
            max_blocks=args.max_blocks,
            state_dir=args.state_dir,
            sabotage_cmd=resolved_sab_cmd,
            sabotage_mode=args.sabotage_mode,
            sabotage_max_mutants=args.sabotage_max_mutants,
        )

    if args.command == "init":
        actions = init_project_hooks(
            args.dir,
            target=args.target,
            strict=args.strict,
            sabotage_cmd=args.sabotage_cmd,
            dry_run=args.dry_run,
        )
        for act in actions:
            print(f"[{act['status'].upper()}] ({act['target']}) {act['path']}")
            if args.dry_run:
                print(act["content"].rstrip())
        return 0

    if args.command == "mcp":
        allow_verify_flag = True if args.allow_verify else None
        return serve_stdio(allow_verify=allow_verify_flag, allowed_roots=args.allowed_root)

    return 2
