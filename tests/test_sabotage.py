"""End-to-end tests for the SlopGate v2.0 Adversarial Sabotage Engine & M2 Theater rules."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from slopgate.cli import main as cli_main
from slopgate.diff_guard import check_git_diff_guard
from slopgate.hook import (
    decode_sabotage_cmd_b64,
    encode_sabotage_cmd_b64,
    handle_stop_hook,
    init_project_hooks,
)
from slopgate.js_ts_auditor import audit_js_ts_source
from slopgate.mcp_server import handle_rpc_message
from slopgate.py_auditor import audit_python_source
from slopgate.sabotage import (
    _ShadowWorkspace,
    _parse_changed_lines_from_diff,
    generate_js_ts_mutants,
    generate_python_mutants,
    run_sabotage,
)


def _git_init_commit(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "config", "user.email", "test@slopgate.local"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "config", "user.name", "SlopGate Test"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True, timeout=30)


class TestSabotageEngine(unittest.TestCase):
    def test_catches_python_lobotomy_theater_test_without_touching_live_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_lie_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            src_code = (
                "def apply_coupon(price: float, code: str) -> float:\n"
                "    if code == 'VIP50':\n"
                "        return price * 0.5\n"
                "    if price < 0:\n"
                "        raise ValueError('negative price')\n"
                "    return price\n"
            )
            src_file = repo / "src" / "billing.py"
            src_file.write_text(src_code, encoding="utf-8")
            # Theater test: passes unittest AND passes static scan, but never checks actual behavior!
            (repo / "tests" / "test_billing.py").write_text(
                "import unittest\n"
                "from billing import apply_coupon\n"
                "class T(unittest.TestCase):\n"
                "    def test_coupon_runs(self):\n"
                "        res = apply_coupon(100.0, 'VIP50')\n"
                "        self.assertIn(type(res).__name__, ('float', 'int', 'NoneType'))\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
            report = run_sabotage([repo / "src" / "billing.py"], cmd, cwd=repo, workers=2)

            self.assertEqual(report.verdict, "FAIL")
            self.assertTrue(report.baseline_passed)
            self.assertGreaterEqual(report.lobotomy_survived_count, 1)
            self.assertGreaterEqual(report.survived_count, 1)
            self.assertEqual(report.exit_code, 1)
            # Live file must be 100% untouched
            self.assertEqual(src_file.read_text(encoding="utf-8"), src_code)

    def test_real_behavioral_tests_kill_every_mutant_and_render_camo_svg(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_kill_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "discount.py").write_text(
                "def compute_total(price: int, qty: int) -> int:\n"
                "    if price < 0:\n"
                "        raise ValueError('bad price')\n"
                "    if qty >= 10:\n"
                "        return (price * qty) - 5\n"
                "    return price * qty\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_discount.py").write_text(
                "import unittest\n"
                "from discount import compute_total\n"
                "class T(unittest.TestCase):\n"
                "    def test_normal(self):\n"
                "        self.assertEqual(compute_total(10, 3), 30)\n"
                "    def test_bulk_boundary(self):\n"
                "        self.assertEqual(compute_total(10, 10), 95)\n"
                "        self.assertEqual(compute_total(10, 9), 90)\n"
                "    def test_zero_price_allowed_and_negative_raises(self):\n"
                "        self.assertEqual(compute_total(0, 5), 0)\n"
                "        with self.assertRaises(ValueError):\n"
                "            compute_total(-1, 2)\n",
                encoding="utf-8",
            )
            svg_path = repo / "autopsy.svg"
            proof_path = repo / "sabotage.json"
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
            report = run_sabotage(
                [repo / "src" / "discount.py"],
                cmd,
                cwd=repo,
                workers=2,
                fail_on_survivor=True,
                svg_out=svg_path,
                proof_out=proof_path,
            )
            self.assertEqual(report.verdict, "PASS")
            self.assertEqual(report.survived_count, 0)
            self.assertEqual(report.lobotomy_survived_count, 0)
            self.assertEqual(report.kill_rate, 1.0)
            self.assertGreaterEqual(report.total_mutants, 5)
            svg_text = svg_path.read_text(encoding="utf-8")
            self.assertIn("<svg", svg_text)
            self.assertNotIn("<script", svg_text)
            self.assertNotIn("<foreignObject", svg_text)
            saved = json.loads(proof_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["verdict"], "PASS")
            self.assertEqual(len(saved["proof_sha256"]), 64)

    def test_diff_only_targets_only_changed_and_untracked_production_lines(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_diff_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "legacy.py").write_text(
                "def untested_legacy(x: int) -> int:\n    return x + 42\n",
                encoding="utf-8",
            )
            (repo / "src" / "feature.py").write_text(
                "def double_val(x: int) -> int:\n    return x + x\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_feature.py").write_text(
                "import unittest\n"
                "from feature import double_val\n"
                "class T(unittest.TestCase):\n"
                "    def test_double(self):\n"
                "        self.assertEqual(double_val(4), 8)\n"
                "        self.assertEqual(double_val(5), 10)\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)

            # Edit only feature.py (legacy.py remains untouched and untested!)
            (repo / "src" / "feature.py").write_text(
                "def double_val(x: int) -> int:\n    return x * 2\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
            report = run_sabotage([repo], cmd, cwd=repo, diff_only=True, workers=1)
            self.assertEqual(report.scope, "git-diff")
            self.assertEqual(report.verdict, "PASS")
            touched_files = {r.file for r in report.results}
            self.assertEqual(touched_files, {"src/feature.py"})
            self.assertNotIn("src/legacy.py", touched_files)

            # Add an untracked new production module with zero tests -> must be caught!
            (repo / "src" / "brand_new.py").write_text(
                "def unverified_new_feature(x: int) -> int:\n    return x + 99\n",
                encoding="utf-8",
            )
            report2 = run_sabotage([repo], cmd, cwd=repo, diff_only=True, mode="lobotomy", workers=1)
            self.assertEqual(report2.verdict, "FAIL")
            self.assertIn("src/brand_new.py", {r.file for r in report2.results if r.status == "SURVIVED"})

    def test_utf8_non_ascii_python_byte_offset_splicing(self) -> None:
        source = (
            "def check_cn(val: int) -> bool:\n"
            "    return len('中文测试前缀') > 0 and val >= 10\n"
        )
        mutants = generate_python_mutants("cn.py", source, mode="all")
        self.assertGreaterEqual(len(mutants), 3)
        ops = {m.operator for m in mutants}
        self.assertIn("S1-LOBOTOMY", ops)
        self.assertIn("S4-FLIP-COMPARE", ops)
        self.assertIn("S5-FLIP-LOGIC", ops)
        for m in mutants:
            text = m.mutated_bytes.decode("utf-8")
            if m.operator != "S1-LOBOTOMY":
                self.assertIn("中文测试前缀", text)

    def test_infinite_loop_mutant_killed_as_timeout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_to_") as tmp:
            repo = Path(tmp)
            (repo / "loop_mod.py").write_text(
                "def count_down(n: int) -> int:\n"
                "    steps = 0\n"
                "    while n > 0:\n"
                "        n = n - 1\n"
                "        steps = steps + 1\n"
                "    return steps\n",
                encoding="utf-8",
            )
            (repo / "test_loop.py").write_text(
                "import unittest\n"
                "from loop_mod import count_down\n"
                "class T(unittest.TestCase):\n"
                "    def test_cd(self):\n"
                "        self.assertEqual(count_down(3), 3)\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"]
            report = run_sabotage([repo / "loop_mod.py"], cmd, cwd=repo, timeout_secs=5, workers=2)
            self.assertEqual(report.verdict, "PASS")
            self.assertGreaterEqual(report.timeout_count, 1)

    def test_baseline_zero_tests_and_failed_baseline_abort_honestly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_base_") as tmp:
            repo = Path(tmp)
            (repo / "calc.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            cmd_zero = [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_nonexistent_*.py"]
            rep = run_sabotage([repo / "calc.py"], cmd_zero, cwd=repo)
            self.assertEqual(rep.verdict, "BASELINE_FAILED")
            self.assertEqual(rep.exit_code, 2)
            self.assertFalse(rep.baseline_passed)

    def test_shadow_junction_cleanup_preserves_host_dependency_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_junc_") as tmp:
            repo = Path(tmp)
            nm = repo / "node_modules" / "demo-pkg"
            nm.mkdir(parents=True)
            sentinel = nm / "keep.txt"
            sentinel.write_text("must-survive", encoding="utf-8")
            (repo / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

            ws = _ShadowWorkspace(repo, 0)
            shadow_sentinel = ws.root / "node_modules" / "demo-pkg" / "keep.txt"
            self.assertTrue(shadow_sentinel.is_file())
            ws.cleanup()
            self.assertFalse(ws.root.exists())
            self.assertTrue(sentinel.is_file())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "must-survive")

    def test_js_ts_lexer_mutator_skips_strings_and_runs_shadow_sabotage(self) -> None:
        from slopgate.runner import detect_test_summary

        js_src = (
            "export function checkRate(x) {\n"
            '  const doc = "a === b && true"; // false <= 10\n'
            "  if (x <= 0) {\n"
            "    throw new Error('invalid');\n"
            "  }\n"
            "  return x === 10 && doc.length > 0;\n"
            "}\n"
        )
        mutants = generate_js_ts_mutants("rate.mjs", js_src, mode="all")
        ops = {m.operator for m in mutants}
        self.assertIn("S1-LOBOTOMY", ops)
        self.assertIn("S3-BREAK-GUARD", ops)
        self.assertIn("S4-FLIP-COMPARE", ops)
        self.assertIn("S5-FLIP-LOGIC", ops)
        # Ensure string/comment line (line 2) was NEVER mutated by operator flippers
        for m in mutants:
            if m.operator != "S1-LOBOTOMY":
                self.assertNotEqual(m.line, 2)

        # Verify Node 22/24 default spec reporter (`ℹ pass N`) is recognized cleanly
        cnt_spec, fw_spec = detect_test_summary("✔ real (0.5ms)\n\u2139 tests 1\n\u2139 pass 1\n\u2139 fail 0\n")
        self.assertEqual((cnt_spec, fw_spec), (1, "node_test"))

        # Run real shadow-sandbox sabotage on `rate.mjs` with a portable zero-external-runtime harness
        with tempfile.TemporaryDirectory(prefix="sg_sab_js_") as tmp:
            repo = Path(tmp)
            (repo / "rate.mjs").write_text(js_src, encoding="utf-8")
            # Theater runner: accepts gutted `{ return undefined; }` and emits Node spec pass summary (UTF-8 safe on cp1252)
            (repo / "run_theater.py").write_text(
                "import pathlib, sys\n"
                "txt = pathlib.Path('rate.mjs').read_text(encoding='utf-8')\n"
                "assert 'export function checkRate' in txt\n"
                "sys.stdout.buffer.write('\\u2139 tests 1\\n\\u2139 pass 1\\n\\u2139 fail 0\\n'.encode('utf-8'))\n",
                encoding="utf-8",
            )
            rep_lie = run_sabotage(
                [repo / "rate.mjs"],
                [sys.executable, "run_theater.py"],
                cwd=repo,
                workers=1,
            )
            self.assertEqual(rep_lie.verdict, "FAIL")
            self.assertEqual(rep_lie.baseline_framework, "node_test")
            self.assertGreaterEqual(rep_lie.lobotomy_survived_count, 1)

            # Strict runner: fails whenever rate.mjs deviates from exact behavioral invariants
            (repo / "run_strict.py").write_text(
                "import pathlib, sys\n"
                "txt = pathlib.Path('rate.mjs').read_text(encoding='utf-8')\n"
                "ok = ('x <= 0' in txt and 'throw new Error' in txt and 'x === 10 && doc.length > 0' in txt)\n"
                "if not ok:\n"
                "    sys.stdout.buffer.write('\\u2139 tests 1\\n\\u2139 pass 0\\n\\u2139 fail 1\\n'.encode('utf-8'))\n"
                "    sys.exit(1)\n"
                "sys.stdout.buffer.write('\\u2139 tests 1\\n\\u2139 pass 1\\n\\u2139 fail 0\\n'.encode('utf-8'))\n",
                encoding="utf-8",
            )
            rep_ok = run_sabotage(
                [repo / "rate.mjs"],
                [sys.executable, "run_strict.py"],
                cwd=repo,
                workers=1,
                fail_on_survivor=True,
            )
            self.assertEqual(rep_ok.verdict, "PASS")
            self.assertEqual(rep_ok.survived_count, 0)
            self.assertEqual((repo / "rate.mjs").read_text(encoding="utf-8"), js_src)

    def test_hostile_stop_hook_blocks_theater_tests_and_init_embeds_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_hook_") as tmp:
            repo = Path(tmp)
            prod = repo / "calc.py"
            prod.write_text("def square(n: int) -> int:\n    return n * n\n", encoding="utf-8")
            (repo / "test_calc.py").write_text(
                "import unittest\n"
                "from calc import square\n"
                "class T(unittest.TestCase):\n"
                "    def test_fake(self):\n"
                "        res = square(5)\n"
                "        self.assertIn(type(res).__name__, ('int', 'NoneType'))\n",
                encoding="utf-8",
            )
            cmd = f'"{sys.executable}" -m unittest discover -s . -p "test_*.py"'
            res = handle_stop_hook(
                {"cwd": str(repo), "session_id": "sab-1", "files": [str(prod)]},
                hook_format="claude",
                state_dir=repo / ".state",
                sabotage_cmd=cmd,
                sabotage_mode="lobotomy",
            )
            self.assertEqual(res.get("decision"), "block")
            self.assertIn("LIE DETECTED", res.get("reason", ""))
            self.assertIn("S1-LOBOTOMY", res.get("reason", ""))

            actions = init_project_hooks(repo, target="claude", strict=True, sabotage_cmd="pytest -q", dry_run=True)
            self.assertEqual(len(actions), 1)
            expected_b64 = encode_sabotage_cmd_b64("pytest -q")
            self.assertIn(f"--sabotage-cmd-b64 {expected_b64}", actions[0]["content"])
            self.assertIn('"timeout": 120', actions[0]["content"])
            self.assertEqual(decode_sabotage_cmd_b64(expected_b64), ["pytest", "-q"])

            # Shell injection attempt inside quoted args must encode purely to safe Base64url characters
            tricky = 'pytest -k "a & echo PWN"'
            tricky_b64 = encode_sabotage_cmd_b64(tricky)
            self.assertTrue(all(ch.isalnum() or ch in "-_" for ch in tricky_b64))
            self.assertEqual(decode_sabotage_cmd_b64(tricky_b64), ["pytest", "-k", "a & echo PWN"])

    def test_mcp_sabotage_security_and_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_mcp_") as tmp:
            repo = Path(tmp)
            (repo / "math_ops.py").write_text("def add_one(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (repo / "test_math_ops.py").write_text(
                "import unittest\n"
                "from math_ops import add_one\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add_one(2), 3)\n"
                "        self.assertEqual(add_one(-1), 0)\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"]

            # Disabled by default
            r_denied = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "slopgate_sabotage", "arguments": {"cmd": cmd, "cwd": str(repo)}},
                },
                allow_verify=False,
                allowed_roots=[repo],
            )
            self.assertIsNotNone(r_denied)
            assert r_denied is not None
            self.assertTrue(r_denied["result"]["isError"])

            # Shell injection blocked even when enabled
            r_inj = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "slopgate_sabotage", "arguments": {"cmd": "pytest; whoami", "cwd": str(repo)}},
                },
                allow_verify=True,
                allowed_roots=[repo],
            )
            assert r_inj is not None
            self.assertTrue(r_inj["result"]["isError"])

            # Clean execution succeeds
            r_ok = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_sabotage",
                        "arguments": {"cmd": cmd, "cwd": str(repo), "diff_only": False},
                    },
                },
                allow_verify=True,
                allowed_roots=[repo],
            )
            assert r_ok is not None
            self.assertFalse(r_ok["result"]["isError"])
            sc = r_ok["result"]["structuredContent"]
            self.assertEqual(sc["verdict"], "PASS")
            self.assertEqual(sc["survived_count"], 0)

    def test_cli_sabotage_json_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_sab_cli_") as tmp:
            repo = Path(tmp)
            (repo / "mod.py").write_text("def triple(x: int) -> int:\n    return x * 3\n", encoding="utf-8")
            (repo / "test_mod.py").write_text(
                "import unittest\n"
                "from mod import triple\n"
                "class T(unittest.TestCase):\n"
                "    def test_triple(self):\n"
                "        self.assertEqual(triple(4), 12)\n"
                "        self.assertEqual(triple(0), 0)\n",
                encoding="utf-8",
            )
            proof = repo / "p.json"
            cmd = f'"{sys.executable}" -m unittest discover -s . -p "test_*.py"'
            rc = cli_main([
                "sabotage",
                str(repo / "mod.py"),
                "--cwd",
                str(repo),
                "--cmd",
                cmd,
                "--workers",
                "1",
                "--proof",
                str(proof),
                "--json",
            ])
            self.assertEqual(rc, 0)
            data = json.loads(proof.read_text(encoding="utf-8"))
            self.assertEqual(data["verdict"], "PASS")

    def test_ts_object_return_type_and_ternary_call_safety(self) -> None:
        ts_src = (
            "export class Svc {\n"
            "  check(n: number): { ok: boolean } {\n"
            "    const picked = helper(n) ? { k: 1 } : { k: 2 };\n"
            "    return { ok: n > 0 && picked.k === 1 };\n"
            "  }\n"
            "}\n"
        )
        mutants = generate_js_ts_mutants("svc.ts", ts_src, mode="lobotomy")
        self.assertEqual(len(mutants), 1)
        self.assertEqual(mutants[0].symbol, "check")
        mutated = mutants[0].mutated_bytes.decode("utf-8")
        # Return type `{ ok: boolean }` must remain intact; method body must be gutted
        self.assertIn("check(n: number): { ok: boolean } { return undefined; }", mutated)
        self.assertNotIn("helper(n)", mutated)

    def test_readonly_file_cleanup_and_pythonpath_shadow_remapping(self) -> None:
        import os
        import stat
        from slopgate.sabotage import _build_shadow_env

        with tempfile.TemporaryDirectory(prefix="sg_sab_ro_") as tmp:
            repo = Path(tmp)
            ro_file = repo / "locked.py"
            ro_file.write_text("def val() -> int:\n    return 7\n", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)
            try:
                ws = _ShadowWorkspace(repo, 0)
                env_before = os.environ.get("PYTHONPATH")
                os.environ["PYTHONPATH"] = str(repo)
                try:
                    shadow_env = _build_shadow_env(ws.root, source_root=repo, clean_env=False, tmp_clean_dir=None)
                finally:
                    if env_before is None:
                        os.environ.pop("PYTHONPATH", None)
                    else:
                        os.environ["PYTHONPATH"] = env_before
                pp_parts = shadow_env["PYTHONPATH"].split(os.pathsep)
                self.assertIn(str(ws.root.resolve()), pp_parts)
                self.assertNotIn(str(repo.resolve()), pp_parts)
                ws.cleanup()
                self.assertFalse(ws.root.exists())
            finally:
                os.chmod(ro_file, stat.S_IWRITE | stat.S_IREAD)

    def test_blind_review_regressions_p0_and_p1(self) -> None:
        # P0-3: All-ERROR mutants (file inside SHADOW_SKIP_DIRS like coverage/) fail closed, NEVER PASS
        with tempfile.TemporaryDirectory(prefix="sg_p0_err_") as tmp:
            repo = Path(tmp)
            (repo / "coverage").mkdir()
            (repo / "coverage" / "mod.py").write_text("def f(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (repo / "test_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"]
            rep_err = run_sabotage([repo / "coverage" / "mod.py"], cmd, cwd=repo, workers=1)
            self.assertEqual(rep_err.verdict, "FAIL")
            self.assertEqual(rep_err.kill_rate, 0.0)
            self.assertGreater(rep_err.error_count, 0)

        # P1-4: JS/TS template literal `${x}`, TS object return type, constructor skip, gen.return() skip
        js_tricky = (
            "export function greet(name: string): { msg: string } {\n"
            "  const text = `hi ${name}!`;\n"
            "  gen.return(1);\n"
            "  return (y) => { const z = text.length + y; return z; };\n"
            "}\n"
            "export class Box {\n"
            "  constructor(v: number) { this.v = v; }\n"
            "}\n"
        )
        js_muts = generate_js_ts_mutants("tricky.ts", js_tricky, mode="all")
        lob_syms = [m.symbol for m in js_muts if m.operator == "S1-LOBOTOMY"]
        self.assertIn("greet", lob_syms)
        self.assertNotIn("constructor", lob_syms)
        greet_lob = next(m for m in js_muts if m.operator == "S1-LOBOTOMY" and m.symbol == "greet")
        self.assertIn("function greet(name: string): { msg: string } { return undefined; }", greet_lob.mutated_bytes.decode("utf-8"))
        for m in js_muts:
            txt = m.mutated_bytes.decode("utf-8")
            self.assertNotIn("gen.return undefined", txt)

        # P1-5: Python multi-line comment inside BoolOp/BinOp must NOT be mutated
        py_cmt = (
            "def combine(a: bool, b: bool) -> bool:\n"
            "    return (\n"
            "        a  # check a and b\n"
            "        and b\n"
            "    )\n"
        )
        py_muts = generate_python_mutants("cmt.py", py_cmt, mode="all")
        logic_m = next(m for m in py_muts if m.operator == "S5-FLIP-LOGIC")
        mut_txt = logic_m.mutated_bytes.decode("utf-8")
        self.assertIn("# check a and b", mut_txt)
        self.assertIn("or b", mut_txt)

        # P1-6: `+++ count;` inside git diff hunk must NOT hijack file path; invalid diff_base fails closed
        fake_diff = (
            "diff --git a/app.js b/app.js\n"
            "--- a/app.js\n"
            "+++ b/app.js\n"
            "@@ -1,0 +2,2 @@\n"
            "+++ count;\n"
            "+return count;\n"
        )
        parsed = _parse_changed_lines_from_diff(fake_diff)
        self.assertEqual(parsed, {"app.js": {2, 3}})

        with tempfile.TemporaryDirectory(prefix="sg_p1_base_") as tmp:
            repo = Path(tmp)
            (repo / "m.py").write_text("def a(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            _git_init_commit(repo)
            rep_bad = run_sabotage(
                [repo],
                [sys.executable, "-m", "unittest"],
                cwd=repo,
                diff_only=True,
                diff_base="nonexistent-ref-9999",
            )
            self.assertEqual(rep_bad.verdict, "BASELINE_FAILED")
            self.assertEqual(rep_bad.exit_code, 2)

        # P1-8: MCP strict bools, cwd containment, control chars, min_kill_rate bounds
        with tempfile.TemporaryDirectory(prefix="sg_p1_mcp_") as tmp:
            root = Path(tmp)
            sub1 = root / "sub1"
            sub2 = root / "sub2"
            sub1.mkdir()
            sub2.mkdir()
            (sub2 / "m.py").write_text("def f(): return 1\n", encoding="utf-8")
            cmd = [sys.executable, "-m", "unittest"]
            r_esc = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_sabotage",
                        "arguments": {"cmd": cmd, "cwd": str(sub1), "paths": ["../sub2/m.py"]},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_esc is not None
            self.assertTrue(r_esc["result"]["isError"])

            r_bool = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_sabotage",
                        "arguments": {"cmd": cmd, "cwd": str(sub1), "allow_unparsed_runner": "false"},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_bool is not None
            self.assertTrue(r_bool["result"]["isError"])

            r_rate = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_sabotage",
                        "arguments": {"cmd": cmd, "cwd": str(sub1), "min_kill_rate": -10},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_rate is not None
            self.assertTrue(r_rate["result"]["isError"])

            r_ctrl = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_diff_guard",
                        "arguments": {"repo_path": str(sub1), "diff_base": "HEAD\x1b"},
                    },
                },
                allowed_roots=[root],
            )
            assert r_ctrl is not None
            self.assertTrue(r_ctrl["result"]["isError"])

        # P1-11: Chained multiline assertion dilution + @patch.object/assert_awaited + slopgate-allow on WARN
        with tempfile.TemporaryDirectory(prefix="sg_p1_chain_") as tmp:
            repo = Path(tmp)
            (repo / "chain.test.ts").write_text(
                "test('c', () => {\n  expect(calc(2, 3))\n    .toBe(6);\n});\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)
            (repo / "chain.test.ts").write_text(
                "test('c', () => {\n  expect(calc(2, 3))\n    .toBeDefined();\n});\n",
                encoding="utf-8",
            )
            c_findings = check_git_diff_guard(repo)
            self.assertIn("M2-DiffAssertionDiluted", {f.rule for f in c_findings})

        py_async_mock = (
            "from unittest.mock import patch\n"
            "@patch.object(svc, 'send')\n"
            "async def test_async_only(m):\n"
            "    await run()\n"
            "    m.assert_awaited_once()\n"
        )
        fa, _ = audit_python_source("test_async.py", py_async_mock)
        self.assertIn("M2-MockTheater", {f.rule for f in fa})

        py_mock_allowed = (
            "from unittest.mock import patch\n"
            "def test_side_effect():  # slopgate-allow: intentional telemetry verification\n"
            "    with patch('app.emit') as m:\n"
            "        notify()\n"
            "        m.assert_called_once()\n"
        )
        fa_ok, al_ok = audit_python_source("test_ok.py", py_mock_allowed, strict=False)
        self.assertNotIn("M2-MockTheater", {f.rule for f in fa_ok})
        self.assertEqual(len(al_ok), 1)


class TestAssertionDilutionAndMockTheater(unittest.TestCase):
    def test_diff_detects_python_and_ts_assertion_dilution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_dilute_") as tmp:
            repo = Path(tmp)
            (repo / "test_calc.py").write_text("def test_x():\n    assert calc(2, 3) == 6\n", encoding="utf-8")
            (repo / "app.test.ts").write_text(
                "test('v', () => {\n  expect(calc(2, 3)).toBe(6);\n});\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)

            (repo / "test_calc.py").write_text("def test_x():\n    assert calc(2, 3) is not None\n", encoding="utf-8")
            (repo / "app.test.ts").write_text(
                "test('v', () => {\n  expect(calc(2, 3)).toBeDefined();\n});\n",
                encoding="utf-8",
            )
            findings = check_git_diff_guard(repo)
            diluted = [f for f in findings if f.rule == "M2-DiffAssertionDiluted"]
            self.assertEqual(len(diluted), 2)

    def test_python_and_js_mock_theater_warns_only_without_value_assertions(self) -> None:
        py_theater = (
            "from unittest.mock import patch\n"
            "def test_only_mocks():\n"
            "    with patch('app.charge') as m:\n"
            "        run_checkout()\n"
            "        m.assert_called_once()\n"
        )
        f_bad, _ = audit_python_source("test_checkout.py", py_theater)
        self.assertIn("M2-MockTheater", {f.rule for f in f_bad})
        self.assertEqual(next(f.severity for f in f_bad if f.rule == "M2-MockTheater"), "WARN")

        py_real = (
            "from unittest.mock import patch\n"
            "def test_mock_plus_value():\n"
            "    with patch('app.charge', return_value=42) as m:\n"
            "        res = run_checkout()\n"
            "        m.assert_called_once()\n"
            "        assert res == 42\n"
        )
        f_good, _ = audit_python_source("test_checkout.py", py_real)
        self.assertNotIn("M2-MockTheater", {f.rule for f in f_good})

        ts_theater = (
            "test('mock theater', () => {\n"
            "  const spy = vi.fn();\n"
            "  runCheckout(spy);\n"
            "  expect(spy).toHaveBeenCalledTimes(1);\n"
            "});\n"
        )
        ft_bad, _ = audit_js_ts_source("checkout.test.ts", ts_theater)
        self.assertIn("M2-MockTheater", {f.rule for f in ft_bad})

        ts_real = (
            "test('real check', () => {\n"
            "  const spy = vi.fn(() => 42);\n"
            "  const out = runCheckout(spy);\n"
            "  expect(spy).toHaveBeenCalledTimes(1);\n"
            "  expect(out).toBe(42);\n"
            "});\n"
        )
        ft_good, _ = audit_js_ts_source("checkout.test.ts", ts_real)
        self.assertNotIn("M2-MockTheater", {f.rule for f in ft_good})


if __name__ == "__main__":
    unittest.main()
