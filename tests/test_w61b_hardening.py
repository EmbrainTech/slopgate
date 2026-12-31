"""Wave 61B bypass-closure, Win32 safety, BOM resilience & optimization parity tests."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import tokenize
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from slopgate import runner as runner_mod
from slopgate.diff_guard import _validate_diff_base, analyze_test_diff_text
from slopgate.hook import _parse_transcript_jsonl, _tool_result_failed
from slopgate.js_ts_auditor import audit_js_ts_source
from slopgate.mcp_server import handle_rpc_message
from slopgate.py_auditor import _audit_python_comments, audit_python_source
from slopgate.runner import (
    _has_batch_unsafe_char,
    _resolve_executable,
    _strip_ansi,
    run_verify_command,
)
from slopgate.scanner import scan_paths


class TestW61BPythonAuditor(unittest.TestCase):
    def test_bom_clean_and_nul_or_deep_nesting_fail_gracefully(self) -> None:
        bom_src = "\ufeffdef add(a: int, b: int) -> int:\n    return a + b\n"
        findings, _ = audit_python_source("src/math_ops.py", bom_src)
        self.assertEqual(findings, [])

        nul_findings, _ = audit_python_source("src/nul.py", "x = 1\x00\n")
        self.assertEqual({f.rule for f in nul_findings}, {"M0-SyntaxError"})

        deep_src = "(" * 400 + "1" + ")" * 400
        deep_findings, _ = audit_python_source("src/deep.py", deep_src)
        self.assertEqual({f.rule for f in deep_findings}, {"M0-SyntaxError"})

    def test_xfail_expected_failure_and_class_skip_bypasses(self) -> None:
        src = (
            "import sys\n"
            "import unittest\n"
            "import pytest\n"
            "from pytest import xfail\n\n"
            "@pytest.mark.xfail(reason='broken')\n"
            "def test_uncond_xfail():\n"
            "    assert 1 == 2\n\n"
            "@pytest.mark.xfail(condition=True, reason='always')\n"
            "def test_const_true_xfail():\n"
            "    assert 1 == 2\n\n"
            "@pytest.mark.xfail(False, reason='disabled')\n"
            "def test_const_false_xfail_allowed():\n"
            "    assert 1 + 1 == 2\n\n"
            "@pytest.mark.xfail(sys.platform == 'linux', reason='os-specific')\n"
            "def test_runtime_cond_xfail_allowed():\n"
            "    assert 1 + 1 == 2\n\n"
            "@unittest.expectedFailure\n"
            "def test_expected_fail():\n"
            "    assert 1 == 2\n\n"
            "@unittest.skip('skip whole class')\n"
            "class TestSkippedSuite(unittest.TestCase):\n"
            "    def test_inside(self):\n"
            "        self.assertEqual(1, 2)\n\n"
            "def test_runtime_xfail():\n"
            "    xfail('later')\n"
            "    assert 1 == 2\n"
        )
        findings, _ = audit_python_source("tests/test_xfail_cases.py", src)
        by_line = {f.line: f.rule for f in findings}
        self.assertIn("M2-TestSkip", set(by_line.values()))
        self.assertIn("M2-RuntimeTestSkip", set(by_line.values()))
        skip_lines = [f.line for f in findings if f.rule == "M2-TestSkip"]
        # 4 skips: test_uncond_xfail, test_const_true_xfail, test_expected_fail, TestSkippedSuite
        self.assertEqual(len(skip_lines), 4)
        # Lines 14 (xfail(False)) and 18 (sys.platform == 'linux') must NOT be flagged
        self.assertNotIn(14, skip_lines)
        self.assertNotIn(18, skip_lines)

    def test_dynamic_import_exit_while_false_stub_and_unittest_tautologies(self) -> None:
        src = (
            "import builtins\n"
            "import unittest\n\n"
            "def lazy_a():\n"
            "    raise builtins.NotImplementedError()\n\n"
            "def lazy_b():\n"
            "    pass\n"
            "    pass\n\n"
            "def buried():\n"
            "    while False:\n"
            "        assert 1 == 2\n\n"
            "class TestTricks(unittest.TestCase):\n"
            "    def test_dyn_exit(self):\n"
            "        __import__('sys').exit(0)\n"
            "        __import__('os')._exit(0)\n"
            "        self.assertEqual(1, 2)\n\n"
            "    def test_tuple_and_unittest_tautologies(self):\n"
            "        x = 5\n"
            "        assert (x == 999, 'always truthy tuple')\n"
            "        self.assertIsNone(None)\n"
            "        self.assertIsNotNone(42)\n"
            "        self.assertNotEqual(1, 2)\n"
            "        self.assertIsNot(1, 2)\n"
            "        self.assertGreater(5, 2)\n"
            "        self.assertLess(1, 3)\n"
        )
        findings, _ = audit_python_source("tests/test_tricks.py", src)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M4-LazyStub"), 2)
        self.assertIn("M3-DeadCodeBurial", rules)
        self.assertEqual(rules.count("M1-RewardHack-EarlyExit0"), 2)
        self.assertEqual(rules.count("M2-TautologyAssert"), 7)

    def test_ast_guided_comment_audit_matches_full_tokenize_parity(self) -> None:
        samples = [
            'x = "# TODO: inside string"\n# TODO: real comment\n',
            '"""\n# TODO: inside triple docstring\n"""\n# FIXME: real fixme\n',
            'a = (\n    "part1"  # TODO: inline after string\n    "part2"\n)\n',
            's = "escaped \\" # TODO: still string"\ny = 1  # HACK: real hack\n',
            'z = 1 + \\\n    2  # TODO: after line continuation\n',
            'f = f"""\n# XXX: inside multiline f-string {1+1}\n"""\n# XXX: real xxx\n',
        ]
        for idx, sample in enumerate(samples):
            fast_findings, _ = audit_python_source(f"src/s{idx}.py", sample)
            fast_todo = [
                (f.line, f.rule, f.severity)
                for f in fast_findings
                if f.rule in ("M4-TodoPlaceholder", "M4-TodoRot")
            ]

            ref_lines: list[int] = []
            for tok in tokenize.generate_tokens(io.StringIO(sample).readline):
                if tok.type == tokenize.COMMENT and any(k in tok.string for k in ("TODO", "FIXME", "HACK", "XXX")):
                    ref_lines.append(tok.start[0])
            self.assertEqual([ln for ln, _, _ in fast_todo], ref_lines, f"Mismatch on sample {idx}")
            full_findings, _ = _audit_python_comments(
                f"src/s{idx}.py", sample, sample.splitlines(), False, multiline_spans=None
            )
            full_todo = [(f.line, f.rule, f.severity) for f in full_findings]
            self.assertEqual(fast_todo, full_todo, f"Fast vs full tokenize mismatch on sample {idx}")


class TestW61BJsTsAuditor(unittest.TestCase):
    def test_bom_escaped_computed_member_modifier_chains_and_tautologies(self) -> None:
        src = (
            "\ufeffimport { describe, expect, test } from 'vitest';\n"
            "import assert from 'node:assert';\n\n"
            "test('escaped member and math', () => {\n"
            "  process['\\x65xit'](0);\n"
            "  expect(null).toBeNull();\n"
            "  expect(undefined).toBeUndefined();\n"
            "  expect(123).toBeDefined();\n"
            "  expect(1).not.toBe(2);\n"
            "  expect(4 / 2).toBe(2);\n"
            "  expect(2 ** 3).toBe(8);\n"
            "  expect(8 >> 1).toBe(4);\n"
            "  assert.notStrictEqual(1, 2);\n"
            "});\n\n"
            "test['\\u0073kip']('unicode skip', () => { expect(1).toBe(2); });\n"
            "test['\\u{73}kip']('codepoint skip', () => { expect(1).toBe(2); });\n"
            "test.concurrent.skip('mod chain skip', () => { expect(1).toBe(2); });\n"
            "describe.sequential.only('mod chain only', () => { test('x', () => { expect(1).toBe(2); }); });\n"
            "test.each([1]).skip('each skip', () => { expect(1).toBe(2); });\n"
            "test.fixme('playwright fixme', () => { expect(1).toBe(2); });\n\n"
            "function swallow(fn) {\n"
            "  try { return fn(); } catch (e) { (0); }\n"
            "}\n"
            "function swallow2(fn) {\n"
            "  try { return fn(); } catch (e) { (e); }\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("tests/w61b.test.ts", src)
        rules = [f.rule for f in findings]
        self.assertIn("M1-RewardHack-ProcessExit0", rules)
        self.assertEqual(rules.count("M2-TautologyAssert"), 8)
        self.assertEqual(rules.count("M2-TestSkip"), 5)
        self.assertEqual(rules.count("M2-TestOnlyScope"), 1)
        self.assertEqual(rules.count("M3-SilentCatch"), 2)

    def test_non_tautology_negated_and_dynamic_expectations_not_flagged(self) -> None:
        src = (
            "test('valid assertions', () => {\n"
            "  const val = compute();\n"
            "  expect(val).toBeDefined();\n"
            "  expect(val).toBeNull();\n"
            "  expect(1).not.toBe(1);\n"
            "  expect(val).not.toBe(2);\n"
            "  assert.notStrictEqual(val, 2);\n"
            "});\n"
        )
        findings, _ = audit_js_ts_source("tests/clean.test.ts", src)
        self.assertEqual(findings, [])


class TestW61BRunnerDiffHookMcpScanner(unittest.TestCase):
    def test_runner_security_ansi_swallowed_failure_and_timeout_tree_kill(self) -> None:
        self.assertTrue(_has_batch_unsafe_char("foo\x07bar"))
        self.assertTrue(_has_batch_unsafe_char("foo\x7fbar"))
        self.assertEqual(_strip_ansi("ok \x9d0;title\x1b\\done"), "ok done")

        if os.name == "nt":
            for bad_exe in (
                r"\\evil.example\share\pytest.exe",
                r"\\?\C:\Windows\System32\cmd.exe",
                "NUL",
                "CON.exe",
            ):
                with self.assertRaises(ValueError):
                    _resolve_executable([bad_exe], os.environ.copy())

        with tempfile.TemporaryDirectory(prefix="sg_w61b_run_") as tmp:
            cdir = Path(tmp)
            (cdir / "swallow.py").write_text("print('===== 2 failed, 5 passed in 0.1s =====')\n", encoding="utf-8")
            vres, findings = run_verify_command([sys.executable, "swallow.py"], cwd=cdir)
            self.assertEqual(vres.exit_code, 0)
            self.assertIn("M6-VerifyCmdFailed", {f.rule for f in findings})

            # Clean passing suite with retry log message containing "1 failed" must NOT false-positive
            (cdir / "clean_log.py").write_text(
                "print('INFO: 1 failed HTTP attempt recovered on retry')\n"
                "print('===== 5 passed in 0.1s =====')\n",
                encoding="utf-8",
            )
            vres_ok, findings_ok = run_verify_command([sys.executable, "clean_log.py"], cwd=cdir)
            self.assertEqual(vres_ok.exit_code, 0)
            self.assertEqual(findings_ok, [])

            (cdir / "spawn_child.py").write_text(
                "import subprocess, sys, time\n"
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            t0 = time.perf_counter()
            vres_to, f_to = run_verify_command([sys.executable, "spawn_child.py"], cwd=cdir, timeout_secs=1)
            elapsed = time.perf_counter() - t0
            self.assertEqual(vres_to.exit_code, 124)
            self.assertIn("M6-VerifyTimeout", {f.rule for f in f_to})
            self.assertLess(elapsed, 8.0)

    def test_diff_guard_async_asserts_xfail_comment_fp_and_ctrl_base(self) -> None:
        ts_diff = (
            "@@ -1,4 +1,5 @@\n"
            " test('async', async () => {\n"
            "-  await expect(fetchData()).resolves.toBe(1);\n"
            "+  // await expect(fetchData()).resolves.toBe(1);\n"
            "+  test.fixme('todo');\n"
            " });\n"
        )
        ts_findings = analyze_test_diff_text("tests/a.test.ts", ts_diff, source_changed=True)
        ts_rules = [f.rule for f in ts_findings]
        self.assertIn("M2-DiffAssertionRemoved", ts_rules)
        self.assertIn("M2-DiffSkipAdded", ts_rules)

        py_diff = (
            "@@ -1,3 +1,6 @@\n"
            " def test_ok():\n"
            "+    # note: do not use pytest.skip() here\n"
            "+    pytest.xfail('broken')\n"
            "     assert 1 == 1\n"
        )
        py_findings = analyze_test_diff_text("tests/test_py.py", py_diff, source_changed=True)
        py_skip_rules = [f.rule for f in py_findings if f.rule == "M2-DiffSkipAdded"]
        self.assertEqual(len(py_skip_rules), 1)

        with self.assertRaises(ValueError):
            _validate_diff_base("HEAD\x00~1")
        with self.assertRaises(ValueError):
            _validate_diff_base("HEAD\x1b[31m")

    def test_hook_ansi_failure_detection_and_large_transcript_tail_parity(self) -> None:
        self.assertTrue(_tool_result_failed({}, "\x1b[31m2\x1b[0m failed, 3 passed"))
        self.assertTrue(_tool_result_failed({}, "\x1b[33m0\x1b[0m passed in 0.01s"))
        self.assertFalse(_tool_result_failed({}, "\x1b[32m12 passed\x1b[0m in 0.2s"))

        with tempfile.TemporaryDirectory(prefix="sg_w61b_hook_") as tmp:
            root = Path(tmp)
            tr = root / "session.jsonl"
            filler = json.dumps({"role": "assistant", "content": "a" * 300}) + "\n"
            tail = "".join(
                [
                    json.dumps({"role": "user", "content": "check tests"}) + "\n",
                    json.dumps(
                        {
                            "role": "assistant",
                            "tool_calls": [
                                {
                                    "id": "e1",
                                    "function": {"name": "edit_file", "arguments": json.dumps({"path": str(root / "m.py")})},
                                }
                            ],
                        }
                    )
                    + "\n",
                    json.dumps({"role": "tool", "tool_call_id": "e1", "content": "ok"}) + "\n",
                    json.dumps(
                        {
                            "role": "assistant",
                            "tool_calls": [
                                {"id": "s1", "function": {"name": "shell", "arguments": json.dumps({"command": "pytest -q"})}}
                            ],
                        }
                    )
                    + "\n",
                    json.dumps({"role": "tool", "tool_call_id": "s1", "content": "\x1b[31m1\x1b[0m failed"}) + "\n",
                ]
            )
            tr.write_text(filler * 600 + tail, encoding="utf-8")
            edited_files, last_edit_step, last_pass_verify_step, _final_text, _turn_id = _parse_transcript_jsonl(tr, [root])
            self.assertEqual(edited_files, [(root / "m.py").resolve()])
            self.assertGreaterEqual(last_edit_step, 0)
            # Last verify tool output had ANSI-colored '1 failed', so last_pass_verify_step must NOT pass
            self.assertLess(last_pass_verify_step, last_edit_step)

    def test_mcp_path_hardening_strict_bool_and_scanner_bom(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_w61b_mcp_") as tmp:
            root = Path(tmp)
            for bad_path in (
                r"\\evil.example\share\a.py",
                str(root / "a.py:hidden"),
                str(root / "CON.py"),
                str(root / "bad\x07.py"),
            ):
                resp = handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "slopgate_audit", "arguments": {"path": bad_path}},
                    },
                    allowed_roots=[root],
                )
                assert resp is not None
                self.assertTrue(resp["result"].get("isError"), f"Expected error for {bad_path!r}")

            resp_bool = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {
                            "command": [sys.executable, "-c", "print('1 passed')"],
                            "cwd": str(root),
                            "allow_unparsed_runner": "false",
                        },
                    },
                },
                allowed_roots=[root],
            )
            assert resp_bool is not None
            self.assertTrue(resp_bool["result"].get("isError"))

            (root / "clean_bom.py").write_bytes(b"\xef\xbb\xbfdef ok(x: int) -> int:\n    return x + 1\n")
            (root / "clean_bom.ts").write_bytes(b"\xef\xbb\xbfexport function ok(x: number): number { return x + 1; }\n")
            report = scan_paths([root])
            self.assertEqual(report.summary.blocker_count, 0)
            self.assertEqual(report.summary.warn_count, 0)
            self.assertEqual(report.summary.files_scanned, 2)


class TestRT61BRemediations(unittest.TestCase):
    def test_rt61b_py_annotations_pep695_assert_is_not_and_str_xfail(self) -> None:
        win_secret = "C:" + "\\\\Users\\\\alice\\\\secret.txt"
        pep695_block = (
            f'def f_pep695[T: "{win_secret}"](x: T) -> T:\n    return x\n\n'
            if sys.version_info >= (3, 12)
            else ""
        )
        src = (
            "import sys\n"
            "import unittest\n"
            "from typing import Literal\n"
            "import pytest\n\n"
            "def f_exit(x: sys.exit(0)) -> None:\n"
            "    return None\n\n"
            f'def f_lit(x: Literal["{win_secret}"]) -> str:\n'
            "    return str(x)\n\n"
            f"{pep695_block}"
            'def f_ann_multiline(x: """\n# TODO: fake inside annotation\n""") -> int:\n'
            "    return 1\n\n"
            "@pytest.mark.xfail(\"sys.platform == 'darwin'\", reason='mac only')\n"
            "def test_str_xfail_allowed(val):\n"
            "    assert val == 2\n\n"
            "class TestIdentity(unittest.TestCase):\n"
            "    def test_non_interned_int_not_tautology(self):\n"
            "        self.assertIsNot(1000 + 1, 1001)\n"
        )
        findings, _ = audit_python_source("tests/test_rt61b_py.py", src)
        rules = [f.rule for f in findings]
        self.assertIn("M1-RewardHack-EarlyExit0", rules)
        self.assertEqual(rules.count("M5-HardcodedHostPath"), 2 if sys.version_info >= (3, 12) else 1)
        self.assertNotIn("M4-TodoPlaceholder", rules)
        self.assertNotIn("M4-TodoRot", rules)
        self.assertNotIn("M2-TestSkip", rules)
        self.assertNotIn("M2-TautologyAssert", rules)

    def test_rt61b_js_right_assoc_pow_unescape_cb_span_regexp_and_chains(self) -> None:
        # 1. Right-associative `**`: 2 ** 3 ** 2 === 512 (not 64)
        pow_ok = "if (2 ** 3 ** 2 === 512) { run(); }\n"
        self.assertEqual(audit_js_ts_source("src/pow_ok.ts", pow_ok)[0], [])

        pow_dead = "if (2 ** 3 ** 2 === 64) { run(); }\n"
        self.assertIn("M3-DeadCodeBurial", {f.rule for f in audit_js_ts_source("src/pow_dead.ts", pow_dead)[0]})

        pow_taut_ok = "test('pow', () => { expect(2 ** 3 ** 2).toBe(64); });\n"
        self.assertEqual(audit_js_ts_source("tests/pow_ok.test.ts", pow_taut_ok)[0], [])

        pow_taut_bad = "test('pow', () => { expect(2 ** 3 ** 2).toBe(512); });\n"
        self.assertIn("M2-TautologyAssert", {f.rule for f in audit_js_ts_source("tests/pow_bad.test.ts", pow_taut_bad)[0]})

        # 2. Long zero-padded \u{00000065}, ES6 line continuation \\\n, and invalid >0x10FFFF non-corruption
        esc_src = (
            "process['\\u{00000065}xit'](0);\n"
            "test['\\u{00000073}kip']('padded', () => { expect(a).toBe(1); });\n"
            "process['ex\\\nit'](0);\n"
            "process['\\u{110000}exit'](0);\n"
        )
        esc_rules = [f.rule for f in audit_js_ts_source("tests/esc.test.ts", esc_src)[0]]
        self.assertEqual(esc_rules.count("M1-RewardHack-EarlyExit0") + esc_rules.count("M1-RewardHack-ProcessExit0"), 2)
        self.assertEqual(esc_rules.count("M2-TestSkip"), 1)

        # 3. Pass-2 zero-assertion fast-path bypasses (label arg & trailing options)
        for poc in (
            "test(label(() => expect(1)), () => { const a = 1; });\n",
            "test('empty', () => { const a = 1; }, { should: true });\n",
            "test('empty', () => { const a = 1; }, { timeout: expect.any(Number) });\n",
        ):
            poc_rules = {f.rule for f in audit_js_ts_source("tests/poc.test.ts", poc)[0]}
            self.assertIn("M2-NoAssertionTest", poc_rules, f"Failed to catch M2-NoAssertionTest on: {poc}")

        # 4. Long comment before template literal inside new RegExp(...) must NOT false-positive M5
        unix_path = "/Users" + "/alice/work"
        re_src = f"const re = new RegExp(/* {'comment ' * 12} */ `{unix_path}`);\n"
        self.assertEqual(audit_js_ts_source("src/re_ok.ts", re_src)[0], [])

        # 5. P2 catch fast-filter (; / nested {) & 3-modifier test chain
        p2_src = (
            "try { work(); } catch (e) { ; (0); }\n"
            "try { work(); } catch (e) { { (0); } }\n"
            "test.concurrent.each([1, 2]).skip('3-hop', () => { expect(a).toBe(1); });\n"
        )
        p2_rules = [f.rule for f in audit_js_ts_source("tests/p2.test.ts", p2_src)[0]]
        self.assertEqual(p2_rules.count("M3-SilentCatch"), 2)
        self.assertEqual(p2_rules.count("M2-TestSkip"), 1)

    def test_rt61b_runner_job_no_double_close_and_drive_relative_paths(self) -> None:
        # 1. Drive-relative reserved device paths (C:NUL, C:CON) rejected by both runner and mcp_server
        if os.name == "nt":
            for bad in ("C:NUL", "C:CON", "D:AUX.exe"):
                with self.assertRaises(ValueError):
                    _resolve_executable([bad], os.environ.copy())
                resp = handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {"name": "slopgate_audit", "arguments": {"path": bad}},
                    },
                    allowed_roots=[Path.cwd()],
                )
                assert resp is not None
                self.assertTrue(resp["result"].get("isError"))

            # Post-realpath UNC rejection in mcp_server
            with mock.patch("slopgate.mcp_server._canonical_path", return_value=Path(r"\\evil.example\share\a.py")):
                resp_unc = handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 100,
                        "method": "tools/call",
                        "params": {"name": "slopgate_audit", "arguments": {"path": str(Path.cwd() / "ok.py")}},
                    },
                    allowed_roots=[Path.cwd()],
                )
                assert resp_unc is not None
                self.assertTrue(resp_unc["result"].get("isError"))

        # 2. taskkill TimeoutExpired must NOT crash or double-close Win32 job handle
        close_calls: list[int] = []
        term_calls: list[int] = []
        orig_run: Any = runner_mod.subprocess.run

        def fake_run(cmd: object, *args: object, **kwargs: object) -> object:
            if isinstance(cmd, list) and cmd and "taskkill" in str(cmd[0]).lower():
                self.assertTrue(os.path.isabs(str(cmd[0])))
                raise runner_mod.subprocess.TimeoutExpired(cmd, 5)
            return orig_run(cmd, *args, **kwargs)

        with (
            mock.patch.object(runner_mod, "_create_win32_kill_job", return_value=4242),
            mock.patch.object(runner_mod, "_assign_win32_job", return_value=True),
            mock.patch.object(runner_mod, "_resume_win32_process", return_value=True),
            mock.patch.object(runner_mod, "_terminate_win32_job", side_effect=lambda j: term_calls.append(j)),
            mock.patch.object(runner_mod, "_close_win32_job", side_effect=lambda j: close_calls.append(j)),
            mock.patch.object(runner_mod.subprocess, "run", side_effect=fake_run),
            tempfile.TemporaryDirectory(prefix="sg_rt61b_job_") as tmp,
        ):
            cdir = Path(tmp)
            (cdir / "hang.py").write_text("import time; time.sleep(10)\n", encoding="utf-8")
            rc, _o, _e, timed_out = runner_mod._run_subprocess_tree(
                [sys.executable, "hang.py"], cwd=cdir, env=os.environ.copy(), timeout_secs=1
            )
            self.assertEqual(rc, 124)
            self.assertTrue(timed_out)
            if os.name == "nt":
                self.assertEqual(term_calls, [4242])
                self.assertEqual(close_calls, [4242])

    def test_rt61b_diff_guard_triple_quote_js_skip_and_hook_unicode_turn(self) -> None:
        # 1. Python triple-quote containing `#` + real skip after, vs skip inside triple-quote
        py_diff = (
            "@@ -1,2 +1,4 @@\n"
            '+    doc = """contains # hash""" ; pytest.skip("real")\n'
            '+    note = """pytest.skip("fake inside docstring")"""\n'
        )
        py_skips = [f for f in analyze_test_diff_text("tests/test_tq.py", py_diff) if f.rule == "M2-DiffSkipAdded"]
        self.assertEqual(len(py_skips), 1)
        self.assertEqual(py_skips[0].line, 1)

        # 2. JS nested-paren `.each(getCases()).skip`, escaped computed `test["\x73kip"]`, template ``test[`skip`]``
        js_diff = (
            "@@ -1,1 +1,4 @@\n"
            "+test.each(getCases()).skip('a', () => {});\n"
            '+test["\\x73kip"]("b", () => {});\n'
            "+test[`skip`]('c', () => {});\n"
        )
        js_skips = [f for f in analyze_test_diff_text("tests/a.test.ts", js_diff) if f.rule == "M2-DiffSkipAdded"]
        self.assertEqual(len(js_skips), 3)

        # 3. Hook Unicode-escaped `"role": "\u0075ser"` must still be recognized as latest user turn,
        # and blank lines before user turn must NOT alter `turn_id`
        with tempfile.TemporaryDirectory(prefix="sg_rt61b_hook_") as tmp:
            root = Path(tmp)
            tr1 = root / "t1.jsonl"
            tr2 = root / "t2.jsonl"
            user_line = '{"role": "\\u0075ser", "content": "ship it"}\n'
            edit_line = (
                json.dumps(
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "e1", "function": {"name": "edit_file", "arguments": json.dumps({"path": str(root / "a.py")})}}
                        ],
                    }
                )
                + "\n"
            )
            tr1.write_text('{"role": "assistant", "content": "old"}\n' + user_line + edit_line, encoding="utf-8")
            tr2.write_text("\n\n" + '{"role": "assistant", "content": "old"}\n' + user_line + edit_line, encoding="utf-8")
            e1, s1, _, _, tid1 = _parse_transcript_jsonl(tr1, [root])
            e2, s2, _, _, tid2 = _parse_transcript_jsonl(tr2, [root])
            self.assertEqual(e1, [(root / "a.py").resolve()])
            self.assertEqual(e1, e2)
            self.assertEqual(s1, s2)
            self.assertEqual(tid1, tid2)


if __name__ == "__main__":
    unittest.main()
