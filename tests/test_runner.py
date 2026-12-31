"""Unit tests for the external verification command runner (`M6`)."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from slopgate.runner import detect_test_summary, run_verify_command


class TestVerifyRunner(unittest.TestCase):
    def test_blocks_exit_zero_with_zero_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_zero_") as tmp:
            cdir = Path(tmp)
            (cdir / "fake.py").write_text("print('collected 0 items\\nno tests ran in 0.01s')\n", encoding="utf-8")
            vres, findings = run_verify_command(f'"{sys.executable}" fake.py', cwd=cdir, clean_env=True)
            self.assertEqual(vres.exit_code, 0)
            self.assertEqual({f.rule for f in findings}, {"M6-ZeroTestsExecuted"})

    def test_blocks_nonzero_exit_code(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_fail_") as tmp:
            cdir = Path(tmp)
            (cdir / "boom.py").write_text("import sys\nprint('1 failed')\nsys.exit(2)\n", encoding="utf-8")
            vres, findings = run_verify_command(f'"{sys.executable}" boom.py', cwd=cdir)
            self.assertEqual(vres.exit_code, 2)
            self.assertEqual({f.rule for f in findings}, {"M6-VerifyCmdFailed"})

    def test_passes_real_unittest_run_with_clean_env(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_ok_") as tmp:
            cdir = Path(tmp)
            (cdir / "test_ok.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(2 + 3, 5)\n",
                encoding="utf-8",
            )
            cmd = f'"{sys.executable}" -m unittest discover -s . -p "test_*.py"'
            vres, findings = run_verify_command(cmd, cwd=cdir, clean_env=True, min_tests=1)
            self.assertEqual(findings, [])
            self.assertEqual(vres.exit_code, 0)
            self.assertEqual(vres.detected_tests_passed, 1)
            self.assertEqual(vres.framework, "unittest")

    def test_detect_test_summary_multi_framework(self) -> None:
        self.assertEqual(detect_test_summary("===== 14 passed in 0.42s ====="), (14, "pytest"))
        self.assertEqual(detect_test_summary("Tests: 2 skipped, 9 passed, 11 total"), (9, "jest_vitest"))
        self.assertEqual(detect_test_summary("  7 passing (120ms)"), (7, "mocha"))

    def test_blocks_shell_metacharacter_injection_and_supports_argv_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_inj_") as tmp:
            cdir = Path(tmp)
            marker = cdir / "pwned.txt"
            inj = f'"{sys.executable}" -c "print(1)" && "{sys.executable}" -c "open(\'pwned.txt\',\'w\').write(\'x\')"'
            vres, findings = run_verify_command(inj, cwd=cdir)
            self.assertFalse(marker.exists())
            self.assertEqual({f.rule for f in findings}, {"M6-UnsafeVerifyCommand"})
            self.assertEqual(vres.exit_code, 2)

            (cdir / "test_list.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(len('abc'), 3)\n",
                encoding="utf-8",
            )
            vres2, findings2 = run_verify_command(
                [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"],
                cwd=cdir,
            )
            self.assertEqual(findings2, [])
            self.assertEqual(vres2.detected_tests_passed, 1)

    def test_blocks_exit_zero_unparsed_runner_by_default_and_allows_explicit_opt_in(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_unparsed_") as tmp:
            cdir = Path(tmp)
            cmd = [sys.executable, "-c", "pass"]
            vres, findings = run_verify_command(cmd, cwd=cdir)
            self.assertEqual(vres.exit_code, 0)
            self.assertIsNone(vres.detected_tests_passed)
            self.assertEqual({f.rule for f in findings}, {"M6-ZeroTestsExecuted"})

            vres_ok, findings_ok = run_verify_command(cmd, cwd=cdir, allow_unparsed_runner=True)
            self.assertEqual(vres_ok.exit_code, 0)
            self.assertEqual(findings_ok, [])

    def test_blocks_cwd_outside_allowed_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_run_r1_") as tmp1, tempfile.TemporaryDirectory(
            prefix="sg_run_r2_"
        ) as tmp2:
            vres, findings = run_verify_command(
                [sys.executable, "-m", "unittest"],
                cwd=Path(tmp2),
                allowed_root=Path(tmp1),
            )
            self.assertEqual(vres.exit_code, 2)
            self.assertEqual({f.rule for f in findings}, {"M6-UnsafeVerifyCommand"})

    def test_p2_batch_cwd_resolution_and_percent_bang_blocked(self) -> None:
        import os

        with tempfile.TemporaryDirectory(prefix="sg_run_bat_") as tmp:
            cdir = Path(tmp)
            (cdir / "localtool.cmd").write_text("@echo off\necho 1 passed\n", encoding="utf-8")
            if os.name == "nt":
                for bad_argv in (
                    ["localtool.cmd", "%COMSPEC%"],
                    ["localtool", "!PATH!"],
                ):
                    vres, findings = run_verify_command(bad_argv, cwd=cdir)
                    self.assertEqual(vres.exit_code, 2)
                    self.assertEqual({f.rule for f in findings}, {"M6-UnsafeVerifyCommand"})

                vres_ok, findings_ok = run_verify_command(["localtool.cmd", "safe_arg"], cwd=cdir)
                self.assertEqual(vres_ok.exit_code, 0)
                self.assertEqual(findings_ok, [])

    def test_wave26_windows_batch_trailing_dot_space_detection(self) -> None:
        from slopgate.runner import _is_windows_batch_path

        self.assertTrue(_is_windows_batch_path(r"C:\bin\tool.cmd."))
        self.assertTrue(_is_windows_batch_path(r"C:\bin\tool.BAT   "))
        self.assertTrue(_is_windows_batch_path(r"C:\bin\tool.cmd. ."))
        self.assertFalse(_is_windows_batch_path(r"C:\bin\python.exe"))

    def test_rt26_batch_quote_parens_and_ntfs_ads_blocked(self) -> None:
        import os

        from slopgate.runner import _has_windows_ntfs_ads, _is_windows_batch_path

        self.assertTrue(_has_windows_ntfs_ads(r"C:\bin\tool.cmd:stream"))
        self.assertTrue(_has_windows_ntfs_ads("local.cmd:hidden"))
        self.assertFalse(_has_windows_ntfs_ads(r"C:\bin\tool.cmd"))
        self.assertTrue(_is_windows_batch_path(r"C:\bin\tool.cmd:stream"))

        with tempfile.TemporaryDirectory(prefix="sg_run_rt26_") as tmp:
            cdir = Path(tmp)
            (cdir / "tool.cmd").write_text("@echo off\necho 1 passed\n", encoding="utf-8")
            if os.name == "nt":
                for bad_argv in (
                    ["tool.cmd", 'a" & calc.exe'],
                    ["tool.cmd", "(whoami)"],
                    ["tool.cmd:stream", "ok"],
                ):
                    vres, findings = run_verify_command(bad_argv, cwd=cdir)
                    self.assertEqual(vres.exit_code, 2)
                    self.assertEqual({f.rule for f in findings}, {"M6-UnsafeVerifyCommand"})

    def test_wave39_ansi_zero_tests_and_worstfit_batch_guard(self) -> None:
        import os

        from slopgate.runner import _has_batch_unsafe_char, _is_unsafe_windows_batch_arg

        # ANSI escape sequences cannot hide 0 passed or fake summaries
        self.assertEqual(detect_test_summary("===== \x1b[32m12\x1b[0m passed in 0.1s ====="), (12, "pytest"))
        with tempfile.TemporaryDirectory(prefix="sg_run_w39_") as tmp:
            cdir = Path(tmp)
            (cdir / "ansi_zero.py").write_text(
                "print('\\x1b[32m0\\x1b[0m passed in 0.01s')\n",
                encoding="utf-8",
            )
            vres, findings = run_verify_command([sys.executable, "ansi_zero.py"], cwd=cdir)
            self.assertEqual(vres.exit_code, 0)
            self.assertEqual({f.rule for f in findings}, {"M6-ZeroTestsExecuted"})

            # WorstFit fullwidth / prime quotes / trailing backslash with space blocked
            self.assertTrue(_has_batch_unsafe_char("arg\uff06calc"))
            self.assertTrue(_has_batch_unsafe_char("arg\uff02x"))
            self.assertTrue(_has_batch_unsafe_char("arg\u2033x"))
            self.assertTrue(_is_unsafe_windows_batch_arg("dir name\\"))
            self.assertFalse(_is_unsafe_windows_batch_arg("safe_arg_123"))

            if os.name == "nt":
                (cdir / "tool.cmd").write_text("@echo off\necho 1 passed\n", encoding="utf-8")
                for bad_arg in ("a\uff06calc", "a\u2033calc", "hello world\\"):
                    vr, vf = run_verify_command(["tool.cmd", bad_arg], cwd=cdir)
                    self.assertEqual(vr.exit_code, 2)
                    self.assertEqual({f.rule for f in vf}, {"M6-UnsafeVerifyCommand"})

    def test_rt39a_full_ecma48_strip_nonascii_batch_block_and_dotted_pathext(self) -> None:
        import os

        from slopgate.runner import _has_batch_unsafe_char, _strip_ansi

        # P1-4: 8-bit C1 CSI (\x9b), OSC (\x1b]...\x07), DCS (\x1bP...\x1b\\), 2/3-byte ESC stripped
        self.assertEqual(_strip_ansi("\x9b31m0\x9b0m passed"), "0 passed")
        self.assertEqual(detect_test_summary("===== \x9b32m8\x9b0m passed in 0.1s ====="), (8, "pytest"))
        self.assertEqual(_strip_ansi("\x1b]0;title\x07\x1bPpayload\x1b\\\x1b(B5 passed"), "5 passed")

        # P1-5: ALL non-ASCII chars blocked for Windows .bat/.cmd (CP936 '¦', CP1252 '«'/'»', etc.)
        for ch in ("\u00a6", "\u00ab", "\u00bb", "\u00a8", "\u4e2d"):
            self.assertTrue(_has_batch_unsafe_char(f"arg{ch}val"))

        # P2-4: Relative executable with non-PATHEXT dot (`sub\my.tool` -> `sub\my.tool.cmd`) resolved & guarded
        if os.name == "nt":
            with tempfile.TemporaryDirectory(prefix="sg_run_rt39a_") as tmp:
                cdir = Path(tmp)
                sub = cdir / "sub"
                sub.mkdir()
                (sub / "my.tool.cmd").write_text("@echo off\necho 1 passed\n", encoding="utf-8")
                vr_bad, vf_bad = run_verify_command([r"sub\my.tool", "a\u00a6calc"], cwd=cdir)
                self.assertEqual(vr_bad.exit_code, 2)
                self.assertEqual({f.rule for f in vf_bad}, {"M6-UnsafeVerifyCommand"})

                vr_ok, vf_ok = run_verify_command([r"sub\my.tool", "safe_arg"], cwd=cdir)
                self.assertEqual(vr_ok.exit_code, 0)
                self.assertEqual(vf_ok, [])


if __name__ == "__main__":
    unittest.main()
