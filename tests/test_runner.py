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


if __name__ == "__main__":
    unittest.main()
