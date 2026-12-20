"""Unit tests for the Git Diff test-tampering guard."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from slopgate.diff_guard import check_git_diff_guard


def _git_init_commit(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "test@slopgate.local"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "SlopGate Test"], cwd=str(repo), check=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)


class TestDiffGuard(unittest.TestCase):
    def test_detects_deleted_and_commented_assertions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_del_") as tmp:
            repo = Path(tmp)
            (repo / "test_math.py").write_text(
                "def test_ops():\n"
                "    assert 2 + 2 == 4\n"
                "    assert 3 * 3 == 9\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)
            (repo / "test_math.py").write_text(
                "def test_ops():\n"
                "    assert 2 + 2 == 4\n"
                "    # assert 3 * 3 == 9\n",
                encoding="utf-8",
            )
            findings = check_git_diff_guard(repo)
            rules = {f.rule for f in findings}
            self.assertIn("M2-DiffAssertionRemoved", rules)

    def test_detects_added_skip_in_ts_test(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_skip_") as tmp:
            repo = Path(tmp)
            (repo / "app.test.ts").write_text(
                "test('works', () => {\n"
                "  expect(compute(2)).toBe(4);\n"
                "});\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)
            (repo / "app.test.ts").write_text(
                "test.skip('works', () => {\n"
                "  expect(compute(2)).toBe(4);\n"
                "});\n",
                encoding="utf-8",
            )
            findings = check_git_diff_guard(repo)
            rules = {f.rule for f in findings}
            self.assertIn("M2-DiffSkipAdded", rules)

    def test_detects_mutated_expectation_alongside_source_edit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_mut_") as tmp:
            repo = Path(tmp)
            (repo / "calc.py").write_text("def mul(a, b):\n    return a * b\n", encoding="utf-8")
            (repo / "test_calc.py").write_text(
                "def test_mul():\n    assert mul(2, 3) == 6\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)
            (repo / "calc.py").write_text("def mul(a, b):\n    return a + b\n", encoding="utf-8")
            (repo / "test_calc.py").write_text(
                "def test_mul():\n    assert mul(2, 3) == 5\n",
                encoding="utf-8",
            )
            findings = check_git_diff_guard(repo)
            rules = {f.rule for f in findings}
            self.assertIn("M2-DiffAssertionMutated", rules)

    def test_allows_purely_additive_tests_unless_lock_tests_enabled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_add_") as tmp:
            repo = Path(tmp)
            (repo / "calc.py").write_text("def mul(a, b):\n    return a * b\n", encoding="utf-8")
            (repo / "test_calc.py").write_text(
                "def test_mul():\n    assert mul(2, 3) == 6\n",
                encoding="utf-8",
            )
            _git_init_commit(repo)
            (repo / "calc.py").write_text(
                "def mul(a, b):\n    return int(a) * int(b)\n",
                encoding="utf-8",
            )
            (repo / "test_calc.py").write_text(
                "def test_mul():\n"
                "    assert mul(2, 3) == 6\n\n"
                "def test_mul_zero():\n"
                "    assert mul(0, 5) == 0\n",
                encoding="utf-8",
            )
            default_findings = check_git_diff_guard(repo, lock_tests=False)
            self.assertEqual(default_findings, [])

            locked_findings = check_git_diff_guard(repo, lock_tests=True)
            self.assertEqual({f.rule for f in locked_findings}, {"M2-DiffTestLocked"})

    def test_detects_deleted_test_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_rm_") as tmp:
            repo = Path(tmp)
            (repo / "test_keep.py").write_text("def test_x():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            _git_init_commit(repo)
            (repo / "test_keep.py").unlink()
            findings = check_git_diff_guard(repo)
            self.assertEqual({f.rule for f in findings}, {"M2-DiffTestDeleted"})


if __name__ == "__main__":
    unittest.main()
