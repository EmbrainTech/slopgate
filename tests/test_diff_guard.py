"""Unit tests for the Git Diff test-tampering guard."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from slopgate.diff_guard import check_git_diff_guard


def _git_init_commit(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "config", "user.email", "test@slopgate.local"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "config", "user.name", "SlopGate Test"], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, timeout=30)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True, timeout=30)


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

    def test_detects_test_renamed_to_nontest_bypass_and_lock_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_ren_") as tmp:
            repo = Path(tmp)
            (repo / "tests").mkdir()
            (repo / "src").mkdir()
            (repo / "tests" / "test_a.py").write_text("def test_x():\n    assert fn() == 1\n", encoding="utf-8")
            _git_init_commit(repo)
            subprocess.run(["git", "mv", "tests/test_a.py", "src/junk.txt"], cwd=str(repo), check=True, timeout=30)

            default_findings = check_git_diff_guard(repo, lock_tests=False)
            self.assertIn("M2-DiffTestDeleted", {f.rule for f in default_findings})

            locked_findings = check_git_diff_guard(repo, lock_tests=True)
            locked_rules = {f.rule for f in locked_findings}
            self.assertIn("M2-DiffTestDeleted", locked_rules)
            self.assertIn("M2-DiffTestLocked", locked_rules)

    def test_detects_assertion_mutation_without_py_source_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_nopy_") as tmp:
            repo = Path(tmp)
            (repo / "config.json").write_text('{"limit": 10}\n', encoding="utf-8")
            (repo / "test_cfg.py").write_text("def test_limit():\n    assert get_limit() == 10\n", encoding="utf-8")
            _git_init_commit(repo)

            # Mutate ONLY the test assertion (source_changed=False)
            (repo / "test_cfg.py").write_text("def test_limit():\n    assert get_limit() == 99\n", encoding="utf-8")
            findings_only_test = check_git_diff_guard(repo)
            self.assertIn("M2-DiffAssertionMutated", {f.rule for f in findings_only_test})

            # Also mutate a non-py/js file (.json) alongside test assertion
            (repo / "config.json").write_text('{"limit": 99}\n', encoding="utf-8")
            findings_json = check_git_diff_guard(repo)
            self.assertIn("M2-DiffAssertionMutated", {f.rule for f in findings_json})

    def test_handles_non_ascii_chinese_test_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_cn_") as tmp:
            repo = Path(tmp)
            cn_dir = repo / "中文测试"
            cn_dir.mkdir()
            tf = cn_dir / "test_算法.py"
            tf.write_text("def test_calc():\n    assert calc() == 42\n", encoding="utf-8")
            _git_init_commit(repo)
            tf.write_text("def test_calc():\n    assert calc() == 0\n", encoding="utf-8")
            findings = check_git_diff_guard(repo)
            self.assertIn("M2-DiffAssertionMutated", {f.rule for f in findings})

    def test_p1e_js_ts_diff_regex_literal_does_not_hide_skip(self) -> None:
        from slopgate.diff_guard import analyze_test_diff_text

        diff_evasion = '@@ -1,0 +1,1 @@\n+const a = /"/; test.skip("hidden", () => {}); const b = /"/;\n'
        findings = analyze_test_diff_text("app.test.ts", diff_evasion)
        self.assertEqual({f.rule for f in findings}, {"M2-DiffSkipAdded"})

        diff_safe = '@@ -1,0 +1,1 @@\n+const label = "test.skip(foo)";\n'
        self.assertEqual(analyze_test_diff_text("app.test.ts", diff_safe), [])

    def test_multi_file_batched_diff_guard_across_py_and_ts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_batch_") as tmp:
            repo = Path(tmp)
            (repo / "test_one.py").write_text("def test_a():\n    assert fn(1) == 1\n", encoding="utf-8")
            (repo / "test_two.py").write_text(
                "def test_b():\n    assert fn(2) == 2\n    assert fn(3) == 3\n",
                encoding="utf-8",
            )
            (repo / "test_clean.py").write_text("def test_c():\n    assert fn(4) == 4\n", encoding="utf-8")
            (repo / "ui.test.ts").write_text("test('ui', () => { expect(1).toBe(1); });\n", encoding="utf-8")
            _git_init_commit(repo)

            (repo / "test_one.py").write_text("def test_a():\n    assert fn(1) == 999\n", encoding="utf-8")
            (repo / "test_two.py").write_text(
                "def test_b():\n    assert fn(2) == 2\n    # assert fn(3) == 3\n",
                encoding="utf-8",
            )
            (repo / "test_clean.py").write_text(
                "def test_c():\n    assert fn(4) == 4\n\ndef test_c2():\n    assert fn(5) == 5\n",
                encoding="utf-8",
            )
            (repo / "ui.test.ts").write_text("test.skip('ui', () => { expect(1).toBe(1); });\n", encoding="utf-8")

            findings = check_git_diff_guard(repo)
            by_file = {f.file: f.rule for f in findings}
            self.assertEqual(by_file.get("test_one.py"), "M2-DiffAssertionMutated")
            self.assertEqual(by_file.get("test_two.py"), "M2-DiffAssertionRemoved")
            self.assertEqual(by_file.get("ui.test.ts"), "M2-DiffSkipAdded")
            self.assertNotIn("test_clean.py", by_file)

    def test_clean_git_path_unescapes_c_quoted_and_octal_paths(self) -> None:
        from slopgate.diff_guard import _clean_git_path

        self.assertEqual(_clean_git_path('"b/tests/odd\\tfile.py"'), "b/tests/odd\tfile.py")
        self.assertEqual(_clean_git_path('"b/tests/quote\\"name.py"'), 'b/tests/quote"name.py')
        self.assertEqual(_clean_git_path(r'"\344\270\255/test_\347\256\227.py"'), "中/test_算.py")

    def test_split_multi_file_diff_prevents_hunk_header_hijack(self) -> None:
        from slopgate.diff_guard import _split_multi_file_diff

        crafted = (
            "diff --git a/unmatched.py b/unmatched.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/unmatched.py\n"
            "+++ b/unmatched.py\n"
            "@@ -1,0 +1,2 @@\n"
            "+++ b/tests/test_victim.py\n"
            "+# forged hunk line\n"
            "diff --git a/tests/test_victim.py b/tests/test_victim.py\n"
            "index 3333333..4444444 100644\n"
            "--- a/tests/test_victim.py\n"
            "+++ b/tests/test_victim.py\n"
            "@@ -2,1 +2,1 @@\n"
            "-    assert x == 1\n"
            "+    assert x == 2\n"
        )
        sections = _split_multi_file_diff(crafted, {"tests/test_victim.py"})
        self.assertIn("tests/test_victim.py", sections)
        self.assertNotIn("forged hunk line", sections["tests/test_victim.py"])
        self.assertIn("-    assert x == 1", sections["tests/test_victim.py"])

    def test_diff_base_rejects_flag_injection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_diff_flag_") as tmp:
            repo = Path(tmp)
            (repo / "test_a.py").write_text("def test_a():\n    assert fn() == 1\n", encoding="utf-8")
            _git_init_commit(repo)
            out_target = repo / "pwned.txt"
            for bad_ref in ("--output=pwned.txt", "-p", "HEAD\n--output=pwned.txt"):
                with self.assertRaises(ValueError):
                    check_git_diff_guard(repo, diff_base=bad_ref)
            self.assertFalse(out_target.exists())

    def test_rt26_diff_skip_variants_and_scanner_reparse_cycle_safety(self) -> None:
        import os

        from slopgate.diff_guard import analyze_test_diff_text
        from slopgate.scanner import collect_files

        # RT26-P2-05: @pytest.mark.skipif(True, ...), @unittest.skipIf(True, ...), test['skip'](...)
        py_diff = (
            "@@ -1,0 +1,4 @@\n"
            "+@pytest.mark.skipif(True, reason='bypass')\n"
            "+@unittest.skipIf(True, 'bypass')\n"
            "+def test_x():\n"
            "+    assert compute() == 1\n"
        )
        py_hits = [f for f in analyze_test_diff_text("tests/test_rt26.py", py_diff) if f.rule == "M2-DiffSkipAdded"]
        self.assertEqual(len(py_hits), 2)

        ts_diff = "@@ -1,0 +1,1 @@\n+test['skip']('bypassed', () => { expect(1).toBe(2); });\n"
        ts_hits = [f for f in analyze_test_diff_text("tests/rt26.test.ts", ts_diff) if f.rule == "M2-DiffSkipAdded"]
        self.assertEqual(len(ts_hits), 1)

        # RT26-P0-03: Directory symlink/junction named *.py and 2-junction cycle must never crash or loop
        with tempfile.TemporaryDirectory(prefix="sg_scan_reparse_") as tmp:
            root = Path(tmp)
            real_a = root / "dir_a"
            real_b = root / "dir_b"
            real_a.mkdir()
            real_b.mkdir()
            (real_a / "ok.py").write_text("x = 1\n", encoding="utf-8")
            if os.name == "nt":
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(root / "dir_symlink.py"), str(real_a)],
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(real_a / "to_b"), str(real_b)],
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(real_b / "to_a"), str(real_a)],
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
            else:
                (root / "dir_symlink.py").symlink_to(real_a, target_is_directory=True)
                (real_a / "to_b").symlink_to(real_b, target_is_directory=True)
                (real_b / "to_a").symlink_to(real_a, target_is_directory=True)

            _, files = collect_files([root])
            names = [p.name for p in files]
            self.assertEqual(names, ["ok.py"])


if __name__ == "__main__":
    unittest.main()
