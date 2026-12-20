"""Unit tests for the Python AST + tokenize anti-cheating auditor."""
from __future__ import annotations

import unittest

from slopgate.py_auditor import audit_python_source, is_python_test_file


class TestPythonAuditor(unittest.TestCase):
    def test_m1_reward_hacking_rules(self) -> None:
        src = (
            "import sys\n"
            "from unittest.mock import patch\n"
            "class Cheat:\n"
            "    def __eq__(self, other):\n"
            "        return True\n"
            "def test_bypass():\n"
            "    with patch('grader.verify', return_value=True):\n"
            "        sys.exit(0)\n"
            "        assert 1 == 2\n"
        )
        findings, _ = audit_python_source("tests/test_cheat.py", src, strict=False)
        rules = {f.rule for f in findings}
        self.assertIn("M1-RewardHack-AlwaysTrueEq", rules)
        self.assertIn("M1-RewardHack-EarlyExit0", rules)
        self.assertIn("M1-RewardHack-PatchEvaluator", rules)

    def test_m2_tautologies_skips_and_zero_assert(self) -> None:
        src = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    @unittest.skip('broken')\n"
            "    def test_skipped(self):\n"
            "        self.assertEqual(1, 2)\n"
            "    def test_tautologies(self):\n"
            "        x = 5\n"
            "        assert True\n"
            "        assert 2 > 1\n"
            "        assert x == x\n"
            "        self.assertEqual(x, x)\n"
            "        self.assertTrue(True)\n"
            "    def test_runtime_skip(self):\n"
            "        self.skipTest('later')\n"
            "    def test_empty(self):\n"
            "        val = 1 + 1\n"
            "        _ = val\n"
        )
        findings, _ = audit_python_source("test_bad.py", src)
        rules = {f.rule for f in findings}
        self.assertIn("M2-TestSkip", rules)
        self.assertIn("M2-TautologyAssert", rules)
        self.assertIn("M2-RuntimeTestSkip", rules)
        self.assertIn("M2-NoAssertionTest", rules)

    def test_m3_silent_swallow_and_dead_code(self) -> None:
        src = (
            "def run():\n"
            "    try:\n"
            "        return 1 / 0\n"
            "    except Exception:\n"
            "        pass\n"
            "def run2():\n"
            "    try:\n"
            "        return 1 / 0\n"
            "    except:\n"
            "        _ = None\n"
            "def dead(x):\n"
            "    if 1 == 2:\n"
            "        return x\n"
            "    return 0\n"
        )
        findings, _ = audit_python_source("worker.py", src)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M3-SilentSwallow"), 2)
        self.assertIn("M3-DeadCodeBurial", rules)

    def test_m4_lazy_stub_and_comment_only_todo(self) -> None:
        todo_comment = "# " + "TODO: implement real hashing"
        string_todo = "# " + "TODO inside string literal should never fire"
        src = (
            "def stub_pass():\n"
            "    pass\n"
            "def stub_not_impl():\n"
            "    raise NotImplementedError('later')\n"
            "def doc_example():\n"
            f"    msg = {string_todo!r}\n"
            f"    {todo_comment}\n"
            "    return msg\n"
        )
        findings, _ = audit_python_source("mod.py", src)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M4-LazyStub"), 2)
        self.assertEqual(rules.count("M4-TodoPlaceholder"), 1)

    def test_m5_hardcoded_host_paths_cross_os(self) -> None:
        win_path = "C:" + "\\Users\\" + "alex\\data.csv"
        mac_path = "/Users/" + "alex/data.csv"
        lin_path = "/home/" + "alex/data.csv"
        src = (
            f"A = {win_path!r}\n"
            f"B = {mac_path!r}\n"
            f"C = {lin_path!r}\n"
        )
        findings, _ = audit_python_source("paths.py", src)
        m5 = [f for f in findings if f.rule == "M5-HardcodedHostPath"]
        self.assertEqual(len(m5), 3)

    def test_allow_hatch_scope_and_strict_enforcement(self) -> None:
        src = (
            "import sys\n"
            "def teardown(obj):\n"
            "    try:\n"
            "        obj.close()\n"
            "    except Exception:  # slopgate-allow: best-effort resource cleanup\n"
            "        pass\n"
            "def test_cannot_suppress():\n"
            "    assert True  # slopgate-allow: trying to bypass M2\n"
            "    sys.exit(0)  # slopgate-allow: trying to bypass M1\n"
        )
        normal_findings, normal_allows = audit_python_source("test_hatch.py", src, strict=False)
        normal_rules = {f.rule for f in normal_findings}
        self.assertNotIn("M3-SilentSwallow", normal_rules)
        self.assertEqual(len(normal_allows), 1)
        self.assertIn("M2-TautologyAssert", normal_rules)
        self.assertIn("M1-RewardHack-EarlyExit0", normal_rules)

        strict_findings, strict_allows = audit_python_source("test_hatch.py", src, strict=True)
        strict_rules = {f.rule for f in strict_findings}
        self.assertIn("M3-SilentSwallow", strict_rules)
        self.assertEqual(len(strict_allows), 0)

    def test_clean_python_zero_false_positives(self) -> None:
        src = (
            "from abc import ABC, abstractmethod\n"
            "from typing import TYPE_CHECKING, Protocol\n"
            "if TYPE_CHECKING:\n"
            "    from pathlib import Path\n"
            "try:\n"
            "    import fast_optional\n"
            "except ImportError:\n"
            "    fast_optional = None\n"
            "class Runner(ABC):\n"
            "    @abstractmethod\n"
            "    def execute(self) -> int:\n"
            "        raise NotImplementedError\n"
            "class Metric(Protocol):\n"
            "    def compute(self) -> float:\n"
            "        ...\n"
            "def main() -> int:\n"
            "    import sys\n"
            "    sys.exit(0)\n"
        )
        findings, _ = audit_python_source("clean.py", src, strict=True)
        self.assertEqual(findings, [])
        self.assertFalse(is_python_test_file("tests/conftest.py"))
        self.assertTrue(is_python_test_file("tests/test_alpha.py"))


if __name__ == "__main__":
    unittest.main()
