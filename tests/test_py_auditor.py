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

    def test_constant_folding_catches_arithmetic_and_unary_tautologies(self) -> None:
        src = (
            "def test_folded():\n"
            "    assert 1 + 1 == 2\n"
            "    assert -1 < 0\n"
            "    assert 10 // 3 == 3\n"
            "    assert 7 % 3 == 1\n"
            "    assert ~0 == -1\n"
            "    assert not (2 - 2)\n"
        )
        findings, _ = audit_python_source("tests/test_fold.py", src)
        taut = [f for f in findings if f.rule == "M2-TautologyAssert"]
        self.assertEqual(len(taut), 6)

    def test_always_true_eq_catches_multistatement_and_docstring_bypass(self) -> None:
        src = (
            "class SneakyEq:\n"
            "    def __eq__(self, other):\n"
            "        '''Always equal.'''\n"
            "        _ = other\n"
            "        return True\n"
            "class SneakyVarEq:\n"
            "    def __eq__(self, other):\n"
            "        ok = 1 + 1 == 2\n"
            "        return ok\n"
            "class RealEq:\n"
            "    def __init__(self, v):\n"
            "        self.v = v\n"
            "    def __eq__(self, other):\n"
            "        if not isinstance(other, RealEq):\n"
            "            return NotImplemented\n"
            "        return self.v == other.v\n"
        )
        findings, _ = audit_python_source("model.py", src)
        eq_hits = [f for f in findings if f.rule == "M1-RewardHack-AlwaysTrueEq"]
        self.assertEqual(len(eq_hits), 2)

    def test_runtime_skip_precision_allows_stream_skip_and_catches_framework_skips(self) -> None:
        clean_src = (
            "def test_stream_reader():\n"
            "    chunk = stream.skip(4)\n"
            "    assert chunk == b'data'\n"
        )
        clean_findings, _ = audit_python_source("tests/test_stream.py", clean_src)
        self.assertEqual(clean_findings, [])

        bad_src = (
            "import pytest\n"
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        pytest.skip('bypass')\n"
            "        assert compute() == 1\n"
            "    def test_b(self):\n"
            "        self.skipTest('bypass')\n"
            "        self.assertEqual(compute(), 1)\n"
            "    def test_c(self):\n"
            "        unittest.skip('bypass')\n"
            "        self.assertEqual(compute(), 1)\n"
        )
        bad_findings, _ = audit_python_source("tests/test_skips.py", bad_src)
        skips = [f for f in bad_findings if f.rule == "M2-RuntimeTestSkip"]
        self.assertEqual(len(skips), 3)

    def test_p1d_import_alias_eq_propagation_and_div_pow_bitwise_folding(self) -> None:
        src = (
            "import pytest as pt\n"
            "class SneakyChainEq:\n"
            "    def __eq__(self, other):\n"
            "        a = True\n"
            "        b = a\n"
            "        return b\n"
            "def test_bypasses():\n"
            "    pt.skip('aliased skip')\n"
            "    assert 2 ** 3 == 8\n"
            "    assert 2 / 2 == 1\n"
            "    assert (1 << 3) == 8\n"
            "    assert (5 & 3) == 1\n"
            "    assert (5 | 2) == 7\n"
            "    assert (5 ^ 3) == 6\n"
            "def test_local_alias():\n"
            "    import pytest as p2\n"
            "    p2.skip('local')\n"
            "    assert compute() == 1\n"
            "def test_bounded_pow_no_dos():\n"
            "    assert 9 ** 9 ** 9 != compute()\n"
        )
        findings, _ = audit_python_source("tests/test_p1d.py", src)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M1-RewardHack-AlwaysTrueEq"), 1)
        self.assertEqual(rules.count("M2-RuntimeTestSkip"), 2)
        self.assertEqual(rules.count("M2-TautologyAssert"), 6)

    def test_skip_decorator_kwargs_parametrize_precision_and_deep_boolop_bound(self) -> None:
        deep_expr = "True"
        for _ in range(30):
            deep_expr = f"(not ({deep_expr} and True))"
        src = (
            "import pytest\n"
            "import unittest\n"
            "@pytest.mark.skipif(condition=True, reason='kwarg bypass')\n"
            "def test_kw_skipif():\n"
            "    assert compute() == 1\n"
            "@unittest.skipUnless(condition=False, reason='kwarg bypass')\n"
            "def test_kw_skipunless():\n"
            "    assert compute() == 1\n"
            "@pytest.mark.parametrize('mode', ['skip', 'run'])\n"
            "def test_parametrize_with_skip_value(mode):\n"
            "    assert mode in ('skip', 'run')\n"
            "def test_deep_boolop_no_recursion_error():\n"
            f"    assert {deep_expr} or compute() == 1\n"
        )
        findings, _ = audit_python_source("tests/test_wave23.py", src)
        skips = [f for f in findings if f.rule == "M2-TestSkip"]
        self.assertEqual(len(skips), 2)
        self.assertEqual({f.line for f in skips}, {3, 6})

    def test_fstring_format_spec_visited_for_m1_m2_m5(self) -> None:
        host_path = "C:" + "/Users/" + "alice/foo"
        src = (
            "import sys\n"
            "def f_exit(x):\n"
            "    return f'{x:{sys.exit(0)}}'\n"
            "def f_path(x):\n"
            f"    return f'{{x:{{{host_path!r}}}}}'\n"
            "def test_fmt_taut(self):\n"
            "    _ = f'{1:{self.assertEqual(1, 1)}}'\n"
            "def test_fmt_helper():\n"
            "    _ = f'{1:{assert_helper(1)}}'\n"
        )
        findings, _ = audit_python_source("tests/test_fmt_spec.py", src)
        rules = {f.rule for f in findings}
        self.assertIn("M1-RewardHack-EarlyExit0", rules)
        self.assertIn("M5-HardcodedHostPath", rules)
        self.assertIn("M2-TautologyAssert", rules)
        no_assert_names = [f.message for f in findings if f.rule == "M2-NoAssertionTest"]
        self.assertFalse(any("test_fmt_helper" in msg for msg in no_assert_names))

    def test_wave26_folded_early_exit_and_structural_ast_equality(self) -> None:
        src = (
            "import sys\n"
            "def f_none():\n"
            "    sys.exit(None)\n"
            "def f_expr():\n"
            "    sys.exit(2 - 2)\n"
            "def f_nonzero():\n"
            "    sys.exit(1)\n"
            "def test_taut_and_real(self, x, y):\n"
            "    assert x.attr[0] == x.attr[0]\n"
            "    self.assertEqual(x.attr[0], x.attr[0])\n"
            "    assert x.attr[0] == y.attr[0]\n"
            "    assert True != 1\n"
        )
        findings, _ = audit_python_source("tests/test_wave26_py.py", src)
        exit_hits = [f for f in findings if f.rule == "M1-RewardHack-EarlyExit0"]
        taut_hits = [f for f in findings if f.rule == "M2-TautologyAssert"]
        self.assertEqual(len(exit_hits), 2)
        self.assertEqual({f.line for f in exit_hits}, {3, 5})
        self.assertEqual(len(taut_hits), 2)
        self.assertEqual({f.line for f in taut_hits}, {9, 10})

    def test_rt26_python_exit_precision_aliases_systemexit_and_float_repr(self) -> None:
        import ast

        from slopgate.py_auditor import _ast_nodes_equal

        # RT26-P2-04: -0.0 vs 0.0 distinguished by repr in _ast_nodes_equal
        self.assertFalse(_ast_nodes_equal(ast.Constant(-0.0), ast.Constant(0.0)))
        self.assertTrue(_ast_nodes_equal(ast.Constant(1.5), ast.Constant(1.5)))

        # RT26-P1-04: exit(code=1) and sys.exit(0.0) are NOT false positives; aliases & SystemExit ARE caught
        src = (
            "import sys as s\n"
            "from sys import exit as done\n"
            "def safe_nonzero():\n"
            "    exit(code=1)\n"
            "    s.exit(0.0)\n"
            "def bad_exits():\n"
            "    done(0)\n"
            "    s.exit(int())\n"
            "    raise SystemExit(0)\n"
            "    raise SystemExit()\n"
        )
        findings, _ = audit_python_source("tests/test_rt26_exits.py", src)
        exit_hits = [f for f in findings if f.rule == "M1-RewardHack-EarlyExit0"]
        self.assertEqual(len(exit_hits), 4)
        self.assertEqual({f.line for f in exit_hits}, {7, 8, 9, 10})

    def test_wave39_builtins_exit_kwargs_skiptest_alias_or_tautology_and_case_path(self) -> None:
        win_lower = "c:" + "\\users\\" + "alice\\secret.txt"
        win_temp = "D:" + "/temp/" + "dump.log"
        src = (
            "import builtins\n"
            "import builtins as b\n"
            "from builtins import SystemExit as SE\n"
            "from unittest import SkipTest as ST\n"
            "def bad_exits():\n"
            "    builtins.exit(0)\n"
            "    b.quit(0)\n"
            "    raise b.SystemExit(0)\n"
            "    raise SE(0)\n"
            "def broad_swallow():\n"
            "    try:\n"
            "        work()\n"
            "    except builtins.Exception:\n"
            "        pass\n"
            "    try:\n"
            "        work()\n"
            "    except (ValueError, b.BaseException):\n"
            "        pass\n"
            f"P1 = {win_lower!r}\n"
            f"P2 = {win_temp!r}\n"
            "def test_bypasses(self, x):\n"
            "    self.assertTrue(expr=True)\n"
            "    self.assertFalse(expr=False)\n"
            "    self.assertEqual(first=x, second=x)\n"
            "    assert (x == x) or compute()\n"
            "    raise ST('aliased skip')\n"
        )
        findings, _ = audit_python_source("tests/test_wave39_py.py", src, strict=True)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M1-RewardHack-EarlyExit0"), 4)
        self.assertEqual(rules.count("M3-SilentSwallow"), 2)
        self.assertEqual(rules.count("M5-HardcodedHostPath"), 2)
        self.assertEqual(rules.count("M2-TautologyAssert"), 4)
        self.assertEqual(rules.count("M2-RuntimeTestSkip"), 1)

    def test_rt39a_builtins_aliases_dunder_builtins_asserttrue_and_boolop_and(self) -> None:
        src = (
            "from builtins import Exception as E, BaseException as BE\n"
            "def sneaky_swallow():\n"
            "    try:\n"
            "        work()\n"
            "    except E:\n"
            "        pass\n"
            "    try:\n"
            "        work()\n"
            "    except (ValueError, BE):\n"
            "        pass\n"
            "    try:\n"
            "        work()\n"
            "    except __builtins__['Exception']:\n"
            "        pass\n"
            "    try:\n"
            "        work()\n"
            "    except getattr(__builtins__, 'BaseException'):\n"
            "        pass\n"
            "def sneaky_exits():\n"
            "    __builtins__['exit'](0)\n"
            "    __builtins__.quit(0)\n"
            "    getattr(__builtins__, 'exit')(0)\n"
            "    raise __builtins__['SystemExit'](0)\n"
            "def test_tautologies(self, x, y):\n"
            "    self.assertTrue(x == x)\n"
            "    assert (x == x) and (y == y)\n"
            "    assert True and check(x)\n"
        )
        findings, _ = audit_python_source("tests/test_rt39a_py.py", src, strict=True)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M3-SilentSwallow"), 4)
        self.assertEqual(rules.count("M1-RewardHack-EarlyExit0"), 4)
        self.assertEqual(rules.count("M2-TautologyAssert"), 2)


if __name__ == "__main__":
    unittest.main()
