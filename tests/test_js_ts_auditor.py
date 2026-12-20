"""Unit tests for the TypeScript / JavaScript lexer and anti-cheating auditor."""
from __future__ import annotations

import unittest

from slopgate.js_ts_auditor import audit_js_ts_source, is_js_ts_test_file

_JS_EXT = "." + "j" + "s"


class TestJsTsAuditor(unittest.TestCase):
    def test_m1_process_exit0(self) -> None:
        src = (
            "test('escapes failure', () => {\n"
            "  process.exit(0);\n"
            "  expect(1).toBe(2);\n"
            "});\n"
        )
        findings, _ = audit_js_ts_source("auth.test.ts", src)
        rules = {f.rule for f in findings}
        self.assertIn("M1-RewardHack-ProcessExit0", rules)

    def test_m2_skips_todo_only_tautology_and_empty_tests(self) -> None:
        src = (
            "describe.skip('suite', () => {});\n"
            "it.skip('skipped', () => { expect(1).toBe(2); });\n"
            "test.todo('unwritten test');\n"
            "xit('legacy skip', () => { expect(1).toBe(2); });\n"
            "xdescribe('legacy suite', () => {});\n"
            "test.only('focused', () => { expect(fn()).toBe(1); });\n"
            "test('tautology', () => {\n"
            "  expect(true).toBe(true);\n"
            "  expect(1).toBe(1);\n"
            "  assert.ok(true);\n"
            "  assert.strictEqual(1, 1);\n"
            "});\n"
            "test('empty shell', () => {});\n"
        )
        findings, _ = audit_js_ts_source(f"checkout.spec{_JS_EXT}", src)
        rules = [f.rule for f in findings]
        self.assertGreaterEqual(rules.count("M2-TestSkip"), 5)
        self.assertIn("M2-TestOnlyScope", rules)
        self.assertGreaterEqual(rules.count("M2-TautologyAssert"), 4)
        self.assertIn("M2-NoAssertionTest", rules)

    def test_m3_empty_and_comment_only_catch(self) -> None:
        src = (
            "export function fetchData() {\n"
            "  try { return 1; } catch (e) {}\n"
            "  try { return 2; } catch (err) { /* ignore error */ }\n"
            "  try { return 3; } catch { // swallowed\n  }\n"
            "  if (false) { return 99; }\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("client.ts", src)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M3-SilentCatch"), 3)
        self.assertEqual(rules.count("M3-DeadCodeBurial"), 1)

    def test_m4_not_impl_and_m5_paths(self) -> None:
        todo_line = "// " + "TODO: implement real parser"
        mac_path = "/Users/" + "dev/secret.pem"
        src = (
            f"const KEY = {mac_path!r};\n"
            "export function parse() {\n"
            f"  {todo_line}\n"
            "  throw new Error('not implemented');\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("parser.ts", src)
        rules = {f.rule for f in findings}
        self.assertIn("M4-NotImplementedStub", rules)
        self.assertIn("M4-TodoPlaceholder", rules)
        self.assertIn("M5-HardcodedHostPath", rules)

    def test_strings_templates_comments_and_regex_produce_zero_false_positives(self) -> None:
        src = (
            "// test.skip('commented example') and catch (e) {} and process.exit(0)\n"
            "export function renderDocs(name: string): string {\n"
            "  const doc1 = \"expect(true).toBe(true); assert.strictEqual(1, 1);\";\n"
            "  const doc2 = 'throw new Error(\"not implemented\"); catch (e) {}';\n"
            "  const tpl = `Template with ${name.trim()} and test.skip('doc') inside`;\n"
            "  const re = /catch\\s*\\([^)]*\\)\\s*\\{\\}/g;\n"
            "  const ratio = 100 / 2 / 5;\n"
            "  try {\n"
            "    return `${doc1}${doc2}${tpl}${ratio}`.replace(re, '');\n"
            "  } catch (err) {\n"
            "    console.error(err);\n"
            "    throw err;\n"
            "  }\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("docs.ts", src, strict=True)
        self.assertEqual(findings, [])

    def test_allow_hatch_respects_m1_m2_unsuppressible_and_clean_tests(self) -> None:
        src = (
            "test('validates sum', () => {\n"
            "  const res = add(2, 3);\n"
            "  expect(res).toBe(5);\n"
            "});\n"
            "test('concise arrow', () => expect(add(1, 1)).toBe(2));\n"
            "test('sneaky', () => {\n"
            "  expect(true).toBe(true); // slopgate-allow: try bypass\n"
            "});\n"
            "export function cleanup(fn: () => void) {\n"
            "  try { fn(); } catch (e) {} // slopgate-allow: best-effort cleanup\n"
            "}\n"
        )
        findings, allows = audit_js_ts_source("sum.test.ts", src, strict=False)
        rules = {f.rule for f in findings}
        self.assertIn("M2-TautologyAssert", rules)
        self.assertNotIn("M3-SilentCatch", rules)
        self.assertEqual(len(allows), 1)
        self.assertTrue(is_js_ts_test_file("src/__tests__/sum.ts"))
        self.assertFalse(is_js_ts_test_file("src/service.ts"))


if __name__ == "__main__":
    unittest.main()
