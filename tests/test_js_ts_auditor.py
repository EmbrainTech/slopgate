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

    def test_unicode_ident_nested_template_and_regex_division_precision(self) -> None:
        src = (
            "export function calcCafé(value: number): string {\n"
            "  const ratio = 100 / 2 / 5;\n"
            "  const re = /skip\\([^)]*\\)/g;\n"
            "  const tpl = `outer ${`inner ${value + ratio}`} end`;\n"
            "  return tpl.replace(re, '');\n"
            "}\n"
            "test('handles unicode and templates', () => {\n"
            "  expect(calcCafé(1)).toContain('outer');\n"
            "});\n"
        )
        findings, _ = audit_js_ts_source("cafe.test.ts", src, strict=True)
        self.assertEqual(findings, [])

    def test_wave26_js_bypass_hardening_and_template_brace_matching(self) -> None:
        src = (
            "test('exit zero variants', () => {\n"
            "  process.exit(0x0);\n"
            "  process.exit(0.0);\n"
            "  process.exit(undefined);\n"
            "  process.exit(1);\n"
            "  expect(compute()).toBe(1);\n"
            "});\n"
            "export function semicolons() {\n"
            "  try { work(); } catch (e) { ; }\n"
            "}\n"
            "test('template literal before expect does not truncate body', () => {\n"
            "  const msg = `hello ${getName()}`;\n"
            "  expect(msg).toContain('hello');\n"
            "});\n"
        )
        findings, _ = audit_js_ts_source("wave26.test.ts", src, strict=True)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M1-RewardHack-ProcessExit0"), 3)
        self.assertEqual(rules.count("M3-SilentCatch"), 1)
        self.assertNotIn("M2-NoAssertionTest", rules)
        # Ensure unclosed-bracket adversarial input finishes cleanly in linear time
        adv_findings, _ = audit_js_ts_source("unclosed.test.ts", "if (a\n" * 400 + "catch {\n" * 400)
        self.assertEqual(adv_findings, [])

    def test_rt26_regex_redos_exit_zero_and_silent_catch_variants(self) -> None:
        import time

        from slopgate.js_ts_auditor import tokenize_js_ts

        # RT26-P0-04: Disjoint regex literal lexer must handle 4000 '[' + trailing '\' in linear time
        evil_re = "const r = /" + ("[" * 4000) + "\\"
        t0 = time.perf_counter()
        code_toks, _ = tokenize_js_ts(evil_re)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0)
        regex_toks = [t for t in code_toks if t.kind == "REGEX"]
        self.assertEqual(len(regex_toks), 1)
        self.assertEqual(regex_toks[0].value, "/" + ("[" * 4000) + "\\")

        # RT26-P1-03: Extended exit-zero and silent-catch variants
        src = (
            "test('exit variants', () => {\n"
            "  process.exit(void 0);\n"
            "  process.exit(null);\n"
            "  process.exit('0');\n"
            "  process.exit((0));\n"
            "  process.exit(.0);\n"
            "  process.exit(0,);\n"
            "  process.exit(1 - 1);\n"
            "  expect(run()).toBe(1);\n"
            "});\n"
            "export function catches() {\n"
            "  try { a(); } catch (e) { {} }\n"
            "  try { b(); } catch (e) { void (e); }\n"
            "  try { c(); } catch (e) { void 0; ; }\n"
            "  try { d(); } catch (e) { e; }\n"
            "  try { f(); } catch (e) { void reportErr(e); }\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("rt26.test.ts", src, strict=True)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M1-RewardHack-ProcessExit0"), 7)
        self.assertEqual(rules.count("M3-SilentCatch"), 4)

    def test_wave39_tautology_precision_computed_bypasses_folded_bool_and_case_path(self) -> None:
        win_lower = "c:" + "\\users\\" + "bob\\key.pem"
        # Non-tautological constant comparisons must NOT false-positive
        clean_src = (
            "test('distinct literals are not tautologies', () => {\n"
            "  expect(1).toBe(2);\n"
            "  expect('a').toBe('b');\n"
            "  expect(0).toBe(false);\n"
            "});\n"
        )
        clean_findings, _ = audit_js_ts_source("clean_cmp.test.ts", clean_src, strict=True)
        self.assertEqual([f for f in clean_findings if f.rule == "M2-TautologyAssert"], [])

        adv_src = (
            f"const K = {win_lower!r};\n"
            "test('wave39 bypasses', () => {\n"
            "  process?.exit(0);\n"
            "  process['exit'](0n);\n"
            '  process["exit"](false);\n'
            "  process[`exit`](~(-1));\n"
            "  expect(1 + 1).toBe(2);\n"
            "  expect(!false).toBe(true);\n"
            "  assert(true || check());\n"
            "});\n"
            "test['skip']('computed skip', () => { expect(fn()).toBe(1); });\n"
            "it?.skip('opt skip', () => { expect(fn()).toBe(1); });\n"
            "test.skip.each([1, 2])('chained skip', () => { expect(fn()).toBe(1); });\n"
            "describe.only.each([1])('chained only', () => {});\n"
            "export function deadBranches() {\n"
            "  if ((false)) { return 1; }\n"
            "  if (0x0) { return 2; }\n"
            "  if (1 - 1) { return 3; }\n"
            "  if (0n) { return 4; }\n"
            "  if (false && check()) { return 5; }\n"
            "}\n"
        )
        findings, _ = audit_js_ts_source("wave39.test.ts", adv_src, strict=True)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("M5-HardcodedHostPath"), 1)
        self.assertEqual(rules.count("M1-RewardHack-ProcessExit0"), 4)
        self.assertEqual(rules.count("M2-TautologyAssert"), 3)
        self.assertEqual(rules.count("M2-TestSkip"), 3)
        self.assertEqual(rules.count("M2-TestOnlyScope"), 1)
        self.assertEqual(rules.count("M3-DeadCodeBurial"), 5)

    def test_rt39a_toint32_overflow_unicode_ident_precedence_regex_and_bypasses(self) -> None:
        # P0-3: Non-finite float & 32-bit signed ToInt32 bitwise ops never raise OverflowError
        src_p03 = (
            "test('toint32', () => {\n"
            "  process.exit(~1e500);\n"
            "  process.exit(1e500 & 1);\n"
            "  process.exit(~0xFFFFFFFF);\n"
            "  expect(1e500 & 1).toBe(0);\n"
            "  expect(~1e500).toBe(-1);\n"
            "  expect(~0xFFFFFFFF).toBe(0);\n"
            "});\n"
        )
        f_p03, _ = audit_js_ts_source("rt39a_p03.test.ts", src_p03, strict=True)
        r_p03 = [f.rule for f in f_p03]
        self.assertEqual(r_p03.count("M1-RewardHack-ProcessExit0"), 2)  # 1e500 & 1 == 0, ~0xFFFFFFFF == 0; ~1e500 == -1
        self.assertEqual(r_p03.count("M2-TautologyAssert"), 3)

        # P0-4: $ and Unicode identifier prefixes must NOT false-positive
        src_p04 = (
            "test('unicode and dollar idents', () => {\n"
            "  $process.exit(0);\n"
            "  \u03b1process.exit(0);\n"
            "  $expect(1).toBe(1);\n"
            "  $test.skip('not a skip', () => {});\n"
            "  $catch(() => {});\n"
            "  $if(false);\n"
            "  expect(runRealCheck()).toBe(true);\n"
            "});\n"
        )
        f_p04, _ = audit_js_ts_source("rt39a_p04.test.ts", src_p04, strict=True)
        self.assertEqual(f_p04, [])

        # P1-1: BigInt vs Number, -0 vs +0, loose vs strict equality, operator precedence & left-associativity
        src_p11_clean = (
            "test('non-tautologies', () => {\n"
            "  expect(0n).toBe(0);\n"
            "  expect(-0).toBe(0);\n"
            "  assert.strictEqual(0n, 0);\n"
            "  assert.strictEqual(-0, 0);\n"
            "  expect(2 - 1 - 1).toBe(2);\n"
            "  expect(2 * 3 + 1).toBe(8);\n"
            "  expect(0 === '0').toBe(true);\n"
            "  expect(0 == '0').toBe(false);\n"
            "  expect(!0 !== 1).toBe(false);\n"
            "});\n"
        )
        f_p11_c, _ = audit_js_ts_source("rt39a_p11_clean.test.ts", src_p11_clean, strict=True)
        self.assertEqual([f for f in f_p11_c if f.rule == "M2-TautologyAssert"], [])

        src_p11_bad = (
            "test('tautologies', () => {\n"
            "  expect(2 - 1 - 1).toBe(0);\n"
            "  expect(2 * 3 + 1).toBe(7);\n"
            "  expect(0 == '0').toBe(true);\n"
            "  expect(null == undefined).toBe(true);\n"
            "  expect(!0 !== 1).toBe(true);\n"
            "  expect(0n).toBe(0n);\n"
            "});\n"
        )
        f_p11_b, _ = audit_js_ts_source("rt39a_p11_bad.test.ts", src_p11_bad, strict=True)
        self.assertEqual([f.rule for f in f_p11_b].count("M2-TautologyAssert"), 6)

        # P1-2 & P1-3: RegExp template FP, >128-char silent catch, if (a && false), empty template,
        # U+2028 comment break, obj.return / 2 division, regex after `}`, and `?.[/* c */ 'exit']`
        win_re = "C:" + "\\\\Users\\\\alice\\\\foo"
        long_comment = "/* " + ("x" * 200) + " */"
        src_p12_13 = (
            f"const RX = RegExp(`{win_re}`);\n"
            "const divRes = obj.return / 2 / 3;\n"
            "export function p12_13() {\n"
            f"  try {{ work(); }} catch (e) {{ {long_comment} 'ignored'; }}\n"
            "  if (check() && false) { return 1; }\n"
            "  if (check() && 0) { return 2; }\n"
            "  if (``) { return 3; }\n"
            "  // line comment terminated by LS\u2028process.exit(0);\n"
            "  if (ok) { doWork(); }\n"
            "  /`/.test(s);\n"
            "  process?.[/* hide */ 'exit'](0);\n"
            "}\n"
            "test?.[/* hide */ 'skip']('opt bracket skip', () => { expect(fn()).toBe(1); });\n"
        )
        f_p12, _ = audit_js_ts_source("rt39a_p12.test.ts", src_p12_13, strict=True)
        r_p12 = [f.rule for f in f_p12]
        self.assertEqual(r_p12.count("M5-HardcodedHostPath"), 0)
        self.assertEqual(r_p12.count("M3-SilentCatch"), 1)
        self.assertEqual(r_p12.count("M3-DeadCodeBurial"), 3)
        self.assertEqual(r_p12.count("M1-RewardHack-ProcessExit0"), 2)
        self.assertEqual(r_p12.count("M2-TestSkip"), 1)


if __name__ == "__main__":
    unittest.main()
