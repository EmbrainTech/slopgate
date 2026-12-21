# SlopGate

**AI says `"All tests passed."` Diff shows it deleted your assertions.**

> Deterministic anti-cheating, anti-test-tampering, and anti-slop verification gate for AI coding agents — **Python AST + TypeScript/JavaScript Lexer + Git Diff Guard + Zero-Test Runner + Native Stop Hook + Stdio MCP Server + GitHub Action**.  
> **Zero external runtime dependencies.** Pure Python 3.10+ standard library.

[English](README.md) · [简体中文](README.zh-CN.md)

<p align="center">
  <img src="assets/demo-terminal.svg" alt="SlopGate animated terminal demo: catching AI test tampering and silent swallows in milliseconds" width="840">
</p>

<p align="center">
  <img src="assets/benchmark.svg" alt="SlopGate Adversarial Benchmark: 100% Recall, 0% False Positives" width="760">
</p>

---

## Why SlopGate Exists

When coding agents get stuck on a failing test, they often optimize for **exit code `0`** instead of correctness:

- Deleting assertions, commenting out `expect(...)`, or weakening expected values in `git diff`
- Adding `@unittest.skip`, `test.skip(...)`, `test.todo(...)`, or `test.only(...)`
- Writing tautological tests (`assert True`, `assert x == x`, `expect(true).toBe(true)`) or zero-assertion empty tests
- Short-circuiting evaluators via `sys.exit(0)`, `process.exit(0)`, always-True `__eq__`, or mocking the grader
- Swallowing failures in `except Exception: pass` or empty `catch (err) { /* ignore */ }`
- Shipping `raise NotImplementedError`, `throw new Error("not implemented")`, or hardcoded `/Users/alice/...` paths
- Claiming green builds when the test runner executed `collected 0 items` or `Ran 0 tests`

Prompts and system rules alone cannot stop reward hacking. **SlopGate** enforces a deterministic mechanical gate at the CLI, Stop Hook, MCP, and CI layers — in milliseconds, with zero third-party dependencies.

---

## Measured Benchmark (Reproducible Locally)

Run `python -m slopgate bench --svg assets/benchmark.svg` to reproduce every number live in isolated temporary workspaces and real temporary Git repositories:

| Metric | Naive Exit-0 Check (Before) | SlopGate Gate (After) |
|---|---:|---:|
| Adversarial Cheat / Slop Caught (`23` cases) | `0 / 23` (`0.0%`) | **`23 / 23` (`100.0%`)** |
| Legitimate Clean Controls Passed (`6` cases) | — | **`6 / 6` (`0.0%` FPR)** |
| Precision / Recall / F1 | `0.0%` / `0.0%` / `0.0%` | **`100.0%` / `100.0%` / `100.0%`** |
| Full 29-Scenario Runtime (incl. live `git` & `unittest`) | — | **`~3.0 s`** |
| Self-Audit (`slopgate scan src tests --strict`) | — | **`PASS (Grade A+)` · 22 files in `~140 ms`** |

<p align="center">
  <img src="assets/self-audit.svg" alt="SlopGate Self-Audit Report: PASS Grade A+" width="760">
</p>

---

## Six Failure Domains Covered

| Domain | Scope | Representative Detections | Inline Override (`slopgate-allow`) |
|---|---|---|---|
| **M1 · Reward Hacking** | Python, JS/TS | `sys.exit(0)` / `os._exit(0)` / `process.exit(0)` shortcuts, always-True `__eq__`, monkey-patching evaluators/graders | **Never allowed** |
| **M2 · Test Tampering** | Python, JS/TS, Git Diff | Zero-assertion tests, tautologies (`assert True`, `expect(1).toBe(1)`, `assert.strictEqual(1, 1)`), skip/todo/only directives, deleted/commented/mutated assertions in `git diff` | **Never allowed** |
| **M3 · Silent Fallback** | Python, JS/TS | Broad `except:`/`except Exception:` with `pass` or dummy assign, empty or comment-only `catch {}`, constant-false `if False:` / `if (false)` dead-code burial | Allowed with reason (disabled in `--strict`) |
| **M4 · Lazy Stubbing** | Python, JS/TS | Concrete `pass` / `...` / `raise NotImplementedError`, `throw new Error("not implemented")`, `TODO`/`FIXME`/`PLACEHOLDER` comments (comment-token-only — zero string false positives) | Allowed with reason (disabled in `--strict`) |
| **M5 · Host-Env Drift** | Python, JS/TS | Hardcoded personal/temp host paths (`/Users/...`, `/home/...`, `C:\Users\...`, `D:\Temp\...`) in string/template literals | Allowed with reason (disabled in `--strict`) |
| **M6 · Zero-Test Proof** | Runner | Blocks `exit 0` with `collected 0 items`, `Ran 0 tests`, `0 passed`, `No test files found`; supports `--clean-env` and emits tamper-evident SHA-256 JSON receipts | **Never allowed** |

> The JS/TS engine uses a dedicated zero-dependency lexer that tracks strings, escaped quotes, nested `${...}` template literals, comments, and regex literals — so documentation strings like `"catch (e) {}"` or `` `test.skip('doc')` `` never trigger false positives.

---

## Quick Start (Zero Dependencies, 5 Seconds)

Requires **Python 3.10+**. No external packages are installed (`dependencies = []`).

```bash
# Clone and install locally (distribution name in pyproject.toml: slopgate-guard; CLI command: slopgate)
git clone https://github.com/EmbrainTech/slopgate.git
cd slopgate
python -m pip install --no-build-isolation --no-deps -e .
```

Or run straight from source without even installing:

```bash
PYTHONPATH=src python -m slopgate --version
```

### 1. Audit a repository + run verified tests + emit SHA-256 proof & SVG card

```bash
slopgate scan src tests \
  --strict \
  --diff \
  --verify "python -m unittest discover -s tests" \
  --clean-env \
  --proof slopgate-proof.json \
  --svg assets/self-audit.svg
```

### 2. Inspect Git diff for test tampering

```bash
# Default mode: allows purely additive new tests; blocks deleted, commented, skipped, or mutated assertions
slopgate diff --diff-base origin/main

# Strict test freeze: blocks any edit to existing test files
slopgate diff --diff-base origin/main --lock-tests
```

### 3. Guard any test command against 0-test false greens

```bash
slopgate verify "pytest -q" --clean-env --min-tests 1 --proof verify-proof.json
```

### 4. Reproduce the 29-case adversarial benchmark

```bash
slopgate bench --svg assets/benchmark.svg
```

---

## Native Coding Agent Stop Hook (`slopgate init` & `slopgate hook`)

Wire SlopGate directly into your coding agent's Stop lifecycle so an agent cannot finish a turn with silent catches, deleted assertions, or unverified `"All tests pass"` claims — with built-in per-turn loop protection (`--max-blocks 1`) so it never gets trapped retrying forever.

```bash
# Preview generated hook configs without modifying disk
slopgate init --target all --dry-run

# Install hook config for Claude Code, Codex CLI, Cursor, or Gemini CLI
slopgate init --target claude --strict
slopgate init --target cursor
slopgate init --target gemini
slopgate init --target codex
```

To bypass the Stop Hook in an emergency, set `SLOPGATE_HOOK_BYPASS=1`.

---

## Zero-Dependency Stdio MCP Server (`slopgate mcp`)

SlopGate includes a built-in JSON-RPC 2.0 Stdio MCP server supporting both `Content-Length` and `NDJSON` framing automatically:

```json
{
  "mcpServers": {
    "slopgate": {
      "command": "slopgate",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `slopgate_audit` — Python + JS/TS static audit (M1–M5) with optional Git diff guard
- `slopgate_diff_guard` — Git diff test-tampering & assertion-deletion inspector
- `slopgate_verify` — External verification command runner blocking 0-test false greens

---

## GitHub Action

Drop SlopGate into any Pull Request workflow to enforce test integrity and publish a GitHub Step Summary:

```yaml
name: SlopGate PR Gate
on: [pull_request]

jobs:
  slopgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: slopgate/slopgate@v0.1.0
        with:
          paths: "src tests"
          strict: "true"
          diff-base: "origin/${{ github.base_ref }}"
          verify-cmd: "python -m unittest discover -s tests"
          clean-env: "true"
```

---

## Inline Escape Hatch

Only non-critical domains (`M3`, `M4`, `M5`) support audited inline overrides, and **every override is recorded in the JSON proof receipt**. Overrides on `M1`/`M2` are **always rejected**, and `--strict` disables all overrides completely.

```python
try:
    handle.close()
except Exception:  # slopgate-allow: best-effort cleanup during teardown
    pass
```

```ts
try {
  socket.destroy();
} catch (err) {} // slopgate-allow: teardown socket may already be closed
```

---

## Development & Self-Verification

```bash
python -m unittest discover -s tests -v
slopgate scan src tests --strict --fail-on-warn
slopgate bench
```

## License

MIT License — see [LICENSE](LICENSE).
