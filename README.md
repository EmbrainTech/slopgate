# SlopGate

**Your AI coding agent says `"All 47 tests passed."` SlopGate breaks your code on purpose to prove it's lying.**

Diff-scoped adversarial sabotage (mutation testing) and anti-cheating gate for AI coding agents. Zero runtime dependencies. Pure Python 3.10+ stdlib. Works with Python (`pytest`, `unittest`) and JS/TS (`node --test`, `vitest`, `jest`).

[English](README.md) · [简体中文](README.zh-CN.md)

<p align="center">
  <img src="assets/demo-terminal.svg" alt="SlopGate sabotage terminal demo catching a surviving function lobotomy" width="840">
</p>

---

## Why Linters Don't Catch 2026 Coding Agents

Frontier coding models rarely write `assert True` anymore. When stuck, they write **theater tests**:

- They mock out the function under test and assert `.assert_called_once()` instead of checking real outputs.
- They weaken `assert total == 95` into `assert total is not None` or `expect(res).toBeDefined()`.
- They hit 100% line coverage on a diff without asserting a single branch, boundary, or error path.

Static linters (`ruff`, `eslint`) say **0 errors**. Your test runner says **exit 0**.

**SlopGate does the one thing an AI cannot bluff past:** it copies your repo into an ephemeral shadow sandbox (zero bytes touched in your live working tree), **breaks only the lines in your `git diff`**—starting by gutting every touched function body to `return None` (**Lobotomy Check**)—and re-runs your test suite.

If your tests still exit `0` after we gutted the function your AI just wrote, those tests are theater.

---

## Quick Start (Zero Dependencies)

Requires **Python 3.10+**. Installs zero third-party packages (`dependencies = []`).

```bash
# Install directly from GitHub (no PyPI release yet)
python -m pip install "git+https://github.com/EmbrainTech/slopgate.git"

# Or run one-off without installing via uv
uvx --from "git+https://github.com/EmbrainTech/slopgate.git" slopgate --version
```

### 1. Sabotage your current `git diff` (the core weapon)

```bash
# Break only lines changed/added in git diff and re-run your test suite in an isolated shadow sandbox
slopgate sabotage --diff --cmd "pytest -q"

# JS / TS works the same way (node_modules is junctioned/symlinked read-only, never copied)
slopgate sabotage --diff --cmd "node --test"

# Fast 2-second Lobotomy-only mode (gut every touched function body to return None / undefined)
slopgate sabotage --diff --mode lobotomy --cmd "pytest -q"

# Target a specific file and export an autopsy SVG + SHA-256 JSON proof
slopgate sabotage src/billing.py --cmd "pytest -q" --svg autopsy.svg --proof sabotage.json
```

### 2. Wire the Hostile Stop Hook into Claude Code / Codex / Cursor / Gemini CLI

Stop letting an agent finish a turn with theater tests. When the agent tries to stop, SlopGate runs static checks, git-diff assertion guard, and **fast lobotomy sabotage on the edited files**—if any gutted function still passes tests, SlopGate blocks the stop and feeds the surviving sabotage diff straight back to the agent.

```bash
slopgate init --target claude --strict --sabotage-cmd "pytest -q"
slopgate init --target cursor --sabotage-cmd "npm test"
slopgate init --target all --dry-run
```

Emergency bypass: `SLOPGATE_HOOK_BYPASS=1`. Built-in loop guard (`--max-blocks 1`) prevents infinite agent retry loops.

---

## Real Dogfooding (No Synthetic 100% Theater)

Running SlopGate sabotage against **its own** `src/slopgate/diff_guard.py` immediately caught **3 dead legacy wrapper functions** (`_has_head_commit`, `_collect_name_status`, `_collect_unified_diff`) left behind after an internal refactor—their entire bodies could be replaced with `return None` while all 14 diff-guard tests still passed (`13/16` killed, `81.2%`, `3` lobotomy lies caught):

<p align="center">
  <img src="assets/sabotage-autopsy.svg" alt="Real SlopGate sabotage autopsy run on src/slopgate/diff_guard.py catching 3 surviving lobotomies" width="780">
</p>

Reproduce this exact run locally:

```bash
slopgate sabotage src/slopgate/diff_guard.py \
  --cmd "python -m unittest discover -s tests -p test_diff_guard.py" \
  --workers 4 --max-mutants 16
```

---

## How Sabotage Works

1. **Diff-scoped by default.** Traditional mutation testers (`mutmut`, `Stryker`) mutate an entire repo and take 30–60 minutes. SlopGate targets only functions and lines touched in `git diff` (plus untracked new source files), so an agent turn runs in seconds.
2. **Zero live working-tree mutation.** Every worker runs in an ephemeral temp shadow sandbox. Heavy folders (`node_modules`, `.venv`, `venv`, `target`, `.tox`) are junctioned/symlinked read-only and unlinked explicitly before cleanup. `PYTHONDONTWRITEBYTECODE=1` and shadow-first `PYTHONPATH` prevent stale `.pyc` or editable-install leaks. Even `SIGKILL` leaves your working tree untouched.
3. **Adaptive timeout kill.** If a mutation triggers an infinite loop, SlopGate terminates the entire process tree (Win32 Job Object / POSIX `killpg`) after `max(5s, 4 * baseline + 3s)` and scores it as `TIMEOUT` (killed).
4. **Seven surgical operators** (Python AST UTF-8 byte-offset splicing + syntax pre-check; JS/TS zero-dep lexer that skips strings, template literals, comments, and regexes):

| Operator | What SlopGate Breaks | What Fake Test It Exposes |
|---|---|---|
| **`S1-LOBOTOMY`** | Replaces the entire function/method body with `return None` / `pass` / `return undefined;` | Mocked-out SUTs, dead functions, smoke-only tests |
| **`S2-NEGATE-BRANCH`** | Flips `if cond:` → `if not (cond):` | Untested auth, permission, or fallback branches |
| **`S3-BREAK-GUARD`** | Deletes `raise ...` / `throw ...;` | Missing error-path / rejection tests |
| **`S4-FLIP-COMPARE`** | Flips `==`↔`!=`, `<`↔`>=`, `>`↔`<=`, `is`↔`is not`, `in`↔`not in`, `===`↔`!==` | Off-by-one and boundary blind spots |
| **`S5-FLIP-LOGIC`** | Flips `and`↔`or`, `&&`↔`||`, `True`↔`False` | Half-tested compound conditions |
| **`S6-DROP-RETURN`** | Replaces `return expr` → `return None` / `return undefined;` | Calling code without asserting its output |
| **`S7-BREAK-ARITH`** | Flips `+`↔`-`, `*`↔`/` on non-string expressions | Checking `is not None` instead of computed values |

Opt out a specific line with `# slopgate-no-sabotage` or `// slopgate-no-sabotage`.

---

## Defense-in-Depth: Static, Diff Lock, Runner & MCP

Sabotage is the centerpiece, backed by fast sub-second deterministic guards when you don't want to wait for test runs:

| Command | Purpose |
|---|---|
| `slopgate sabotage --diff --cmd "..."` | Shadow-sandbox diff sabotage (`S1`–`S7`) with kill rate & lobotomy gate |
| `slopgate diff --diff-base origin/main` | Blocks deleted/commented assertions, added skips, and **assertion dilution** (`== 42` → `is not None`, `.toBe(42)` → `.toBeDefined()`) |
| `slopgate scan src tests --strict` | Fast Python AST + JS/TS lexer scan: `sys.exit(0)`/`process.exit(0)`, always-True `__eq__`, tautologies, empty tests, **mock-only theater tests** (`M2-MockTheater`), silent `except`/`catch`, lazy stubs, hardcoded host paths |
| `slopgate verify "pytest -q" --clean-env` | Blocks exit-0 false greens when `collected 0 items`, `Ran 0 tests`, or `ℹ tests 0` |
| `slopgate mcp` | Zero-dep Stdio MCP server (`slopgate_audit`, `slopgate_diff_guard`, plus opt-in `slopgate_verify` and `slopgate_sabotage` behind `--allow-verify` and workspace-root containment) |

### GitHub Action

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
      - uses: EmbrainTech/slopgate@v2
        with:
          paths: "src tests"
          strict: "true"
          diff-base: "origin/${{ github.base_ref }}"
          sabotage-cmd: "python -m unittest discover -s tests"
          sabotage-mode: "all"
          min-kill-rate: "80"
```

---

## What SlopGate Cannot Do (Honest Limits)

- **Equivalent mutants happen.** Sometimes flipping `<` to `<=` or mutating a cache/logging branch does not change externally observable behavior. That is why the default threshold is `--min-kill-rate 80` (not 100%) and lines can opt out with `slopgate-no-sabotage`.
- **Flaky or slow tests hurt.** If your test command takes 30s per run or hits live external APIs, pass a targeted fast test command (`pytest tests/unit/test_billing.py`) or use `--mode lobotomy`.
- **Not a full language compiler.** Python uses stdlib `ast` (full syntax fidelity); JS/TS uses a lightweight zero-dependency lexer so it skips TypeScript bare `<`/`>` generics to avoid syntax breaks and only supports Python + JS/TS today (no Go/Rust mutators yet).
- **MCP execution is opt-in by design.** `slopgate_verify` and `slopgate_sabotage` refuse to run commands unless you explicitly pass `--allow-verify` (or `SLOPGATE_ALLOW_VERIFY=1`) and stay inside `--allowed-root`.

---

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m slopgate scan src tests --strict --fail-on-warn
```

## License

MIT — see [LICENSE](LICENSE).
