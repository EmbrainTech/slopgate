# SlopGate

**你的 AI 编程助手说 `"All 47 tests passed."`。SlopGate 故意把你刚改的代码弄坏，当场拆穿它在演戏。**

面向 AI 编程智能体的 **Diff 级对抗破坏（变异测试）与防作弊验证门禁**。零第三方运行时依赖，纯 Python 3.10+ 标准库实现，原生支持 Python（`pytest`、`unittest`）与 JS/TS（`node --test`、`vitest`、`jest`）。

[English](README.md) · [简体中文](README.zh-CN.md)

<p align="center">
  <img src="assets/demo-terminal.svg" alt="SlopGate 破坏测试终端演示：掏空函数体后测试依然通过，当场抓出假测试" width="840">
</p>

---

## 为什么普通 Linter 拦不住今天的 AI 编程助手

2026 年的编码模型早就不会笨到只写 `assert True` 了。它们遇到难修的测试时，会写**看起来极其专业、但根本没测任何行为的“剧场测试”**：

- 把被测核心逻辑整个 `mock` / `patch` 掉，只断言 `.assert_called_once()`，从不验证真实返回值。
- 在 `git diff` 里悄悄把 `assert total == 95` 稀释成 `assert total is not None`，或把 `expect(res).toBe(95)` 改成 `expect(res).toBeDefined()`。
- 刷出 100% 行覆盖率，却不检查任何边界条件、权限分支和异常抛出。

静态检查工具（`ruff`、`eslint`）报 **0 错误**，测试命令返回 **退出码 0**。

**SlopGate 用 AI 无法靠话术蒙混过关的物理方式验证：** 它在隔离的临时影子沙盒里复制项目（**绝不改动你工作区的任何一个字节**），只针对你 `git diff` 里新写或改动的生产代码动手——第一步直接把改动函数的整个函数体掏空成 `return None`（**脑叶切除检查 `S1-LOBOTOMY`**），然后再跑一遍你的测试集。

如果函数体都被彻底掏空了，你的测试居然还能退出码 `0` 全绿，那这组测试就是纯纯的假测试。

---

## 快速开始（零依赖）

需要 **Python 3.10+**，不安装任何第三方依赖包（`dependencies = []`）。

```bash
# 直接从 GitHub 安装（暂未发布至 PyPI）
python -m pip install "git+https://github.com/EmbrainTech/slopgate.git"

# 或通过 uv 免安装直接试跑
uvx --from "git+https://github.com/EmbrainTech/slopgate.git" slopgate --version
```

### 1. 对当前 `git diff` 发动外科手术式破坏（核心武器）

```bash
# 只破坏 git diff 中新增/修改的生产代码行，在影子沙盒重跑测试
slopgate sabotage --diff --cmd "pytest -q"

# JS / TS 项目同样适用（node_modules 只读联结，不重复拷贝）
slopgate sabotage --diff --cmd "node --test"

# 极速 2 秒“脑叶切除”模式（仅掏空改动函数的函数体，适合 Stop Hook 高频拦截）
slopgate sabotage --diff --mode lobotomy --cmd "pytest -q"

# 指定单个文件并导出验尸 SVG 报告与 SHA-256 存证
slopgate sabotage src/billing.py --cmd "pytest -q" --svg autopsy.svg --proof sabotage.json
```

### 2. 把“敌对审讯官”接入 Claude Code / Codex / Cursor / Gemini CLI

接入 Stop Hook 后，AI 只要改完代码准备收工，SlopGate 就会先查静态作弊、再查测试断言稀释，最后**对刚改的函数做影子破坏测试**；一旦被掏空的函数仍然让测试通过，Hook 直接打回本次收工，并把存活的破坏 Diff 甩回给 AI，逼它补出真正能杀掉变异体的行为断言。

```bash
slopgate init --target claude --strict --sabotage-cmd "pytest -q"
slopgate init --target cursor --sabotage-cmd "npm test"
slopgate init --target all --dry-run
```

紧急放行可设环境变量 `SLOPGATE_HOOK_BYPASS=1`，内置单轮熔断（`--max-blocks 1`）防止智能体死循环。

---

## 真实自测结果（不玩自编 100% 跑分剧场）

我们直接拿 SlopGate 去破坏**自己仓库里**的 `src/slopgate/diff_guard.py`，当场抓出了重构遗留的 **3 个死函数**（`_has_head_commit`、`_collect_name_status`、`_collect_unified_diff`）——它们的函数体被整个替换成 `return None` 后，14 条 diff-guard 测试依然全绿（杀伤率 `81.2%`，13/16 击杀，3 处脑叶切除存活）：

<p align="center">
  <img src="assets/sabotage-autopsy.svg" alt="SlopGate 对自身 diff_guard.py 实跑破坏验尸报告：真实抓出 3 个脑叶切除存活函数" width="780">
</p>

本地一键复现完全相同的结果：

```bash
slopgate sabotage src/slopgate/diff_guard.py \
  --cmd "python -m unittest discover -s tests -p test_diff_guard.py" \
  --workers 4 --max-mutants 16
```

---

## 破坏引擎的核心机制

1. **只打 Diff，秒级收工。** 传统变异测试工具（`mutmut`、`Stryker`）扫全仓动辄半小时，根本塞不进 AI 编程循环。SlopGate 只锁定 `git diff` 改动行与未追踪的新增生产文件，单轮通常几秒完成。
2. **绝不污染真实工作区。** 所有变异均在临时影子沙盒内执行；`node_modules`、`.venv`、`venv`、`target`、`.tox` 通过 Windows 目录联结（Junction）或 POSIX 符号链接只读复用，清理时先解除联结再删临时目录；强制 `PYTHONDONTWRITEBYTECODE=1` 并将影子路径置顶 `PYTHONPATH`，防止旧 `.pyc` 或宿主 editable 安装串台。即便中途 `Ctrl-C` 或强杀，原仓库零改动。
3. **死循环自动击杀。** 若变异导致死循环，超过 `max(5s, 4 * 基线耗时 + 3s)` 即通过 Win32 Job Object / POSIX 进程组整体清理，记为 `TIMEOUT`（算作击杀）。
4. **7 类外科手术算子**（Python 用标准库 `ast` + UTF-8 字节偏移精确拼接并在执行前做语法预检；JS/TS 复用零依赖词法器，自动避开字符串、模板字面量、注释、正则与 TS 泛型尖括号）：

| 算子 | 破坏手法 | 专抓哪类假测试 |
|---|---|---|
| **`S1-LOBOTOMY`** | 整个函数/方法体替换为 `return None` / `pass` / `return undefined;` | 把被测函数 mock 空的假测试、死函数、纯冒烟调用 |
| **`S2-NEGATE-BRANCH`** | 把 `if cond:` 取反为 `if not (cond):` | 权限校验、异常分支从没走过的测试 |
| **`S3-BREAK-GUARD`** | 删除 `raise ...` / `throw ...;` | 只测正常路径、不测拒止/报错路径 |
| **`S4-FLIP-COMPARE`** | 翻转 `==`↔`!=`、`<`↔`>=`、`>`↔`<=`、`is`↔`is not`、`in`↔`not in`、`===`↔`!==` | 边界值与差一错误盲区 |
| **`S5-FLIP-LOGIC`** | 翻转 `and`↔`or`、`&&`↔`||`、`True`↔`False` | 复合条件只测了一半 |
| **`S6-DROP-RETURN`** | `return expr` → `return None` / `return undefined;` | 调了函数却不检查返回值 |
| **`S7-BREAK-ARITH`** | 非字符串表达式翻转 `+`↔`-`、`*`↔`/` | 只测 `is not None` 不测真实计算结果 |

个别不需要破坏的行可加注释 `# slopgate-no-sabotage` 或 `// slopgate-no-sabotage` 显式豁免。

---

## 配套防线：静态审计、Diff 断言锁、零测试拦截与 MCP

| 命令 | 作用 |
|---|---|
| `slopgate sabotage --diff --cmd "..."` | 影子沙盒 Diff 破坏测试（`S1`–`S7`），拦截脑叶切除存活与低杀伤率 |
| `slopgate diff --diff-base origin/main` | 拦截删断言、注释断言、加 `skip`/`only`，以及**断言稀释**（`== 42` 改成 `is not None`、`.toBe(42)` 改成 `.toBeDefined()`） |
| `slopgate scan src tests --strict` | 毫秒级静态扫描：`sys.exit(0)`/`process.exit(0)`、永真 `__eq__`、永真断言、零断言测试、**纯 Mock 剧场测试**（`M2-MockTheater`）、静默 `except`/`catch`、懒惰空壳、硬编码本机路径 |
| `slopgate verify "pytest -q" --clean-env` | 拦截跑出 `collected 0 items` / `Ran 0 tests` / `ℹ tests 0` 却返回 0 的假绿灯 |
| `slopgate mcp` | 零依赖 Stdio MCP 服务（默认开放只读审计与 Diff 锁；`slopgate_verify` 与 `slopgate_sabotage` 须显式传 `--allow-verify` 并锁定工作区根目录） |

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

## SlopGate 目前做不到什么（坦诚说明）

- **等价变异体客观存在。** 某些边界调整或日志/缓存分支被改写后对外行为确实等价，因此默认杀伤率门槛设为 `80%`（不是 100%），并支持按行注释 `slopgate-no-sabotage`。
- **慢测试或依赖外网的不稳定测试体验会变差。** 如果单次测试就要跑 30 秒，请把 `--cmd` 指向对应单元测试文件，或只开 `--mode lobotomy`。
- **当前仅支持 Python 与 JS/TS。** Python 基于标准库 `ast`，JS/TS 基于零依赖词法器（为避免破坏 TypeScript 泛型 `<T>`，暂不翻转裸 `<`/`>`）；暂未内置 Go/Rust 变异器。
- **MCP 命令执行默认关闭。** 出于安全考虑，`slopgate_verify` 和 `slopgate_sabotage` 必须由用户显式开启 `--allow-verify`（或 `SLOPGATE_ALLOW_VERIFY=1`）并限制在 `--allowed-root` 内执行。

---

## 本地开发与验收

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m slopgate scan src tests --strict --fail-on-warn
```

## 开源协议

MIT — 详见 [LICENSE](LICENSE)。
