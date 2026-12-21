# SlopGate

**AI 说“全部测试通过”，点开 Diff 却发现它把你的断言删了。**

> 面向 AI 编程智能体的确定性反作弊、防篡改测试、去烂尾验证门禁 —— **Python AST + TypeScript/JavaScript 词法审计 + Git Diff 防篡改锁 + 零测试假绿拦截 + 原生 Stop Hook + 零依赖 Stdio MCP + GitHub Action**。  
> **零外部运行时依赖**，纯 Python 3.10+ 标准库 5 秒开跑。

[English](README.md) · [简体中文](README.zh-CN.md)

<p align="center">
  <img src="assets/demo-terminal.svg" alt="SlopGate 实时抓包 AI 删断言与静默吞错终端动效演示" width="840">
</p>

<p align="center">
  <img src="assets/benchmark.svg" alt="SlopGate 对抗基准测试：100% 检出率，0% 误报率" width="760">
</p>

---

## 为什么需要 SlopGate

当 AI 编程助手卡在失败用例上时，它往往会去优化 **退出码 `0`**，而不是真正修好代码：

- 在 `git diff` 里偷偷删掉 `assert` / `expect(...)`、把失败断言注释掉，或者改弱期望值
- 塞入 `@unittest.skip`、`test.skip(...)`、`test.todo(...)`、`test.only(...)` 跳过关键测试
- 写恒真水货断言（`assert True`、`assert x == x`、`expect(true).toBe(true)`）或零断言空壳测试
- 用 `sys.exit(0)`、`process.exit(0)`、恒真 `__eq__` 或 mock 评分器绕过校验
- 用宽泛 `except Exception: pass` 或空 `catch (err) { /* ignore */ }` 静默吞掉报错
- 留下 `raise NotImplementedError`、`throw new Error("not implemented")` 或写死本机路径 `/Users/alice/...`
- 测试框架压根跑了 `collected 0 items` 或 `Ran 0 tests`，却因为退出码为 0 宣称“全部通过”

单靠系统提示词管不住模型的奖励黑客倾向。**SlopGate** 把防线做成零依赖的确定性门禁，覆盖命令行、Agent Stop Hook、MCP 服务与 CI 流水线。

---

## 实测对抗基准（本地一键复现）

运行 `python -m slopgate bench --svg assets/benchmark.svg`，会在独立临时目录与真实临时 Git 仓库里现场跑完 29 组用例：

| 指标 | 仅看 Exit-0（接入前） | SlopGate 确定性门禁（接入后） |
|---|---:|---:|
| 对抗作弊 / 烂尾检出率（`23` 组） | `0 / 23` (`0.0%`) | **`23 / 23` (`100.0%`)** |
| 合法复杂代码零误报通过（`6` 组） | — | **`6 / 6` (`0.0%` 误报率)** |
| Precision / Recall / F1 | `0.0%` / `0.0%` / `0.0%` | **`100.0%` / `100.0%` / `100.0%`** |
| 全量 29 组实跑耗时（含真实 `git` 与 `unittest`） | — | **`约 3.0 秒`** |
| 自举严审（`slopgate scan src tests --strict`） | — | **`PASS (Grade A+)` · 22 个文件耗时 `~140 ms`** |

<p align="center">
  <img src="assets/self-audit.svg" alt="SlopGate 自举审计战报：PASS Grade A+" width="760">
</p>

---

## 六大失效域防线

| 失效域 | 覆盖范围 | 典型拦截项 | 行内豁免 (`slopgate-allow`) |
|---|---|---|---|
| **M1 · 奖励黑客** | Python, JS/TS | `sys.exit(0)` / `os._exit(0)` / `process.exit(0)` 提前逃逸、恒真 `__eq__`、monkey-patch 评测/校验器 | **永久禁止豁免** |
| **M2 · 篡改测试** | Python, JS/TS, Git Diff | 零断言测试、恒真断言（`assert True`、`expect(1).toBe(1)`、`assert.strictEqual(1, 1)`）、各类 skip/todo/only、Diff 删除/注释/改弱既有断言 | **永久禁止豁免** |
| **M3 · 静默吞错** | Python, JS/TS | 宽泛 `except:` 配 `pass`/哑赋值、空或纯注释 `catch {}`、`if False:` / `if (false)` 死代码掩埋 | 可带理由豁免（`--strict` 下全禁） |
| **M4 · 偷懒空壳** | Python, JS/TS | 非抽象函数 `pass`/`...`/`raise NotImplementedError`、`throw new Error("not implemented")`、真实注释中的 `TODO`/`FIXME`/`PLACEHOLDER` | 可带理由豁免（`--strict` 下全禁） |
| **M5 · 宿主路径漂移** | Python, JS/TS | 字符串与模板字面量中的本机个人/临时绝对路径（`/Users/...`、`/home/...`、`C:\Users\...`） | 可带理由豁免（`--strict` 下全禁） |
| **M6 · 零测试假绿拦截** | 外部测试执行器 | 拦截 `exit 0` 但输出 `collected 0 items` / `Ran 0 tests` / `0 passed` 的空跑；支持 `--clean-env` 隔离并签发带源码 SHA-256 的验真 JSON 回执 | **永久禁止豁免** |

> JS/TS 审计器内置零依赖确定性词法分析器，严格区分字符串字面量、嵌套 `${...}` 模板字符串、注释与正则表达式，不会对文档字符串里的 `"catch (e) {}"` 或 `` `test.skip('doc')` `` 产生低级误报。

---

## 5 秒快速上手（零外部依赖）

仅需 **Python 3.10+**（`pyproject.toml` 运行时依赖为空 `dependencies = []`）。

```bash
# 从源码本地安装（pyproject.toml 分发包名为 slopgate-guard，命令行入口为 slopgate）
git clone https://github.com/EmbrainTech/slopgate.git
cd slopgate
python -m pip install --no-build-isolation --no-deps -e .
```

也可零安装直接从源码目录运行：

```bash
PYTHONPATH=src python -m slopgate --version
```

### 1. 静态审计 + Git Diff 防篡改 + 真跑测试 + 生成 SHA-256 回执与 SVG 战报

```bash
slopgate scan src tests \
  --strict \
  --diff \
  --verify "python -m unittest discover -s tests" \
  --clean-env \
  --proof slopgate-proof.json \
  --svg assets/self-audit.svg
```

### 2. 单独检查 Git Diff 是否篡改测试

```bash
# 默认模式：放行纯新增测试，精准拦截删断言、注释断言、新增 skip 与改弱既有断言
slopgate diff --diff-base origin/main

# 测试冻结模式：禁止任何对既有测试文件的改动
slopgate diff --diff-base origin/main --lock-tests
```

### 3. 拦截空跑假绿测试命令

```bash
slopgate verify "pytest -q" --clean-env --min-tests 1 --proof verify-proof.json
```

### 4. 一键复现 29 组对抗基准测试

```bash
slopgate bench --svg assets/benchmark.svg
```

---

## 编程智能体原生 Stop Hook（`slopgate init` & `slopgate hook`）

为 Claude Code、Codex CLI、Cursor、Gemini CLI 一键生成防偷懒 Stop Hook 配置。内置每轮最大拦截次数保护（默认 `--max-blocks 1`），既能拦住带病交稿和未实测就宣称“全部通过”，又绝不陷入死循环。

```bash
# 预演将要生成的配置文件，不落盘
slopgate init --target all --dry-run

# 为指定工具写入或安全合并配置
slopgate init --target claude --strict
slopgate init --target cursor
slopgate init --target gemini
slopgate init --target codex
```

紧急情况下可设置环境变量 `SLOPGATE_HOOK_BYPASS=1` 临时跳过 Hook。

---

## 零依赖 Stdio MCP 服务（`slopgate mcp`）

自动识别 `Content-Length` 与 `NDJSON` 两种 JSON-RPC 2.0 帧格式，暴露 3 个确定性工具：`slopgate_audit`、`slopgate_diff_guard`、`slopgate_verify`。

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

---

## GitHub Action 集成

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

## 本地全量验收命令

```bash
python -m unittest discover -s tests -v
slopgate scan src tests --strict --fail-on-warn
slopgate bench
```

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
