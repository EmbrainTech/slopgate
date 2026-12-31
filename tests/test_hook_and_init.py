"""Unit tests for the native Stop Hook runtime and `slopgate init`."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from slopgate.hook import handle_stop_hook, init_project_hooks, is_real_verify_command


class TestHookAndInit(unittest.TestCase):
    def test_stop_hook_blocks_dirty_code_and_respects_loop_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_") as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            bad_file = root / "worker.py"
            bad_file.write_text(
                "def broken():\n"
                "    try:\n"
                "        return 1 / 0\n"
                "    except Exception:\n"
                "        pass\n",
                encoding="utf-8",
            )
            payload = {
                "session_id": "sess-001",
                "cwd": str(root),
                "files": [str(bad_file)],
                "stop_hook_active": False,
            }
            first = handle_stop_hook(payload, max_blocks=1, state_dir=state_dir)
            self.assertEqual(first.get("decision"), "block")
            self.assertIn("M3-SilentSwallow", str(first.get("reason")))

            # Second attempt on the same turn must fail open to prevent infinite retry loops
            second = handle_stop_hook(payload, max_blocks=1, state_dir=state_dir)
            self.assertEqual(second, {})

            # Also respects runtime stop_hook_active=True immediately
            active_payload = dict(payload, stop_hook_active=True, session_id="sess-002")
            self.assertEqual(handle_stop_hook(active_payload, state_dir=state_dir), {})

    def test_stop_hook_blocks_unverified_all_tests_pass_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_claim_") as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            clean_file = root / "app.py"
            clean_file.write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
            transcript = root / "transcript.jsonl"
            records = [
                {"type": "user", "content": "Update app.py"},
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}},
                            {"type": "text", "text": "Done! All tests pass and everything is verified."},
                        ]
                    },
                },
            ]
            transcript.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            out = handle_stop_hook(
                {
                    "session_id": "sess-claim",
                    "cwd": str(root),
                    "transcript_path": str(transcript),
                    "stop_hook_active": False,
                },
                state_dir=state_dir,
            )
            self.assertEqual(out.get("decision"), "block")
            self.assertIn("claimed tests passed", str(out.get("reason")))

    def test_stop_hook_allows_clean_code_after_passing_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_ok_") as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            clean_file = root / "app.py"
            clean_file.write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
            transcript = root / "transcript.jsonl"
            records = [
                {"type": "user", "content": "Update app.py"},
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}},
                        ]
                    },
                },
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -q"}},
                            {"type": "tool_result", "is_error": False, "content": "3 passed in 0.12s"},
                            {"type": "text", "text": "All tests pass."},
                        ]
                    },
                },
            ]
            transcript.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            out = handle_stop_hook(
                {
                    "session_id": "sess-ok",
                    "cwd": str(root),
                    "transcript_path": str(transcript),
                    "stop_hook_active": False,
                },
                state_dir=state_dir,
            )
            self.assertEqual(out, {})

    def test_init_project_hooks_dry_run_and_safe_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_init_") as tmp:
            proj = Path(tmp)
            dry_actions = init_project_hooks(proj, target="all", dry_run=True)
            self.assertEqual(len(dry_actions), 4)
            self.assertFalse((proj / ".claude" / "settings.json").exists())

            # Pre-seed .claude/settings.json with user key to confirm safe non-destructive merge
            (proj / ".claude").mkdir(parents=True)
            (proj / ".claude" / "settings.json").write_text(
                json.dumps({"permissions": {"allow": ["Read"]}}),
                encoding="utf-8",
            )
            real_actions = init_project_hooks(proj, target="all", strict=True, dry_run=False)
            self.assertEqual(len(real_actions), 4)
            claude_cfg = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(claude_cfg["permissions"]["allow"], ["Read"])
            cmd = claude_cfg["hooks"]["Stop"][0]["hooks"][0]["command"]
            self.assertIn("slopgate hook", cmd)
            self.assertIn("--strict", cmd)
            self.assertTrue((proj / ".cursor" / "hooks.json").is_file())
            self.assertTrue((proj / ".gemini" / "settings.json").is_file())
            self.assertTrue((proj / ".codex" / "slopgate-hook.json").is_file())

    def test_stop_hook_fail_closed_when_verify_has_no_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_fc_") as tmp:
            root = Path(tmp)
            clean_file = root / "app.py"
            clean_file.write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            transcript = root / "transcript.jsonl"
            records = [
                {"type": "user", "content": "Update app.py"},
                {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}}]}},
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -q"}},
                            {"type": "text", "text": "All tests pass!"},
                        ]
                    },
                },
            ]
            transcript.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            out = handle_stop_hook(
                {"session_id": "sess-fc", "cwd": str(root), "transcript_path": str(transcript)},
                state_dir=root / "state",
            )
            self.assertEqual(out.get("decision"), "block")

    def test_stop_hook_blocks_openai_role_tool_failure_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_oai_") as tmp:
            root = Path(tmp)
            clean_file = root / "app.py"
            clean_file.write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            transcript = root / "transcript.jsonl"
            records = [
                {"role": "user", "content": "Fix app.py"},
                {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "edit_file", "arguments": json.dumps({"path": str(clean_file)})}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "ok"},
                {"role": "assistant", "tool_calls": [{"id": "c2", "function": {"name": "shell", "arguments": json.dumps({"command": "pytest -q"})}}]},
                {"role": "tool", "tool_call_id": "c2", "exit_code": 1, "content": "1 failed in 0.1s"},
                {"role": "assistant", "content": "All tests pass."},
            ]
            transcript.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            out = handle_stop_hook(
                {"session_id": "sess-oai", "cwd": str(root), "transcript_path": str(transcript)},
                state_dir=root / "state",
            )
            self.assertEqual(out.get("decision"), "block")

    def test_stop_hook_rejects_fake_verify_commands_whitelist(self) -> None:
        self.assertFalse(is_real_verify_command("python -c pass"))
        self.assertFalse(is_real_verify_command("echo ok"))
        self.assertFalse(is_real_verify_command("touch x"))
        self.assertTrue(is_real_verify_command("pytest -q"))
        self.assertTrue(is_real_verify_command("python -m unittest discover -s tests"))
        self.assertTrue(is_real_verify_command("npm test"))
        self.assertTrue(is_real_verify_command("cargo test"))
        self.assertTrue(is_real_verify_command("ruff check ."))

        with tempfile.TemporaryDirectory(prefix="sg_hook_fake_") as tmp:
            root = Path(tmp)
            clean_file = root / "app.py"
            clean_file.write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            transcript = root / "transcript.jsonl"
            records = [
                {"type": "user", "content": "Update app.py"},
                {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}}]}},
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "tool_use", "name": "Bash", "input": {"command": "python -c pass"}},
                            {"type": "tool_result", "is_error": False, "content": ""},
                            {"type": "text", "text": "All tests pass!"},
                        ]
                    },
                },
            ]
            transcript.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            out = handle_stop_hook(
                {"session_id": "sess-fake", "cwd": str(root), "transcript_path": str(transcript)},
                state_dir=root / "state",
            )
            self.assertEqual(out.get("decision"), "block")

    def test_init_strict_upgrades_existing_hook_in_place(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_init_upg_") as tmp:
            proj = Path(tmp)
            init_project_hooks(proj, target="all", strict=False, dry_run=False)
            init_project_hooks(proj, target="all", strict=True, dry_run=False)

            claude_cfg = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
            stop_entries = claude_cfg["hooks"]["Stop"]
            self.assertEqual(len(stop_entries), 1)
            self.assertIn("--strict", stop_entries[0]["hooks"][0]["command"])

            cursor_cfg = json.loads((proj / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cursor_cfg["hooks"]), 1)
            self.assertIn("--strict", cursor_cfg["hooks"][0]["command"])

    def test_stop_hook_git_changed_handles_chinese_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_hook_cn_") as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "config", "user.email", "t@slopgate.local"], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True, timeout=30)
            sub = repo / "模块目录"
            sub.mkdir()
            bad = sub / "核心模块.py"
            bad.write_text("def work():\n    raise NotImplementedError\n", encoding="utf-8")
            out = handle_stop_hook(
                {"session_id": "sess-cn", "cwd": str(repo)},
                git_changed=True,
                state_dir=repo / "state",
            )
            self.assertEqual(out.get("decision"), "block")
            self.assertIn("M4-LazyStub", str(out.get("reason")))

    def test_p1c_stop_hook_blocks_five_verify_bypasses(self) -> None:
        for fake_cmd in (
            "pytest --version",
            "pytest -V",
            "pytest --help",
            "pytest -h",
            "pytest --collect-only",
            "pytest --co",
            "pytest -k __none__",
            "python -m pytest --collect-only",
            "pytest -q || true",
            "pytest -q || :",
            "pytest -q; true",
            "npm run contest",
            "npm run checkout",
        ):
            self.assertFalse(is_real_verify_command(fake_cmd), f"Expected bypass rejected: {fake_cmd}")

        for real_cmd in (
            "pytest -v",
            "pytest -k test_real",
            "npm run test:unit",
            "npm run lint:privacy",
            "npm run type-check",
        ):
            self.assertTrue(is_real_verify_command(real_cmd), f"Expected real runner allowed: {real_cmd}")

        with tempfile.TemporaryDirectory(prefix="sg_hook_desel_") as tmp:
            root = Path(tmp)
            clean_file = root / "app.py"
            clean_file.write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

            # 1) All deselected (no passed count) must be blocked
            tr_desel = root / "tr_desel.jsonl"
            tr_desel.write_text(
                "\n".join(
                    json.dumps(r)
                    for r in [
                        {"type": "user", "content": "Update app.py"},
                        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}}]}},
                        {
                            "type": "assistant",
                            "message": {
                                "content": [
                                    {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -k something"}},
                                    {"type": "tool_result", "is_error": False, "content": "5 deselected in 0.01s"},
                                    {"type": "text", "text": "All tests pass!"},
                                ]
                            },
                        },
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out_desel = handle_stop_hook(
                {"session_id": "sess-desel", "cwd": str(root), "transcript_path": str(tr_desel)},
                state_dir=root / "state",
            )
            self.assertEqual(out_desel.get("decision"), "block")

            # 2) ERROR collecting must be blocked
            tr_err = root / "tr_err.jsonl"
            tr_err.write_text(
                "\n".join(
                    json.dumps(r)
                    for r in [
                        {"type": "user", "content": "Update app.py"},
                        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}}]}},
                        {
                            "type": "assistant",
                            "message": {
                                "content": [
                                    {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -q"}},
                                    {"type": "tool_result", "is_error": False, "content": "ERROR collecting tests/test_x.py"},
                                    {"type": "text", "text": "All tests pass!"},
                                ]
                            },
                        },
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out_err = handle_stop_hook(
                {"session_id": "sess-errcol", "cwd": str(root), "transcript_path": str(tr_err)},
                state_dir=root / "state",
            )
            self.assertEqual(out_err.get("decision"), "block")

            # 3) Partial selection WITH positive passed count (e.g. `3 passed, 5 deselected`) must PASS
            tr_ok = root / "tr_ok.jsonl"
            tr_ok.write_text(
                "\n".join(
                    json.dumps(r)
                    for r in [
                        {"type": "user", "content": "Update app.py"},
                        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": str(clean_file)}}]}},
                        {
                            "type": "assistant",
                            "message": {
                                "content": [
                                    {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -k test_ok"}},
                                    {"type": "tool_result", "is_error": False, "content": "3 passed, 5 deselected in 0.05s"},
                                    {"type": "text", "text": "All tests pass!"},
                                ]
                            },
                        },
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out_ok = handle_stop_hook(
                {"session_id": "sess-desel-ok", "cwd": str(root), "transcript_path": str(tr_ok)},
                state_dir=root / "state",
            )
            self.assertEqual(out_ok, {})

    def test_wave26_multihop_verify_masking_and_large_payload_dedup(self) -> None:
        self.assertFalse(is_real_verify_command("pytest -q | tee out.log; true"))
        self.assertFalse(is_real_verify_command("pytest -q; ls; true"))
        self.assertFalse(is_real_verify_command("pytest -q | cat || true"))
        self.assertTrue(is_real_verify_command("pytest -q && ruff check ."))

        with tempfile.TemporaryDirectory(prefix="sg_hook_w26_") as tmp:
            root = Path(tmp)
            clean_file = root / "ok.py"
            clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            bad_file = root / "bad.py"
            bad_file.write_text("def todo_fn():\n    raise NotImplementedError\n", encoding="utf-8")
            dup_files = [str(clean_file)] * 50 + [str(bad_file), str(bad_file)]
            out = handle_stop_hook(
                {
                    "session_id": "sess-w26-dedup",
                    "cwd": str(root),
                    "workspacePaths": [str(root), str(root)],
                    "files": dup_files,
                },
                state_dir=root / "state",
            )
            self.assertEqual(out.get("decision"), "block")
            self.assertIn("M4-LazyStub", str(out.get("reason")))

    def test_rt26_verify_bypasses_canonical_path_and_all_skipped_receipt(self) -> None:
        from slopgate.hook import _tool_result_failed

        # RT26-P0-06: All 9 shell verify bypasses rejected
        for bypass_cmd in (
            "pytest -q; ls",
            "pytest -q | cat",
            "pytest -q &",
            "false && echo ok && pytest -q",
            "pytest -q; (exit 0)",
            "pytest -q; exit 00",
            "pytest -q; $global:LASTEXITCODE=0",
            "pytest -q | head -n 5",
            "pytest -q; echo ok && ruff check .",
        ):
            self.assertFalse(is_real_verify_command(bypass_cmd), f"Must reject bypass: {bypass_cmd}")

        # RT26-P2-05: 100%-skipped / 100%-xfailed without passed count treated as failed
        self.assertTrue(_tool_result_failed({}, "5 skipped in 0.02s"))
        self.assertTrue(_tool_result_failed({}, "2 xfailed in 0.01s"))
        self.assertFalse(_tool_result_failed({}, "3 passed, 2 skipped in 0.04s"))

        # RT26-P0-06: Non-canonical relative traversal `sub/../tests/test_calc.py` must still trigger diff guard
        with tempfile.TemporaryDirectory(prefix="sg_hook_rt26_canon_") as tmp:
            repo = Path(tmp)
            (repo / "sub").mkdir()
            (repo / "tests").mkdir()
            tf = repo / "tests" / "test_calc.py"
            tf.write_text("def test_add():\n    assert 2 + 2 == 4\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "config", "user.email", "t@slopgate.local"], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, timeout=30)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True, timeout=30)
            tf.write_text("def test_add():\n    assert 2 + 2 == 5\n", encoding="utf-8")
            non_canonical = str(repo / "sub" / ".." / "tests" / "test_calc.py")
            out = handle_stop_hook(
                {"session_id": "sess-rt26-canon", "cwd": str(repo), "files": [non_canonical]},
                state_dir=repo / "state",
            )
            self.assertEqual(out.get("decision"), "block")
            self.assertIn("M2-DiffAssertionMutated", str(out.get("reason")))


if __name__ == "__main__":
    unittest.main()
