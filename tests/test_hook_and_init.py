"""Unit tests for the native Stop Hook runtime and `slopgate init`."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from slopgate.hook import handle_stop_hook, init_project_hooks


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


if __name__ == "__main__":
    unittest.main()
