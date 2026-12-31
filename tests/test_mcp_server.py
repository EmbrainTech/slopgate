"""Unit tests for the zero-dependency Stdio MCP Server (Content-Length & NDJSON dual framing)."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from slopgate import mcp_server
from slopgate.mcp_server import handle_rpc_message, read_framed_message, serve_stdio


def _encode_content_length(payload: dict) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw


class TestMcpServer(unittest.TestCase):
    def test_content_length_framing_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_cl_") as tmp:
            sample = Path(tmp) / "bad.py"
            sample.write_text("def stub():\n    raise NotImplementedError()\n", encoding="utf-8")

            req_stream = io.BytesIO(
                _encode_content_length({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + _encode_content_length({"jsonrpc": "2.0", "method": "notifications/initialized"})
                + _encode_content_length({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                + _encode_content_length(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "slopgate_audit", "arguments": {"path": str(sample)}},
                    }
                )
            )
            resp_stream = io.BytesIO()
            rc = serve_stdio(req_stream, resp_stream, allowed_roots=[Path(tmp)])
            self.assertEqual(rc, 0)

            resp_stream.seek(0)
            replies = []
            while True:
                body, framing = read_framed_message(resp_stream)
                if body is None:
                    break
                self.assertEqual(framing, "content-length")
                replies.append(json.loads(body.decode("utf-8")))

            self.assertEqual(len(replies), 3)
            self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "slopgate")
            tool_names = [t["name"] for t in replies[1]["result"]["tools"]]
            self.assertEqual(
                tool_names,
                ["slopgate_audit", "slopgate_diff_guard", "slopgate_verify", "slopgate_sabotage"],
            )
            audit_payload = replies[2]["result"]["structuredContent"]
            self.assertEqual(audit_payload["verdict"], "FAIL")
            self.assertEqual(audit_payload["findings"][0]["rule"], "M4-LazyStub")

    def test_ndjson_framing_and_verify_tool(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_nd_") as tmp:
            cdir = Path(tmp)
            (cdir / "test_one.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_val(self):\n"
                "        self.assertEqual(3 * 4, 12)\n",
                encoding="utf-8",
            )
            cmd = f'"{sys.executable}" -m unittest discover -s . -p "test_*.py"'
            lines = [
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {"cmd": cmd, "cwd": str(cdir), "clean_env": True},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "slopgate_diff_guard", "arguments": {"repo_path": str(cdir)}},
                },
            ]
            req_stream = io.BytesIO(("\n".join(json.dumps(x) for x in lines) + "\n").encode("utf-8"))
            resp_stream = io.BytesIO()
            rc = serve_stdio(req_stream, resp_stream, allow_verify=True, allowed_roots=[cdir])
            self.assertEqual(rc, 0)

            out_lines = [ln for ln in resp_stream.getvalue().decode("utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(out_lines), 3)
            r_ping = json.loads(out_lines[0])
            r_verify = json.loads(out_lines[1])
            r_diff = json.loads(out_lines[2])
            self.assertEqual(r_ping["result"], {})
            self.assertEqual(r_verify["result"]["structuredContent"]["verdict"], "PASS")
            self.assertEqual(r_diff["result"]["structuredContent"]["verdict"], "PASS")

    def test_unknown_method_returns_jsonrpc_error(self) -> None:
        err = handle_rpc_message({"jsonrpc": "2.0", "id": 99, "method": "unknown/op"})
        assert err is not None
        self.assertEqual(err["error"]["code"], -32601)

    def test_verify_disabled_by_default_and_enabled_via_env(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_optin_") as tmp:
            cdir = Path(tmp)
            (cdir / "test_ok.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_v(self):\n"
                "        self.assertEqual(2 + 3, 5)\n",
                encoding="utf-8",
            )
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"]
            req = {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "slopgate_verify", "arguments": {"cmd": cmd, "cwd": str(cdir)}},
            }
            old_allow = os.environ.pop("SLOPGATE_ALLOW_VERIFY", None)
            old_roots = os.environ.pop("SLOPGATE_ALLOWED_ROOTS", None)
            try:
                blocked = handle_rpc_message(req)
                assert blocked is not None
                self.assertTrue(blocked["result"]["isError"])
                self.assertIn("disabled by default", blocked["result"]["structuredContent"]["error"])

                os.environ["SLOPGATE_ALLOW_VERIFY"] = "1"
                os.environ["SLOPGATE_ALLOWED_ROOTS"] = str(cdir)
                allowed = handle_rpc_message(req)
                assert allowed is not None
                self.assertFalse(allowed["result"]["isError"])
                self.assertEqual(allowed["result"]["structuredContent"]["verdict"], "PASS")
            finally:
                if old_allow is None:
                    os.environ.pop("SLOPGATE_ALLOW_VERIFY", None)
                else:
                    os.environ["SLOPGATE_ALLOW_VERIFY"] = old_allow
                if old_roots is None:
                    os.environ.pop("SLOPGATE_ALLOWED_ROOTS", None)
                else:
                    os.environ["SLOPGATE_ALLOWED_ROOTS"] = old_roots

    def test_verify_rejects_shell_injection_and_cwd_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_root_") as tmp_ok, tempfile.TemporaryDirectory(
            prefix="sg_mcp_out_"
        ) as tmp_out:
            root_ok = Path(tmp_ok)
            root_out = Path(tmp_out)
            marker = root_ok / "injected.txt"
            inj_cmd = f'"{sys.executable}" -c "print(1)" && "{sys.executable}" -c "open(\'injected.txt\',\'w\').write(\'x\')"'
            r_inj = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {"name": "slopgate_verify", "arguments": {"cmd": inj_cmd, "cwd": str(root_ok)}},
                },
                allow_verify=True,
                allowed_roots=[root_ok],
            )
            assert r_inj is not None
            self.assertTrue(r_inj["result"]["isError"])
            self.assertFalse(marker.exists())

            r_escape = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 32,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {"cmd": [sys.executable, "-m", "unittest"], "cwd": str(root_out)},
                    },
                },
                allow_verify=True,
                allowed_roots=[root_ok],
            )
            assert r_escape is not None
            self.assertTrue(r_escape["result"]["isError"])
            self.assertIn("outside allowed workspace", r_escape["result"]["structuredContent"]["error"])

    def test_ndjson_oversized_line_rejected_without_oom(self) -> None:
        class SpyStream(io.BytesIO):
            def __init__(self, data: bytes) -> None:
                super().__init__(data)
                self.bytes_read = 0

            def readline(self, size: int | None = -1) -> bytes:
                chunk = super().readline(size)
                self.bytes_read += len(chunk)
                return chunk

        orig_limit = mcp_server.MAX_FRAME_BYTES
        try:
            mcp_server.MAX_FRAME_BYTES = 64
            huge = b'{"jsonrpc":"2.0","pad":"' + (b"X" * 4096) + b'"}\n'
            spy = SpyStream(huge)
            out = io.BytesIO()
            rc = serve_stdio(spy, out)
            self.assertEqual(rc, 1)
            self.assertLessEqual(spy.bytes_read, 65)
            err_msg = json.loads(out.getvalue().decode("utf-8").strip())
            self.assertEqual(err_msg["error"]["code"], -32600)
        finally:
            mcp_server.MAX_FRAME_BYTES = orig_limit

    def test_p1a_audit_and_diff_guard_reject_workspace_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_ok_") as tmp_ok, tempfile.TemporaryDirectory(
            prefix="sg_mcp_out_"
        ) as tmp_out:
            root_ok = Path(tmp_ok)
            root_out = Path(tmp_out)
            secret_file = root_out / "secret_leak.py"
            secret_file.write_text("def leak():\n    raise NotImplementedError('TOP_SECRET_SNIPPET')\n", encoding="utf-8")

            r_audit = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "tools/call",
                    "params": {"name": "slopgate_audit", "arguments": {"path": str(secret_file)}},
                },
                allowed_roots=[root_ok],
            )
            assert r_audit is not None
            self.assertTrue(r_audit["result"]["isError"])
            self.assertIn("outside allowed workspace", r_audit["result"]["structuredContent"]["error"])
            self.assertNotIn("TOP_SECRET_SNIPPET", json.dumps(r_audit))

            r_diff = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {"name": "slopgate_diff_guard", "arguments": {"repo_path": str(root_out)}},
                },
                allowed_roots=[root_ok],
            )
            assert r_diff is not None
            self.assertTrue(r_diff["result"]["isError"])
            self.assertIn("outside allowed workspace", r_diff["result"]["structuredContent"]["error"])

    def test_p1b_conflicting_duplicate_malformed_headers_and_oversized_nl_fail_closed(self) -> None:
        smuggled = b'{"jsonrpc":"2.0","id":99,"method":"ping"}'
        smuggled_frame = f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii") + smuggled

        cases = [
            b"Content-Length: 5\r\nContent-Length: 99\r\n\r\n" + smuggled_frame,
            b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}" + smuggled_frame,
            b"Content-Length: +5\r\n\r\n" + smuggled_frame,
            (b"X-H: 1\r\n" * 65) + b"Content-Length: 2\r\n\r\n{}" + smuggled_frame,
            b"X-Long: " + (b"A" * (mcp_server.MAX_HEADER_LINE_BYTES + 10)) + b"\n" + smuggled_frame,
        ]
        for raw_payload in cases:
            out = io.BytesIO()
            rc = serve_stdio(io.BytesIO(raw_payload), out)
            self.assertEqual(rc, 1)
            self.assertNotIn(b'"id":99', out.getvalue())
            self.assertIn(b"-32600", out.getvalue())

    def test_wave26_nul_path_and_bool_int_params_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_w26_") as tmp:
            root = Path(tmp)
            r_nul = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 50,
                    "method": "tools/call",
                    "params": {"name": "slopgate_audit", "arguments": {"path": str(root / "bad\x00path.py")}},
                },
                allowed_roots=[root],
            )
            assert r_nul is not None
            self.assertTrue(r_nul["result"]["isError"])
            self.assertIn("NUL", r_nul["result"]["structuredContent"]["error"])

            r_bool = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 51,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {"cmd": ["python", "--version"], "cwd": str(root), "timeout_secs": True},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_bool is not None
            self.assertTrue(r_bool["result"]["isError"])
            self.assertIn("integers", r_bool["result"]["structuredContent"]["error"])

    def test_rt26_mcp_float_nonfinite_bigint_and_cwd_oracle_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_mcp_rt26_") as tmp:
            root = Path(tmp) / "allowed"
            root.mkdir()
            outside_missing = Path(tmp) / "outside_does_not_exist"

            # Float rejected for min_tests/timeout_secs
            r_float = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 60,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {"cmd": ["python", "--version"], "cwd": str(root), "min_tests": 0.9},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_float is not None
            self.assertTrue(r_float["result"]["isError"])
            self.assertIn("integers", r_float["result"]["structuredContent"]["error"])

            # Out-of-root non-existent cwd must return outside-workspace error (not existence oracle)
            r_oracle = handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 61,
                    "method": "tools/call",
                    "params": {
                        "name": "slopgate_verify",
                        "arguments": {"cmd": ["python", "--version"], "cwd": str(outside_missing)},
                    },
                },
                allow_verify=True,
                allowed_roots=[root],
            )
            assert r_oracle is not None
            self.assertTrue(r_oracle["result"]["isError"])
            self.assertIn("outside allowed workspace", r_oracle["result"]["structuredContent"]["error"])

            # Non-finite JSON (NaN/Infinity) and 5000-digit integer must return -32700 without crashing serve_stdio
            for bad_line in (
                b'{"jsonrpc":"2.0","id":62,"method":"ping","params":{"x":NaN}}\n',
                b'{"jsonrpc":"2.0","id":63,"method":"ping","params":{"x":Infinity}}\n',
                b'{"jsonrpc":"2.0","id":64,"method":"ping","params":{"x":' + (b"9" * 5000) + b"}}\n",
            ):
                out = io.BytesIO()
                rc = serve_stdio(io.BytesIO(bad_line), out, allowed_roots=[root])
                self.assertEqual(rc, 0)
                self.assertIn(b"-32700", out.getvalue())

    def test_wave39_transfer_encoding_obs_fold_bigint_cl_1e500_and_deep_nesting_blocked(self) -> None:
        smuggled = b'{"jsonrpc":"2.0","id":88,"method":"ping"}'
        smuggled_frame = f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii") + smuggled

        # Framing smuggling / obs-fold / whitespace before colon / 5000-digit Content-Length
        bad_frames = [
            b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}" + smuggled_frame,
            b"Content-Length : 2\r\n\r\n{}" + smuggled_frame,
            b"Content-Length: 2\r\n X-Fold: 1\r\n\r\n{}" + smuggled_frame,
            b"Content-Length: " + (b"9" * 5000) + b"\r\n\r\n{}" + smuggled_frame,
        ]
        for raw_payload in bad_frames:
            out = io.BytesIO()
            rc = serve_stdio(io.BytesIO(raw_payload), out)
            self.assertEqual(rc, 1)
            self.assertNotIn(b'"id":88', out.getvalue())
            self.assertIn(b"-32600", out.getvalue())

        # Float overflow 1e500 and deep JSON nesting >128 return -32700 cleanly without crashing
        deep_json = b'{"jsonrpc":"2.0","id":71,"method":"ping","params":{"a":' + (b"[" * 160) + (b"]" * 160) + b"}}\n"
        for bad_line in (
            b'{"jsonrpc":"2.0","id":70,"method":"ping","params":{"x":1e500}}\n',
            b'{"jsonrpc":"2.0","id":72,"method":"ping","params":{"x":-1e500}}\n',
            deep_json,
        ):
            out = io.BytesIO()
            rc = serve_stdio(io.BytesIO(bad_line), out)
            self.assertEqual(rc, 0)
            self.assertIn(b"-32700", out.getvalue())

    def test_rt39a_device_namespaces_and_rfc9110_header_controls_blocked(self) -> None:
        import os

        if os.name == "nt":
            for bad_path in (
                r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows\win.ini",
                r"\\.\C:\Windows\win.ini",
                r"\\.\Volume{12345678-1234-1234-1234-123456789abc}\x",
                r"\DosDevices\C:\Windows",
                r"\??\C:\Windows",
            ):
                resolved, err = mcp_server._safe_resolve_path(bad_path)
                self.assertIsNone(resolved)
                self.assertIsNotNone(err)
                self.assertIn("device namespace", err or "")

        smuggled = b'{"jsonrpc":"2.0","id":91,"method":"ping"}'
        smuggled_frame = f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii") + smuggled
        bad_headers = [
            b"Content-Length: 2\rX-Smuggle: 1\r\n\r\n{}" + smuggled_frame,
            b"Content-Length: 2\x0b\r\n\r\n{}" + smuggled_frame,
            b"Content-Length: 2\x0c\r\n\r\n{}" + smuggled_frame,
            b"Content(Length): 2\r\n\r\n{}" + smuggled_frame,
            b"X-Bad\x01: 1\r\nContent-Length: 2\r\n\r\n{}" + smuggled_frame,
        ]
        for raw_payload in bad_headers:
            out = io.BytesIO()
            rc = serve_stdio(io.BytesIO(raw_payload), out)
            self.assertEqual(rc, 1)
            self.assertNotIn(b'"id":91', out.getvalue())
            self.assertIn(b"-32600", out.getvalue())


if __name__ == "__main__":
    unittest.main()
