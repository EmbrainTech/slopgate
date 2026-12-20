"""Unit tests for the zero-dependency Stdio MCP Server (Content-Length & NDJSON dual framing)."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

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
            rc = serve_stdio(req_stream, resp_stream)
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
            self.assertEqual(tool_names, ["slopgate_audit", "slopgate_diff_guard", "slopgate_verify"])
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
            rc = serve_stdio(req_stream, resp_stream)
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


if __name__ == "__main__":
    unittest.main()
