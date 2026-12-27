"""Tests for Brahmastra's stdio GitHub MCP connector (`mcp_server.py`)."""

from __future__ import annotations

import base64
import io
import json
import sys
import tarfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mcp_server import handle_request


def _tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f"acme-priv-abc/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestMcpServer(unittest.TestCase):
    def test_initialize_ping_tools_list_and_unknown(self):
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "brahmastra-github-mcp")
        self.assertEqual(handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"}), {"jsonrpc": "2.0", "id": 2, "result": {}})
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        tools_resp = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(names, {"github_list_repos", "github_get_repo", "github_read_file", "github_scan_repo"})

        unknown = handle_request({"jsonrpc": "2.0", "id": 4, "method": "nope/method"})
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_tools_call_against_mock_github_api(self):
        tok = "ghp_mocktoken1234567890abcdef"
        secret_file = b'DB_PASSWORD=super_secret_pw_99\neval("1+1")\n'
        tarball = _tar_bytes({"app.py": b'AWS = "AKIAIOSFODNN7EXAMPLE"\neval("1+1")\n'})

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, code: int, obj):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.headers.get("Authorization") != f"Bearer {tok}":
                    return self._send_json(401, {"message": "Bad credentials"})
                if self.path.startswith("/user/repos"):
                    return self._send_json(200, [{"full_name": "acme/priv", "private": True, "default_branch": "main"}])
                if self.path == "/repos/acme/priv":
                    return self._send_json(200, {"full_name": "acme/priv", "private": True, "default_branch": "main", "language": "Python"})
                if self.path == "/repos/acme/priv/contents/app.py":
                    b64 = base64.b64encode(secret_file).decode("ascii")
                    return self._send_json(200, {"encoding": "base64", "content": b64})
                if self.path == "/repos/acme/priv/tarball/main":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Length", str(len(tarball)))
                    self.end_headers()
                    self.wfile.write(tarball)
                    return
                return self._send_json(404, {"message": "Not Found"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # List repos
            lr = handle_request(
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "github_list_repos", "arguments": {"visibility": "all"}}},
                api_base=base,
                token=tok,
            )
            self.assertFalse(lr["result"]["isError"])
            self.assertIn("acme/priv", lr["result"]["content"][0]["text"])

            # Get repo metadata
            gr = handle_request(
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "github_get_repo", "arguments": {"repo": "acme/priv"}}},
                api_base=base,
                token=tok,
            )
            self.assertFalse(gr["result"]["isError"])
            self.assertTrue(json.loads(gr["result"]["content"][0]["text"])["private"])

            # Read file (redacted by default)
            rf = handle_request(
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "github_read_file", "arguments": {"repo": "acme/priv", "path": "app.py"}}},
                api_base=base,
                token=tok,
            )
            self.assertFalse(rf["result"]["isError"])
            self.assertNotIn("super_secret_pw_99", rf["result"]["content"][0]["text"])
            self.assertIn("DB_PASSWORD=<redacted>", rf["result"]["content"][0]["text"])

            # Scan refused without confirm_ownership
            denied = handle_request(
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "github_scan_repo", "arguments": {"repo": "acme/priv", "confirm_ownership": False}}},
                api_base=base,
                token=tok,
            )
            self.assertTrue(denied["result"]["isError"])

            # Scan succeeds with confirm_ownership=True and returns findings
            sr = handle_request(
                {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "github_scan_repo", "arguments": {"repo": "acme/priv", "confirm_ownership": True}}},
                api_base=base,
                token=tok,
            )
            self.assertFalse(sr["result"]["isError"])
            report = json.loads(sr["result"]["content"][0]["text"])
            ids = {f["id"] for f in report["findings"]}
            self.assertIn("M2-SEC-AWS", ids)
            self.assertIn("M2-AST-EVAL", ids)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
