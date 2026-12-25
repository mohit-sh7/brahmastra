"""Tests covering target-host locking, auth stripping, failed cleanup reporting, AST noise reduction, proof fields, and deep two-account IDOR."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.checks.mod2_ast_sast import PythonAstSastCheck
from scanner.checks.mod2_source_scan import SourceCodeScanCheck
from scanner.checks.mod4_auth_session import AuthSessionCheck
from scanner.engine import ScanEngine
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult
from scanner.reporter import render_html, render_markdown


class _RoadmapHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "application/json"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/api/orders/1":
            # Different volatile timestamp per call to prove structural JSON IDOR matching
            import time

            self._send(200, json.dumps({"id": 1, "owner": "alice", "email": "alice@example.local", "timestamp": time.time_ns()}))
            return
        if self.path == "/api/notes/55":
            self._send(200, json.dumps({"id": 55, "owner": "alice", "note": "secret"}))
            return
        self._send(404, "{}")

    def do_POST(self):
        if self.path == "/api/notes":
            self._send(201, json.dumps({"data": {"id": 55}}))
            return
        self._send(404, "{}")

    def do_PATCH(self):
        if self.path == "/api/notes/55":
            self._send(200, json.dumps({"updated": True}))
            return
        self._send(404, "{}")

    def do_DELETE(self):
        # Deliberately fail cleanup with 500 to test failed-cleanup reporting
        self._send(500, json.dumps({"error": "cleanup failed"}))


class TestRoadmapEnhancements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _RoadmapHandler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_default_engine_locks_to_target_host(self):
        from scanner.checks.base import BaseCheck

        class _OutOfScopeCheck(BaseCheck):
            name = "oos"
            module = "Test"
            async def run(self, ctx, client, result):
                with_err = False
                try:
                    await client.get("http://other-host.invalid/")
                except ValueError:
                    with_err = True
                if not with_err:
                    raise AssertionError("Expected ValueError for out-of-scope host")
                return []

        res = asyncio.run(
            ScanEngine(plugins=[_OutOfScopeCheck()]).run(
                ScanContext(target_url=self.base, confirm_ownership=True)
            )
        )
        self.assertEqual(res.errors, [])

    def test_auth_headers_stripped_cross_origin(self):
        c = SafeAsyncClient(auth_hosts={"target.example.com"})
        hdrs = {"Authorization": "Bearer secret", "Cookie": "sid=123", "X-Trace": "ok"}
        same = c._sanitize_headers_for_target("https://target.example.com/api", hdrs)
        other = c._sanitize_headers_for_target("https://other.example.com/api", hdrs)
        self.assertIn("Authorization", same or {})
        self.assertIn("Cookie", same or {})
        self.assertNotIn("Authorization", other or {})
        self.assertNotIn("Cookie", other or {})
        self.assertEqual((other or {}).get("X-Trace"), "ok")

    def test_failed_cleanup_http_500_reported_and_deep_idor_proof(self):
        async def _run():
            ctx = ScanContext(
                target_url=self.base,
                confirm_ownership=True,
                active_mode=True,
                session_cookie="sid=alice",
                session_cookie_b="sid=bob",
                object_urls=[f"{self.base}/api/orders/1"],
                crud_create_url=f"{self.base}/api/notes",
            )
            res = ScanResult(self.base)
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                findings = await AuthSessionCheck().run(ctx, client, res)
            return findings, res

        findings, res = asyncio.run(_run())
        ids = {f.id for f in findings}
        self.assertIn("M4-IDOR-001", ids)
        self.assertIn("M4-IDOR-CRUD-READ", ids)
        self.assertIn("M4-IDOR-CRUD-WRITE", ids)
        self.assertTrue(any("HTTP 500" in e and "cleanup" in e for e in res.errors))

        # Verify proof fields & redacted cookies
        idor_f = next(f for f in findings if f.id == "M4-IDOR-001")
        self.assertEqual(idor_f.confidence, "confirmed")
        self.assertIn("<redacted>", idor_f.request_proof)
        self.assertNotIn("sid=bob", idor_f.request_proof)
        self.assertIn("HTTP 200", idor_f.response_proof)

        # Verify rendered reports include confidence and proof
        res.findings = findings
        self.assertIn("CONFIRMED", render_markdown(res))
        self.assertIn("Request Proof", render_markdown(res))
        self.assertIn("<details><summary>Proof</summary>", render_html(res))

    def test_module2_skips_tests_uses_ast_and_checks_gitignore(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("SECRET=placeholder\n", encoding="utf-8")
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_bad.py").write_text("eval('1')\n", encoding="utf-8")
            (root / "app.py").write_text("eval('1')\n", encoding="utf-8")

            ctx = ScanContext(source_path=root)
            src_f = asyncio.run(SourceCodeScanCheck().run(ctx, None, ScanResult("src")))  # type: ignore
            ast_f = asyncio.run(PythonAstSastCheck().run(ctx, None, ScanResult("src")))  # type: ignore

            # .env is in .gitignore so NOT flagged
            self.assertFalse(any(f.id == "M2-ROOT-env" for f in src_f))
            # .py risky patterns delegated to AST (not regex SourceCodeScanCheck)
            self.assertFalse(any(f.id == "M2-CODE-EVAL" for f in src_f))
            # AST catches app.py but skips tests/test_bad.py by default
            ast_targets = [f.target for f in ast_f]
            self.assertTrue(any(t.startswith("app.py") for t in ast_targets))
            self.assertFalse(any("tests/" in t for t in ast_targets))


if __name__ == "__main__":
    unittest.main()
