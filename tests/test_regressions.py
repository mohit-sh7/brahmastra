"""Regression tests covering the 7 high/medium priority safety & accuracy fixes."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import cli
from scanner.checks.mod4_auth_session import AuthSessionCheck
from scanner.checks.mod5_api_security import ApiSecurityCheck
from scanner.checks.mod6_ssrf import SsrfCheck
from scanner.checks.mod7_file_upload import FileUploadSecurityCheck
from scanner.checks.mod9_business_logic import BusinessLogicChecklistCheck
from scanner.engine import BUILTIN_CHECK_MODULES, ScanEngine
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult, extract_nested
from scanner.oob import OobCanaryServer


class _RegressionMockHandler(BaseHTTPRequestHandler):
    deleted: list[str] = []

    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, content_type: str = "application/json"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        # Vulnerable SSRF only on /api/fetch (fetches callback URL)
        if parsed.path == "/api/fetch":
            target = qs.get("url", [""])[0]
            if target and "127.0.0.1" in target and "ssrf-" in target:
                try:
                    with urllib.request.urlopen(target, timeout=2) as r:
                        self._send(200, r.read().decode("utf-8", errors="replace"), "text/plain")
                        return
                except Exception:
                    pass
            # Echoes 127.0.0.1 inside an explicit rejection message
            self._send(200, json.dumps({"error": "127.0.0.1 is blocked and not allowed"}))
            return

        # Unrelated endpoint that must NOT be flagged by reused OOB token
        if parsed.path == "/api/webhook":
            self._send(200, json.dumps({"status": "ignored"}))
            return

        if parsed.path == "/fetch":
            self._send(200, json.dumps({"message": "127.0.0.1 is not permitted"}))
            return

        # SPA shell fallback for any route under SPA mode
        if parsed.path.startswith("/spa/"):
            self._send(200, "<html><body><div id='root'>SPA</div></body></html>", "text/html")
            return

        if parsed.path == "/api/nested/99":
            self._send(200, json.dumps({"data": {"id": 99}}))
            return

        if parsed.path == "/uploads/nested.bin":
            self._send(200, "harmless", "text/plain")
            return

        self._send(404, "{}")

    def do_POST(self):
        if self.path == "/api/profile":
            # Proper rejection mentioning both "role" and "admin"
            self._send(200, json.dumps({"error": 'role field "admin" not permitted'}))
            return
        if self.path == "/api/nested":
            self._send(201, json.dumps({"data": {"id": 99}}))
            return
        if self.path == "/api/upload_nested":
            self._send(201, json.dumps({"data": {"url": "/uploads/nested.bin"}}))
            return
        if self.path == "/api/cart":
            self._send(201, json.dumps({"data": {"id": "cart-7"}}))
            return
        if self.path == "/api/coupon":
            self._send(201, json.dumps({"data": {"id": "coup-9"}}))
            return
        self._send(404, "{}")

    def do_DELETE(self):
        self.__class__.deleted.append(self.path)
        self._send(204, "")


class _SpaMockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = b"<html><body><div id='app'>SPA Fallback</div></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestSecurityAndSafetyRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _RegressionMockHandler.deleted = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _RegressionMockHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        cls.spa_server = ThreadingHTTPServer(("127.0.0.1", 0), _SpaMockHandler)
        cls.spa_base = f"http://127.0.0.1:{cls.spa_server.server_address[1]}"
        cls.spa_thread = threading.Thread(target=cls.spa_server.serve_forever, daemon=True)
        cls.spa_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.spa_server.shutdown()
        cls.spa_server.server_close()

    def test_extract_nested_and_cleanup_callbacks(self):
        self.assertEqual(extract_nested({"data": {"id": 99}}, ("id",)), 99)
        self.assertEqual(extract_nested({"result": {"url": "/x"}}, ("url",)), "/x")

        async def _run():
            ctx = ScanContext(
                target_url=self.base,
                confirm_ownership=True,
                active_mode=True,
                session_cookie="sid=alice",
                session_cookie_b="sid=bob",
                crud_create_url=f"{self.base}/api/nested",
                upload_endpoint=f"{self.base}/api/upload_nested",
                cart_url=f"{self.base}/api/cart",
                coupon_url=f"{self.base}/api/coupon",
            )
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                await AuthSessionCheck().run(ctx, client, ScanResult(self.base))
                await FileUploadSecurityCheck().run(ctx, client, ScanResult(self.base))
                await BusinessLogicChecklistCheck().run(ctx, client, ScanResult(self.base))
            return len(ctx.cleanup_callbacks)

        registered = asyncio.run(_run())
        self.assertGreaterEqual(registered, 4)
        self.assertIn("/api/nested/99", _RegressionMockHandler.deleted)
        self.assertIn("/uploads/nested.bin", _RegressionMockHandler.deleted)
        self.assertIn("/api/cart/cart-7", _RegressionMockHandler.deleted)
        self.assertIn("/api/coupon/coup-9", _RegressionMockHandler.deleted)

    def test_engine_runs_async_cleanup_callback(self):
        called = []

        async def _cb(client):
            called.append(type(client).__name__)

        from scanner.checks.base import BaseCheck

        class _RegisterCheck(BaseCheck):
            name = "reg"
            module = "Test"
            async def run(self, ctx, client, result):
                ctx.cleanup_callbacks.append(_cb)
                return []

        asyncio.run(ScanEngine(plugins=[_RegisterCheck()]).run(ScanContext(target_url=self.base, confirm_ownership=True)))
        self.assertEqual(called, ["SafeAsyncClient"])

    def test_ssrf_token_isolation_and_rejection_filtering(self):
        oob = OobCanaryServer()
        oob.start()
        try:
            async def _run():
                ctx = ScanContext(target_url=self.base, confirm_ownership=True, oob_server=oob)
                async with SafeAsyncClient(rate_limit_rps=50) as client:
                    return await SsrfCheck().run(ctx, client, ScanResult(self.base))

            findings = asyncio.run(_run())
            # ONLY /api/fetch should trigger confirmed blind SSRF; /api/webhook and /fetch must NOT!
            targets = [f.target for f in findings]
            self.assertEqual(targets, [f"{self.base}/api/fetch"])
            self.assertEqual(findings[0].id, "M6-SSRF-OOB")
        finally:
            oob.stop()

    def test_mass_assignment_rejection_not_flagged(self):
        async def _run():
            ctx = ScanContext(target_url=self.base, confirm_ownership=True)
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                return await ApiSecurityCheck().run(ctx, client, ScanResult(self.base))

        findings = asyncio.run(_run())
        self.assertFalse(any(f.id == "M5-MASS-001" for f in findings))

    def test_spa_fallback_not_flagged_as_idor_or_privesc(self):
        async def _run():
            ctx = ScanContext(
                target_url=self.spa_base,
                confirm_ownership=True,
                session_cookie="sid=alice",
                session_cookie_b="sid=bob",
                object_urls=[f"{self.spa_base}/api/orders/1"],
                admin_urls=[f"{self.spa_base}/admin"],
            )
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                return await AuthSessionCheck().run(ctx, client, ScanResult(self.spa_base))

        findings = asyncio.run(_run())
        self.assertEqual(findings, [])

    def test_oob_public_url_and_allowlist_and_strict_env_creds(self):
        srv = OobCanaryServer(host="127.0.0.1", port=0, public_url="https://oob.example.com/")
        self.assertEqual(srv.base_url, "https://oob.example.com")
        tok, url = srv.mint_canary_url("t")
        self.assertTrue(url.startswith(f"https://oob.example.com/{tok}"))

        self.assertIn("mod6_ssrf", BUILTIN_CHECK_MODULES)
        self.assertNotIn("untrusted_pr_plugin", BUILTIN_CHECK_MODULES)

        with self.assertRaises(ValueError):
            cli._parse_creds("env:BRAHMASTRA_DEFINITELY_MISSING_VAR_12345")
        with self.assertRaises(ValueError):
            cli._parse_creds("malformed_no_colon")


if __name__ == "__main__":
    unittest.main()
