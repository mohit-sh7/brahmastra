"""Round-2 regression tests: Module 1 exposure/methods/host & Module 5 SPA/GraphQL FPs."""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.checks.mod1_exposure_methods import ExposureAndMethodsCheck
from scanner.checks.mod5_api_security import ApiSecurityCheck
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult


class _Round2SpaHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, COMPUTE")
        self.end_headers()

    def do_GET(self):
        host = self.headers.get("Host", "")
        if "brahmastra-host-check.invalid" in host:
            body = b"Invalid Host header: brahmastra-host-check.invalid"
            self.send_response(400)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"<html><body><div id='root'>SPA</div></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Round2GraphqlHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        if self.path == "/graphql":
            if "__schema" in body:
                out = json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}})
            elif body.strip().startswith("["):
                out = json.dumps([{"errors": [{"message": "Batching disabled"}]}])
            else:
                out = json.dumps({"errors": [{"message": "Cannot query field 'a' on type 'Query'"}]})
            raw = out.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        self.send_response(404)
        self.end_headers()


class TestRound2Regressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spa = ThreadingHTTPServer(("127.0.0.1", 0), _Round2SpaHandler)
        cls.spa_base = f"http://127.0.0.1:{cls.spa.server_address[1]}"
        threading.Thread(target=cls.spa.serve_forever, daemon=True).start()

        cls.gql = ThreadingHTTPServer(("127.0.0.1", 0), _Round2GraphqlHandler)
        cls.gql_base = f"http://127.0.0.1:{cls.gql.server_address[1]}"
        threading.Thread(target=cls.gql.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.spa.shutdown()
        cls.spa.server_close()
        cls.gql.shutdown()
        cls.gql.server_close()

    def test_mod1_spa_allow_and_host_rejection(self):
        async def _run():
            ctx = ScanContext(target_url=self.spa_base, confirm_ownership=True)
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                return await ExposureAndMethodsCheck().run(ctx, client, ScanResult(self.spa_base))

        findings = asyncio.run(_run())
        self.assertEqual(findings, [], f"Unexpected false positives: {[f.id for f in findings]}")

    def test_mod5_spa_jwt_alg_none_and_rl_not_flagged(self):
        def b64(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        jwt = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': 'a', 'exp': 9999999999})}.sig"

        async def _run():
            ctx = ScanContext(target_url=self.spa_base, confirm_ownership=True, bearer_token=jwt)
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                return await ApiSecurityCheck().run(ctx, client, ScanResult(self.spa_base))

        findings = asyncio.run(_run())
        ids = {f.id for f in findings}
        self.assertNotIn("M5-JWT-ALG-NONE-ACCEPT-A", ids)
        self.assertNotIn("M5-RL-API-001", ids)

    def test_mod5_graphql_error_envelopes_not_flagged(self):
        async def _run():
            ctx = ScanContext(target_url=self.gql_base, confirm_ownership=True)
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                return await ApiSecurityCheck().run(ctx, client, ScanResult(self.gql_base))

        findings = asyncio.run(_run())
        ids = {f.id for f in findings}
        self.assertIn("M5-GQL-INTRO", ids)
        self.assertNotIn("M5-GQL-DEPTH", ids)
        self.assertNotIn("M5-GQL-BATCH", ids)

    def test_ssrf_structural_rejection_and_baseline_echo(self):
        import urllib.parse

        class _StructuralSsrfHandler(BaseHTTPRequestHandler):
            deleted: list[str] = []

            def log_message(self, format, *args):
                return

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                url_arg = urllib.parse.parse_qs(parsed.query).get("url", [""])[0]
                if parsed.path == "/api/fetch":
                    # No known keywords at all — pure structural envelope with ok=False
                    raw = json.dumps({"ok": False, "reason": f"egress rule declined {url_arg}"}).encode("utf-8")
                    ctype = "application/json"
                elif parsed.path == "/api/webhook":
                    # Plain-text echo template identical to .invalid baseline
                    raw = f"Host could not be reached: {url_arg}".encode("utf-8")
                    ctype = "text/plain"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                raw = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_DELETE(self):
                self.__class__.deleted.append(self.path)
                self.send_response(204)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _StructuralSsrfHandler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            from scanner.checks.mod6_ssrf import SsrfCheck
            from scanner.checks.mod9_business_logic import BusinessLogicChecklistCheck

            async def _run():
                ctx = ScanContext(
                    target_url=base,
                    confirm_ownership=True,
                    active_mode=True,
                    cart_url=f"{base}/api/cart",
                    coupon_url=f"{base}/api/coupon",
                )
                res = ScanResult(base)
                async with SafeAsyncClient(rate_limit_rps=50) as client:
                    f6 = await SsrfCheck().run(ctx, client, res)
                    await BusinessLogicChecklistCheck().run(ctx, client, res)
                    return f6, res

            f6, res = asyncio.run(_run())
            self.assertEqual(f6, [], f"Expected zero SSRF false positives, got: {[f.title for f in f6]}")
            self.assertEqual(_StructuralSsrfHandler.deleted, [], "Must NOT DELETE bare cart_url/coupon_url without an ID")
            self.assertTrue(any("cleanup-cart" in e for e in res.errors))
            self.assertTrue(any("cleanup-coupon" in e for e in res.errors))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
