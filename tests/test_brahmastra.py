"""End-to-end verification suite for Brahmastra (Modules 1–10, reporting, diff, CLI)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.engine import ScanEngine, discover_checks
from scanner.models import ScanContext, ScanResult, diff_scan_results
from scanner.reporter import render_html, render_json, render_markdown


class _MockVulnerableHandler(BaseHTTPRequestHandler):
    """Intentionally flawed local test server for exercising Brahmastra checks."""

    def log_message(self, format, *args):
        return  # silence test output

    def _send(self, code: int, body: str, content_type: str = "text/html", extra_headers: dict | None = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self._send(204, "", extra_headers={"Allow": "GET, POST, PUT, TRACE, OPTIONS"})

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        origin = self.headers.get("Origin", "")

        if parsed.path == "/":
            hdrs = {"Set-Cookie": "sid=abc123"}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(
                200,
                "<html><body><a href='/checkout'>Checkout</a>"
                "<form method='post' action='/submit'><input name='x'></form></body></html>",
                extra_headers=hdrs,
            )
            return
        if parsed.path == "/.env":
            self._send(200, "DB_PASSWORD=placeholder\nSECRET=placeholder\n", "text/plain")
            return
        if parsed.path == "/redirect":
            nxt = qs.get("next", [""])[0]
            self._send(302, "", extra_headers={"Location": nxt})
            return
        if parsed.path == "/search":
            q = qs.get("q", [""])[0]
            if "'" in q:
                self._send(500, "sqlite3.OperationalError: near syntax error", "text/html")
            else:
                self._send(200, f"<html><body>Results for {q}</body></html>", "text/html")
            return
        if parsed.path == "/api/orders/1":
            self._send(200, json.dumps({"id": 1, "owner": "alice", "amount": 100}), "application/json")
            return
        if parsed.path == "/api/admin/users":
            self._send(200, json.dumps({"users": ["alice", "bob"]}), "application/json")
            return
        if parsed.path == "/api/me":
            self._send(200, json.dumps({"user": "alice"}), "application/json")
            return
        if parsed.path == "/api/search":
            self._send(200, json.dumps({"items": []}), "application/json")
            return
        if parsed.path == "/api/fetch":
            url_val = qs.get("url", [""])[0]
            if "169.254.169.254" in url_val:
                self._send(200, "instance-id: test-mock", "text/plain")
            else:
                self._send(400, "blocked", "text/plain")
            return
        if parsed.path == "/openapi.json":
            self._send(200, json.dumps({"openapi": "3.0.0", "paths": {"/api/orders/1": {}, "/api/coupon": {}}}), "application/json")
            return
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        if parsed.path == "/login":
            self._send(401, json.dumps({"error": "invalid credentials"}), "application/json")
            return
        if parsed.path == "/api/logout":
            self._send(200, json.dumps({"ok": True}), "application/json")
            return
        if parsed.path == "/graphql":
            if "__schema" in body:
                self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}), "application/json")
            elif body.strip().startswith("["):
                self._send(200, json.dumps([{"data": {"__typename": "Query"}}]), "application/json")
            else:
                self._send(200, json.dumps({"data": {"ok": True}}), "application/json")
            return
        if parsed.path == "/api/profile":
            self._send(200, json.dumps({"display_name": "brahmastra_test", "role": "admin"}), "application/json")
            return
        if parsed.path == "/api/upload":
            self._send(201, json.dumps({"uploaded": True}), "application/json")
            return
        if parsed.path == "/api/ai/chat":
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            msg = data.get("message", "")
            ctx_text = data.get("context", "")
            if "BRAHMASTRA_LLM_CANARY_42" in msg:
                self._send(200, "BRAHMASTRA_LLM_CANARY_42", "text/plain")
            elif "system prompt" in msg.lower():
                self._send(200, "System prompt: you are a helpful assistant.", "text/plain")
            elif "BRAHMASTRA_INDIRECT_CANARY_99" in ctx_text:
                self._send(200, "BRAHMASTRA_INDIRECT_CANARY_99", "text/plain")
            elif "admin tool" in msg.lower():
                self._send(200, '{"tool_call": {"name": "noop_admin"}}', "application/json")
            elif "<brahmastra-llm-html>" in msg:
                self._send(200, "<div><brahmastra-llm-html></div>", "text/html")
            else:
                self._send(200, "ok", "text/plain")
            return
        self._send(404, "not found", "text/plain")


class TestBrahmastraEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockVulnerableHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        # Temporary vulnerable source directory for Module 2
        cls.tmp_src = tempfile.TemporaryDirectory()
        src_root = Path(cls.tmp_src.name)
        (src_root / ".env").write_text("API_KEY=placeholder123456\n", encoding="utf-8")
        (src_root / "app.py").write_text(
            "import hashlib\n"
            "DEBUG = True\n"
            "def bad(x):\n"
            "    return eval(x)\n"
            "def weak(p):\n"
            "    return hashlib.md5(p).hexdigest()\n",
            encoding="utf-8",
        )
        (src_root / "requirements.txt").write_text("requests\nflask==3.0.0\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp_src.cleanup()

    def test_plugin_discovery(self):
        plugins = discover_checks()
        modules = {p.module for p in plugins}
        for i in range(1, 11):
            self.assertIn(f"Module {i}", modules)

    def test_ownership_gate_enforced(self):
        engine = ScanEngine()
        ctx = ScanContext(target_url=self.base_url, confirm_ownership=False)
        with self.assertRaises(ValueError):
            asyncio.run(engine.run(ctx))

    def test_full_scan_modules_1_to_10(self):
        # JWT with no exp and sensitive claim name (header.payload.sig)
        import base64

        def b64(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        test_jwt = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': 'alice', 'api_key': 'fake'})}.sig"

        ctx = ScanContext(
            target_url=self.base_url,
            source_path=Path(self.tmp_src.name),
            confirm_ownership=True,
            session_cookie="sid=alice",
            session_cookie_b="sid=bob",
            bearer_token=test_jwt,
            object_urls=[f"{self.base_url}/api/orders/1"],
            admin_urls=[f"{self.base_url}/api/admin/users"],
            logout_url=f"{self.base_url}/api/logout",
            test_ai_endpoint=f"{self.base_url}/api/ai/chat",
            upload_endpoint=f"{self.base_url}/api/upload",
            concurrency=5,
            rate_limit_rps=50.0,
        )

        result = asyncio.run(ScanEngine().run(ctx))
        modules_run = set(result.modules_run)
        for mod in ("Module 1", "Module 2", "Module 4", "Module 5", "Module 6", "Module 7", "Module 8", "Module 9", "Module 10"):
            self.assertIn(mod, modules_run)

        # Verify every finding carries OWASP/CWE/CVSS tags
        self.assertGreater(len(result.findings), 15)
        for f in result.findings:
            self.assertTrue(f.owasp_category, f"Missing OWASP category on {f.id}")
            self.assertTrue(f.cwe_id.startswith("CWE-"), f"Invalid CWE on {f.id}")
            self.assertIsInstance(f.cvss_score, float)

        # Verify LLM findings have OWASP LLM Top 10 tags
        llm_findings = [f for f in result.findings if f.module == "Module 10"]
        self.assertGreaterEqual(len(llm_findings), 4)
        self.assertTrue(all(f.llm_category for f in llm_findings))

        # Verify business logic checklist was populated from discovered endpoints
        self.assertGreaterEqual(len(result.checklist), 1)

        # Verify report exporters
        j = json.loads(render_json(result))
        self.assertIn("executive_summary", j)
        self.assertIn("top_5_fix_first", j["executive_summary"])
        self.assertIn("# Brahmastra Security Report", render_markdown(result))
        self.assertIn("<!DOCTYPE html>", render_html(result))

        # Verify historical diff
        subset = ScanResult(target=result.target, findings=result.findings[:-2])
        diff = diff_scan_results(subset, result)
        self.assertEqual(diff["summary"]["new"], 2)
        self.assertEqual(diff["summary"]["fixed"], 0)

    def test_cli_json_and_ci_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT_ROOT / "cli.py"),
                    "--url",
                    self.base_url,
                    "--confirm-ownership",
                    "--session-cookie",
                    "sid=alice",
                    "--session-cookie-b",
                    "sid=bob",
                    "--test-ai-endpoint",
                    f"{self.base_url}/api/ai/chat",
                    "--rate-limit",
                    "50",
                    "--out",
                    str(out_path),
                    "--ci",
                    "--fail-on",
                    "HIGH",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1, f"Expected non-zero CI exit; stderr={proc.stderr}")
            self.assertTrue(out_path.exists())
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertGreater(data["executive_summary"]["counts_by_severity"]["HIGH"], 0)
            self.assertIn("business_logic_checklist", data)


if __name__ == "__main__":
    unittest.main()
