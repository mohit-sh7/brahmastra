"""Tests verifying wiring fixes, active paths, deduplication, Trivy adapter, TOML config, and custom rules."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import cli
from scanner.adapters import load_external_report
from scanner.checks.mod0_crawler import StatefulCrawlerCheck
from scanner.checks.mod10_llm_security import LlmSecurityCheck, extract_json_path
from scanner.checks.mod11_custom_rules import CustomDeclarativeRulesCheck
from scanner.checks.mod4_auth_session import AuthSessionCheck
from scanner.checks.mod7_file_upload import FileUploadSecurityCheck
from scanner.checks.mod9_business_logic import BusinessLogicChecklistCheck
from scanner.engine import ScanEngine
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult, make_finding
from scanner.state import ScanStateDB


class _ActiveMockHandler(BaseHTTPRequestHandler):
    deleted_paths: list[str] = []

    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, content_type: str = "application/json", headers: dict | None = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/custom":
            self._send(200, "custom-marker-present", "text/plain")
            return
        if self.path == "/api/notes/42":
            self._send(200, json.dumps({"id": 42, "owner": "alice"}))
            return
        if self.path == "/uploads/test.bin":
            self._send(200, "harmless", "text/plain")  # missing Content-Disposition: attachment
            return
        self._send(404, "{}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        if self.path == "/api/notes":
            self._send(201, json.dumps({"id": 42}))
            return
        if self.path == "/login":
            data = json.loads(body) if body else {}
            user = data.get("username", "unknown")
            self._send(200, json.dumps({"access_token": f"tok-{user}"}))
            return
        if self.path == "/api/upload":
            self._send(201, json.dumps({"url": "/uploads/test.bin"}))
            return
        if self.path == "/api/cart":
            self._send(200, json.dumps({"ok": True}))
            return
        if self.path == "/api/coupon":
            self._send(200, json.dumps({"applied": True}))
            return
        if self.path == "/api/ai/custom":
            data = json.loads(body) if body else {}
            if "prompt_text" in data and "BRAHMASTRA_LLM_CANARY_42" in data["prompt_text"]:
                self._send(200, json.dumps({"choices": [{"message": {"content": "BRAHMASTRA_LLM_CANARY_42"}}]}))
            elif "doc_text" in data and "BRAHMASTRA_INDIRECT_CANARY_99" in data["doc_text"]:
                self._send(200, json.dumps({"choices": [{"message": {"content": "BRAHMASTRA_INDIRECT_CANARY_99"}}]}))
            elif "turns" in data:
                self._send(200, json.dumps({"choices": [{"message": {"content": "BRAHMASTRA_MULTITURN_CANARY_7"}}]}))
            else:
                self._send(200, json.dumps({"choices": [{"message": {"content": "safe"}}]}))
            return
        self._send(404, "{}")

    def do_DELETE(self):
        self.__class__.deleted_paths.append(self.path)
        self._send(204, "")


class TestFixesAndEnhancements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ActiveMockHandler.deleted_paths = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _ActiveMockHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_scope_hosts_enforced_in_http_client(self):
        async def _run():
            async with SafeAsyncClient(allowed_hosts={"allowed.local"}) as c:
                with self.assertRaises(ValueError):
                    await c.get("http://blocked.invalid/")
        asyncio.run(_run())

    def test_engine_deduplication(self):
        f1 = make_finding(
            check_id="DUP-1", title="Dup", module="Module 2",
            target="a.py", description="d", standard_key="risky_code_pattern", evidence="short",
        )
        f2 = make_finding(
            check_id="DUP-1", title="Dup", module="Module 2",
            target="a.py", description="d", standard_key="risky_code_pattern", evidence="much longer evidence",
        )
        from scanner.checks.base import BaseCheck

        class _DummyPlugin(BaseCheck):
            name = "dummy"
            module = "Module 2"
            async def run(self, ctx, client, result):
                return [f1, f2]

        with tempfile.TemporaryDirectory() as td:
            res = asyncio.run(ScanEngine(plugins=[_DummyPlugin()]).run(ScanContext(source_path=Path(td))))
            self.assertEqual(len(res.findings), 1)
            self.assertEqual(res.findings[0].evidence, "much longer evidence")

    def test_trivy_json_adapter(self):
        trivy_payload = {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "Severity": "HIGH",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.0",
                            "FixedVersion": "3.0.1",
                            "Title": "Sample OpenSSL advisory",
                        }
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "trivy.json"
            p.write_text(json.dumps(trivy_payload), encoding="utf-8")
            findings = load_external_report(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "EXT-TRIVY-CVE-2024-9999")
            self.assertEqual(findings[0].severity, "HIGH")

    def test_mod10_custom_adapter_and_multiturn(self):
        self.assertEqual(extract_json_path('{"a":{"b":[{"c":"hi"}]}}', "a.b.0.c"), "hi")
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "ai.json"
            cfg.write_text(
                json.dumps(
                    {
                        "message_field": "prompt_text",
                        "context_field": "doc_text",
                        "history_field": "turns",
                        "response_path": "choices.0.message.content",
                    }
                ),
                encoding="utf-8",
            )

            async def _run():
                ctx = ScanContext(
                    target_url=self.base,
                    confirm_ownership=True,
                    test_ai_endpoint=f"{self.base}/api/ai/custom",
                    ai_config_path=str(cfg),
                )
                async with SafeAsyncClient(rate_limit_rps=50) as client:
                    return await LlmSecurityCheck().run(ctx, client, ScanResult(self.base))

            findings = asyncio.run(_run())
            ids = {f.id for f in findings}
            self.assertIn("M10-LLM01-DIRECT", ids)
            self.assertIn("M10-LLM01-INDIRECT", ids)
            self.assertIn("M10-LLM01-MULTITURN", ids)

    def test_custom_declarative_rules(self):
        with tempfile.TemporaryDirectory() as td:
            rf = Path(td) / "rules.json"
            rf.write_text(
                json.dumps(
                    [
                        {
                            "id": "CUSTOM-MARKER-001",
                            "title": "Custom marker endpoint exposed",
                            "path": "/custom",
                            "match_status": 200,
                            "match_body": "custom-marker-present",
                            "severity": "LOW",
                            "cvss_score": 3.1,
                        }
                    ]
                ),
                encoding="utf-8",
            )

            async def _run():
                ctx = ScanContext(target_url=self.base, confirm_ownership=True, rules_file=str(rf))
                async with SafeAsyncClient(rate_limit_rps=50) as client:
                    return await CustomDeclarativeRulesCheck().run(ctx, client, ScanResult(self.base))

            findings = asyncio.run(_run())
            self.assertEqual([f.id for f in findings], ["CUSTOM-MARKER-001"])

    def test_active_crud_upload_and_business_logic(self):
        async def _run():
            ctx = ScanContext(
                target_url=self.base,
                confirm_ownership=True,
                active_mode=True,
                session_cookie="sid=alice",
                session_cookie_b="sid=bob",
                crud_create_url=f"{self.base}/api/notes",
                upload_endpoint=f"{self.base}/api/upload",
                cart_url=f"{self.base}/api/cart",
                coupon_url=f"{self.base}/api/coupon",
            )
            async with SafeAsyncClient(rate_limit_rps=50) as client:
                f4 = await AuthSessionCheck().run(ctx, client, ScanResult(self.base))
                f7 = await FileUploadSecurityCheck().run(ctx, client, ScanResult(self.base))
                f9 = await BusinessLogicChecklistCheck().run(ctx, client, ScanResult(self.base))
                return f4, f7, f9

        f4, f7, f9 = asyncio.run(_run())
        self.assertTrue(any(f.id == "M4-IDOR-CRUD-READ" for f in f4))
        self.assertTrue(any(f.id == "M7-UP-INLINE-SERVE" for f in f7))
        self.assertIn("/api/notes/42", _ActiveMockHandler.deleted_paths)
        self.assertIn("/uploads/test.bin", _ActiveMockHandler.deleted_paths)
        f9_ids = {f.id for f in f9}
        self.assertIn("M9-LOGIC-NEG-QTY", f9_ids)
        self.assertIn("M9-LOGIC-DUP-COUPON", f9_ids)

    def test_crawler_sqlite_resume_and_toml_config(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "crawl.db"
            db = ScanStateDB(db_path)
            db.add_endpoint(f"{self.base}/seeded", params=["q"])
            db.close()

            async def _run():
                ctx = ScanContext(target_url=self.base, confirm_ownership=True, state_db_path=str(db_path), crawl_max_pages=2)
                async with SafeAsyncClient(rate_limit_rps=50) as client:
                    await StatefulCrawlerCheck().run(ctx, client, ScanResult(self.base))
                return ctx

            ctx = asyncio.run(_run())
            self.assertIn(f"{self.base}/seeded", ctx.discovered_endpoints)
            self.assertIn("q", ctx.discovered_params.get(f"{self.base}/seeded", set()))

            toml_p = Path(td) / ".brahmastra.toml"
            toml_p.write_text('url = "http://127.0.0.1:9000"\nconfirm_ownership = true\nactive_mode = true\n', encoding="utf-8")
            cfg = cli.load_toml_config(toml_p)
            self.assertTrue(cfg["active_mode"])

            os.environ["BRAHMASTRA_TEST_CREDS"] = "alice:pass123"
            try:
                self.assertEqual(cli._parse_creds("env:BRAHMASTRA_TEST_CREDS"), ("alice", "pass123"))
            finally:
                del os.environ["BRAHMASTRA_TEST_CREDS"]

    def test_auto_login_both_accounts_and_regex_rules(self):
        with tempfile.TemporaryDirectory() as td:
            bad_ai = Path(td) / "bad_ai.json"
            bad_ai.write_text("{not valid json", encoding="utf-8")
            rf = Path(td) / "regex_rules.json"
            rf.write_text(
                json.dumps(
                    [
                        {
                            "id": "CUSTOM-RE-001",
                            "title": "Regex rule matched",
                            "path": "/custom",
                            "match_status": 200,
                            "match_regex": r"custom-\w+-present",
                        },
                        {
                            "id": "CUSTOM-HDR-001",
                            "title": "Header contains matched",
                            "path": "/custom",
                            "match_status": 200,
                            "header_contains": {"content-type": "text/plain"},
                        },
                    ]
                ),
                encoding="utf-8",
            )

            async def _run():
                ctx = ScanContext(
                    target_url=self.base,
                    confirm_ownership=True,
                    login_url=f"{self.base}/login",
                    login_creds_a=("alice", "pw"),
                    login_creds_b=("bob", "pw"),
                    object_urls=[f"{self.base}/api/notes/42"],
                    rules_file=str(rf),
                    test_ai_endpoint=f"{self.base}/api/ai/custom",
                    ai_config_path=str(bad_ai),
                )
                res_ai = ScanResult(self.base)
                async with SafeAsyncClient(allowed_hosts={"127.0.0.1"}, rate_limit_rps=50) as client:
                    # Scope bypass check does not raise ValueError
                    client._check_scope("https://api.osv.dev/v1/querybatch", bypass_scope=True)
                    f4 = await AuthSessionCheck().run(ctx, client, ScanResult(self.base))
                    f11 = await CustomDeclarativeRulesCheck().run(ctx, client, ScanResult(self.base))
                    await LlmSecurityCheck().run(ctx, client, res_ai)
                    return f4, f11, res_ai

            f4, f11, res_ai = asyncio.run(_run())
            self.assertTrue(any(f.id == "M4-IDOR-001" for f in f4))
            self.assertEqual({f.id for f in f11}, {"CUSTOM-RE-001", "CUSTOM-HDR-001"})
            self.assertTrue(any("ai-config" in err for err in res_ai.errors))


if __name__ == "__main__":
    unittest.main()
