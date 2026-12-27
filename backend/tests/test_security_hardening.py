"""Security hardening regression & reproduction tests (items 1-8)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import subprocess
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
from scanner.checks.mod2_ast_sast import PythonAstSastCheck
from scanner.checks.mod2_git_secrets import GitHistoryAndEntropySecretsCheck
from scanner.checks.mod2_iac_scan import IacScanCheck
from scanner.checks.mod2_source_scan import SourceCodeScanCheck
from scanner.checks.mod8_deps_infra import parse_lockfile_packages
from scanner.engine import ScanEngine
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult, make_finding
from scanner.reporter import render_html, render_json, render_markdown, render_sarif


class TestSecurityHardening(unittest.TestCase):
    def test_01_symlinks_never_read_outside_source(self):
        with tempfile.TemporaryDirectory() as outer:
            outer_p = Path(outer)
            outside = outer_p / "outside"
            src = outer_p / "repo"
            outside.mkdir()
            src.mkdir()

            secret_py = outside / "secret.py"
            secret_py.write_text(
                'AWS = "AKIAIOSFODNN7EXAMPLE"\n'
                'eval("1+1")\n'
                'token = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9"\n',
                encoding="utf-8",
            )
            outside_df = outside / "Dockerfile"
            outside_df.write_text("FROM python:latest\n", encoding="utf-8")
            outside_req = outside / "requirements.txt"
            outside_req.write_text("flask==1.0.0\n", encoding="utf-8")

            # Symlinks inside repo pointing outside repo
            (src / "leak.py").symlink_to(secret_py)
            (src / "Dockerfile").symlink_to(outside_df)
            (src / "requirements.txt").symlink_to(outside_req)

            ctx = ScanContext(source_path=src)
            res = ScanResult(target=str(src))

            async def _run():
                async with SafeAsyncClient() as client:
                    f1 = await SourceCodeScanCheck().run(ctx, client, res)
                    f2 = await PythonAstSastCheck().run(ctx, client, res)
                    f3 = await GitHistoryAndEntropySecretsCheck().run(ctx, client, res)
                    f4 = await IacScanCheck().run(ctx, client, res)
                    return f1 + f2 + f3 + f4

            findings = asyncio.run(_run())
            pkgs = parse_lockfile_packages(src)

            self.assertEqual(findings, [], f"Symlink escape produced findings: {[f.id + ':' + f.target for f in findings]}")
            self.assertEqual(pkgs, [], f"Symlink escape read lockfile packages: {pkgs}")

    def test_02_ignore_file_not_autoloaded_and_reports_suppressed(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "app.py").write_text('eval("1+1")\n', encoding="utf-8")
            ignore_p = src / ".brahmastraignore"
            ignore_p.write_text("M2-AST-EVAL\n", encoding="utf-8")

            # Without --ignore-file: repo's .brahmastraignore must NOT be auto-loaded
            res_no_flag = asyncio.run(ScanEngine().run(ScanContext(source_path=src)))
            ids_no_flag = {f.id for f in res_no_flag.findings}
            self.assertIn("M2-AST-EVAL", ids_no_flag, "Repo .brahmastraignore was auto-loaded without --ignore-file!")

            # With explicit --ignore-file: finding is suppressed and count is reported
            res_with_flag = asyncio.run(
                ScanEngine().run(ScanContext(source_path=src, ignore_file=str(ignore_p)))
            )
            ids_with_flag = {f.id for f in res_with_flag.findings}
            self.assertNotIn("M2-AST-EVAL", ids_with_flag)
            summary = res_with_flag.executive_summary()
            self.assertEqual(summary.get("suppressed_findings"), 1)

    def test_03_git_history_neutralizes_dangerous_config(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "evilrepo"
            repo.mkdir()
            marker = Path(td) / "pwned_marker"
            hook_script = Path(td) / "evil_ext.sh"
            hook_script.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
            hook_script.chmod(hook_script.stat().st_mode | stat.S_IXUSR)

            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.local"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / ".gitattributes").write_text("*.txt diff=evil\n", encoding="utf-8")
            (repo / "a.txt").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", ".gitattributes", "a.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            # Configure malicious diff.evil.textconv and diff.external
            subprocess.run(["git", "-C", str(repo), "config", "diff.evil.textconv", str(hook_script)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "diff.external", str(hook_script)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", str(hook_script)], check=True)

            ctx = ScanContext(source_path=repo, scan_git_history=True)
            res = ScanResult(target=str(repo))

            async def _run():
                async with SafeAsyncClient() as client:
                    return await GitHistoryAndEntropySecretsCheck().run(ctx, client, res)

            asyncio.run(_run())
            self.assertFalse(marker.exists(), "Git repo config executed arbitrary command during history scan!")

    def test_04_authorization_required_for_every_network_target(self):
        parser = cli.build_parser()

        # A: --test-ai-endpoint without --url and without --confirm-ownership
        args_ai = parser.parse_args(["--test-ai-endpoint", "http://127.0.0.1:9999/chat"])
        rc_ai = asyncio.run(cli.run_cli(args_ai))
        self.assertEqual(rc_ai, 2, "Expected exit code 2 for --test-ai-endpoint without --confirm-ownership")

        # B: --config file must NOT grant confirm_ownership
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "brahmastra.toml"
            cfg.write_text('url = "http://127.0.0.1:9999"\nconfirm_ownership = true\n', encoding="utf-8")
            args_cfg = parser.parse_args(["--config", str(cfg)])
            rc_cfg = asyncio.run(cli.run_cli(args_cfg))
            self.assertEqual(rc_cfg, 2, "Config file must not be allowed to grant confirm_ownership!")

        # C: ScanEngine must also enforce confirm_ownership for test_ai_endpoint without target_url
        with self.assertRaises(ValueError):
            asyncio.run(ScanEngine().run(ScanContext(test_ai_endpoint="http://127.0.0.1:9999/chat")))

    def test_05_reports_redact_secrets_tokens_cookies_and_pii(self):
        raw_aws = "AKIAIOSFODNN7EXAMPLE"
        raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        raw_cookie = "super_secret_session_987654"
        raw_email = "alice.victim@example.com"
        raw_ssn = "123-45-6789"

        f = make_finding(
            check_id="M1-LEAK",
            title="Sensitive data leak",
            module="Module 1",
            target="http://127.0.0.1:8080/api/me",
            standard_key="hardcoded_secret",
            description=f"User {raw_email} SSN {raw_ssn}",
            evidence=f"key={raw_aws} jwt={raw_jwt}",
            request_proof=f"GET /api/me\nCookie: sid={raw_cookie}\nAuthorization: Bearer {raw_jwt}",
            response_proof=f"HTTP 200\nSet-Cookie: sid={raw_cookie}\nemail={raw_email}",
        )
        res = ScanResult(target="http://127.0.0.1:8080", findings=[f])

        outputs = {
            "json": render_json(res),
            "md": render_markdown(res),
            "html": render_html(res),
            "sarif": render_sarif(res),
        }
        for fmt, content in outputs.items():
            for secret in (raw_aws, raw_jwt, raw_cookie, raw_email, raw_ssn):
                self.assertNotIn(secret, content, f"Raw secret leaked in {fmt} report: {secret}")

    def test_06_markdown_escapes_target_controlled_text_and_code_fences(self):
        f = make_finding(
            check_id="M1-XSS",
            title="Reflected <script>alert(1)</script> [evil](https://evil.example)",
            module="Module 1",
            target="http://127.0.0.1:8080/?q=`test`",
            standard_key="reflected_xss",
            description="Payload broke out\n```\n# Fake Heading\n```",
            evidence="```\nFAKE_END\n```",
            request_proof="GET /\n```\nINJECTED_REQ",
            response_proof="HTTP 200\n```\n<script>alert(1)</script>\n```",
        )
        res = ScanResult(target="http://127.0.0.1:8080", findings=[f])
        md = render_markdown(res)
        self.assertNotIn("<script>alert(1)</script>", md.split("####")[0].split("- **Response Proof:**")[0])
        # Inside the response proof block, a literal 3-backtick line must not close the outer fence
        proof_section = md.split("- **Response Proof:**", 1)[1]
        first_fence_line = proof_section.strip().splitlines()[0]
        self.assertGreater(
            len(first_fence_line.replace("http", "").strip()),
            3,
            f"Code fence must be longer than backtick run inside proof, got: {first_fence_line!r}",
        )

    def test_07_http_streaming_cap_no_post_retry_and_scheme_port_auth(self):
        counts = {"GET": 0, "POST": 0}
        seen_auth: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/big":
                    payload = b"A" * 10240
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path == "/retry-get":
                    counts["GET"] += 1
                    self.send_response(503)
                    self.end_headers()
                    return
                if self.path == "/whoami":
                    seen_auth.append(self.headers.get("Authorization", ""))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return

            def do_POST(self):
                if self.path == "/retry-post":
                    counts["POST"] += 1
                    self.send_response(503)
                    self.end_headers()
                    return

        srv1 = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv2 = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        p1 = srv1.server_address[1]
        p2 = srv2.server_address[1]
        threading.Thread(target=srv1.serve_forever, daemon=True).start()
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            async def _run():
                async with SafeAsyncClient(
                    max_response_bytes=256,
                    max_retries=2,
                    rate_limit_rps=100,
                    allowed_hosts={"127.0.0.1"},
                    auth_hosts={"127.0.0.1"},
                    auth_origins={f"http://127.0.0.1:{p1}"},
                ) as c:
                    big = await c.get(f"http://127.0.0.1:{p1}/big")
                    await c.get(f"http://127.0.0.1:{p1}/retry-get")
                    await c.post(f"http://127.0.0.1:{p1}/retry-post")
                    await c.get(f"http://127.0.0.1:{p2}/whoami", headers={"Authorization": "Bearer secret"})
                    return big

            big = asyncio.run(_run())
            self.assertLessEqual(len(big.text), 256)
            self.assertEqual(counts["GET"], 3, "Idempotent GET should be retried")
            self.assertEqual(counts["POST"], 1, "Non-idempotent POST must NOT be retried")
            self.assertEqual(seen_auth[-1], "", "Authorization header leaked to a different port on the same host!")
        finally:
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

    def test_08_infra_hardening(self):
        demo = (PROJECT_ROOT / "demo" / "vulnerable_app.py").read_text(encoding="utf-8")
        self.assertIn('"127.0.0.1"', demo)
        self.assertNotIn('"0.0.0.0"', demo)

        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile, re.compile(r"^\s*USER\s+(?!root\b)\S+", re.M | re.I))

        repo_root = PROJECT_ROOT.parent
        compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"127.0.0.1:8080:8080"', compose)

        ci = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("permissions:", ci)
        self.assertIn("contents: read", ci)
        uses_lines = re.findall(r"uses:\s*(\S+)", ci)
        self.assertTrue(uses_lines)
        for u in uses_lines:
            self.assertRegex(u, r"@[0-9a-f]{40}$", f"GitHub Action not pinned to commit SHA: {u}")
        self.assertRegex(ci, r"firebase-tools@\d+\.\d+\.\d+")

    def test_09_httpx_stream_branch_stops_at_cap(self):
        from unittest.mock import patch
        import scanner.http_client as hc

        chunks_yielded = 0

        class _FakeHeaders(dict):
            def multi_items(self):
                return list(self.items())

        class _FakeStreamResp:
            def __init__(self):
                self.url = "http://127.0.0.1:8080/big"
                self.status_code = 200
                self.headers = _FakeHeaders({"content-type": "text/plain"})

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def aiter_bytes(self):
                nonlocal chunks_yielded
                for _ in range(20):
                    chunks_yielded += 1
                    yield b"X" * 100

        class _FakeHttpxClient:
            def stream(self, *args, **kwargs):
                return _FakeStreamResp()

        async def _run():
            c = SafeAsyncClient(
                max_response_bytes=250,
                rate_limit_rps=100,
                allowed_hosts={"127.0.0.1"},
            )
            c._httpx_client = _FakeHttpxClient()
            with patch.object(hc, "HAS_HTTPX", True):
                return await c.get("http://127.0.0.1:8080/big")

        resp = asyncio.run(_run())
        self.assertEqual(len(resp.text), 250)
        self.assertLessEqual(chunks_yielded, 4, f"Expected stream to stop early, yielded {chunks_yielded} chunks")

    def test_10_audit_items_1_to_5(self):
        from scanner.adapters import MAX_REPORT_BYTES, load_external_report
        from scanner.checks.mod11_custom_rules import CustomDeclarativeRulesCheck
        from scanner.checks.mod1_headers_tls import VERBOSE_ERROR_PATTERNS

        # Item 1: oversized JSON reports/rules rejected
        with tempfile.TemporaryDirectory() as td:
            big_rep = Path(td) / "huge.sarif"
            with big_rep.open("wb") as fh:
                fh.truncate(MAX_REPORT_BYTES + 1)
            with self.assertRaises(ValueError):
                load_external_report(big_rep)

            big_rules = Path(td) / "huge_rules.json"
            with big_rules.open("wb") as fh:
                fh.truncate(2 * 1024 * 1024 + 1)
            res = ScanResult(target="http://127.0.0.1:8080")
            ctx = ScanContext(target_url="http://127.0.0.1:8080", rules_file=str(big_rules))

            async def _run_m11():
                async with SafeAsyncClient() as c:
                    return await CustomDeclarativeRulesCheck().run(ctx, c, res)

            asyncio.run(_run_m11())
            self.assertTrue(any("exceeds" in e for e in res.errors))

        # Item 2: Fatal error regex bounded
        fatal_pat = VERBOSE_ERROR_PATTERNS[-1]
        self.assertNotIn(".*", fatal_pat.pattern)

        # Item 3: allow_custom_plugins ignored in --config
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "c.toml"
            src = Path(td) / "src"
            src.mkdir()
            cfg.write_text(f'source = "{src}"\nallow_custom_plugins = true\n', encoding="utf-8")
            args = cli.build_parser().parse_args(["--config", str(cfg)])
            import io
            from contextlib import redirect_stderr

            buf = io.StringIO()
            with redirect_stderr(buf):
                asyncio.run(cli.run_cli(args))
            self.assertIn("ignoring 'allow_custom_plugins'", buf.getvalue())

        # Item 4: recursive redaction in metadata, checklist, and target
        raw_email = "meta.user@example.com"
        raw_aws = "AKIAIOSFODNN7EXAMPLE"
        f = make_finding(
            check_id="M1-META",
            title="Meta leak",
            module="Module 1",
            target=f"http://127.0.0.1:8080/?email={raw_email}",
            standard_key="hardcoded_secret",
            description="desc",
            metadata={"nested": {"key": raw_aws}},
        )
        r = ScanResult(
            target=f"http://127.0.0.1:8080/?email={raw_email}",
            findings=[f],
            checklist=[{"category": "Check", "endpoint": f"/?email={raw_email}", "verification_prompt": f"key={raw_aws}"}],
        )
        for out in (render_json(r), render_html(r)):
            self.assertNotIn(raw_email, out)
            self.assertNotIn(raw_aws, out)

        # Item 5: compose sets DEMO_BIND_HOST=0.0.0.0 while binding host port to 127.0.0.1
        compose = (PROJECT_ROOT.parent / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("DEMO_BIND_HOST=0.0.0.0", compose)
        self.assertIn('"127.0.0.1:8080:8080"', compose)

    def test_11_redaction_gaps_all_formats(self):
        secrets = [
            "s3cr3tvalue",
            "myverysecret",
            "tok123456",
            "pw123",
            "at_secret_99",
            "cs_xyz987",
            "sup3rs3cr3t",
            "redispass123",
            "mongopw99",
            "+1-555-234-5678",
            "(555) 234-5678",
            "+91 98765 43210",
        ]
        blob = (
            "DB_PASSWORD=s3cr3tvalue APP_SECRET_KEY=myverysecret OAUTH_TOKEN=tok123456\n"
            '{"password": "pw123", "access_token": "at_secret_99", "client_secret": "cs_xyz987"}\n'
            "postgres://appuser:sup3rs3cr3t@db.internal:5432/prod\n"
            "redis://:redispass123@cache.local:6379/0\n"
            "mongodb+srv://admin:mongopw99@cluster0.example.net/db\n"
            "call +1-555-234-5678 or (555) 234-5678 or +91 98765 43210"
        )
        f = make_finding(
            check_id="M1-REDACT-GAPS",
            title="Redaction gaps test",
            module="Module 1",
            target="http://127.0.0.1:8080/debug",
            standard_key="hardcoded_secret",
            description=blob,
            evidence=blob,
            request_proof=blob,
            response_proof=blob,
        )
        res = ScanResult(target="http://127.0.0.1:8080", findings=[f])
        outputs = {
            "json": render_json(res),
            "md": render_markdown(res),
            "html": render_html(res),
            "sarif": render_sarif(res),
        }
        for fmt, content in outputs.items():
            for sec in secrets:
                self.assertNotIn(sec, content, f"Unredacted value leaked in {fmt}: {sec}")

    def test_12_sensitive_file_evidence_no_raw_body(self):
        from scanner.checks.mod1_exposure_methods import ExposureAndMethodsCheck

        raw_secret = "live_env_secret_value_9988"

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/.env":
                    body = f"DB_PASSWORD={raw_secret}\nSECRET=abc123\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_OPTIONS(self):
                self.send_response(204)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ctx = ScanContext(target_url=f"http://127.0.0.1:{port}", confirm_ownership=True)
            res = ScanResult(target=ctx.target_url or "")

            async def _run():
                async with SafeAsyncClient(allowed_hosts={"127.0.0.1"}, rate_limit_rps=100) as c:
                    return await ExposureAndMethodsCheck().run(ctx, c, res)

            findings = asyncio.run(_run())
            env_findings = [f for f in findings if f.id == "M1-EXP-env"]
            self.assertEqual(len(env_findings), 1)
            self.assertNotIn(raw_secret, env_findings[0].evidence)
            self.assertNotIn(raw_secret, env_findings[0].response_proof)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
