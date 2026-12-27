"""Unit & localhost integration tests for v0.3 roadmap features."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.checks.mod0_crawler import extract_js_routes_and_params
from scanner.checks.mod1_injection_probes import SafeInjectionProbesCheck, measure_timing_delta
from scanner.checks.mod2_git_secrets import verify_secret_liveness
from scanner.checks.mod2_iac_scan import analyze_iac_attack_paths
from scanner.checks.mod8_deps_infra import DepsAndInfraCheck, enrich_vuln_exploitability
from scanner.checks.mod9_business_logic import BusinessLogicChecklistCheck
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult
from scanner.oob import OobCanaryServer
from scanner.taint import analyze_multilang_taint, analyze_python_taint, build_import_call_graph


class TestV03Roadmap(unittest.TestCase):
    def test_python_taint_flags_unsanitized_and_suppresses_sanitized(self):
        vuln_py = (
            "def handler(request, cursor):\n"
            "    q = request.args.get('q')\n"
            "    eval(q)\n"
            "    cursor.execute(f'SELECT * FROM t WHERE a={q}')\n"
        )
        hits = analyze_python_taint(vuln_py, "app.py")
        ids = {h.check_id for h in hits}
        self.assertIn("M2-TAINT-EVAL", ids)
        self.assertIn("M2-TAINT-SQLI", ids)

        safe_py = (
            "import shlex, subprocess\n"
            "def handler(request, cursor):\n"
            "    q = request.args.get('q')\n"
            "    clean = shlex.quote(q)\n"
            "    subprocess.run(clean, shell=True)\n"
            "    cursor.execute('SELECT * FROM t WHERE a=?', (q,))\n"
        )
        safe_hits = analyze_python_taint(safe_py, "safe.py")
        self.assertEqual(safe_hits, [])

    def test_multilang_taint_js_and_php(self):
        js = (
            "const name = req.query.name;\n"
            "el.innerHTML = name;\n"
        )
        self.assertEqual(len(analyze_multilang_taint(js, "app.js", "js")), 1)

        js_safe = (
            "const raw = req.query.name;\n"
            "const clean = DOMPurify.sanitize(raw);\n"
            "el.innerHTML = clean;\n"
        )
        self.assertEqual(analyze_multilang_taint(js_safe, "safe.js", "js"), [])

        php = "$id = $_GET['id'];\nsystem($id);\n"
        self.assertEqual(len(analyze_multilang_taint(php, "index.php", "php")), 1)

    def test_call_graph_cve_reachability_and_kev_epss(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text("flask==2.0.0\nunusedpkg==1.0.0\n", encoding="utf-8")
            (root / "app.py").write_text("import flask\n", encoding="utf-8")
            graph = build_import_call_graph(root)
            self.assertTrue(graph.is_package_reachable("flask"))
            self.assertFalse(graph.is_package_reachable("unusedpkg"))

            db_path = root / "osv.json"
            db_path.write_text(
                json.dumps(
                    {
                        "_kev": ["CVE-2024-0001"],
                        "_epss": {"CVE-2024-0001": 0.92, "CVE-2024-0002": 0.05},
                        "PyPI:flask==2.0.0": [{"id": "CVE-2024-0001", "summary": "KEV flaw"}],
                        "PyPI:unusedpkg==1.0.0": [{"id": "CVE-2024-0002", "summary": "Low flaw"}],
                    }
                ),
                encoding="utf-8",
            )
            ctx = ScanContext(source_path=root, osv_offline_db=str(db_path))
            res = ScanResult(target=str(root))

            async def _run():
                async with SafeAsyncClient() as c:
                    return await DepsAndInfraCheck().run(ctx, c, res)

            findings = asyncio.run(_run())
            by_id = {f.id: f for f in findings}
            self.assertTrue(by_id["M8-OSV-CVE-2024-0001"].metadata["reachable"])
            self.assertTrue(by_id["M8-OSV-CVE-2024-0001"].metadata["in_kev"])
            self.assertEqual(by_id["M8-OSV-CVE-2024-0001"].severity, "CRITICAL")
            self.assertFalse(by_id["M8-OSV-CVE-2024-0002"].metadata["reachable"])
            self.assertEqual(enrich_vuln_exploitability("CVE-2024-0001", {"CVE-2024-0001"}, {"CVE-2024-0001": 0.92})["priority"], "CRITICAL")

    def test_js_bundle_route_extraction(self):
        js = (
            'fetch("/api/v2/orders?limit=10&sort=asc");'
            'axios.get("/graphql");'
            'const schema = "/openapi.json";'
        )
        urls, params = extract_js_routes_and_params("http://127.0.0.1:8080/", js)
        self.assertIn("http://127.0.0.1:8080/api/v2/orders?limit=10&sort=asc", urls)
        self.assertIn("http://127.0.0.1:8080/graphql", urls)
        self.assertIn("http://127.0.0.1:8080/openapi.json", urls)
        self.assertEqual(params["http://127.0.0.1:8080/api/v2/orders"], {"limit", "sort"})

    def test_oob_dns_and_smtp_canaries(self):
        srv = OobCanaryServer()
        srv.start()
        dns_port = srv.start_dns()
        smtp_port = srv.start_smtp()
        try:
            # DNS query packet for minted subdomain
            tok_d, domain = srv.mint_canary_domain("dns")
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
            pkt = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(pkt, ("127.0.0.1", dns_port))
                s.recvfrom(512)
            self.assertTrue(srv.was_hit(tok_d))
            self.assertEqual(srv.hit_details(tok_d)["protocol"], "dns")

            # SMTP session containing minted token
            tok_s, _ = srv.mint_canary_domain("smtp")
            with socket.create_connection(("127.0.0.1", smtp_port), timeout=2.0) as conn:
                conn.recv(256)
                conn.sendall(f"RCPT TO:<{tok_s}@oob.local>\r\n".encode("ascii"))
                conn.recv(256)
                conn.sendall(b"QUIT\r\n")
                conn.recv(256)
            import time

            time.sleep(0.05)
            self.assertTrue(srv.was_hit(tok_s))
            self.assertEqual(srv.hit_details(tok_s)["protocol"], "smtp")
        finally:
            srv.stop()

    def test_boolean_differential_sqli_and_timing_delta(self):
        import urllib.parse

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("q", [""])[0]
                if "'1'='2" in q:
                    body = b"<html>empty</html>"
                else:
                    body = b"<html>" + b"result row " * 20 + b"</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ctx = ScanContext(target_url=f"http://127.0.0.1:{port}", confirm_ownership=True)
            res = ScanResult(target=ctx.target_url or "")

            async def _run():
                async with SafeAsyncClient(allowed_hosts={"127.0.0.1"}, rate_limit_rps=100) as c:
                    return await SafeInjectionProbesCheck().run(ctx, c, res)

            findings = asyncio.run(_run())
            self.assertTrue(any(f.id == "M1-SQLI-BLIND-DIFF" for f in findings))
        finally:
            srv.shutdown()
            srv.server_close()

        sig, delta = measure_timing_delta([10.0, 12.0, 11.0], [520.0, 540.0, 530.0])
        self.assertTrue(sig)
        self.assertGreaterEqual(delta, 500.0)
        sig_jitter, _ = measure_timing_delta([100.0, 300.0, 200.0], [310.0, 320.0, 315.0])
        self.assertFalse(sig_jitter)

    def test_coupon_concurrent_race_condition_detected(self):
        redeemed: dict[str, int] = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                code = json.loads(self.rfile.read(length).decode("utf-8") or "{}").get("code", "")
                # Intentionally non-atomic: always accepts race coupon code
                redeemed[code] = redeemed.get(code, 0) + 1
                raw = json.dumps({"id": f"r{redeemed[code]}"}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_DELETE(self):
                self.send_response(204)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ctx = ScanContext(
                target_url=f"http://127.0.0.1:{port}",
                confirm_ownership=True,
                active_mode=True,
                coupon_url=f"http://127.0.0.1:{port}/coupon",
            )
            res = ScanResult(target=ctx.target_url or "")

            async def _run():
                async with SafeAsyncClient(allowed_hosts={"127.0.0.1"}, rate_limit_rps=100, concurrency=10) as c:
                    return await BusinessLogicChecklistCheck().run(ctx, c, res)

            findings = asyncio.run(_run())
            self.assertTrue(any(f.id == "M9-LOGIC-RACE-COUPON" for f in findings))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_secret_liveness_verifier_and_iac_chaining(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                ok = self.headers.get("Authorization") == "Bearer live-slack-tok"
                raw = json.dumps({"ok": ok}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                code = 200 if self.headers.get("Authorization") == "Bearer live-gh-tok" else 401
                self.send_response(code)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            eps = {
                "slack": f"http://127.0.0.1:{port}/slack",
                "github": f"http://127.0.0.1:{port}/user",
            }

            async def _run():
                async with SafeAsyncClient(allowed_hosts={"127.0.0.1"}, rate_limit_rps=100) as c:
                    r1 = await verify_secret_liveness("slack", "live-slack-tok", c, endpoints=eps)
                    r2 = await verify_secret_liveness("slack", "dead-tok", c, endpoints=eps)
                    r3 = await verify_secret_liveness("github", "live-gh-tok", c, endpoints=eps)
                    return r1, r2, r3

            r1, r2, r3 = asyncio.run(_run())
            self.assertTrue(r1["live"])
            self.assertFalse(r2["live"])
            self.assertTrue(r3["live"])
        finally:
            srv.shutdown()
            srv.server_close()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ing.yaml").write_text("apiVersion: networking.k8s.io/v1\nkind: Ingress\n", encoding="utf-8")
            (root / "dep.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\nprivileged: true\n", encoding="utf-8")
            (root / "iam.tf").write_text('policy = "{\\"Action\\": \\"*\\"}"\n', encoding="utf-8")
            chains = analyze_iac_attack_paths(root)
            self.assertEqual(len(chains), 1)
            self.assertEqual(chains[0]["id"], "M2-IAC-CHAIN-CRIT")


if __name__ == "__main__":
    unittest.main()
