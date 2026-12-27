"""Regression tests for security audit fixes (items 1-5, 8, 9).

Each test is designed to fail before the corresponding fix and pass after.
All network tests bind exclusively to loopback (127.0.0.1).
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import re
import socket
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

BACKEND_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.github_oauth import GitHubOAuthClient, GitHubOAuthConfig, OAuthToken
from scanner.http_client import SafeAsyncClient, is_blocked_ip
from scanner.taint import analyze_python_taint


class _LocalTestServer:
    """Minimal loopback HTTP server supporting redirects and /ok endpoints."""

    def __init__(self, handler_cls):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _raw_http(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict | None = None,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=hdrs, method=method)

    class _NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedir())
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8")


class TestApiServerSecurityFixes(unittest.TestCase):
    def setUp(self) -> None:
        api_server._SESSIONS.clear()
        if hasattr(api_server, "_STATE_BINDINGS"):
            api_server._STATE_BINDINGS.clear()
        if hasattr(api_server, "_RATE_LIMITER"):
            api_server._RATE_LIMITER.reset()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "GITHUB_CLIENT_ID": "test-client-id",
                "GITHUB_CLIENT_SECRET": "test-client-secret",
                "APP_URL": "https://app.example.test",
                "BRAHMASTRA_API_KEY": "secret-api-key-12345",
                "BRAHMASTRA_ALLOWED_TARGETS": "allowed.example.test",
                "GITHUB_TOKEN": "ghp_server_env_token_should_never_be_used",
            },
            clear=False,
        )
        self.env_patch.start()
        self.srv = _LocalTestServer(api_server.BrahmastraApiHandler)
        self.srv.start()

    def tearDown(self) -> None:
        self.srv.stop()
        self.env_patch.stop()
        api_server._SESSIONS.clear()

    # Item 1: /api/backend/scan/live requires auth
    def test_scan_live_requires_auth(self):
        status, _, _ = _raw_http(
            self.srv.base_url,
            "POST",
            "/api/backend/scan/live",
            body={"url": "https://allowed.example.test", "confirm_ownership": True},
        )
        self.assertEqual(status, 401)

    # Item 1: /api/backend/scan/live verifies target ownership server-side
    def test_scan_live_rejects_unverified_target(self):
        with mock.patch("scanner.http_client.resolve_and_validate_host", return_value="93.184.216.34"):
            status, _, body = _raw_http(
                self.srv.base_url,
                "POST",
                "/api/backend/scan/live",
                headers={"Authorization": "Bearer secret-api-key-12345"},
                body={"url": "https://not-owned.example.test", "confirm_ownership": True},
            )
        self.assertEqual(status, 403)
        self.assertIn("ownership", body.lower())

    # Item 1: /api/backend/scan/live enforces rate limits
    def test_scan_live_rate_limit(self):
        with mock.patch.dict(os.environ, {"BRAHMASTRA_LIVE_RATE_LIMIT": "2"}):
            with mock.patch.object(api_server, "ScanEngine") as mock_engine, mock.patch(
                "scanner.http_client.resolve_and_validate_host", return_value="93.184.216.34"
            ):
                fake_result = mock.MagicMock()
                fake_result.to_dict.return_value = {"findings": [], "executive_summary": {}}
                mock_engine.return_value.run = mock.AsyncMock(return_value=fake_result)
                statuses = []
                for _ in range(3):
                    st, _, _ = _raw_http(
                        self.srv.base_url,
                        "POST",
                        "/api/backend/scan/live",
                        headers={"Authorization": "Bearer secret-api-key-12345"},
                        body={"url": "https://allowed.example.test", "confirm_ownership": True},
                    )
                    statuses.append(st)
                self.assertEqual(statuses[:2], [200, 200])
                self.assertEqual(statuses[2], 429)

    # Item 1: /api/backend/scan/live rejects GitHub cookie alone (requires Firebase ID token)
    def test_scan_live_rejects_github_cookie_without_firebase_token(self):
        sid = "session-untrusted-1"
        api_server._SESSIONS[sid] = {
            "token": OAuthToken(access_token="gho_user_session_tok"),
            "viewer": {"login": "alice"},
            "expires_at": 9999999999.0,
        }
        st, _, _ = _raw_http(
            self.srv.base_url,
            "POST",
            "/api/backend/scan/live",
            headers={"Cookie": f"{api_server.SESSION_COOKIE}={sid}"},
            body={"url": "https://allowed.example.test", "confirm_ownership": True},
        )
        self.assertEqual(st, 401)

    # Item 1 & 3: Firebase user cannot run active_mode on unverified domain even with confirm_ownership: true
    def test_scan_live_blocks_active_mode_until_domain_verified(self):
        fake_fb_user = {"uid": "uid-alice", "email": "alice@example.test", "email_verified": True}
        with mock.patch.object(api_server, "verify_firebase_id_token", return_value=fake_fb_user), mock.patch(
            "scanner.http_client.resolve_and_validate_host", return_value="93.184.216.34"
        ):
            # Active scan on allowlisted domain without domain proof -> 403
            st_unverified, _, body = _raw_http(
                self.srv.base_url,
                "POST",
                "/api/backend/scan/live",
                headers={"X-Firebase-Token": "header.payload.sig"},
                body={
                    "url": "https://allowed.example.test",
                    "confirm_ownership": True,
                    "active_mode": True,
                    "oob": True,
                    "scope_hosts": ["evil.example.test"],
                },
            )
            self.assertEqual(st_unverified, 403)
            self.assertIn("proved you own", body.lower())

            # Complete domain challenge + verification flow
            ch_st, _, ch_body = _raw_http(
                self.srv.base_url,
                "GET",
                "/api/domains/challenge?domain=owned.example.test",
                headers={"X-Firebase-Token": "header.payload.sig"},
            )
            self.assertEqual(ch_st, 200)
            token = json.loads(ch_body)["token"]

            with mock.patch.object(api_server, "_fetch_well_known_token", return_value=token):
                ver_st, _, ver_body = _raw_http(
                    self.srv.base_url,
                    "POST",
                    "/api/domains/verify",
                    headers={"X-Firebase-Token": "header.payload.sig"},
                    body={"domain": "owned.example.test"},
                )
            self.assertEqual(ver_st, 200)
            self.assertTrue(json.loads(ver_body)["verified"])

            # Now active scan succeeds on owned.example.test, but oob/scope_hosts stay locked!
            captured_ctx = {}

            async def fake_run(ctx):
                captured_ctx["active_mode"] = ctx.active_mode
                captured_ctx["oob_enabled"] = ctx.oob_enabled
                captured_ctx["scope_hosts"] = ctx.scope_hosts
                captured_ctx["block_private_ips"] = ctx.block_private_ips
                res = mock.MagicMock()
                res.to_dict.return_value = {"findings": [], "executive_summary": {}}
                return res

            with mock.patch.object(api_server, "ScanEngine") as mock_engine:
                mock_engine.return_value.run = fake_run
                st_ok, _, _ = _raw_http(
                    self.srv.base_url,
                    "POST",
                    "/api/backend/scan/live",
                    headers={"X-Firebase-Token": "header.payload.sig"},
                    body={
                        "url": "https://owned.example.test",
                        "active_mode": True,
                        "oob": True,
                        "scope_hosts": ["evil.example.test"],
                    },
                )
            self.assertEqual(st_ok, 200)
            self.assertTrue(captured_ctx["active_mode"])
            self.assertFalse(captured_ctx["oob_enabled"])
            self.assertEqual(captured_ctx["scope_hosts"], ["owned.example.test"])
            self.assertTrue(captured_ctx["block_private_ips"])

    # Item 2: /api/backend/scan/live blocks loopback, private, and cloud metadata before starting ScanEngine
    def test_scan_live_blocks_internal_and_metadata_targets(self):
        fake_fb_user = {"uid": "uid-bob", "email": "bob@example.test", "email_verified": True}
        with mock.patch.object(api_server, "verify_firebase_id_token", return_value=fake_fb_user), mock.patch.object(
            api_server, "ScanEngine"
        ) as mock_engine:
            for target in (
                "http://127.0.0.1:8080",
                "http://localhost:8080",
                "http://10.0.0.1",
                "http://169.254.169.254/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
            ):
                with self.subTest(target=target):
                    st, _, _ = _raw_http(
                        self.srv.base_url,
                        "POST",
                        "/api/backend/scan/live",
                        headers={"X-Firebase-Token": "header.payload.sig"},
                        body={"url": target, "confirm_ownership": True, "active_mode": True},
                    )
                    self.assertEqual(st, 403)
            mock_engine.assert_not_called()

    # Item 3: /api/github/scan must NEVER fall back to server GITHUB_TOKEN / GH_TOKEN
    def test_github_scan_never_uses_server_github_token(self):
        with mock.patch.object(api_server, "clone_github_repo_snapshot") as mock_clone:
            st, _, body = _raw_http(
                self.srv.base_url,
                "POST",
                "/api/github/scan",
                body={"full_name": "octocat/hello-world", "confirm_ownership": True},
            )
            mock_clone.assert_not_called()
        self.assertEqual(st, 401)
        self.assertIn("token", body.lower())

    # Item 4: OAuth state is bound to HttpOnly, Secure, SameSite cookie and verified on callback
    def test_oauth_sets_secure_httponly_samesite_state_cookie_and_verifies(self):
        st, hdrs, body = _raw_http(self.srv.base_url, "GET", "/api/github/auth/url")
        self.assertEqual(st, 200)
        set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("gh_oauth_state_nonce=", set_cookie)
        self.assertIn("httponly", set_cookie.lower())
        self.assertIn("secure", set_cookie.lower())
        self.assertIn("samesite=", set_cookie.lower())

        auth_url = json.loads(body)["url"]
        state = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)["state"][0]

        # Callback WITHOUT the state cookie must fail with 400 and never exchange token
        with mock.patch.object(GitHubOAuthClient, "complete_authorization") as mock_complete:
            cb_st, _, cb_body = _raw_http(
                self.srv.base_url,
                "GET",
                f"/auth/callback?code=fake&state={urllib.parse.quote(state)}",
            )
            mock_complete.assert_not_called()
        self.assertEqual(cb_st, 400)
        self.assertIn("state", cb_body.lower())

        # Callback WITH matching state cookie succeeds and verifies postMessage origin (Item 9)
        cookie_kv = set_cookie.split(";", 1)[0]
        with mock.patch.object(
            GitHubOAuthClient,
            "complete_authorization",
            return_value=OAuthToken(access_token="gho_ok"),
        ), mock.patch.object(
            GitHubOAuthClient,
            "fetch_viewer",
            return_value={"login": "alice", "name": "Alice", "avatar_url": None, "html_url": "https://github.com/alice"},
        ):
            cb_st2, _, cb_body2 = _raw_http(
                self.srv.base_url,
                "GET",
                f"/auth/callback?code=fake&state={urllib.parse.quote(state)}",
                headers={"Cookie": cookie_kv},
            )
        self.assertEqual(cb_st2, 200)
        self.assertNotIn('postMessage(', cb_body2.replace('window.opener.postMessage(', 'POST('))
        self.assertNotIn(', "*")', cb_body2)
        self.assertIn('"https://app.example.test"', cb_body2)

    # Item 9: postMessage never uses wildcard "*" and matches frontend event contract
    def test_oauth_callback_html_uses_app_origin_not_wildcard(self):
        html_ok = api_server._render_oauth_callback_html(True)
        self.assertNotIn(', "*")', html_ok)
        self.assertIn('"https://app.example.test"', html_ok)
        self.assertIn('"OAUTH_AUTH_SUCCESS"', html_ok)
        html_err = api_server._render_oauth_callback_html(False, "denied")
        self.assertIn('"OAUTH_AUTH_ERROR"', html_err)

    # Item 1 & 9: /api/scan/code requires Firebase ID token and is rate limited
    def test_scan_code_requires_auth_and_rate_limits(self):
        # Unauthenticated request must return 401
        unauth_st, _, _ = _raw_http(
            self.srv.base_url,
            "POST",
            "/api/scan/code",
            body={"files": [{"name": "a.py", "content": "x = 1\n"}]},
        )
        self.assertEqual(unauth_st, 401)

        fake_fb_user = {"uid": "uid-coder", "email": "coder@example.test", "email_verified": True}
        with mock.patch.dict(os.environ, {"BRAHMASTRA_CODE_RATE_LIMIT": "2"}), mock.patch.object(
            api_server, "verify_firebase_id_token", return_value=fake_fb_user
        ):
            with mock.patch.object(api_server, "ScanEngine") as mock_engine:
                fake_result = mock.MagicMock()
                fake_result.to_dict.return_value = {"findings": [], "executive_summary": {}}
                mock_engine.return_value.run = mock.AsyncMock(return_value=fake_result)
                statuses = []
                for _ in range(3):
                    st, _, _ = _raw_http(
                        self.srv.base_url,
                        "POST",
                        "/api/scan/code",
                        headers={"X-Firebase-Token": "header.payload.sig"},
                        body={"files": [{"name": "a.py", "content": "x = 1\n"}]},
                    )
                    statuses.append(st)
                self.assertEqual(statuses[:2], [200, 200])
                self.assertEqual(statuses[2], 429)


class TestHttpClientSsrfProtection(unittest.TestCase):
    def test_is_blocked_ip_covers_all_private_and_special_ranges(self):
        blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
        ]
        for ip in blocked:
            with self.subTest(ip=ip):
                self.assertTrue(is_blocked_ip(ip), f"Expected {ip} to be blocked")

        allowed = ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"]
        for ip in allowed:
            with self.subTest(ip=ip):
                self.assertFalse(is_blocked_ip(ip), f"Expected {ip} to be allowed")

    def test_block_private_ips_blocks_loopback_connection(self):
        class _Ok(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"secret")

            def log_message(self, *args):
                return

        srv = _LocalTestServer(_Ok)
        srv.start()
        try:
            async def _go():
                async with SafeAsyncClient(block_private_ips=True, max_retries=0) as c:
                    return await c.get(srv.base_url)

            with self.assertRaises(ValueError):
                asyncio.run(_go())
        finally:
            srv.stop()

    def test_block_private_ips_blocks_redirect_to_loopback(self):
        class _Redir(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/secret")
                self.end_headers()

            def log_message(self, *args):
                return

        srv = _LocalTestServer(_Redir)
        srv.start()
        try:
            # Pretend initial hostname resolves to a public IP, redirect target is 127.0.0.1
            real_getaddrinfo = socket.getaddrinfo
            real_create_conn = socket.create_connection

            def fake_gai(host, port, *args, **kwargs):
                if host == "public-redir.example.test":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
                return real_getaddrinfo(host, port, *args, **kwargs)

            def fake_create_conn(address, *args, **kwargs):
                if address[0] == "93.184.216.34":
                    return real_create_conn(("127.0.0.1", address[1]), *args, **kwargs)
                return real_create_conn(address, *args, **kwargs)

            async def _go():
                async with SafeAsyncClient(block_private_ips=True, max_retries=0) as c:
                    return await c.get(
                        f"http://public-redir.example.test:{srv.port}/start",
                        follow_redirects=True,
                    )

            with mock.patch("socket.getaddrinfo", side_effect=fake_gai), mock.patch(
                "socket.create_connection", side_effect=fake_create_conn
            ):
                with self.assertRaises(ValueError):
                    asyncio.run(_go())
        finally:
            srv.stop()

    def test_default_client_still_allows_loopback_for_cli(self):
        class _Ok(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                return

        srv = _LocalTestServer(_Ok)
        srv.start()
        try:
            async def _go():
                async with SafeAsyncClient() as c:
                    return await c.get(srv.base_url)

            resp = asyncio.run(_go())
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.text, "ok")
        finally:
            srv.stop()


class TestTaintSqlInjectionAnyVarName(unittest.TestCase):
    def test_detects_sqli_on_arbitrary_cursor_and_db_names(self):
        for var_name in ("c", "db", "cur", "session", "self.db"):
            with self.subTest(var_name=var_name):
                code = (
                    "def handler(request, c, db, cur, session):\n"
                    "    uid = request.args.get('id')\n"
                    f"    {var_name}.execute(f'SELECT * FROM users WHERE id = {{uid}}')\n"
                )
                findings = analyze_python_taint(code, "app.py")
                sqli = [f for f in findings if f.check_id == "M2-TAINT-SQLI"]
                self.assertTrue(sqli, f"Expected SQLi finding for {var_name}.execute()")

    def test_does_not_flag_parameterized_queries(self):
        code = (
            "def handler(request, c, db):\n"
            "    uid = request.args.get('id')\n"
            "    c.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
            "    db.execute('SELECT * FROM users WHERE id = %s', [uid])\n"
            "    db.executemany('INSERT INTO t VALUES (?)', [(uid,)])\n"
        )
        findings = analyze_python_taint(code, "app.py")
        sqli = [f for f in findings if f.check_id == "M2-TAINT-SQLI"]
        self.assertEqual(sqli, [])


class TestFirestoreRulesStaticGuard(unittest.TestCase):
    def test_is_valid_bounded_string_list_checks_more_than_first_item(self):
        rules = (REPO_ROOT / "frontend" / "firestore.rules").read_text(encoding="utf-8")
        m = re.search(
            r"function\s+isValidBoundedStringList\s*\([^)]*\)\s*\{([^}]+)\}",
            rules,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "isValidBoundedStringList helper not found")
        body = m.group(1)
        # Must NOT check only arr[0]
        self.assertNotRegex(
            body,
            r"arr\.size\(\)\s*==\s*0\s*\|\|\s*\(arr\[0\]\s+is\s+string",
            "isValidBoundedStringList only validates arr[0]",
        )
        for chunk_idx in range(5):
            self.assertIn(f"isValidStringChunk{chunk_idx}", body)
        for item_idx in (0, 1, 10, 20, 30, 40, 49):
            self.assertIn(f"arr[{item_idx}] is string && arr[{item_idx}].size() <= maxItemLen", rules)


if __name__ == "__main__":
    unittest.main()
