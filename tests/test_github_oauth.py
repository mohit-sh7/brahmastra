"""Unit & mock-server tests for headless GitHub OAuth logic (`scanner/github_oauth.py`)."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.github_oauth import (
    GitHubOAuthClient,
    GitHubOAuthConfig,
    GitHubOAuthError,
    OAuthStateStore,
    OAuthToken,
    build_authorize_url,
    exchange_code_for_token,
    generate_oauth_state,
    generate_pkce_pair,
    load_oauth_config_from_env,
    parse_oauth_callback,
    validate_callback_state,
)


class TestGitHubOAuth(unittest.TestCase):
    def test_state_pkce_and_authorize_url(self):
        s1 = generate_oauth_state()
        s2 = generate_oauth_state()
        self.assertNotEqual(s1, s2)
        verifier, challenge = generate_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertGreaterEqual(len(challenge), 43)

        cfg = GitHubOAuthConfig(client_id="cid_123", client_secret="sec_456")
        url = build_authorize_url(cfg, s1, code_challenge=challenge)
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.hostname, "github.com")
        self.assertEqual(parsed.path, "/login/oauth/authorize")
        self.assertEqual(qs["client_id"], ["cid_123"])
        self.assertEqual(qs["scope"], ["read:user repo"])
        self.assertEqual(qs["state"], [s1])
        self.assertEqual(qs["code_challenge"], [challenge])
        self.assertEqual(qs["code_challenge_method"], ["S256"])

        validate_callback_state(s1, s1)
        with self.assertRaises(GitHubOAuthError):
            validate_callback_state(s1, s2)
        with self.assertRaises(GitHubOAuthError):
            validate_callback_state(s1, None)

    def test_rejects_insecure_non_loopback_urls(self):
        with self.assertRaises(GitHubOAuthError):
            GitHubOAuthConfig(client_id="c", client_secret="s", redirect_uri="http://evil.example/cb")
        with self.assertRaises(GitHubOAuthError):
            GitHubOAuthConfig(client_id="c", client_secret="s", token_url="http://evil.example/tok")

    def test_oauth_token_redacts_and_checks_scope_expiry(self):
        tok = OAuthToken(access_token="gho_super_secret", scope="read:user,repo", expires_in=60, created_at=1000.0)
        self.assertTrue(tok.has_scope("repo"))
        self.assertTrue(tok.has_scope("read:user"))
        self.assertFalse(tok.has_scope("delete_repo"))
        self.assertFalse(tok.is_expired(now=1010.0))
        self.assertTrue(tok.is_expired(now=1040.0))
        self.assertNotIn("gho_super_secret", repr(tok))
        self.assertEqual(tok.to_dict()["access_token"], "<redacted>")
        self.assertEqual(tok.to_dict(include_secret=True)["access_token"], "gho_super_secret")

    def test_parse_callback_handles_errors(self):
        code, state = parse_oauth_callback("http://127.0.0.1:8787/callback?code=abc123&state=xyz789")
        self.assertEqual((code, state), ("abc123", "xyz789"))
        with self.assertRaises(GitHubOAuthError) as err:
            parse_oauth_callback("http://127.0.0.1:8787/callback?error=access_denied&error_description=User+cancelled")
        self.assertIn("User cancelled", str(err.exception))

    def test_load_oauth_config_from_env(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(GitHubOAuthError):
                load_oauth_config_from_env()
        with patch.dict(
            os.environ,
            {"GITHUB_CLIENT_ID": "my_cid", "GITHUB_CLIENT_SECRET": "my_sec"},
            clear=True,
        ):
            cfg = load_oauth_config_from_env()
            self.assertEqual(cfg.client_id, "my_cid")
            self.assertEqual(cfg.client_secret, "my_sec")

    def test_full_client_flow_pkce_refresh_viewer_and_revoke(self):
        seen_verifiers: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, code: int, obj: dict):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
                if form.get("grant_type") == ["refresh_token"]:
                    return self._send_json(
                        200,
                        {"access_token": "gho_refreshed_tok", "token_type": "bearer", "scope": "read:user,repo", "expires_in": 3600},
                    )
                code = form.get("code", [""])[0]
                if form.get("code_verifier"):
                    seen_verifiers.append(form["code_verifier"][0])
                if code == "good_code" and form.get("client_secret") == ["sec_456"]:
                    return self._send_json(
                        200,
                        {
                            "access_token": "gho_test_tok",
                            "token_type": "bearer",
                            "scope": "read:user,repo",
                            "refresh_token": "ghr_test_ref",
                            "expires_in": 3600,
                        },
                    )
                return self._send_json(200, {"error": "bad_verification_code", "error_description": "Invalid code"})

            def do_GET(self):
                if self.path == "/user" and self.headers.get("Authorization") == "Bearer gho_test_tok":
                    return self._send_json(200, {"login": "mohit-sh7"})
                return self._send_json(401, {"message": "Bad credentials"})

            def do_DELETE(self):
                if self.path == "/applications/cid_123/grant":
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = GitHubOAuthConfig(
                client_id="cid_123",
                client_secret="sec_456",
                token_url=f"{base}/login/oauth/access_token",
                api_base=base,
            )
            client = GitHubOAuthClient(cfg, state_store=OAuthStateStore(ttl_seconds=120))

            # 1. Begin authorization (mints state + PKCE)
            auth_req = client.begin_authorization()
            self.assertIn("code_challenge_method=S256", auth_req.authorize_url)
            self.assertIsNotNone(auth_req.code_verifier)

            # 2. Complete authorization from full callback URL
            callback = f"http://127.0.0.1:8787/callback?code=good_code&state={auth_req.state}"
            tok = client.complete_authorization(callback)
            self.assertEqual(tok.access_token, "gho_test_tok")
            self.assertEqual(seen_verifiers[-1], auth_req.code_verifier)

            # 3. Single-use state prevents replay attack
            with self.assertRaises(GitHubOAuthError):
                client.complete_authorization(callback)

            # 4. Viewer confirmation
            viewer = client.fetch_viewer(tok)
            self.assertEqual(viewer["login"], "mohit-sh7")

            # 5. Token refresh
            refreshed = client.refresh_access_token(tok.refresh_token or "")
            self.assertEqual(refreshed.access_token, "gho_refreshed_tok")

            # 6. Clean grant revocation
            self.assertTrue(client.revoke_grant(tok))

            # 7. Backwards-compatible standalone helper still works
            s = generate_oauth_state()
            legacy = exchange_code_for_token(cfg, "good_code", expected_state=s, received_state=s)
            self.assertEqual(legacy["access_token"], "gho_test_tok")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
