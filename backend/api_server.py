#!/usr/bin/env python3
"""Zero-dependency HTTP API server for deploying Brahmastra backend on Cloud Run.

Serves both the scanning endpoints (`/health`, `/api/backend/status`, `/api/scan/code`,
`/api/github/scan`, `/api/backend/scan/live`) and the full GitHub OAuth 2.0 + PKCE
endpoints (`/api/github/status`, `/api/github/auth/url`, `/auth/github/start`,
`/auth/callback`, `/api/github/repos`, `/auth/github/disconnect`) backed by
`scanner/github_oauth.py`.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from scanner.engine import BUILTIN_CHECK_MODULES, ScanEngine
from scanner.github_connector import (
    GitHubConnectorError,
    clone_github_repo_snapshot,
)
from scanner.github_oauth import (
    GitHubOAuthClient,
    GitHubOAuthConfig,
    GitHubOAuthError,
    OAuthToken,
)
from scanner.models import ScanContext
from scanner.reporter import redact_sensitive_text, render_json

MAX_BODY_BYTES = 512 * 1024  # 512 KB cap for JSON API requests
SESSION_COOKIE = "gh_oauth_session"
OAUTH_STATE_COOKIE = "gh_oauth_state_nonce"
OAUTH_STATE_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60


class _RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = {}

    def allow(self, bucket: str, key: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        full_key = (bucket, key)
        with self._lock:
            q = self._hits.setdefault(full_key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max(1, limit):
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_SESSIONS: dict[str, dict[str, Any]] = {}
_STATE_BINDINGS: dict[str, tuple[str, float]] = {}
_STATE_LOCK = threading.Lock()
_RATE_LIMITER = _RateLimiter()
_FIREBASE_TOKEN_CACHE: dict[str, tuple[dict[str, Any], float]] = {}
_FIREBASE_CACHE_LOCK = threading.Lock()
_VERIFIED_DOMAINS: dict[tuple[str, str], float] = {}
_DOMAIN_LOCK = threading.Lock()
_EPHEMERAL_DOMAIN_SECRET = secrets.token_bytes(32)
_DOMAIN_VERIFY_TTL_SECONDS = 24 * 60 * 60
_FIREBASE_CACHE_TTL_SECONDS = 60.0
_OAUTH_CLIENT: GitHubOAuthClient | None = None
_OAUTH_CLIENT_KEY: tuple[str, str, str] | None = None


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _decode_jwt_payload_unverified(token: str) -> dict[str, Any] | None:
    """Decode JWT payload for defense-in-depth aud/iss checks after server-side verification."""
    import base64

    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def verify_firebase_id_token(id_token: str) -> dict[str, Any] | None:
    """Verify a Firebase ID token server-side via Google Identity Toolkit accounts:lookup.

    Returns user dict {uid, email, email_verified} on success, or None (fail closed).
    """
    token = (id_token or "").strip()
    if not token or token.count(".") != 2 or len(token) > 8192:
        return None
    api_key = os.environ.get("FIREBASE_API_KEY", "").strip()
    if not api_key:
        return None

    now = time.time()
    cache_key = _sha256_hex(token)
    with _FIREBASE_CACHE_LOCK:
        cached = _FIREBASE_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > now:
            return cached[0]
        if len(_FIREBASE_TOKEN_CACHE) > 500:
            expired = [k for k, (_, exp) in _FIREBASE_TOKEN_CACHE.items() if exp <= now]
            for k in expired:
                _FIREBASE_TOKEN_CACHE.pop(k, None)

    url = f"https://identitytoolkit.googleapis.com/v1/accounts:lookup?key={urllib.parse.quote(api_key, safe='')}"
    req = urllib.request.Request(
        url,
        data=json.dumps({"idToken": token}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                return None
            payload = json.loads(resp.read(65536).decode("utf-8"))
    except Exception:
        return None

    users = payload.get("users")
    if not isinstance(users, list) or not users or not isinstance(users[0], dict):
        return None
    user_rec = users[0]
    uid = str(user_rec.get("localId") or "").strip()
    if not uid or user_rec.get("disabled") is True:
        return None

    # Defense in depth: confirm aud/iss match FIREBASE_PROJECT_ID when configured
    project_id = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
    if project_id:
        claims = _decode_jwt_payload_unverified(token)
        if claims is not None:
            aud = str(claims.get("aud") or "")
            iss = str(claims.get("iss") or "")
            if aud and aud != project_id:
                return None
            if iss and iss != f"https://securetoken.google.com/{project_id}":
                return None

    verified_user = {
        "uid": uid,
        "email": str(user_rec.get("email") or ""),
        "email_verified": bool(user_rec.get("emailVerified", False)),
    }
    with _FIREBASE_CACHE_LOCK:
        _FIREBASE_TOKEN_CACHE[cache_key] = (verified_user, now + _FIREBASE_CACHE_TTL_SECONDS)
    return verified_user


def _domain_challenge_token(uid: str, hostname: str) -> str:
    secret_raw = os.environ.get("BRAHMASTRA_DOMAIN_SECRET", "").encode("utf-8")
    key = secret_raw if secret_raw else _EPHEMERAL_DOMAIN_SECRET
    norm_host = hostname.strip().lower().rstrip(".")
    digest = hmac.new(key, f"brahmastra-verify:{uid}:{norm_host}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"brahmastra-verify={digest[:32]}"


def _record_verified_domain(uid: str, hostname: str) -> None:
    norm_host = hostname.strip().lower().rstrip(".")
    with _DOMAIN_LOCK:
        _VERIFIED_DOMAINS[(uid, norm_host)] = time.time() + _DOMAIN_VERIFY_TTL_SECONDS


def _is_domain_verified_for_user(uid: str, hostname: str) -> bool:
    if not uid:
        return False
    norm_host = hostname.strip().lower().rstrip(".")
    now = time.time()
    with _DOMAIN_LOCK:
        exp = _VERIFIED_DOMAINS.get((uid, norm_host))
        if exp is None:
            return False
        if exp <= now:
            _VERIFIED_DOMAINS.pop((uid, norm_host), None)
            return False
        return True


def _fetch_well_known_token(hostname: str) -> str:
    """Fetch /.well-known/brahmastra-verify.txt via SSRF-safe pinned SafeAsyncClient."""
    from scanner.http_client import SafeAsyncClient

    norm_host = hostname.strip().lower().rstrip(".")

    async def _go() -> str:
        async with SafeAsyncClient(
            timeout=5.0,
            max_response_bytes=8192,
            max_retries=0,
            block_private_ips=True,
            allowed_hosts={norm_host},
        ) as client:
            for scheme in ("https", "http"):
                try:
                    resp = await client.get(
                        f"{scheme}://{norm_host}/.well-known/brahmastra-verify.txt",
                        follow_redirects=False,
                    )
                    if resp.status_code == 200 and resp.text:
                        return resp.text
                except ValueError:
                    raise
                except Exception:
                    continue
        return ""

    return asyncio.run(_go())


def _bind_oauth_state(state: str, nonce: str) -> None:
    now = time.time()
    with _STATE_LOCK:
        expired = [s for s, (_, exp) in _STATE_BINDINGS.items() if exp <= now]
        for s in expired:
            _STATE_BINDINGS.pop(s, None)
        _STATE_BINDINGS[state] = (_sha256_hex(nonce), now + OAUTH_STATE_TTL_SECONDS)


def _verify_and_consume_state_binding(state: str | None, cookie_nonce: str | None) -> bool:
    if not state or not cookie_nonce:
        return False
    now = time.time()
    with _STATE_LOCK:
        entry = _STATE_BINDINGS.pop(state, None)
    if not entry:
        return False
    expected_hash, expires_at = entry
    if expires_at <= now:
        return False
    return hmac.compare_digest(expected_hash, _sha256_hex(cookie_nonce))


def _is_target_allowed_server_side(hostname: str) -> bool:
    """Verify target hostname against BRAHMASTRA_ALLOWED_TARGETS env allowlist."""
    raw = os.environ.get("BRAHMASTRA_ALLOWED_TARGETS", "").strip()
    if not raw:
        return False
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    for item in raw.split(","):
        pat = item.strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == pat:
            return True
    return False


def _get_redirect_uri(headers: Any = None) -> str:
    explicit = os.environ.get("GITHUB_REDIRECT_URI", "").strip()
    if explicit:
        return explicit
    app_url = os.environ.get("APP_URL", "").strip().rstrip("/")
    if app_url:
        return f"{app_url}/auth/callback"
    if headers is not None:
        host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").split(",")[0].strip()
        proto = (headers.get("X-Forwarded-Proto") or "https").split(",")[0].strip()
        if host:
            return f"{proto}://{host}/auth/callback"
    return "http://127.0.0.1:8080/auth/callback"


def _get_app_origin(headers: Any = None) -> str:
    redirect_uri = _get_redirect_uri(headers)
    parsed = urllib.parse.urlparse(redirect_uri)
    if parsed.scheme in ("https", "http") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _get_oauth_client(headers: Any = None) -> GitHubOAuthClient | None:
    global _OAUTH_CLIENT, _OAUTH_CLIENT_KEY
    client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        return None
    redirect_uri = _get_redirect_uri(headers)
    key = (client_id, client_secret, redirect_uri)
    if _OAUTH_CLIENT is None or _OAUTH_CLIENT_KEY != key:
        cfg = GitHubOAuthConfig(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
        )
        _OAUTH_CLIENT = GitHubOAuthClient(cfg)
        _OAUTH_CLIENT_KEY = key
    return _OAUTH_CLIENT


def _render_oauth_callback_html(ok: bool, message: str = "", target_origin: str = "") -> str:
    safe_msg = html.escape(message)
    payload = json.dumps(
        {"type": "OAUTH_AUTH_SUCCESS"} if ok else {"type": "OAUTH_AUTH_ERROR", "error": message or None}
    )
    resolved_origin = target_origin or _get_app_origin()
    origin_expr = json.dumps(resolved_origin) if resolved_origin else "window.location.origin"
    status_title = "GitHub Connected" if ok else "GitHub Authorization Failed"
    body_text = "Authorization complete. You can close this window." if ok else (safe_msg or "Authorization failed.")
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{status_title}</title></head>
<body style="font-family:system-ui,sans-serif;background:#0b1220;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0">
  <div style="text-align:center;max-width:420px;padding:24px;border:1px solid #334155;border-radius:12px;background:#0f172a">
    <h2 style="margin-top:0">{status_title}</h2>
    <p style="color:#94a3b8">{body_text}</p>
  </div>
  <script>
    try {{
      if (window.opener) {{
        window.opener.postMessage({payload}, {origin_expr});
        setTimeout(() => window.close(), 400);
      }}
    }} catch (e) {{}}
  </script>
</body>
</html>"""


class BrahmastraApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _is_secure(self) -> bool:
        proto = (self.headers.get("X-Forwarded-Proto") or "").lower()
        return "https" in proto

    def _cookie_value(self, name: str) -> str | None:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get(name)
        return morsel.value if morsel else None

    def _get_session(self) -> tuple[str | None, dict[str, Any] | None]:
        sid = self._cookie_value(SESSION_COOKIE)
        if not sid:
            return None, None
        entry = _SESSIONS.get(sid)
        if not entry:
            return sid, None
        if entry["expires_at"] <= time.time():
            _SESSIONS.pop(sid, None)
            return sid, None
        return sid, entry

    def _send_json(self, status: int, payload: Any, extra_headers: list[tuple[str, str]] | None = None) -> None:
        raw = (payload if isinstance(payload, str) else json.dumps(payload, indent=2)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, body: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _session_cookie_header(self, sid: str, max_age: int) -> tuple[str, str]:
        secure = "; Secure" if self._is_secure() else ""
        return ("Set-Cookie", f"{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")

    def _state_cookie_header(self, nonce: str, max_age: int) -> tuple[str, str]:
        # Always mark OAuth state cookie HttpOnly, Secure, SameSite=Lax scoped to /auth
        return (
            "Set-Cookie",
            f"{OAUTH_STATE_COOKIE}={nonce}; Path=/auth; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}",
        )

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            return fwd
        return str(self.client_address[0]) if self.client_address else "unknown"

    def _authenticate_api_caller(self) -> tuple[bool, bool, str, str]:
        """Return (authenticated, is_trusted_service_key, identity_key, uid)."""
        expected_key = os.environ.get("BRAHMASTRA_API_KEY", "").strip()
        auth_hdr = self.headers.get("Authorization", "")
        api_key_hdr = self.headers.get("X-API-Key", "").strip()
        fb_hdr = self.headers.get("X-Firebase-Token", "").strip()

        bearer = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        key_candidate = api_key_hdr or bearer
        if expected_key and key_candidate and hmac.compare_digest(expected_key, key_candidate):
            return True, True, f"apikey:{_sha256_hex(key_candidate)[:12]}", "__service__"

        fb_candidate = fb_hdr or bearer
        if fb_candidate:
            fb_user = verify_firebase_id_token(fb_candidate)
            if fb_user:
                uid = fb_user["uid"]
                return True, False, f"fb:{uid}", uid

        return False, False, f"ip:{self._client_ip()}", ""

    def _enforce_rate_limit(self, bucket: str, key: str, env_var: str, default_limit: int) -> bool:
        try:
            limit = int(os.environ.get(env_var, str(default_limit)))
        except ValueError:
            limit = default_limit
        allowed, retry_after = _RATE_LIMITER.allow(bucket, key, limit, window_seconds=60.0)
        if not allowed:
            self._send_json(
                429,
                {"error": "Rate limit exceeded. Please try again later.", "retryAfter": retry_after},
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds {MAX_BODY_BYTES} bytes limit.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path in ("/", "/health", "/api/health"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "brahmastra-backend",
                    "engine": "brahmastra-python-v0.3",
                    "pythonVersion": sys.version.split()[0],
                    "modulesCount": len(BUILTIN_CHECK_MODULES),
                    "modules": sorted(BUILTIN_CHECK_MODULES),
                    "endpoints": [
                        "GET /health",
                        "GET /api/backend/status",
                        "GET /api/github/status",
                        "GET /api/github/auth/url",
                        "GET /auth/github/start",
                        "GET /auth/callback",
                        "GET /api/github/repos",
                        "POST /auth/github/disconnect",
                        "POST /api/scan/code",
                        "POST /api/github/scan",
                        "POST /api/backend/scan/live",
                    ],
                },
            )
            return

        if path == "/api/backend/status":
            self._send_json(
                200,
                {
                    "available": True,
                    "mode": "remote",
                    "engine": "brahmastra-python-v0.3",
                    "pythonVersion": f"Python {sys.version.split()[0]}",
                    "modulesCount": len(BUILTIN_CHECK_MODULES),
                    "modules": sorted(BUILTIN_CHECK_MODULES),
                    "oauthConfigured": bool(
                        os.environ.get("GITHUB_CLIENT_ID") and os.environ.get("GITHUB_CLIENT_SECRET")
                    ),
                },
            )
            return

        if path in ("/api/backend/firebase/config", "/api/firebase/config"):
            api_key = os.environ.get("FIREBASE_API_KEY", "").strip()
            auth_domain = os.environ.get("FIREBASE_AUTH_DOMAIN", "").strip()
            project_id = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
            configured = bool(api_key and auth_domain and project_id)
            if not configured:
                self._send_json(
                    200,
                    {"configured": False},
                )
                return
            self._send_json(
                200,
                {
                    "configured": True,
                    "apiKey": api_key,
                    "authDomain": auth_domain,
                    "projectId": project_id,
                    "storageBucket": os.environ.get("FIREBASE_STORAGE_BUCKET", "").strip(),
                    "messagingSenderId": os.environ.get("FIREBASE_MESSAGING_SENDER_ID", "").strip(),
                    "appId": os.environ.get("FIREBASE_APP_ID", "").strip(),
                    "firestoreDatabaseId": os.environ.get("FIREBASE_DATABASE_ID", "(default)").strip()
                    or "(default)",
                },
            )
            return

        if path == "/api/github/status":
            client = _get_oauth_client(self.headers)
            redirect_uri = _get_redirect_uri(self.headers)
            _, sess = self._get_session()
            if not sess:
                self._send_json(
                    200,
                    {"configured": bool(client), "connected": False, "viewer": None, "redirectUri": redirect_uri},
                )
                return
            self._send_json(
                200,
                {
                    "configured": bool(client),
                    "connected": True,
                    "viewer": sess.get("viewer"),
                    "redirectUri": redirect_uri,
                },
            )
            return

        if path == "/api/domains/challenge":
            authenticated, _, identity, uid = self._authenticate_api_caller()
            if not authenticated:
                self._send_json(401, {"error": "Valid Firebase ID token is required."})
                return
            if not self._enforce_rate_limit("domain_challenge", identity, "BRAHMASTRA_DOMAIN_RATE_LIMIT", 20):
                return
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            raw_domain = (qs.get("domain") or [""])[0].strip().lower()
            parsed_dom = urllib.parse.urlparse(
                raw_domain if "://" in raw_domain else f"https://{raw_domain}"
            )
            hostname = (parsed_dom.hostname or "").strip().lower().rstrip(".")
            if not hostname or "." not in hostname:
                self._send_json(400, {"error": "Provide a valid domain name (e.g. ?domain=example.com)."})
                return
            token = _domain_challenge_token(uid, hostname)
            self._send_json(
                200,
                {
                    "domain": hostname,
                    "token": token,
                    "verifyUrl": f"https://{hostname}/.well-known/brahmastra-verify.txt",
                    "verified": _is_domain_verified_for_user(uid, hostname),
                    "instructions": (
                        f"Host the exact text '{token}' at "
                        f"https://{hostname}/.well-known/brahmastra-verify.txt, "
                        "then call POST /api/domains/verify with {\"domain\": \"" + hostname + "\"}."
                    ),
                },
            )
            return

        if path == "/api/github/auth/url":
            if not self._enforce_rate_limit("oauth_start", f"ip:{self._client_ip()}", "BRAHMASTRA_OAUTH_RATE_LIMIT", 15):
                return
            client = _get_oauth_client(self.headers)
            redirect_uri = _get_redirect_uri(self.headers)
            if not client:
                self._send_json(
                    400,
                    {
                        "configured": False,
                        "error": (
                            "GitHub OAuth is not configured yet on the backend. "
                            "Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET on Cloud Run "
                            f"(callback URL: {redirect_uri})."
                        ),
                        "redirectUri": redirect_uri,
                    },
                )
                return
            auth_req = client.begin_authorization()
            nonce = secrets.token_urlsafe(32)
            _bind_oauth_state(auth_req.state, nonce)
            self._send_json(
                200,
                {"configured": True, "url": auth_req.authorize_url, "redirectUri": redirect_uri},
                extra_headers=[self._state_cookie_header(nonce, OAUTH_STATE_TTL_SECONDS)],
            )
            return

        if path == "/auth/github/start":
            app_origin = _get_app_origin(self.headers)
            client = _get_oauth_client(self.headers)
            if not client:
                self._send_html(
                    400,
                    _render_oauth_callback_html(
                        False,
                        "GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET are not configured on the backend.",
                        target_origin=app_origin,
                    ),
                )
                return
            auth_req = client.begin_authorization()
            nonce = secrets.token_urlsafe(32)
            _bind_oauth_state(auth_req.state, nonce)
            self.send_response(302)
            self.send_header("Location", auth_req.authorize_url)
            k, v = self._state_cookie_header(nonce, OAUTH_STATE_TTL_SECONDS)
            self.send_header(k, v)
            self.end_headers()
            return

        if path in ("/auth/callback", "/auth/github/callback"):
            app_origin = _get_app_origin(self.headers)
            clear_state_hdr = self._state_cookie_header("", 0)
            client = _get_oauth_client(self.headers)
            if not client:
                self._send_html(
                    500,
                    _render_oauth_callback_html(
                        False,
                        "GitHub OAuth credentials are not configured.",
                        target_origin=app_origin,
                    ),
                    extra_headers=[clear_state_hdr],
                )
                return
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            received_state = (qs.get("state") or [""])[0].strip()
            cookie_nonce = self._cookie_value(OAUTH_STATE_COOKIE)
            if not _verify_and_consume_state_binding(received_state, cookie_nonce):
                self._send_html(
                    400,
                    _render_oauth_callback_html(
                        False,
                        "OAuth state verification failed or expired. Please try connecting again.",
                        target_origin=app_origin,
                    ),
                    extra_headers=[clear_state_hdr],
                )
                return
            try:
                token = client.complete_authorization(parsed.query)
                viewer_raw = client.fetch_viewer(token)
                viewer = {
                    "login": viewer_raw.get("login", ""),
                    "name": viewer_raw.get("name"),
                    "avatar_url": viewer_raw.get("avatar_url"),
                    "html_url": viewer_raw.get("html_url", ""),
                }
                old_sid, _ = self._get_session()
                if old_sid:
                    _SESSIONS.pop(old_sid, None)
                new_sid = secrets.token_urlsafe(32)
                _SESSIONS[new_sid] = {
                    "token": token,
                    "viewer": viewer,
                    "expires_at": time.time() + SESSION_TTL_SECONDS,
                }
                self._send_html(
                    200,
                    _render_oauth_callback_html(True, target_origin=app_origin),
                    extra_headers=[
                        clear_state_hdr,
                        self._session_cookie_header(new_sid, SESSION_TTL_SECONDS),
                    ],
                )
            except GitHubOAuthError as exc:
                self._send_html(
                    400,
                    _render_oauth_callback_html(False, str(exc), target_origin=app_origin),
                    extra_headers=[clear_state_hdr],
                )
            return

        if path == "/api/github/repos":
            _, sess = self._get_session()
            if not sess:
                self._send_json(401, {"error": "Not connected to GitHub."})
                return
            token: OAuthToken = sess["token"]
            req = urllib.request.Request(
                "https://api.github.com/user/repos?visibility=all&per_page=100&sort=updated",
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "Brahmastra-Backend/0.3",
                    "X-GitHub-Api-Version": "2022-11-28",
                    **token.auth_header(),
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
                repos = [
                    {
                        "id": r.get("id", 0),
                        "full_name": r.get("full_name", ""),
                        "owner": (r.get("owner") or {}).get("login", ""),
                        "name": r.get("name", ""),
                        "private": bool(r.get("private", False)),
                        "default_branch": r.get("default_branch", "main"),
                        "description": r.get("description"),
                        "language": r.get("language"),
                        "updated_at": r.get("updated_at", ""),
                        "archived": bool(r.get("archived", False)),
                        "size": r.get("size", 0),
                    }
                    for r in (data if isinstance(data, list) else [])
                ]
                self._send_json(200, {"repos": repos})
            except urllib.error.HTTPError as exc:
                self._send_json(400, {"error": f"GitHub API returned HTTP {exc.code}."})
            except urllib.error.URLError as exc:
                self._send_json(400, {"error": f"GitHub API connection failed: {exc.reason}"})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            body = self._read_json()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body."})
            return

        if path == "/auth/github/disconnect":
            sid, sess = self._get_session()
            if sid:
                _SESSIONS.pop(sid, None)
            client = _get_oauth_client(self.headers)
            if sess and client:
                try:
                    client.revoke_grant(sess["token"])
                except Exception:
                    pass
            self._send_json(200, {"ok": True}, extra_headers=[self._session_cookie_header("", 0)])
            return

        if path == "/api/domains/verify":
            authenticated, _, identity, uid = self._authenticate_api_caller()
            if not authenticated:
                self._send_json(401, {"error": "Valid Firebase ID token is required."})
                return
            if not self._enforce_rate_limit("domain_verify", identity, "BRAHMASTRA_DOMAIN_RATE_LIMIT", 10):
                return
            raw_domain = str(body.get("domain") or body.get("url") or "").strip().lower()
            parsed_dom = urllib.parse.urlparse(
                raw_domain if "://" in raw_domain else f"https://{raw_domain}"
            )
            hostname = (parsed_dom.hostname or "").strip().lower().rstrip(".")
            if not hostname or "." not in hostname:
                self._send_json(400, {"error": "Provide a valid domain name."})
                return
            expected = _domain_challenge_token(uid, hostname)
            try:
                content = _fetch_well_known_token(hostname)
            except ValueError as exc:
                self._send_json(403, {"error": str(exc)})
                return
            if expected not in content:
                self._send_json(
                    403,
                    {
                        "verified": False,
                        "error": (
                            f"Verification token not found at https://{hostname}/.well-known/brahmastra-verify.txt. "
                            "Fetch your challenge token from GET /api/domains/challenge first."
                        ),
                    },
                )
                return
            _record_verified_domain(uid, hostname)
            self._send_json(200, {"verified": True, "domain": hostname})
            return

        if path == "/api/scan/code":
            authenticated, _, identity, _ = self._authenticate_api_caller()
            if not authenticated:
                self._send_json(401, {"error": "Authentication (Firebase ID token) is required to upload or scan code."})
                return
            if not self._enforce_rate_limit("scan_code", identity, "BRAHMASTRA_CODE_RATE_LIMIT", 20):
                return
            files = body.get("files")
            if not isinstance(files, list) or not files:
                self._send_json(400, {"error": "Provide a non-empty 'files' array of {name, content}."})
                return
            if len(files) > 50:
                self._send_json(400, {"error": "Maximum 50 files per request."})
                return
            with tempfile.TemporaryDirectory(prefix="brahmastra_code_") as td:
                root = Path(td).resolve()
                for item in files:
                    if not isinstance(item, dict):
                        continue
                    rel = str(item.get("name", "")).strip().lstrip("/")
                    content = str(item.get("content", ""))
                    if not rel or ".." in Path(rel).parts or "\\" in rel:
                        self._send_json(400, {"error": f"Invalid file path: {rel!r}"})
                        return
                    target = (root / rel).resolve()
                    try:
                        target.relative_to(root)
                    except ValueError:
                        self._send_json(400, {"error": f"File path escapes temp root: {rel!r}"})
                        return
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                ctx = ScanContext(source_path=root, include_tests=True)
                result = asyncio.run(ScanEngine().run(ctx))
                result.target = str(body.get("target") or "api:inline-source")
                self._send_json(200, render_json(result))
            return

        if path == "/api/github/scan":
            authenticated, _, identity, _ = self._authenticate_api_caller()
            if not authenticated:
                self._send_json(401, {"error": "Authentication (Firebase ID token) is required for GitHub scans."})
                return
            if not self._enforce_rate_limit("github_scan", identity, "BRAHMASTRA_GITHUB_RATE_LIMIT", 10):
                return
            repo_spec = str(body.get("full_name") or body.get("repo") or "").strip()
            ref = str(body["ref"]).strip() if body.get("ref") else None
            # Caller GitHub token comes ONLY from X-GitHub-Token header or caller's own OAuth session.
            # Never fall back to server GITHUB_TOKEN / GH_TOKEN environment variables.
            tok: str | None = self.headers.get("X-GitHub-Token", "").strip() or None
            if not tok:
                _, sess = self._get_session()
                if sess:
                    tok = sess["token"].access_token
            if not tok:
                self._send_json(
                    401,
                    {"error": "A caller-supplied GitHub token (X-GitHub-Token) or connected GitHub OAuth session is required."},
                )
                return
            try:
                with clone_github_repo_snapshot(repo_spec, ref=ref, token=tok) as snap:
                    ctx = ScanContext(source_path=snap.root_path, confirm_ownership=True)
                    result = asyncio.run(ScanEngine().run(ctx))
                    result.target = f"github:{snap.owner}/{snap.repo}@{snap.ref}"
                    self._send_json(200, render_json(result))
            except GitHubConnectorError as exc:
                self._send_json(400, {"error": redact_sensitive_text(str(exc))})
            return

        if path == "/api/backend/scan/live":
            from scanner.http_client import resolve_and_validate_host

            authenticated, is_trusted, identity, uid = self._authenticate_api_caller()
            if not authenticated:
                self._send_json(401, {"error": "Authentication (Firebase ID token) is required for live scans."})
                return
            if not self._enforce_rate_limit("scan_live", identity, "BRAHMASTRA_LIVE_RATE_LIMIT", 5):
                return
            url = str(body.get("url", "")).strip()
            parsed_url = urllib.parse.urlparse(url)
            if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
                self._send_json(400, {"error": "Only valid http:// and https:// URLs are supported."})
                return
            hostname = parsed_url.hostname.lower().rstrip(".")
            port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)

            # Fail fast before starting ScanEngine: block loopback, private, link-local, CGNAT & metadata targets.
            try:
                resolve_and_validate_host(hostname, port)
            except ValueError as exc:
                self._send_json(403, {"error": str(exc)})
                return

            user_verified = _is_domain_verified_for_user(uid, hostname)
            allowlisted_service = is_trusted and _is_target_allowed_server_side(hostname)
            allowlisted_any = _is_target_allowed_server_side(hostname)

            # confirm_ownership: true alone NEVER proves ownership.
            if not (user_verified or allowlisted_service or allowlisted_any):
                self._send_json(
                    403,
                    {
                        "error": (
                            f"Domain ownership has not been verified for '{hostname}'. "
                            "Prove ownership via GET /api/domains/challenge and POST /api/domains/verify "
                            "(or configure BRAHMASTRA_ALLOWED_TARGETS on the server)."
                        )
                    },
                )
                return

            requested_active = body.get("active_mode") is True
            can_run_active = user_verified or allowlisted_service
            if requested_active and not can_run_active:
                self._send_json(
                    403,
                    {
                        "error": (
                            f"Active scans are only permitted on domains you have proved you own. "
                            f"Verify '{hostname}' via GET /api/domains/challenge and POST /api/domains/verify first."
                        )
                    },
                )
                return

            if is_trusted:
                active_mode = requested_active
                oob_enabled = body.get("oob") is True
                raw_scopes = body.get("scope_hosts")
                scope_hosts = (
                    [h.strip().lower() for h in raw_scopes if isinstance(h, str) and h.strip()]
                    if isinstance(raw_scopes, list)
                    else [hostname]
                ) or [hostname]
            else:
                active_mode = requested_active and user_verified
                oob_enabled = False
                scope_hosts = [hostname]
            ctx = ScanContext(
                target_url=url,
                confirm_ownership=True,
                active_mode=active_mode,
                oob_enabled=oob_enabled,
                scope_hosts=scope_hosts,
                block_private_ips=True,
            )
            result = asyncio.run(ScanEngine().run(ctx))
            self._send_json(200, render_json(result))
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    srv = ThreadingHTTPServer((host, port), BrahmastraApiHandler)
    print(f"Brahmastra API server listening on http://{host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
