"""Headless GitHub OAuth 2.0 authorization logic (no UI).

Provides a smooth, CSRF-safe, PKCE-enabled OAuth flow with typed tokens,
callback URL parsing, single-use state tracking, token refresh/revocation,
and direct handoff into Brahmastra's GitHub repository connector.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_BASE = "https://api.github.com"
DEFAULT_REDIRECT_URI = "http://127.0.0.1:8787/callback"
DEFAULT_SCOPES = ("read:user", "repo")
DEFAULT_STATE_TTL_SECONDS = 600.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class GitHubOAuthError(RuntimeError):
    """Raised when GitHub OAuth configuration, state validation, or token exchange fails."""


def _validate_endpoint_url(url: str, label: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return url.strip()
    if parsed.scheme == "http" and host in _LOOPBACK_HOSTS:
        return url.strip()
    raise GitHubOAuthError(
        f"{label} must use https:// (or http:// on loopback only); got {url!r}."
    )


@dataclass(frozen=True)
class GitHubOAuthConfig:
    client_id: str
    client_secret: str
    redirect_uri: str = DEFAULT_REDIRECT_URI
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    authorize_url: str = GITHUB_AUTHORIZE_URL
    token_url: str = GITHUB_TOKEN_URL
    api_base: str = GITHUB_API_BASE
    use_pkce: bool = True

    def __post_init__(self) -> None:
        if not self.client_id.strip():
            raise GitHubOAuthError("OAuth client_id must not be empty.")
        if not self.client_secret.strip():
            raise GitHubOAuthError("OAuth client_secret must not be empty.")
        _validate_endpoint_url(self.redirect_uri, "redirect_uri")
        _validate_endpoint_url(self.authorize_url, "authorize_url")
        _validate_endpoint_url(self.token_url, "token_url")
        _validate_endpoint_url(self.api_base, "api_base")


@dataclass(frozen=True)
class AuthorizationRequest:
    """Everything needed to redirect a user to GitHub and verify the callback."""

    authorize_url: str
    state: str
    code_verifier: str | None = None
    created_at: float = field(default_factory=time.time)


@dataclass(frozen=True)
class OAuthToken:
    """Typed OAuth token with safe redacting serialization and expiry helpers."""

    access_token: str
    token_type: str = "bearer"
    scope: str = ""
    refresh_token: str | None = None
    expires_in: int | None = None
    refresh_token_expires_in: int | None = None
    created_at: float = field(default_factory=time.time)

    @property
    def scopes(self) -> frozenset[str]:
        parts = [p.strip() for p in self.scope.replace(",", " ").split() if p.strip()]
        return frozenset(parts)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def is_expired(self, *, skew_seconds: int = 30, now: float | None = None) -> bool:
        if self.expires_in is None:
            return False
        current = time.time() if now is None else now
        return current >= (self.created_at + self.expires_in - skew_seconds)

    def auth_header(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}

    def to_dict(self, *, include_secret: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "token_type": self.token_type,
            "scope": self.scope,
            "scopes": sorted(self.scopes),
            "expires_in": self.expires_in,
            "has_refresh_token": bool(self.refresh_token),
            "created_at": self.created_at,
        }
        if include_secret:
            out["access_token"] = self.access_token
            if self.refresh_token:
                out["refresh_token"] = self.refresh_token
        else:
            out["access_token"] = "<redacted>"
        return out

    def __repr__(self) -> str:
        return f"OAuthToken(token_type={self.token_type!r}, scope={self.scope!r}, access_token='<redacted>')"


class OAuthStateStore:
    """In-memory single-use TTL store preventing CSRF and OAuth callback replay."""

    def __init__(self, ttl_seconds: float = DEFAULT_STATE_TTL_SECONDS) -> None:
        self.ttl_seconds = max(30.0, float(ttl_seconds))
        self._pending: dict[str, AuthorizationRequest] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, v in self._pending.items() if now - v.created_at > self.ttl_seconds]
        for k in expired:
            self._pending.pop(k, None)

    def save(self, req: AuthorizationRequest) -> None:
        self._prune(time.time())
        self._pending[req.state] = req

    def consume(self, received_state: str | None) -> AuthorizationRequest:
        now = time.time()
        self._prune(now)
        if not received_state:
            raise GitHubOAuthError("Missing OAuth state parameter in callback.")
        matched_key: str | None = None
        for stored_state in list(self._pending):
            if hmac.compare_digest(stored_state, received_state):
                matched_key = stored_state
                break
        if matched_key is None:
            raise GitHubOAuthError("OAuth state is invalid, expired, or already used.")
        return self._pending.pop(matched_key)


def load_oauth_config_from_env(
    *,
    scopes: tuple[str, ...] = DEFAULT_SCOPES,
    use_pkce: bool = True,
) -> GitHubOAuthConfig:
    """Load GitHub OAuth App credentials strictly from environment variables."""
    client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
    redirect_uri = os.environ.get("GITHUB_REDIRECT_URI", DEFAULT_REDIRECT_URI).strip() or DEFAULT_REDIRECT_URI
    if not client_id:
        raise GitHubOAuthError("GITHUB_CLIENT_ID is not set or empty.")
    if not client_secret:
        raise GitHubOAuthError("GITHUB_CLIENT_SECRET is not set or empty.")
    return GitHubOAuthConfig(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        scopes=scopes,
        use_pkce=use_pkce,
    )


def generate_oauth_state() -> str:
    """Generate a cryptographically random CSRF state value for the OAuth flow."""
    return secrets.token_urlsafe(32)


def generate_pkce_pair() -> tuple[str, str]:
    """Generate an RFC 7636 PKCE (code_verifier, S256 code_challenge) pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(
    config: GitHubOAuthConfig,
    state: str,
    *,
    code_challenge: str | None = None,
    allow_signup: bool = False,
) -> str:
    """Build the GitHub OAuth authorization redirect URL for the user's browser."""
    if not config.client_id:
        raise GitHubOAuthError("OAuth client_id must not be empty.")
    if not state or len(state) < 16:
        raise GitHubOAuthError("OAuth state must be a non-empty random string (>= 16 chars).")
    params: dict[str, str] = {
        "client_id": config.client_id,
        "redirect_uri": config.redirect_uri,
        "scope": " ".join(config.scopes),
        "state": state,
        "allow_signup": "true" if allow_signup else "false",
    }
    if code_challenge:
        params["code_challenge"] = code_challenge
        params["code_challenge_method"] = "S256"
    return f"{config.authorize_url}?{urllib.parse.urlencode(params)}"


def validate_callback_state(expected_state: str, received_state: str | None) -> None:
    """Constant-time verification of OAuth callback `state` to prevent CSRF."""
    if not expected_state or not received_state:
        raise GitHubOAuthError("Missing OAuth state parameter in callback.")
    if not hmac.compare_digest(expected_state, received_state):
        raise GitHubOAuthError("OAuth state mismatch (possible CSRF attempt).")


def parse_oauth_callback(callback_url_or_query: str) -> tuple[str, str]:
    """Parse `(code, state)` from a full callback URL or query string; surface OAuth errors cleanly."""
    raw = callback_url_or_query.strip()
    if "://" in raw or raw.startswith("/"):
        query = urllib.parse.urlparse(raw).query
    else:
        query = raw.lstrip("?")
    params = urllib.parse.parse_qs(query, keep_blank_values=False)

    err = (params.get("error") or [""])[0]
    if err:
        desc = (params.get("error_description") or [err])[0]
        raise GitHubOAuthError(f"GitHub authorization denied/failed: {desc}")

    code = (params.get("code") or [""])[0].strip()
    state = (params.get("state") or [""])[0].strip()
    if not code:
        raise GitHubOAuthError("Missing authorization code in GitHub callback.")
    if not state:
        raise GitHubOAuthError("Missing OAuth state parameter in callback.")
    return code, state


def _parse_token_payload(payload: Any) -> OAuthToken:
    if not isinstance(payload, dict):
        raise GitHubOAuthError("Unexpected response from GitHub token endpoint.")
    if payload.get("error"):
        desc = payload.get("error_description") or payload["error"]
        raise GitHubOAuthError(f"GitHub OAuth error: {desc}")
    access_token = str(payload.get("access_token", "")).strip()
    if not access_token:
        raise GitHubOAuthError("GitHub token response did not include access_token.")
    expires_in = payload.get("expires_in")
    refresh_expires = payload.get("refresh_token_expires_in")
    return OAuthToken(
        access_token=access_token,
        token_type=str(payload.get("token_type", "bearer")),
        scope=str(payload.get("scope", "")),
        refresh_token=str(payload["refresh_token"]) if payload.get("refresh_token") else None,
        expires_in=int(expires_in) if isinstance(expires_in, (int, float)) else None,
        refresh_token_expires_in=int(refresh_expires) if isinstance(refresh_expires, (int, float)) else None,
    )


def _post_token_form(url: str, form: dict[str, str], timeout: float) -> OAuthToken:
    body = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "Brahmastra-GitHub-OAuth/0.3",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise GitHubOAuthError(f"GitHub token exchange failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise GitHubOAuthError(f"Failed to reach GitHub token endpoint: {exc.reason}") from exc
    return _parse_token_payload(payload)


def exchange_code_for_token(
    config: GitHubOAuthConfig,
    code: str,
    *,
    expected_state: str | None = None,
    received_state: str | None = None,
    code_verifier: str | None = None,
    timeout: float = 15.0,
) -> dict[str, str]:
    """Exchange a GitHub OAuth authorization `code` for an access token dict (backwards-compatible)."""
    if expected_state is not None:
        validate_callback_state(expected_state, received_state)
    clean_code = code.strip()
    if not clean_code:
        raise GitHubOAuthError("Missing authorization code from GitHub callback.")

    form: dict[str, str] = {
        "client_id": config.client_id,
        "client_secret": config.client_secret,
        "code": clean_code,
        "redirect_uri": config.redirect_uri,
    }
    if code_verifier:
        form["code_verifier"] = code_verifier
    tok = _post_token_form(config.token_url, form, timeout)
    out = {
        "access_token": tok.access_token,
        "token_type": tok.token_type,
        "scope": tok.scope,
    }
    if tok.refresh_token:
        out["refresh_token"] = tok.refresh_token
    return out


class GitHubOAuthClient:
    """High-level headless OAuth client for smooth authorize -> callback -> API handoff."""

    def __init__(
        self,
        config: GitHubOAuthConfig,
        *,
        state_store: OAuthStateStore | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.config = config
        self.state_store = state_store or OAuthStateStore()
        self.timeout = timeout

    def begin_authorization(self, *, allow_signup: bool = False) -> AuthorizationRequest:
        """Start an OAuth flow: mints CSRF state + optional PKCE pair and saves it."""
        state = generate_oauth_state()
        verifier: str | None = None
        challenge: str | None = None
        if self.config.use_pkce:
            verifier, challenge = generate_pkce_pair()
        url = build_authorize_url(
            self.config,
            state,
            code_challenge=challenge,
            allow_signup=allow_signup,
        )
        req = AuthorizationRequest(authorize_url=url, state=state, code_verifier=verifier)
        self.state_store.save(req)
        return req

    def complete_authorization(self, callback_url_or_query: str) -> OAuthToken:
        """Parse callback URL, consume single-use state, and exchange code (+ PKCE) for OAuthToken."""
        code, received_state = parse_oauth_callback(callback_url_or_query)
        auth_req = self.state_store.consume(received_state)
        form: dict[str, str] = {
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
            "code": code,
            "redirect_uri": self.config.redirect_uri,
        }
        if auth_req.code_verifier:
            form["code_verifier"] = auth_req.code_verifier
        return _post_token_form(self.config.token_url, form, self.timeout)

    def refresh_access_token(self, refresh_token: str) -> OAuthToken:
        """Refresh an expiring GitHub App user-to-server OAuth token."""
        if not refresh_token.strip():
            raise GitHubOAuthError("Missing refresh_token.")
        form = {
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token.strip(),
        }
        return _post_token_form(self.config.token_url, form, self.timeout)

    def fetch_viewer(self, token: OAuthToken) -> dict[str, Any]:
        """Confirm who authorized the connector via read-only `GET /user`."""
        url = f"{self.config.api_base.rstrip('/')}/user"
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "Brahmastra-GitHub-OAuth/0.3",
                "X-GitHub-Api-Version": "2022-11-28",
                **token.auth_header(),
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read(256 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise GitHubOAuthError(f"Failed to fetch GitHub user profile (HTTP {exc.code}).") from exc
        except urllib.error.URLError as exc:
            raise GitHubOAuthError(f"Failed to reach GitHub API: {exc.reason}") from exc

    def revoke_grant(self, token: OAuthToken) -> bool:
        """Revoke the OAuth grant so disconnecting cleanly invalidates the token on GitHub."""
        url = f"{self.config.api_base.rstrip('/')}/applications/{self.config.client_id}/grant"
        basic = base64.b64encode(f"{self.config.client_id}:{self.config.client_secret}".encode("utf-8")).decode("ascii")
        body = json.dumps({"access_token": token.access_token}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/json",
                "User-Agent": "Brahmastra-GitHub-OAuth/0.3",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="DELETE",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status in (200, 204)
        except urllib.error.HTTPError as exc:
            raise GitHubOAuthError(f"Failed to revoke GitHub OAuth grant (HTTP {exc.code}).") from exc
        except urllib.error.URLError as exc:
            raise GitHubOAuthError(f"Failed to reach GitHub API: {exc.reason}") from exc

    def open_repo_snapshot(self, token: OAuthToken, repo_spec: str, *, ref: str | None = None):
        """Hand the OAuthToken straight into `clone_github_repo_snapshot` for scanning."""
        from .github_connector import clone_github_repo_snapshot

        return clone_github_repo_snapshot(
            repo_spec,
            ref=ref,
            token=token.access_token,
            api_base=self.config.api_base,
            timeout=max(15.0, self.timeout),
        )
