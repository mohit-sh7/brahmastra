"""Module 4: Authenticated / session-aware scanning (IDOR, priv-esc, session rotation)."""

from __future__ import annotations

import re
import uuid

from ..http_client import SafeAsyncClient, auth_headers
from ..models import (
    Finding,
    ScanContext,
    ScanResult,
    extract_nested,
    format_request_proof,
    format_response_proof,
    make_finding,
)
from .base import BaseCheck

_SENSITIVE_OWNER_KEYS = frozenset(
    {"id", "owner", "owner_id", "user_id", "account_id", "email", "ssn", "address", "phone", "invoice_number", "order_id"}
)
_VOLATILE_KEYS = frozenset({"timestamp", "request_id", "trace_id", "date", "nonce", "ts"})
_ID_ROUTE_RE = re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\?)", re.I)


def _is_spa_fallback(resp, spa_html_body: str | None) -> bool:
    """Return True if response looks like a catch-all SPA index.html fallback."""
    if not spa_html_body:
        return False
    ctype = resp.header("content-type").lower()
    if "text/html" not in ctype:
        return False
    body = resp.text.strip()
    return bool(body) and body == spa_html_body


def _idor_match_confidence(resp_a, resp_b) -> str | None:
    """Compare two responses for BOLA/IDOR; return 'confirmed', 'potential', or None."""
    if resp_a.status_code != 200 or resp_b.status_code != 200:
        return None
    body_a = resp_a.text.strip()
    body_b = resp_b.text.strip()
    if not body_a or not body_b:
        return None

    # Structural JSON comparison ignores volatile timestamps/request IDs
    try:
        ja = resp_a.json()
        jb = resp_b.json()
        if isinstance(ja, dict) and isinstance(jb, dict):
            if jb.get("error") or jb.get("ok") is False:
                return None
            # Strip volatile metadata fields before comparing
            norm_a = {k: v for k, v in ja.items() if k.lower() not in _VOLATILE_KEYS}
            norm_b = {k: v for k, v in jb.items() if k.lower() not in _VOLATILE_KEYS}
            if norm_a and norm_a == norm_b:
                return "confirmed"
            shared_owner = [
                k for k in norm_a
                if k.lower() in _SENSITIVE_OWNER_KEYS and k in norm_b and norm_a[k] == norm_b[k] and norm_a[k] not in ("", None)
            ]
            if shared_owner:
                return "confirmed"
            return None
    except Exception:
        pass

    if body_a == body_b:
        return "potential"
    return None


class AuthSessionCheck(BaseCheck):
    name = "auth_session_scan"
    module = "Module 4"
    requires_live_target = True
    order = 40

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(
            ctx.target_url
            and (
                ctx.session_cookie
                or ctx.bearer_token
                or ctx.session_cookie_b
                or ctx.bearer_token_b
                or ctx.login_creds_a
                or ctx.login_creds_b
            )
        )

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        findings: list[Finding] = []

        hdr_a = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)
        hdr_b = auth_headers(cookie=ctx.session_cookie_b, bearer=ctx.bearer_token_b)

        # Auto-obtain bearer tokens if credentials supplied without explicit cookies/tokens
        if ctx.login_url:
            if not hdr_a and ctx.login_creds_a:
                u, pw = ctx.login_creds_a
                tok = await self._login_token(client, ctx.login_url, u, pw, result, "A")
                if tok:
                    hdr_a = auth_headers(bearer=tok)
            if not hdr_b and ctx.login_creds_b:
                u, pw = ctx.login_creds_b
                tok = await self._login_token(client, ctx.login_url, u, pw, result, "B")
                if tok:
                    hdr_b = auth_headers(bearer=tok)

        # Probe a nonexistent route once to detect catch-all SPA index.html fallbacks
        spa_baseline: str | None = None
        try:
            probe_404 = await client.get(f"{base}/__brahmastra_spa_check_{uuid.uuid4().hex[:10]}")
            if probe_404.status_code == 200 and "text/html" in probe_404.header("content-type").lower():
                spa_baseline = probe_404.text.strip()
        except Exception:
            spa_baseline = None

        # 1. Deep IDOR / BOLA (replay explicit + crawled ID-bearing URLs from Account A under Account B)
        if hdr_a and hdr_b:
            object_urls = list(ctx.object_urls)
            if not object_urls:
                object_urls = [
                    f"{base}/api/orders/1",
                    f"{base}/api/invoices/1",
                    f"{base}/api/profile/1",
                ]
            # Auto-include crawled/OpenAPI routes containing numeric or UUID object IDs
            for ep in sorted(ctx.discovered_endpoints):
                if len(object_urls) >= 12:
                    break
                if _ID_ROUTE_RE.search(ep) and ep not in object_urls:
                    object_urls.append(ep)

            for obj_url in object_urls:
                ctx.discovered_endpoints.add(obj_url)
                resp_a = await client.get(obj_url, headers=hdr_a)
                if resp_a.status_code != 200 or not resp_a.text.strip():
                    continue
                if _is_spa_fallback(resp_a, spa_baseline):
                    continue
                resp_b = await client.get(obj_url, headers=hdr_b)
                if _is_spa_fallback(resp_b, spa_baseline):
                    continue
                conf = _idor_match_confidence(resp_a, resp_b)
                if conf:
                    findings.append(
                        make_finding(
                            check_id="M4-IDOR-001",
                            title=f"{'Confirmed' if conf == 'confirmed' else 'Potential'} IDOR / BOLA on {obj_url}",
                            module=self.module,
                            target=obj_url,
                            standard_key="idor_bola",
                            confidence=conf,
                            request_proof=format_request_proof("GET", obj_url, hdr_b),
                            response_proof=format_response_proof(resp_b),
                            description=(
                                "Account B received Account A's object data when replaying the same object URL "
                                "(verified via structural JSON / owner-field comparison)."
                            ),
                            evidence=f"Account A: {resp_a.status_code}, Account B: {resp_b.status_code} (confidence={conf})",
                            remediation="Enforce server-side object ownership checks against the authenticated principal.",
                        )
                    )

        # 2. Privilege escalation: hit admin endpoints with lower-privileged session B (or A if only one provided)
        low_priv_hdr = hdr_b or hdr_a
        admin_urls = list(ctx.admin_urls) or [f"{base}/admin", f"{base}/api/admin/users"]
        for admin_url in admin_urls:
            ctx.discovered_endpoints.add(admin_url)
            resp = await client.get(admin_url, headers=low_priv_hdr)
            if resp.status_code == 200 and resp.text.strip() and not _is_spa_fallback(resp, spa_baseline):
                findings.append(
                    make_finding(
                        check_id="M4-PRIVESC-001",
                        title=f"Low-privilege session accessed admin endpoint: {admin_url}",
                        module=self.module,
                        target=admin_url,
                        standard_key="privilege_escalation",
                        confidence="potential",
                        request_proof=format_request_proof("GET", admin_url, low_priv_hdr),
                        response_proof=format_response_proof(resp),
                        description="An admin-only endpoint returned HTTP 200 to a lower-privileged test session.",
                        evidence=f"HTTP {resp.status_code}, body length {len(resp.text)}",
                        remediation="Enforce role-based access control (RBAC) server-side on all privileged routes.",
                    )
                )

        # 3. Session invalidation after logout (only if logout_url explicitly provided)
        if ctx.logout_url and hdr_a:
            await client.post(ctx.logout_url, headers=hdr_a)
            probe_url = (ctx.object_urls[0] if ctx.object_urls else f"{base}/api/me")
            after_resp = await client.get(probe_url, headers=hdr_a)
            if after_resp.status_code == 200 and not _is_spa_fallback(after_resp, spa_baseline):
                findings.append(
                    make_finding(
                        check_id="M4-SESS-001",
                        title="Session token remained valid after logout",
                        module=self.module,
                        target=ctx.logout_url,
                        standard_key="session_fixation",
                        confidence="confirmed",
                        request_proof=format_request_proof("GET", probe_url, hdr_a),
                        response_proof=format_response_proof(after_resp),
                        description="Replaying Account A's token after calling logout still returned HTTP 200.",
                        evidence=f"GET {probe_url} after POST {ctx.logout_url} -> HTTP {after_resp.status_code}",
                        remediation="Invalidate server-side sessions and revoke tokens on logout; rotate tokens on login.",
                    )
                )

        # 4. Active mode: automated login token rotation check & synthetic CRUD IDOR matrix (GET + PATCH)
        if ctx.active_mode and ctx.login_url and ctx.login_creds_a:
            u, pw = ctx.login_creds_a
            l1 = await client.post(ctx.login_url, json_body={"username": u, "password": pw})
            l2 = await client.post(ctx.login_url, json_body={"username": u, "password": pw})
            t1 = ""
            t2 = ""
            try:
                t1 = str(extract_nested(l1.json(), ("token", "access_token")) or "")
                t2 = str(extract_nested(l2.json(), ("token", "access_token")) or "")
            except Exception:
                pass
            if t1 and t2 and t1 == t2:
                findings.append(
                    make_finding(
                        check_id="M4-SESS-ROTATE",
                        title="Session/JWT token did not rotate across fresh logins",
                        module=self.module,
                        target=ctx.login_url,
                        standard_key="session_fixation",
                        confidence="confirmed",
                        request_proof=format_request_proof("POST", ctx.login_url),
                        response_proof=format_response_proof(l2),
                        description="Two separate logins for the same account returned the identical session token.",
                        remediation="Generate a fresh unpredictable session identifier/token on every login event.",
                    )
                )

        if ctx.active_mode and ctx.crud_create_url and hdr_a and hdr_b:
            create_resp = await client.post(
                ctx.crud_create_url,
                json_body={"name": "brahmastra_test_resource", "note": "synthetic_idor_check"},
                headers=hdr_a,
            )
            if create_resp.status_code in (200, 201):
                res_id = None
                try:
                    payload = create_resp.json()
                    res_id = extract_nested(payload, ("id", "resource_id", "item_id", "note_id"))
                except Exception:
                    pass
                if res_id is not None:
                    item_url = f"{ctx.crud_create_url.rstrip('/')}/{res_id}"
                    done = {"cleaned": False}

                    async def _cleanup_crud(active_client: SafeAsyncClient = client) -> None:
                        if not done["cleaned"]:
                            done["cleaned"] = True
                            del_r = await active_client.request("DELETE", item_url, headers=hdr_a)
                            if del_r.status_code >= 400:
                                result.errors.append(
                                    f"[Module 4/cleanup] DELETE {item_url} returned HTTP {del_r.status_code}"
                                )

                    ctx.cleanup_callbacks.append(_cleanup_crud)
                    try:
                        read_b = await client.get(item_url, headers=hdr_b)
                        if read_b.status_code == 200 and not _is_spa_fallback(read_b, spa_baseline):
                            findings.append(
                                make_finding(
                                    check_id="M4-IDOR-CRUD-READ",
                                    title=f"Active CRUD IDOR: Account B read Account A's synthetic resource ({item_url})",
                                    module=self.module,
                                    target=item_url,
                                    standard_key="idor_bola",
                                    confidence="confirmed",
                                    request_proof=format_request_proof("GET", item_url, hdr_b),
                                    response_proof=format_response_proof(read_b),
                                    description="Synthetic resource created by Account A was readable by Account B.",
                                    remediation="Verify resource ownership on every GET/PUT/PATCH/DELETE endpoint.",
                                )
                            )
                        # Write-IDOR check (PATCH synthetic canary)
                        patch_b = await client.request(
                            "PATCH",
                            item_url,
                            json_body={"note": "brahmastra_idor_write_canary"},
                            headers=hdr_b,
                        )
                        if patch_b.status_code in (200, 204):
                            findings.append(
                                make_finding(
                                    check_id="M4-IDOR-CRUD-WRITE",
                                    title=f"Active CRUD Write-IDOR: Account B modified Account A's synthetic resource ({item_url})",
                                    module=self.module,
                                    target=item_url,
                                    standard_key="idor_bola",
                                    confidence="confirmed",
                                    request_proof=format_request_proof("PATCH", item_url, hdr_b),
                                    response_proof=format_response_proof(patch_b),
                                    description="Account B modified a synthetic resource owned by Account A via PATCH.",
                                    remediation="Enforce ownership authorization on all state-changing endpoints.",
                                    cvss_override=8.8,
                                )
                            )
                    finally:
                        try:
                            await _cleanup_crud(client)
                        except Exception as exc:
                            result.errors.append(f"[Module 4/cleanup] Failed to DELETE {item_url}: {exc}")
                else:
                    result.errors.append(
                        f"[Module 4/cleanup] Created synthetic resource at {ctx.crud_create_url} "
                        "but could not extract an ID to clean it up automatically."
                    )

        return findings

    async def _login_token(
        self,
        client: SafeAsyncClient,
        login_url: str,
        username: str,
        password: str,
        result: ScanResult,
        label: str,
    ) -> str:
        try:
            resp = await client.post(
                login_url,
                json_body={"username": username, "password": password},
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return str(data.get("token") or data.get("access_token") or "")
            result.errors.append(f"[Module 4/auto-login-{label}] HTTP {resp.status_code}")
        except Exception as exc:
            result.errors.append(f"[Module 4/auto-login-{label}] {type(exc).__name__}: {exc}")
        return ""
