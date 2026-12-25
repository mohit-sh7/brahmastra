"""Module 5: API security (OpenAPI/GraphQL discovery, mass assignment, rate limit, JWT)."""

from __future__ import annotations

import base64
import json
import time

from ..http_client import SafeAsyncClient, auth_headers
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json")
GRAPHQL_PATHS = ("/graphql", "/api/graphql")
INTROSPECTION_QUERY = {"query": "{ __schema { queryType { name } types { name } } }"}
DEEP_QUERY = {"query": "{ a { b { c { d { e { f { g { h { i } } } } } } } } }"}
BATCH_QUERY = [{"query": "{ __typename }"} for _ in range(5)]


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def analyze_jwt(token: str) -> list[tuple[str, str, str]]:
    """Return list of (check_id, standard_key, message) findings for a JWT string."""
    raw = token.split(" ", 1)[1] if token.lower().startswith("bearer ") else token
    parts = raw.strip().split(".")
    if len(parts) != 3:
        return []
    issues: list[tuple[str, str, str]] = []
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return []

    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not alg:
        issues.append(("M5-JWT-NONE", "jwt_alg_none", f"JWT uses unsafe algorithm `{alg or '<empty>'}`."))

    if "exp" not in payload:
        issues.append(("M5-JWT-NOEXP", "jwt_weak_or_claims", "JWT payload is missing `exp` expiration claim."))
    elif isinstance(payload.get("exp"), (int, float)) and payload["exp"] < time.time():
        issues.append(("M5-JWT-EXP", "jwt_weak_or_claims", "Supplied JWT token is already expired."))

    sensitive_keys = [k for k in payload if k.lower() in {"password", "secret", "ssn", "credit_card", "api_key"}]
    if sensitive_keys:
        issues.append(
            (
                "M5-JWT-SENSITIVE",
                "jwt_weak_or_claims",
                f"JWT payload contains sensitive field names in unencrypted base64: {', '.join(sensitive_keys)}.",
            )
        )
    return issues


class ApiSecurityCheck(BaseCheck):
    name = "api_security_scan"
    module = "Module 5"
    requires_live_target = True
    order = 45

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        findings: list[Finding] = []
        hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)

        from ..models import fetch_spa_baseline, is_spa_fallback

        spa_baseline = await fetch_spa_baseline(client, base)

        # 1. OpenAPI / Swagger auto-discovery & unauthenticated sampling
        openapi_paths: list[str] = []
        for oas_path in OPENAPI_PATHS:
            url = f"{base}{oas_path}"
            resp = await client.get(url, headers=hdr)
            if resp.status_code == 200:
                try:
                    spec = resp.json()
                    if isinstance(spec, dict) and "paths" in spec:
                        for api_path, ops in spec["paths"].items():
                            full_api = f"{base}{api_path}"
                            ctx.discovered_endpoints.add(full_api)
                            if "{" not in api_path and isinstance(ops, dict) and ("get" in ops or not ops):
                                openapi_paths.append(full_api)
                        break
                except Exception as exc:
                    result.errors.append(f"[Module 5/openapi] {type(exc).__name__}: {exc}")

        if hdr:
            for ep in openapi_paths[:5]:
                unauth_r = await client.get(ep)
                if (
                    unauth_r.status_code == 200
                    and unauth_r.text.strip()
                    and not is_spa_fallback(unauth_r, spa_baseline)
                ):
                    findings.append(
                        make_finding(
                            check_id="M5-OAS-UNAUTH",
                            title=f"OpenAPI route returned HTTP 200 without auth: {ep}",
                            module=self.module,
                            target=ep,
                            standard_key="idor_bola",
                            description="An endpoint discovered in the OpenAPI schema responded with HTTP 200 without authentication headers.",
                            evidence=f"GET {ep} (no auth) -> HTTP {unauth_r.status_code}",
                            remediation="Confirm whether this route is intentionally public; otherwise enforce authentication.",
                            severity_override="MEDIUM",
                            cvss_override=5.3,
                        )
                    )

        # 2. GraphQL introspection, depth, and batching checks
        for gql_path in GRAPHQL_PATHS:
            gql_url = f"{base}{gql_path}"
            intro = await client.post(gql_url, json_body=INTROSPECTION_QUERY, headers=hdr)
            if intro.status_code == 200 and "__schema" in intro.text:
                ctx.discovered_endpoints.add(gql_url)
                findings.append(
                    make_finding(
                        check_id="M5-GQL-INTRO",
                        title="GraphQL introspection enabled",
                        module=self.module,
                        target=gql_url,
                        standard_key="graphql_introspection",
                        description="GraphQL `__schema` introspection query returned full schema metadata.",
                        remediation="Disable GraphQL introspection in production environments.",
                    )
                )

                # Safe bounded depth check (depth 9 only — ignore schema validation errors like "cannot query field")
                deep = await client.post(gql_url, json_body=DEEP_QUERY, headers=hdr)
                if deep.status_code == 200:
                    deep_l = deep.text.lower()
                    has_rejection = any(
                        tok in deep_l
                        for tok in ("depth", "limit", "complexity", "cannot query field", "unknown field", "validation error")
                    )
                    is_error_only = False
                    try:
                        dj = deep.json()
                        if isinstance(dj, dict) and dj.get("errors") and not dj.get("data"):
                            is_error_only = True
                    except Exception:
                        pass
                    if not has_rejection and not is_error_only:
                        findings.append(
                            make_finding(
                                check_id="M5-GQL-DEPTH",
                                title="GraphQL query depth limit not observed",
                                module=self.module,
                                target=gql_url,
                                standard_key="graphql_dos",
                                description="A benign nested query (depth 9) was not rejected with a depth-limit error.",
                                remediation="Enforce maximum query depth and complexity limits.",
                            )
                        )

                # Safe batching check (5 tiny __typename queries — confirm array contains actual data)
                batch = await client.post(gql_url, json_body=BATCH_QUERY, headers=hdr)
                if batch.status_code == 200 and batch.text.strip().startswith("["):
                    batch_ok = False
                    try:
                        bj = batch.json()
                        if isinstance(bj, list) and any(isinstance(i, dict) and i.get("data") for i in bj):
                            batch_ok = True
                    except Exception:
                        batch_ok = False
                    if batch_ok:
                        findings.append(
                            make_finding(
                                check_id="M5-GQL-BATCH",
                                title="GraphQL query batching enabled",
                                module=self.module,
                                target=gql_url,
                                standard_key="graphql_dos",
                                description="Server accepted an array-batched GraphQL request without limiting batch size.",
                                remediation="Disable or cap GraphQL batch operations per request.",
                            )
                        )
                break

        # 3. Mass assignment check (benign throwaway marker field on profile endpoint)
        profile_url = f"{base}/api/profile"
        ma_resp = await client.post(
            profile_url,
            json_body={"display_name": "brahmastra_test", "role": "admin"},
            headers=hdr,
        )
        if ma_resp.status_code in (200, 201):
            from ..models import extract_nested

            ma_confirmed = False
            try:
                ma_json = ma_resp.json()
                if isinstance(ma_json, dict) and not ma_json.get("error"):
                    role_val = extract_nested(ma_json, ("role",))
                    if isinstance(role_val, str) and role_val.strip().lower() == "admin":
                        ma_confirmed = True
            except Exception:
                ma_confirmed = False

            if ma_confirmed:
                findings.append(
                    make_finding(
                        check_id="M5-MASS-001",
                        title="Potential mass assignment (unexpected `role` field accepted)",
                        module=self.module,
                        target=profile_url,
                        standard_key="mass_assignment",
                        description="Endpoint returned JSON with `role == \"admin\"` after accepting an unexpected privileged property.",
                        evidence=ma_resp.text[:160],
                        remediation="Use strict DTO/schema allowlists and reject or ignore non-user-editable fields.",
                    )
                )

        # 4. JWT static inspection + alg:none acceptance probe
        for label, tok in (("A", ctx.bearer_token), ("B", ctx.bearer_token_b)):
            if not tok:
                continue
            for cid, std_key, msg in analyze_jwt(tok):
                findings.append(
                    make_finding(
                        check_id=f"{cid}-{label}",
                        title=msg,
                        module=self.module,
                        target=base,
                        standard_key=std_key,
                        description=msg,
                        remediation="Enforce explicit signing algorithm allowlists, short `exp` lifetimes, and omit secrets from JWT claims.",
                    )
                )

            # Safe alg:none acceptance check against read-only endpoint
            raw = tok.split(" ", 1)[1] if tok.lower().startswith("bearer ") else tok
            parts = raw.split(".")
            if len(parts) == 3:
                try:
                    none_hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
                    unsigned_tok = f"{none_hdr}.{parts[1]}."
                    me_resp = await client.get(
                        f"{base}/api/me",
                        headers={"Authorization": f"Bearer {unsigned_tok}"},
                    )
                    if me_resp.status_code == 200 and not is_spa_fallback(me_resp, spa_baseline):
                        findings.append(
                            make_finding(
                                check_id=f"M5-JWT-ALG-NONE-ACCEPT-{label}",
                                title="Server accepted unsigned JWT (`alg: none`)",
                                module=self.module,
                                target=f"{base}/api/me",
                                standard_key="jwt_alg_none",
                                description="A token rewritten with `alg: none` and empty signature received HTTP 200.",
                                remediation="Reject `alg: none` and enforce expected algorithm server-side.",
                            )
                        )
                except Exception:
                    pass

        # 5. Per-endpoint rate limiting probe (capped at 6 quick read-only GETs)
        rl_url = f"{base}/api/search"
        rl_hit = False
        for _ in range(6):
            r = await client.get(rl_url, headers=hdr)
            if r.status_code == 429 or r.header("x-ratelimit-limit") or r.header("retry-after"):
                rl_hit = True
                break
        if not rl_hit:
            # Verify endpoint actually exists (and is not an SPA fallback) before flagging
            check_r = await client.get(rl_url, headers=hdr)
            if check_r.status_code == 200 and not is_spa_fallback(check_r, spa_baseline):
                findings.append(
                    make_finding(
                        check_id="M5-RL-API-001",
                        title=f"No rate-limit headers or 429 observed on {rl_url}",
                        module=self.module,
                        target=rl_url,
                        standard_key="missing_rate_limit",
                        description="Endpoint did not return 429 or rate-limit headers across 6 consecutive requests.",
                        remediation="Configure per-endpoint rate limiting with `X-RateLimit-*` / `Retry-After` responses.",
                    )
                )

        return findings
