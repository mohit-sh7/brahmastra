"""Module 3: Opt-in, throttled login lockout / CAPTCHA / rate-limit check."""

from __future__ import annotations

import asyncio

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck


class LoginRateLimitCheck(BaseCheck):
    name = "login_rate_limit"
    module = "Module 3"
    requires_live_target = True
    order = 30

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.test_brute_force and ctx.login_url)

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.login_url is not None
        attempts = max(1, min(ctx.brute_force_attempts, 10))
        statuses: list[int] = []
        mitigated = False

        for idx in range(attempts):
            resp = await client.post(
                ctx.login_url,
                json_body={
                    "username": "brahmastra_nonexistent_user@example.invalid",
                    "password": f"obviously-wrong-test-password-{idx}",
                },
            )
            statuses.append(resp.status_code)
            body_l = resp.text.lower()
            if resp.status_code in (429, 423) or any(
                tok in body_l for tok in ("captcha", "too many attempts", "locked", "rate limit")
            ):
                mitigated = True
                break
            if idx < attempts - 1:
                await asyncio.sleep(1.0)

        if not mitigated:
            return [
                make_finding(
                    check_id="M3-RL-001",
                    title="No lockout, CAPTCHA, or rate limit observed on login endpoint",
                    module=self.module,
                    target=ctx.login_url,
                    standard_key="missing_rate_limit",
                    description=(
                        f"Sent {attempts} throttled, obviously-wrong login attempts (1s apart) "
                        "without observing HTTP 429/423, lockout, or CAPTCHA."
                    ),
                    evidence=f"Statuses: {statuses}",
                    remediation="Implement per-account and per-IP rate limiting, progressive backoff, or CAPTCHA.",
                )
            ]
        return []
