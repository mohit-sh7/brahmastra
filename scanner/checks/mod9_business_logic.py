"""Module 9: Semi-automated business-logic manual verification checklist generator."""

from __future__ import annotations

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

LOGIC_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("cart", "order", "checkout", "price", "invoice", "payment"),
        "Monetary & Quantity Integrity",
        "Verify quantity/price/total cannot be negative, zeroed, or client-tampered; check rounding and currency mismatch.",
    ),
    (
        ("coupon", "promo", "discount", "voucher", "credit"),
        "Discount / Coupon Abuse",
        "Verify a single-use coupon cannot be applied twice, stacked beyond policy, or redeemed concurrently (race condition).",
    ),
    (
        ("step", "checkout", "verify", "onboard", "confirm", "approve"),
        "Workflow Step Enforcement",
        "Verify multi-step workflows cannot skip mandatory steps (e.g., jumping straight to `/confirm` before payment/verification).",
    ),
    (
        ("transfer", "withdraw", "refund", "balance"),
        "Race Conditions & Idempotency",
        "Verify concurrent requests cannot double-spend, overdraw, or trigger duplicate refunds; require idempotency keys.",
    ),
    (
        ("invite", "team", "org", "role", "admin", "member"),
        "Tenant & Role Boundaries",
        "Verify role changes, invitations, and tenant switches enforce server-side authorization on every state transition.",
    ),
]


class BusinessLogicChecklistCheck(BaseCheck):
    name = "business_logic_checklist"
    module = "Module 9"
    order = 90  # Runs after endpoint discovery checks

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.target_url or ctx.discovered_endpoints)

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        endpoints = sorted(ctx.discovered_endpoints)
        if not endpoints and ctx.target_url:
            endpoints = [ctx.target_url]

        matched: set[str] = set()
        for ep in endpoints:
            ep_l = ep.lower()
            for keywords, category, prompt in LOGIC_RULES:
                if any(kw in ep_l for kw in keywords):
                    key = f"{category}|{ep}"
                    if key not in matched:
                        matched.add(key)
                        result.checklist.append(
                            {
                                "module": self.module,
                                "category": category,
                                "endpoint": ep,
                                "verification_prompt": prompt,
                                "cwe_id": "CWE-840",
                            }
                        )

        # Always include baseline checklist items if no domain-specific routes were discovered
        if not result.checklist:
            for _, category, prompt in LOGIC_RULES[:3]:
                result.checklist.append(
                    {
                        "module": self.module,
                        "category": category,
                        "endpoint": ctx.target_url or "N/A",
                        "verification_prompt": prompt,
                        "cwe_id": "CWE-840",
                    }
                )

        active_findings: list[Finding] = []
        if ctx.active_mode:
            from ..http_client import auth_headers
            from ..models import extract_nested

            hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)
            if ctx.cart_url:
                neg_resp = await client.post(
                    ctx.cart_url,
                    json_body={"item_id": "brahmastra_test_item", "quantity": -1},
                    headers=hdr,
                )
                if neg_resp.status_code in (200, 201):
                    active_findings.append(
                        make_finding(
                            check_id="M9-LOGIC-NEG-QTY",
                            title="Cart accepted negative quantity in active staging check",
                            module=self.module,
                            target=ctx.cart_url,
                            standard_key="mass_assignment",
                            description="Submitting `quantity: -1` with synthetic test item returned HTTP 200/201.",
                            evidence=neg_resp.text[:140],
                            remediation="Enforce positive integer bounds server-side for quantities and monetary amounts.",
                        )
                    )
                    # Register and run cleanup DELETE only when an explicit item ID is returned
                    cart_id = None
                    try:
                        cart_id = extract_nested(neg_resp.json(), ("id", "cart_item_id", "item_id"))
                    except Exception:
                        cart_id = None
                    if cart_id is not None:
                        del_url = f"{ctx.cart_url.rstrip('/')}/{cart_id}"
                        done_cart = {"cleaned": False}

                        async def _cleanup_cart(
                            active_client: SafeAsyncClient = client,
                            target_url: str = del_url,
                            state: dict[str, bool] = done_cart,
                        ) -> None:
                            if not state["cleaned"]:
                                state["cleaned"] = True
                                del_r = await active_client.request("DELETE", target_url, headers=hdr)
                                if del_r.status_code >= 400:
                                    result.errors.append(
                                        f"[Module 9/cleanup-cart] DELETE {target_url} returned HTTP {del_r.status_code}"
                                    )

                        ctx.cleanup_callbacks.append(_cleanup_cart)
                        try:
                            await _cleanup_cart(client, del_url, done_cart)
                        except Exception as exc:
                            result.errors.append(f"[Module 9/cleanup-cart] Failed to DELETE {del_url}: {exc}")
                    else:
                        result.errors.append(
                            f"[Module 9/cleanup-cart] Synthetic cart item created at {ctx.cart_url} "
                            "but no item ID was returned; skipping bare collection DELETE."
                        )

            if ctx.coupon_url:
                c1 = await client.post(ctx.coupon_url, json_body={"code": "BRAHMASTRA_TEST_COUPON"}, headers=hdr)
                c2 = await client.post(ctx.coupon_url, json_body={"code": "BRAHMASTRA_TEST_COUPON"}, headers=hdr)
                if c1.status_code in (200, 201) and c2.status_code in (200, 201):
                    active_findings.append(
                        make_finding(
                            check_id="M9-LOGIC-DUP-COUPON",
                            title="Single test coupon accepted twice consecutively",
                            module=self.module,
                            target=ctx.coupon_url,
                            standard_key="mass_assignment",
                            description="Replaying the same synthetic coupon code twice returned HTTP 200/201 both times.",
                            remediation="Enforce atomic single-use redemption checks with database transactions/idempotency keys.",
                        )
                    )
                if c1.status_code in (200, 201) or c2.status_code in (200, 201):
                    coupon_id = None
                    try:
                        coupon_id = extract_nested(c1.json(), ("id", "redemption_id", "coupon_id"))
                    except Exception:
                        coupon_id = None
                    if coupon_id is not None:
                        cdel_url = f"{ctx.coupon_url.rstrip('/')}/{coupon_id}"
                        done_coupon = {"cleaned": False}

                        async def _cleanup_coupon(
                            active_client: SafeAsyncClient = client,
                            target_url: str = cdel_url,
                            state: dict[str, bool] = done_coupon,
                        ) -> None:
                            if not state["cleaned"]:
                                state["cleaned"] = True
                                del_r = await active_client.request("DELETE", target_url, headers=hdr)
                                if del_r.status_code >= 400:
                                    result.errors.append(
                                        f"[Module 9/cleanup-coupon] DELETE {target_url} returned HTTP {del_r.status_code}"
                                    )

                        ctx.cleanup_callbacks.append(_cleanup_coupon)
                        try:
                            await _cleanup_coupon(client, cdel_url, done_coupon)
                        except Exception as exc:
                            result.errors.append(f"[Module 9/cleanup-coupon] Failed to DELETE {cdel_url}: {exc}")
                    else:
                        result.errors.append(
                            f"[Module 9/cleanup-coupon] Synthetic coupon applied at {ctx.coupon_url} "
                            "but no redemption ID was returned; skipping bare collection DELETE."
                        )

                # Synchronized concurrent burst race-condition probe (capped at 5 synthetic requests)
                import asyncio as _asyncio
                import uuid as _uuid

                race_code = f"BRAHMASTRA_RACE_{_uuid.uuid4().hex[:8].upper()}"
                burst_resps = await _asyncio.gather(
                    *[
                        client.post(ctx.coupon_url, json_body={"code": race_code}, headers=hdr)
                        for _ in range(5)
                    ],
                    return_exceptions=True,
                )
                ok_burst = [
                    r for r in burst_resps if not isinstance(r, BaseException) and r.status_code in (200, 201)
                ]
                if len(ok_burst) >= 2:
                    active_findings.append(
                        make_finding(
                            check_id="M9-LOGIC-RACE-COUPON",
                            title=f"Concurrent coupon race condition ({len(ok_burst)}/5 succeeded)",
                            module=self.module,
                            target=ctx.coupon_url,
                            standard_key="mass_assignment",
                            confidence="confirmed",
                            description="A synchronized burst of 5 identical synthetic coupon redemptions succeeded multiple times (TOCTOU).",
                            evidence=f"code={race_code} accepted={len(ok_burst)}/5",
                            remediation="Use atomic database conditional updates/unique constraints and idempotency keys.",
                        )
                    )
                for br in ok_burst:
                    try:
                        rid = extract_nested(br.json(), ("id", "redemption_id", "coupon_id"))
                    except Exception:
                        rid = None
                    if rid is not None:
                        rdel = f"{ctx.coupon_url.rstrip('/')}/{rid}"
                        try:
                            await client.request("DELETE", rdel, headers=hdr)
                        except Exception:
                            pass

        active_findings.append(
            make_finding(
                check_id="M9-LOGIC-001",
                title=f"Generated {len(result.checklist)} manual business-logic verification checks",
                module=self.module,
                target=ctx.target_url or "app",
                standard_key="business_logic_review",
                description="Review the `business_logic_checklist` section for guided manual verification tied to discovered endpoints.",
                evidence=f"{len(result.checklist)} checklist items generated.",
                remediation="Complete each manual verification check against a staging environment with test accounts.",
                severity_override="INFO",
                cvss_override=0.0,
            )
        )
        return active_findings
