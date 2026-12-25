"""Module 6: Safe SSRF detection for URL/webhook-accepting parameters.

Uses strictly non-destructive canary URLs and checks whether the server fails
to reject link-local/loopback/RFC1918 addresses without exfiltrating data.
"""

from __future__ import annotations

from ..http_client import SafeAsyncClient, auth_headers
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SSRF_CANDIDATE_ENDPOINTS = ("/api/fetch", "/api/webhook", "/fetch")
SAFE_INTERNAL_PROBES = [
    ("http://169.254.169.254/latest/meta-data/", ("ami-id", "instance-id", "meta-data", "internal_metadata")),
    ("http://127.0.0.1:80/", ("localhost", "127.0.0.1", "internal_ok")),
    ("http://10.0.0.1/", ("10.0.0.1", "rfc1918")),
]


REJECTION_INDICATORS = (
    "not allowed",
    "not permitted",
    "disallowed",
    "forbidden",
    "blocked",
    "invalid url",
    "private ip",
    "cannot fetch",
    "rejected",
    "ssrf",
    "unsafe url",
    "access denied",
)


class SsrfCheck(BaseCheck):
    name = "ssrf_check"
    module = "Module 6"
    requires_live_target = True
    order = 50

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)
        findings: list[Finding] = []

        base_probes = list(SAFE_INTERNAL_PROBES)
        if ctx.ssrf_canary_url:
            base_probes.insert(0, (ctx.ssrf_canary_url, ("brahmastra", "canary")))

        url_param_names = ("url", "webhook", "callback", "uri", "link", "redirect_url")
        targets: list[tuple[str, str]] = [(f"{base}{ep}", "url") for ep in SSRF_CANDIDATE_ENDPOINTS]
        for dyn_url, pnames in sorted(ctx.discovered_params.items()):
            for pname in sorted(pnames):
                if pname.lower() in url_param_names:
                    pair = (dyn_url, pname)
                    if pair not in targets:
                        targets.append(pair)

        for url, param_name in targets[:10]:
            probes = list(base_probes)
            oob_token = None
            if ctx.oob_server is not None:
                # Mint a fresh unique token for each (url, param_name) target
                oob_token, oob_url = ctx.oob_server.mint_canary_url("ssrf")
                probes.insert(0, (oob_url, ("brahmastra_oob_canary_ok",)))

            for probe_url, indicators in probes:
                resp = await client.get(url, params={param_name: probe_url}, headers=hdr)
                if resp.status_code == 404:
                    break
                body_l = resp.text.lower()
                is_oob_probe = bool(oob_token and probe_url.endswith(f"/{oob_token}"))
                oob_hit = bool(is_oob_probe and ctx.oob_server and ctx.oob_server.was_hit(oob_token))

                # Ignore explicit rejection/error messages that merely echo the probed URL/IP
                if not oob_hit:
                    if resp.status_code != 200:
                        continue
                    if any(rej in body_l for rej in REJECTION_INDICATORS):
                        continue
                    if not any(ind in body_l for ind in indicators):
                        continue
                    # Avoid flagging if the JSON response is strictly an error envelope
                    try:
                        parsed = resp.json()
                        if isinstance(parsed, dict) and parsed.get("error") and not parsed.get("data"):
                            continue
                    except Exception:
                        pass

                findings.append(
                    make_finding(
                        check_id="M6-SSRF-OOB" if oob_hit else "M6-SSRF-001",
                        title=f"{'Confirmed blind SSRF (OOB hit)' if oob_hit else 'Potential SSRF'} via `{param_name}` parameter on {url}",
                        module=self.module,
                        target=url,
                        standard_key="ssrf",
                        description=(
                            f"Endpoint fetched callback URL (`{probe_url}`) server-side."
                            if oob_hit
                            else f"Endpoint accepted an internal/canary URL (`{probe_url}`) and returned indicators suggesting server-side fetching."
                        ),
                        evidence=(
                            f"OOB canary token `{oob_token}` received hit."
                            if oob_hit
                            else f"HTTP {resp.status_code} snippet: {resp.text[:140]!r}"
                        ),
                        remediation=(
                            "Validate outbound URLs against an explicit host allowlist, resolve DNS "
                            "before connecting, and block loopback, link-local (169.254.0.0/16), and RFC1918 ranges."
                        ),
                    )
                )
                break

        return findings
