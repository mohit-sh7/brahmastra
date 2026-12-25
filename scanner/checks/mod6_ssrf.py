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


BASELINE_SSRF_URL = "http://brahmastra-ssrf-baseline.invalid/"
_ERROR_STATUS_VALUES = frozenset(
    {"error", "fail", "failed", "denied", "rejected", "invalid", "blocked", "forbidden"}
)
_FETCHED_DATA_KEYS = frozenset({"data", "body", "content", "result", "html", "text", "response"})
_META_ONLY_KEYS = frozenset({"ok", "success", "status", "error", "errors", "message", "detail", "reason", "code"})


def _is_structural_rejection(resp) -> bool:
    """Detect structured JSON error/rejection envelopes regardless of wording."""
    if resp.status_code != 200:
        return True
    try:
        parsed = resp.json()
    except Exception:
        parsed = None

    if isinstance(parsed, dict):
        if parsed.get("ok") is False or parsed.get("success") is False:
            return True
        status_val = str(parsed.get("status", "")).strip().lower()
        if status_val in _ERROR_STATUS_VALUES:
            return True
        if parsed.get("error") and not any(parsed.get(k) for k in _FETCHED_DATA_KEYS):
            return True
        if isinstance(parsed.get("errors"), list) and parsed["errors"] and not any(
            parsed.get(k) for k in _FETCHED_DATA_KEYS
        ):
            return True
        # Envelope with only status/reason/detail keys (no fetched payload fields)
        keys = set(parsed.keys())
        if keys and keys.issubset(_META_ONLY_KEYS):
            return True

    body_l = resp.text.lower()
    if any(rej in body_l for rej in REJECTION_INDICATORS):
        return True
    return False


def _matches_baseline_template(baseline_text: str, probe_text: str, probe_url: str) -> bool:
    """Return True if probe_text is the same rejection/echo template as baseline_text."""
    if not baseline_text:
        return False
    base_host = "brahmastra-ssrf-baseline.invalid"
    from urllib.parse import urlparse

    probe_host = urlparse(probe_url).hostname or probe_url
    norm_base = baseline_text.replace(BASELINE_SSRF_URL, "<URL>").replace(base_host, "<HOST>").strip()
    norm_probe = probe_text.replace(probe_url, "<URL>").replace(probe_host, "<HOST>").strip()
    return bool(norm_base) and norm_base == norm_probe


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
            # Fetch a harmless .invalid baseline to recognize echoed rejection templates
            baseline_text = ""
            try:
                base_resp = await client.get(url, params={param_name: BASELINE_SSRF_URL}, headers=hdr)
                if base_resp.status_code == 404:
                    continue
                baseline_text = base_resp.text
            except Exception:
                baseline_text = ""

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

                # Ignore structural rejection envelopes and echoed baseline templates
                if not oob_hit:
                    if _is_structural_rejection(resp):
                        continue
                    if _matches_baseline_template(baseline_text, resp.text, probe_url):
                        continue
                    if not any(ind in body_l for ind in indicators):
                        continue

                from ..models import format_request_proof, format_response_proof

                findings.append(
                    make_finding(
                        check_id="M6-SSRF-OOB" if oob_hit else "M6-SSRF-001",
                        title=f"{'Confirmed blind SSRF (OOB hit)' if oob_hit else 'Potential SSRF'} via `{param_name}` parameter on {url}",
                        module=self.module,
                        target=url,
                        standard_key="ssrf",
                        confidence="confirmed" if oob_hit else "potential",
                        request_proof=format_request_proof("GET", f"{url}?{param_name}={probe_url}", hdr),
                        response_proof=format_response_proof(resp),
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
