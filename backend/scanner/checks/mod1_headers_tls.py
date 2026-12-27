"""Module 1: HTTPS enforcement, TLS check, security headers, cookies, CORS, errors."""

from __future__ import annotations

import re
import socket
import ssl
import urllib.parse

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

VERBOSE_ERROR_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)", re.I),
    re.compile(r"SQLSTATE\[[0-9A-Z]+\]", re.I),
    re.compile(r"at [\w.$]+\([\w]+\.java:\d+\)"),
    re.compile(r"System\.NullReferenceException", re.I),
    re.compile(r"Fatal error:[^\r\n]{0,200}?on line \d+", re.I),
]


class HeadersTlsCheck(BaseCheck):
    name = "headers_tls_cookies_cors"
    module = "Module 1"
    requires_live_target = True
    order = 10

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        url = ctx.target_url
        parsed = urllib.parse.urlparse(url)
        findings: list[Finding] = []
        ctx.discovered_endpoints.add(url)

        # HTTPS enforcement
        if parsed.scheme != "https":
            findings.append(
                make_finding(
                    check_id="M1-HTTPS-001",
                    title="Target does not enforce HTTPS",
                    module=self.module,
                    target=url,
                    standard_key="https_missing",
                    description="The target URL uses plain HTTP rather than HTTPS.",
                    evidence=f"Scheme observed: {parsed.scheme}",
                    remediation="Redirect all HTTP traffic to HTTPS and enable HSTS.",
                )
            )
        else:
            # Basic TLS certificate validity check
            host = parsed.hostname
            port = parsed.port or 443
            if host:
                try:
                    connect_host = host
                    if ctx.block_private_ips:
                        from ..http_client import resolve_and_validate_host

                        connect_host = resolve_and_validate_host(host, port)
                    tls_ctx = ssl.create_default_context()
                    with socket.create_connection((connect_host, port), timeout=ctx.timeout) as sock:
                        with tls_ctx.wrap_socket(sock, server_hostname=host):
                            pass
                except ValueError as exc:
                    if "SSRF guard blocked" in str(exc):
                        result.errors.append(f"[{self.module}/tls] {exc}")
                        return findings
                    raise
                except Exception as exc:
                    findings.append(
                        make_finding(
                            check_id="M1-TLS-001",
                            title="TLS certificate validation failed",
                            module=self.module,
                            target=url,
                            standard_key="tls_invalid",
                            description="The server TLS certificate failed standard verification.",
                            evidence=f"{type(exc).__name__}: {exc}",
                            remediation="Install a valid, trusted certificate covering the hostname.",
                        )
                    )

        resp = await client.get(url)

        # Security headers
        hsts = resp.header("strict-transport-security")
        if parsed.scheme == "https" and not hsts:
            findings.append(
                make_finding(
                    check_id="M1-HDR-HSTS",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    module=self.module,
                    target=url,
                    standard_key="missing_hsts",
                    description="HSTS header is absent on an HTTPS response.",
                    remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                )
            )

        csp = resp.header("content-security-policy")
        if not csp:
            findings.append(
                make_finding(
                    check_id="M1-HDR-CSP",
                    title="Missing Content-Security-Policy (CSP) header",
                    module=self.module,
                    target=url,
                    standard_key="missing_csp",
                    description="No CSP header is set to mitigate XSS and data injection.",
                    remediation="Define a restrictive Content-Security-Policy header.",
                )
            )

        xfo = resp.header("x-frame-options")
        has_frame_ancestors = "frame-ancestors" in csp.lower() if csp else False
        if not xfo and not has_frame_ancestors:
            findings.append(
                make_finding(
                    check_id="M1-CLICKJACK-001",
                    title="Page may be framable (missing clickjacking protection)",
                    module=self.module,
                    target=url,
                    standard_key="clickjacking",
                    description="Neither X-Frame-Options nor CSP frame-ancestors is present.",
                    remediation="Set `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
                )
            )

        xcto = resp.header("x-content-type-options")
        if xcto.lower() != "nosniff":
            findings.append(
                make_finding(
                    check_id="M1-HDR-XCTO",
                    title="Missing X-Content-Type-Options: nosniff",
                    module=self.module,
                    target=url,
                    standard_key="missing_xcto",
                    description="Browser MIME-sniffing protection is not enabled.",
                    evidence=f"Observed header: {xcto or '<missing>'}",
                    remediation="Add `X-Content-Type-Options: nosniff`.",
                )
            )

        referrer = resp.header("referrer-policy")
        if not referrer:
            findings.append(
                make_finding(
                    check_id="M1-HDR-REF",
                    title="Missing Referrer-Policy header",
                    module=self.module,
                    target=url,
                    standard_key="missing_referrer",
                    description="No Referrer-Policy header is configured.",
                    remediation="Add `Referrer-Policy: strict-origin-when-cross-origin`.",
                )
            )

        # Cookie security flags
        for cookie_hdr in resp.get_all_headers("set-cookie"):
            cookie_name = cookie_hdr.split("=", 1)[0].strip()
            lower = cookie_hdr.lower()
            missing = []
            if parsed.scheme == "https" and "secure" not in lower:
                missing.append("Secure")
            if "httponly" not in lower:
                missing.append("HttpOnly")
            if "samesite" not in lower:
                missing.append("SameSite")
            if missing:
                findings.append(
                    make_finding(
                        check_id=f"M1-COOKIE-{cookie_name}",
                        title=f"Cookie '{cookie_name}' missing security flags",
                        module=self.module,
                        target=url,
                        standard_key="cookie_insecure",
                        description=f"Set-Cookie header is missing: {', '.join(missing)}.",
                        evidence=cookie_hdr[:200],
                        remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                    )
                )

        # CORS misconfiguration probe (benign origin header)
        test_origin = "https://brahmastra-cors-check.invalid"
        cors_resp = await client.get(url, headers={"Origin": test_origin})
        acao = cors_resp.header("access-control-allow-origin")
        acac = cors_resp.header("access-control-allow-credentials").lower()
        if acao == test_origin and acac == "true":
            findings.append(
                make_finding(
                    check_id="M1-CORS-001",
                    title="CORS reflects arbitrary origin with credentials enabled",
                    module=self.module,
                    target=url,
                    standard_key="cors_misconfig",
                    description="Arbitrary Origin header was reflected alongside Access-Control-Allow-Credentials: true.",
                    evidence=f"ACAO={acao}, ACAC={acac}",
                    remediation="Validate Origin against an explicit allowlist before reflecting.",
                )
            )
        elif acao == "*" and acac == "true":
            findings.append(
                make_finding(
                    check_id="M1-CORS-002",
                    title="CORS allows wildcard origin with credentials",
                    module=self.module,
                    target=url,
                    standard_key="cors_misconfig",
                    description="Wildcard CORS origin is combined with credentials flag.",
                    evidence=f"ACAO={acao}, ACAC={acac}",
                    remediation="Use an explicit allowlist instead of '*'.",
                )
            )

        # Verbose error disclosure on landing page
        for pat in VERBOSE_ERROR_PATTERNS:
            if pat.search(resp.text):
                findings.append(
                    make_finding(
                        check_id="M1-ERR-001",
                        title="Verbose error message / stack trace disclosed",
                        module=self.module,
                        target=url,
                        standard_key="verbose_error",
                        description="Response body contains an internal error trace or framework exception.",
                        evidence=pat.pattern,
                        remediation="Disable debug error pages in production and return generic errors.",
                    )
                )
                break

        # Reuse crawler parser for links & POST forms (CSRF check)
        from .mod0_crawler import extract_links_and_forms

        links, forms = extract_links_and_forms(url, resp.text)
        for full in links:
            if urllib.parse.urlparse(full).netloc == parsed.netloc:
                ctx.discovered_endpoints.add(full)

        for form in forms:
            if form["method"] == "POST":
                if not any(f["action"] == form["action"] and f["method"] == "POST" for f in ctx.discovered_forms):
                    ctx.discovered_forms.append(form)
                ctx.discovered_endpoints.add(form["action"])
                if not form["has_csrf"]:
                    findings.append(
                        make_finding(
                            check_id="M1-CSRF-001",
                            title="POST form missing anti-CSRF token",
                            module=self.module,
                            target=form["action"],
                            standard_key="missing_csrf",
                            description="An HTML POST form was found without a recognizable anti-CSRF token field.",
                            evidence=f"Fields: {', '.join(form['fields']) or '<none>'}",
                            remediation="Include a cryptographically random per-session CSRF token in state-changing forms.",
                        )
                    )

        return findings
