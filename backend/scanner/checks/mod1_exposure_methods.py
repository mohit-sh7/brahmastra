"""Module 1: Sensitive file exposure, directory listing, risky HTTP methods, redirect, host header."""

from __future__ import annotations

import re
import urllib.parse

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SENSITIVE_PATHS = [
    (".env", ("DB_", "SECRET", "API_KEY", "AWS_")),
    (".git/config", ("[core]", "repositoryformatversion")),
    ("backup.zip", ()),
    ("db.sql", ("CREATE TABLE", "INSERT INTO")),
    (".htpasswd", ()),
]

RISKY_METHODS = ("PUT", "DELETE", "TRACE", "CONNECT")


class ExposureAndMethodsCheck(BaseCheck):
    name = "exposure_and_methods"
    module = "Module 1"
    requires_live_target = True
    order = 15

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        findings: list[Finding] = []

        from ..models import fetch_spa_baseline, is_spa_fallback

        spa_baseline = await fetch_spa_baseline(client, base)

        # Sensitive files check (strictly read-only GET)
        for path, signatures in SENSITIVE_PATHS:
            target = f"{base}/{path}"
            resp = await client.get(target)
            if resp.status_code == 200 and resp.text.strip():
                if is_spa_fallback(resp, spa_baseline):
                    continue
                ctype = resp.header("content-type").lower()
                # Binary archives like backup.zip shouldn't match an HTML error/fallback page
                if path.endswith(".zip") and "text/html" in ctype:
                    continue
                body_head = resp.text[:400]
                matched = [sig for sig in signatures if sig in body_head]
                if not signatures or matched:
                    ev = f"HTTP {resp.status_code}, size={len(resp.text)} bytes"
                    if matched:
                        ev += f", matched_signatures={matched}"
                    findings.append(
                        make_finding(
                            check_id=f"M1-EXP-{path.replace('/', '_').replace('.', '')}",
                            title=f"Sensitive file exposed: /{path}",
                            module=self.module,
                            target=target,
                            standard_key="sensitive_file",
                            description=f"Read-only request returned HTTP 200 for sensitive path `/{path}`.",
                            evidence=ev,
                            remediation=f"Block public web access to `/{path}` and remove sensitive artifacts from webroot.",
                        )
                    )

        # Directory listing check
        dir_resp = await client.get(f"{base}/")
        if re.search(r"<title>\s*Index of /", dir_resp.text, flags=re.I):
            findings.append(
                make_finding(
                    check_id="M1-DIR-001",
                    title="Directory listing enabled",
                    module=self.module,
                    target=f"{base}/",
                    standard_key="directory_listing",
                    description="Web server exposes an auto-generated directory index.",
                    remediation="Disable directory indexing (`Options -Indexes` / `autoindex off`).",
                )
            )

        # Risky HTTP methods via OPTIONS (non-destructive, exact token match)
        opt_resp = await client.options(f"{base}/")
        allow_hdr = opt_resp.header("allow")
        advertised = {tok.strip().upper() for tok in allow_hdr.split(",") if tok.strip()}
        enabled = [m for m in RISKY_METHODS if m in advertised]
        if enabled:
            findings.append(
                make_finding(
                    check_id="M1-METH-001",
                    title=f"Risky HTTP methods advertised: {', '.join(enabled)}",
                    module=self.module,
                    target=f"{base}/",
                    standard_key="risky_http_method",
                    description="OPTIONS Allow header advertises potentially unsafe HTTP methods.",
                    evidence=f"Allow: {allow_hdr}",
                    remediation="Disable unused HTTP methods (TRACE, CONNECT, PUT, DELETE) at the web server.",
                )
            )

        # Open redirect check (benign .invalid destination)
        canary_redirect = "https://brahmastra-redirect-check.invalid/"
        redir_resp = await client.get(
            f"{base}/redirect",
            params={"next": canary_redirect},
            follow_redirects=False,
        )
        location = redir_resp.header("location")
        if redir_resp.status_code in (301, 302, 303, 307, 308) and canary_redirect in location:
            findings.append(
                make_finding(
                    check_id="M1-REDIR-001",
                    title="Open redirect via `next` parameter",
                    module=self.module,
                    target=f"{base}/redirect?next=...",
                    standard_key="open_redirect",
                    description="Server redirected directly to an unvalidated external URL.",
                    evidence=f"HTTP {redir_resp.status_code} Location: {location}",
                    remediation="Allowlist redirect targets or restrict redirects to relative paths.",
                )
            )

        # Host header reflection check (ignore explicit 400/403/421 rejection pages)
        evil_host = "brahmastra-host-check.invalid"
        host_resp = await client.get(f"{base}/", headers={"Host": evil_host})
        host_body = host_resp.text[:2000]
        is_host_rejection = host_resp.status_code in (400, 403, 421) or any(
            tok in host_body.lower() for tok in ("invalid host", "disallowed host", "bad host")
        )
        if not is_host_rejection and (evil_host in host_resp.header("location") or evil_host in host_body):
            findings.append(
                make_finding(
                    check_id="M1-HOST-001",
                    title="Potential Host header injection (arbitrary Host reflected)",
                    module=self.module,
                    target=f"{base}/",
                    standard_key="host_header_injection",
                    description="Untrusted Host header value was reflected in response headers or body.",
                    evidence=f"Reflected host: {evil_host}",
                    remediation="Validate Host against a strict allowlist of configured domains.",
                )
            )

        return findings
