"""Module 11: Declarative JSON custom rule runner (lightweight Nuclei-style checks)."""

from __future__ import annotations

import json
from pathlib import Path

from ..http_client import SafeAsyncClient, auth_headers
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck


class CustomDeclarativeRulesCheck(BaseCheck):
    name = "custom_declarative_rules"
    module = "Module 11"
    requires_live_target = True
    order = 80

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.target_url and ctx.rules_file)

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None and ctx.rules_file is not None
        rpath = Path(ctx.rules_file)
        if not rpath.is_file():
            result.errors.append(f"[Module 11] Rules file not found: {rpath}")
            return []

        MAX_RULES_BYTES = 2 * 1024 * 1024
        if rpath.stat().st_size > MAX_RULES_BYTES:
            result.errors.append(f"[Module 11] Rules file exceeds {MAX_RULES_BYTES} bytes limit: {rpath}")
            return []

        rules = json.loads(rpath.read_text(encoding="utf-8"))
        if not isinstance(rules, list):
            result.errors.append("[Module 11] Rules file must contain a JSON array of rule objects.")
            return []

        base = ctx.target_url.rstrip("/")
        hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)
        findings: list[Finding] = []

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id", "CUSTOM-RULE"))
            title = str(rule.get("title", rid))
            method = str(rule.get("method", "GET")).upper()
            path = str(rule.get("path", "/"))
            url = path if path.startswith("http") else f"{base}{path}"
            match_status = rule.get("match_status")
            match_body = rule.get("match_body")
            match_regex = rule.get("match_regex")
            header_contains = rule.get("header_contains")
            missing_header = rule.get("missing_header")
            severity = str(rule.get("severity", "MEDIUM")).upper()
            cvss = float(rule.get("cvss_score", 5.3))
            desc = str(rule.get("description", f"Matched declarative rule `{rid}`."))

            resp = await client.request(method, url, headers=hdr)
            triggered = False
            if match_status is not None and resp.status_code != int(match_status):
                continue
            if match_body and str(match_body) in resp.text:
                triggered = True
            if match_regex:
                import re

                if re.search(str(match_regex), resp.text):
                    triggered = True
            if isinstance(header_contains, dict):
                if all(str(v).lower() in resp.header(str(k)).lower() for k, v in header_contains.items()):
                    triggered = True
            if missing_header and not resp.header(str(missing_header)):
                triggered = True
            if (
                not match_body
                and not match_regex
                and not header_contains
                and not missing_header
                and match_status is not None
                and resp.status_code == int(match_status)
            ):
                triggered = True

            if triggered:
                findings.append(
                    make_finding(
                        check_id=rid,
                        title=title,
                        module=self.module,
                        target=url,
                        standard_key=str(rule.get("standard_key", "missing_csp")),
                        description=desc,
                        evidence=f"Rule `{rid}` matched HTTP {resp.status_code}.",
                        remediation=str(rule.get("remediation", "Remediate per rule guidance.")),
                        severity_override=severity,
                        cvss_override=cvss,
                    )
                )

        return findings
