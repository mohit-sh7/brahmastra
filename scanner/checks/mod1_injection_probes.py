"""Module 1: Non-destructive input reflection and error-heuristic probes.

All probes use strictly benign canary strings or harmless syntax markers
to detect missing encoding or verbose database/path/command error leakage
without modifying data or executing payloads.
"""

from __future__ import annotations

import re

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SQL_ERROR_RE = re.compile(
    r"(SQL syntax|sqlite3\.OperationalError|psycopg2\.|ORA-\d{5}|MySQL server version|unterminated quoted string)",
    re.I,
)
TRAVERSAL_ERROR_RE = re.compile(
    r"(root:x:0:0:|FileNotFoundError:.*\.\.|No such file or directory.*\.\.|Path traversal detected)",
    re.I,
)
CMD_ERROR_RE = re.compile(
    r"(sh: \d+: .*: not found|command not found|syntax error near unexpected token)",
    re.I,
)


class SafeInjectionProbesCheck(BaseCheck):
    name = "safe_injection_probes"
    module = "Module 1"
    requires_live_target = True
    order = 18

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        findings: list[Finding] = []

        # 1. Reflected XSS check via harmless HTML marker (no executable JS)
        xss_marker = "<brahmastra-probe>"
        xss_resp = await client.get(f"{base}/search", params={"q": xss_marker})
        if (
            xss_resp.status_code == 200
            and "text/html" in xss_resp.header("content-type").lower()
            and xss_marker in xss_resp.text
        ):
            findings.append(
                make_finding(
                    check_id="M1-XSS-001",
                    title="Unescaped HTML reflection (potential reflected XSS)",
                    module=self.module,
                    target=f"{base}/search?q=...",
                    standard_key="reflected_xss",
                    description="Benign angle-bracket marker was reflected unescaped in an HTML response.",
                    evidence=f"Reflected raw marker `{xss_marker}` in HTML body.",
                    remediation="Contextually HTML-encode untrusted input and enforce a strict CSP.",
                )
            )

        # 2. SQL error disclosure check via single-quote syntax probe (read-only)
        sqli_resp = await client.get(f"{base}/search", params={"q": "brahmastra'"})
        m = SQL_ERROR_RE.search(sqli_resp.text)
        if m:
            findings.append(
                make_finding(
                    check_id="M1-SQLI-001",
                    title="SQL error message triggered by quote character",
                    module=self.module,
                    target=f"{base}/search?q=...",
                    standard_key="sqli_error",
                    description="Database error message returned when a benign quote character was passed.",
                    evidence=f"Matched pattern: {m.group(0)}",
                    remediation="Use parameterized queries / prepared statements and suppress DB errors.",
                )
            )

        # 3. Path traversal heuristic (checks error handling on benign relative name)
        trav_resp = await client.get(f"{base}/file", params={"name": "../brahmastra_nonexistent"})
        tm = TRAVERSAL_ERROR_RE.search(trav_resp.text)
        if tm:
            findings.append(
                make_finding(
                    check_id="M1-TRAV-001",
                    title="Potential path traversal handling flaw",
                    module=self.module,
                    target=f"{base}/file?name=...",
                    standard_key="path_traversal",
                    description="Relative path probe produced filesystem/traversal indicator in response.",
                    evidence=f"Matched pattern: {tm.group(0)}",
                    remediation="Resolve paths with `os.path.realpath` and verify they stay within the base directory.",
                )
            )

        # 4. Command error indicator heuristic (harmless marker token)
        cmd_resp = await client.get(f"{base}/search", params={"q": "brahmastra;echo_nonexistent_cmd"})
        cm = CMD_ERROR_RE.search(cmd_resp.text)
        if cm:
            findings.append(
                make_finding(
                    check_id="M1-CMDI-001",
                    title="Shell error indicator in response (potential command injection)",
                    module=self.module,
                    target=f"{base}/search?q=...",
                    standard_key="cmd_injection_indicator",
                    description="Response contained shell-interpreter error text after benign delimiter input.",
                    evidence=f"Matched pattern: {cm.group(0)}",
                    remediation="Avoid invoking a shell with user input; pass argument lists with `shell=False`.",
                )
            )

        # 5. Probe discovered query/form parameters from crawler (capped at 10 params)
        probed_dynamic = 0
        for dyn_url, param_names in sorted(ctx.discovered_params.items()):
            for pname in sorted(param_names):
                if probed_dynamic >= 10:
                    break
                probed_dynamic += 1
                dr = await client.get(dyn_url, params={pname: xss_marker})
                if (
                    dr.status_code == 200
                    and "text/html" in dr.header("content-type").lower()
                    and xss_marker in dr.text
                ):
                    findings.append(
                        make_finding(
                            check_id="M1-XSS-DYN",
                            title=f"Unescaped HTML reflection on crawled param `{pname}`",
                            module=self.module,
                            target=f"{dyn_url}?{pname}=...",
                            standard_key="reflected_xss",
                            description="Benign angle-bracket marker was reflected unescaped on a discovered parameter.",
                            evidence=f"Reflected raw marker `{xss_marker}` via `{pname}`.",
                            remediation="Contextually HTML-encode untrusted input and enforce a strict CSP.",
                        )
                    )
                sq = await client.get(dyn_url, params={pname: "brahmastra'"})
                sm = SQL_ERROR_RE.search(sq.text)
                if sm:
                    findings.append(
                        make_finding(
                            check_id="M1-SQLI-DYN",
                            title=f"SQL error triggered on crawled param `{pname}`",
                            module=self.module,
                            target=f"{dyn_url}?{pname}=...",
                            standard_key="sqli_error",
                            description="Database error message returned on a discovered parameter.",
                            evidence=f"Matched pattern: {sm.group(0)}",
                            remediation="Use parameterized queries / prepared statements and suppress DB errors.",
                        )
                    )

        # 6. Boolean-differential blind SQLi probe (paired true vs false vs baseline)
        base_r = await client.get(f"{base}/search", params={"q": "brahmastra_base"})
        true_r = await client.get(f"{base}/search", params={"q": "brahmastra_base' AND '1'='1"})
        false_r = await client.get(f"{base}/search", params={"q": "brahmastra_base' AND '1'='2"})
        if (
            base_r.status_code == 200
            and true_r.status_code == 200
            and false_r.status_code == 200
            and abs(len(true_r.text) - len(base_r.text)) <= 32
            and abs(len(false_r.text) - len(true_r.text)) >= 64
        ):
            findings.append(
                make_finding(
                    check_id="M1-SQLI-BLIND-DIFF",
                    title="Boolean-differential response anomaly (potential blind SQLi)",
                    module=self.module,
                    target=f"{base}/search?q=...",
                    standard_key="sqli_error",
                    confidence="confirmed",
                    description="Paired boolean TRUE condition matched baseline while FALSE condition diverged structurally.",
                    evidence=(
                        f"baseline_len={len(base_r.text)} true_len={len(true_r.text)} "
                        f"false_len={len(false_r.text)}"
                    ),
                    remediation="Use parameterized queries / prepared statements for all dynamic filters.",
                )
            )

        return findings


def measure_timing_delta(baseline_ms: list[float], probe_ms: list[float], min_delta_ms: float = 400.0) -> tuple[bool, float]:
    """Compare median latencies with jitter adjustment to avoid single-spike false positives."""
    import statistics

    if not baseline_ms or not probe_ms:
        return False, 0.0
    base_med = statistics.median(baseline_ms)
    probe_med = statistics.median(probe_ms)
    jitter = statistics.pstdev(baseline_ms) if len(baseline_ms) > 1 else 0.0
    delta = probe_med - base_med
    threshold = max(min_delta_ms, 3.0 * jitter)
    return delta >= threshold, round(delta, 2)


async def verify_xss_dom_playwright(url: str, timeout: float = 8.0) -> bool:
    """Optional Playwright check confirming actual JS execution (returns False if unavailable)."""
    try:
        from playwright.async_api import async_playwright  # type: ignore
    except ImportError:
        return False

    triggered = False
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        async def _on_dialog(dialog):
            nonlocal triggered
            triggered = True
            await dialog.dismiss()

        page.on("dialog", _on_dialog)
        try:
            await page.goto(url, timeout=int(timeout * 1000), wait_until="networkidle")
        finally:
            await browser.close()
    return triggered
