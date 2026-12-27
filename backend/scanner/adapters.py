"""External scanner report ingestion adapters (SARIF, Semgrep, Gitleaks, Trivy)."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Finding, make_finding


MAX_REPORT_BYTES = 10 * 1024 * 1024


def load_external_report(path: str | Path) -> list[Finding]:
    """Normalize findings from SARIF 2.1.0 or Semgrep/Gitleaks/Trivy JSON reports."""
    p = Path(path)
    if not p.is_file():
        return []
    if p.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError(f"External report exceeds {MAX_REPORT_BYTES} bytes limit: {p}")
    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    findings: list[Finding] = []

    # SARIF 2.1.0 format
    if isinstance(data, dict) and data.get("runs"):
        for run in data["runs"]:
            tool_name = run.get("tool", {}).get("driver", {}).get("name", "external")
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "EXT-RULE")
                msg = res.get("message", {}).get("text", rule_id)
                level = str(res.get("level", "warning")).lower()
                sev = "HIGH" if level == "error" else ("MEDIUM" if level == "warning" else "LOW")
                cvss = 7.5 if sev == "HIGH" else (5.3 if sev == "MEDIUM" else 3.1)
                loc = ""
                locs = res.get("locations", [])
                if locs:
                    loc = locs[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                findings.append(
                    make_finding(
                        check_id=f"EXT-{tool_name.upper()}-{rule_id}",
                        title=f"[{tool_name}] {msg[:100]}",
                        module=f"Adapter ({tool_name})",
                        target=loc or tool_name,
                        standard_key="risky_code_pattern",
                        description=msg,
                        severity_override=sev,
                        cvss_override=cvss,
                    )
                )
        return findings

    # Semgrep JSON format
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        for r in data["results"]:
            extra = r.get("extra", {})
            sev = str(extra.get("severity", "WARNING")).upper()
            mapped_sev = "HIGH" if sev in ("ERROR", "HIGH") else ("MEDIUM" if sev == "WARNING" else "LOW")
            findings.append(
                make_finding(
                    check_id=f"EXT-SEMGREP-{r.get('check_id', 'rule')}",
                    title=f"[semgrep] {extra.get('message', r.get('check_id', 'finding'))[:100]}",
                    module="Adapter (semgrep)",
                    target=f"{r.get('path', '')}:{r.get('start', {}).get('line', 0)}",
                    standard_key="risky_code_pattern",
                    description=str(extra.get("message", "")),
                    severity_override=mapped_sev,
                    cvss_override=7.3 if mapped_sev == "HIGH" else 5.0,
                )
            )
        return findings

    # Gitleaks JSON array format
    if isinstance(data, list) and data and isinstance(data[0], dict) and "RuleID" in data[0]:
        for item in data:
            findings.append(
                make_finding(
                    check_id=f"EXT-GITLEAKS-{item.get('RuleID', 'secret')}",
                    title=f"[gitleaks] {item.get('Description', item.get('RuleID', 'Secret'))}",
                    module="Adapter (gitleaks)",
                    target=f"{item.get('File', '')}:{item.get('StartLine', 0)}",
                    standard_key="hardcoded_secret",
                    description=f"Secret detected by Gitleaks rule `{item.get('RuleID', '')}`.",
                )
            )
        return findings

    # Trivy JSON format
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        for res in data["Results"]:
            target = str(res.get("Target", "trivy"))
            for vuln in res.get("Vulnerabilities") or []:
                vid = str(vuln.get("VulnerabilityID", "TRIVY-UNKNOWN"))
                sev = str(vuln.get("Severity", "MEDIUM")).upper()
                if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                    sev = "MEDIUM"
                cvss_map = {"CRITICAL": 9.1, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1, "INFO": 0.0}
                pkg = vuln.get("PkgName", "")
                ver = vuln.get("InstalledVersion", "")
                title = vuln.get("Title") or f"{pkg} {ver} ({vid})"
                desc = vuln.get("Description") or title
                findings.append(
                    make_finding(
                        check_id=f"EXT-TRIVY-{vid}",
                        title=f"[trivy] {title[:100]}",
                        module="Adapter (trivy)",
                        target=f"{target}:{pkg}=={ver}" if pkg else target,
                        standard_key="vulnerable_dependency",
                        description=str(desc)[:500],
                        severity_override=sev,
                        cvss_override=cvss_map.get(sev, 5.3),
                        remediation=f"Upgrade `{pkg}` to `{vuln.get('FixedVersion')}`." if vuln.get("FixedVersion") else "",
                    )
                )
        return findings

    return findings
