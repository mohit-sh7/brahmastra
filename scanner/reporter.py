"""Report exporters (JSON, Markdown, HTML) and historical diff formatting."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import ScanResult


def render_json(result: ScanResult, diff: dict[str, Any] | None = None) -> str:
    payload = result.to_dict()
    if diff is not None:
        payload["diff"] = diff
    return json.dumps(payload, indent=2)


def render_markdown(result: ScanResult, diff: dict[str, Any] | None = None) -> str:
    summary = result.executive_summary()
    counts = summary["counts_by_severity"]
    lines: list[str] = [
        f"# Brahmastra Security Report — `{result.target}`",
        "",
        f"- **Completed:** {result.completed_at}",
        f"- **Modules run:** {', '.join(result.modules_run) or 'none'}",
        f"- **Total findings:** {summary['total_findings']}",
        f"- **Total CVSS risk score:** {summary['total_risk_score']}",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")

    if summary["top_5_fix_first"]:
        lines.extend(["", "## Top 5 — Fix First (by CVSS)", ""])
        for idx, item in enumerate(summary["top_5_fix_first"], start=1):
            tag = item.get("llm_category") or item.get("owasp_category")
            lines.append(
                f"{idx}. **[{item['severity']} / CVSS {item['cvss_score']}]** "
                f"{item['title']} (`{item['cwe_id']}`, {tag}) — `{item['target']}`"
            )

    if diff is not None:
        ds = diff["summary"]
        lines.extend(
            [
                "",
                "## Historical Diff",
                "",
                f"- **New:** {ds['new']}",
                f"- **Fixed:** {ds['fixed']}",
                f"- **Still open:** {ds['still_open']}",
            ]
        )

    lines.extend(["", "## Findings", ""])
    for f in result.findings:
        tag = f" | LLM: {f.llm_category}" if f.llm_category else ""
        lines.extend(
            [
                f"### [{f.severity} | {f.confidence.upper()}] {f.title} (`{f.id}`)",
                f"- **Module:** {f.module} | **Target:** `{f.target}`",
                f"- **OWASP:** {f.owasp_category} | **CWE:** `{f.cwe_id}` | **CVSS 3.1:** {f.cvss_score} (`{f.cvss_vector}`){tag}",
                f"- **Description:** {f.description}",
            ]
        )
        if f.evidence:
            lines.append(f"- **Evidence:** `{f.evidence}`")
        if f.request_proof:
            lines.extend(["- **Request Proof:**", "```http", f.request_proof, "```"])
        if f.response_proof:
            lines.extend(["- **Response Proof:**", "```http", f.response_proof, "```"])
        if f.remediation:
            lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")

    if result.checklist:
        lines.extend(["## Business-Logic Verification Checklist (Module 9)", ""])
        for item in result.checklist:
            lines.append(
                f"- [ ] **{item['category']}** (`{item['endpoint']}`): {item['verification_prompt']}"
            )
        lines.append("")

    return "\n".join(lines)


def render_html(result: ScanResult, diff: dict[str, Any] | None = None) -> str:
    summary = result.executive_summary()
    counts = summary["counts_by_severity"]
    rows = []
    for f in result.findings:
        std = html.escape(f.llm_category or f.owasp_category)
        proof_html = ""
        if f.request_proof or f.response_proof:
            req_p = html.escape(f.request_proof)
            res_p = html.escape(f.response_proof)
            proof_html = f"<details><summary>Proof</summary><pre>{req_p}\n---\n{res_p}</pre></details>"
        rows.append(
            "<tr>"
            f"<td><span class='sev sev-{html.escape(f.severity.lower())}'>{html.escape(f.severity)}</span><br>"
            f"<small>{html.escape(f.confidence.upper())}</small></td>"
            f"<td>{f.cvss_score:.1f}</td>"
            f"<td>{html.escape(f.module)}</td>"
            f"<td><strong>{html.escape(f.title)}</strong><br><small>{html.escape(f.description)}</small>{proof_html}</td>"
            f"<td><code>{html.escape(f.cwe_id)}</code><br><small>{std}</small></td>"
            f"<td><code>{html.escape(f.target)}</code></td>"
            "</tr>"
        )

    diff_block = ""
    if diff is not None:
        ds = diff["summary"]
        diff_block = (
            f"<section class='card'><h2>Historical Diff</h2>"
            f"<p>New: <strong>{ds['new']}</strong> | "
            f"Fixed: <strong>{ds['fixed']}</strong> | "
            f"Still open: <strong>{ds['still_open']}</strong></p></section>"
        )

    checklist_items = "".join(
        f"<li><strong>{html.escape(i['category'])}</strong> "
        f"(<code>{html.escape(i['endpoint'])}</code>): {html.escape(i['verification_prompt'])}</li>"
        for i in result.checklist
    )
    checklist_block = (
        f"<section class='card'><h2>Business-Logic Checklist</h2><ul>{checklist_items}</ul></section>"
        if checklist_items
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Brahmastra Report — {html.escape(result.target)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }}
  h1, h2 {{ color: #f8fafc; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .stats {{ display: flex; gap: 16px; flex-wrap: wrap; }}
  .stat {{ background: #334155; padding: 10px 14px; border-radius: 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; }}
  th, td {{ border-bottom: 1px solid #334155; padding: 8px; text-align: left; vertical-align: top; }}
  code {{ color: #93c5fd; }}
  .sev {{ padding: 2px 6px; border-radius: 4px; font-weight: 600; font-size: 12px; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #9a3412; color: #fed7aa; }}
  .sev-medium {{ background: #854d0e; color: #fef08a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .sev-info {{ background: #334155; color: #e2e8f0; }}
</style>
</head>
<body>
  <h1>Brahmastra Security Report</h1>
  <p>Target: <code>{html.escape(result.target)}</code> | Completed: {html.escape(result.completed_at)}</p>
  <section class="card">
    <h2>Executive Summary</h2>
    <div class="stats">
      <div class="stat">Total Findings: <strong>{summary['total_findings']}</strong></div>
      <div class="stat">Total CVSS Risk: <strong>{summary['total_risk_score']}</strong></div>
      <div class="stat">CRITICAL: <strong>{counts['CRITICAL']}</strong></div>
      <div class="stat">HIGH: <strong>{counts['HIGH']}</strong></div>
      <div class="stat">MEDIUM: <strong>{counts['MEDIUM']}</strong></div>
      <div class="stat">LOW: <strong>{counts['LOW']}</strong></div>
      <div class="stat">INFO: <strong>{counts['INFO']}</strong></div>
    </div>
  </section>
  {diff_block}
  <section class="card">
    <h2>Findings</h2>
    <table>
      <thead><tr><th>Severity</th><th>CVSS</th><th>Module</th><th>Finding</th><th>Standards</th><th>Target</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
  </section>
  {checklist_block}
</body>
</html>
"""


def render_sarif(result: ScanResult) -> str:
    """Export findings in SARIF 2.1.0 format for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.id not in rules_map:
            rules_map[f.id] = {
                "id": f.id,
                "name": f.title[:80],
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation or f.description},
                "properties": {
                    "tags": [t for t in [f.owasp_category, f.cwe_id, f.llm_category] if t],
                    "security-severity": str(f.cvss_score),
                },
            }
        level = "error" if f.severity in ("CRITICAL", "HIGH") else ("warning" if f.severity == "MEDIUM" else "note")
        sarif_results.append(
            {
                "ruleId": f.id,
                "level": level,
                "message": {"text": f"{f.title} — {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "fingerprints": {"brahmastra/v1": f.fingerprint},
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Brahmastra",
                        "version": "0.2.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def write_report(
    result: ScanResult,
    out_path: str | Path,
    diff: dict[str, Any] | None = None,
) -> Path:
    path = Path(out_path)
    suffix = path.suffix.lower()
    if suffix == ".md":
        content = render_markdown(result, diff=diff)
    elif suffix in (".html", ".htm"):
        content = render_html(result, diff=diff)
    elif suffix == ".sarif":
        content = render_sarif(result)
    else:
        content = render_json(result, diff=diff)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
