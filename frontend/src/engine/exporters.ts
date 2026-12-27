import { ExportFormat, ScanReport } from "@/src/types/scanner";
import { downloadTextFile } from "@/src/lib/utils";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function buildBrahmastraIgnore(report: ScanReport): string {
  const suppressed = report.findings.filter((f) => f.suppressed);
  const lines = [
    "# .brahmastraignore — Suppressed finding fingerprints",
    `# Generated from ${report.id} (${report.target})`,
    "",
  ];
  if (suppressed.length === 0) {
    lines.push("# No suppressed findings in this report yet.");
  } else {
    for (const f of suppressed) {
      lines.push(`# ${f.severity.toUpperCase()} · ${f.cwe} · ${f.title} (${f.location})`);
      lines.push(f.fingerprint);
      lines.push("");
    }
  }
  return lines.join("\n");
}

export function generateSarif(report: ScanReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const rulesMap = new Map<string, { id: string; name: string; shortDescription: { text: string }; help: { text: string } }>();
  for (const f of active) {
    if (!rulesMap.has(f.cwe)) {
      rulesMap.set(f.cwe, {
        id: f.cwe,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: f.remediation },
      });
    }
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "BRAHMASTRA",
            version: "1.0.0",
            informationUri: "https://owasp.org/www-project-top-ten/",
            rules: Array.from(rulesMap.values()),
          },
        },
        results: active.map((f) => ({
          ruleId: f.cwe,
          level:
            f.severity === "critical" || f.severity === "high"
              ? "error"
              : f.severity === "medium"
                ? "warning"
                : "note",
          message: { text: `${f.title} — ${f.description}` },
          partialFingerprints: {
            "brahmastra/v1": f.fingerprint,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location },
                region: f.line ? { startLine: f.line } : undefined,
              },
            },
          ],
          properties: {
            cvssScore: f.cvssScore,
            cvssVector: f.cvssVector,
            moduleId: f.moduleId,
            owasp: f.owasp,
            confidence: f.confidence,
            llmTag: f.llmTag,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function generateMarkdown(report: ScanReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const counts = {
    critical: active.filter((f) => f.severity === "critical").length,
    high: active.filter((f) => f.severity === "high").length,
    medium: active.filter((f) => f.severity === "medium").length,
    low: active.filter((f) => f.severity === "low").length,
  };

  const lines = [
    `# BRAHMASTRA Security Assessment`,
    ``,
    `- **Report ID**: \`${report.id}\``,
    `- **Target**: \`${report.target}\``,
    `- **Risk Score**: **${report.riskScore.toFixed(1)} / 10.0**`,
    `- **Date**: ${new Date(report.timestamp).toISOString()}`,
    `- **Summary**: ${counts.critical} Critical · ${counts.high} High · ${counts.medium} Medium · ${counts.low} Low · ${report.suppressedCount} Suppressed`,
    ``,
    `## Findings (${active.length})`,
    ``,
  ];

  for (const f of active) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`- **CVSS 3.1**: \`${f.cvssScore.toFixed(1)}\` (\`${f.cvssVector}\`)`);
    lines.push(`- **Module**: ${f.moduleId} · **CWE**: ${f.cwe} · **OWASP**: ${f.owasp}${f.llmTag ? ` · **LLM**: ${f.llmTag}` : ""}`);
    lines.push(`- **Location**: \`${f.location}${f.line ? `:${f.line}` : ""}\``);
    lines.push(`- **Confidence**: ${f.confidence} · **Fingerprint**: \`${f.fingerprint}\``);
    lines.push(``);
    lines.push(f.description);
    lines.push(``);
    lines.push(`**Remediation**: ${f.remediation}`);
    if (f.proofResponse) {
      lines.push(``);
      lines.push("```text");
      lines.push(f.proofResponse);
      lines.push("```");
    }
    lines.push(``);
  }

  return lines.join("\n");
}

export function generateHtmlReport(report: ScanReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const rows = active
    .map(
      (f) => `
      <div class="card">
        <div class="row-head">
          <span class="sev sev-${f.severity}">${escapeHtml(f.severity.toUpperCase())} ${f.cvssScore.toFixed(1)}</span>
          <span class="meta">${escapeHtml(f.moduleId)} · ${escapeHtml(f.cwe)} · ${escapeHtml(f.owasp)}</span>
        </div>
        <h3>${escapeHtml(f.title)}</h3>
        <p class="loc">${escapeHtml(f.location)}${f.line ? `:${f.line}` : ""}</p>
        <p>${escapeHtml(f.description)}</p>
        <p class="rem"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>
        ${f.proofResponse ? `<pre>${escapeHtml(f.proofResponse)}</pre>` : ""}
      </div>`
    )
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>BRAHMASTRA Report — ${escapeHtml(report.id)}</title>
<style>
  body { background:#06080C; color:#F4F7FA; font-family: system-ui, -apple-system, sans-serif; max-width:960px; margin:40px auto; padding:0 24px; line-height:1.5; }
  h1 { font-size:28px; margin-bottom:4px; }
  .sub { color:#8A94A6; font-size:13px; font-family: ui-monospace, monospace; margin-bottom:28px; }
  .card { background:#0D1117; border:1px solid rgba(255,255,255,0.1); border-radius:10px; padding:18px 20px; margin-bottom:14px; }
  .row-head { display:flex; align-items:center; justify-content:space-between; gap:12px; font-size:12px; font-family: ui-monospace, monospace; }
  .sev { font-weight:600; }
  .sev-critical { color:#EF4444; }
  .sev-high { color:#F59E0B; }
  .sev-medium { color:#EAB308; }
  .sev-low { color:#38BDF8; }
  .meta { color:#8A94A6; }
  h3 { margin:10px 0 4px; font-size:16px; }
  .loc { font-family: ui-monospace, monospace; font-size:12px; color:#38BDF8; margin:0 0 8px; }
  .rem { color:#CBD5E1; font-size:14px; }
  pre { background:#06080C; border:1px solid rgba(255,255,255,0.08); padding:12px; border-radius:6px; overflow:auto; font-size:12px; color:#D5DCE6; }
</style>
</head>
<body>
  <h1>BRAHMASTRA Security Report</h1>
  <div class="sub">${escapeHtml(report.id)} · Target: ${escapeHtml(report.target)} · Risk Score: ${report.riskScore.toFixed(1)}/10 · ${active.length} active findings</div>
  ${rows || "<p>No active findings recorded.</p>"}
</body>
</html>`;
}

export function exportReport(report: ScanReport, format: ExportFormat) {
  const stem = `brahmastra-${report.id.toLowerCase()}`;
  switch (format) {
    case "json":
      downloadTextFile(`${stem}.json`, JSON.stringify(report, null, 2), "application/json");
      break;
    case "sarif":
      downloadTextFile(`${stem}.sarif.json`, generateSarif(report), "application/json");
      break;
    case "markdown":
      downloadTextFile(`${stem}.md`, generateMarkdown(report), "text/markdown");
      break;
    case "html":
      downloadTextFile(`${stem}.html`, generateHtmlReport(report), "text/html");
      break;
  }
}
