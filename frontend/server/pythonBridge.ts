import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ServerFinding, ServerScanReport } from "./githubScanner.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..", "backend");
const CLI_PATH = path.join(REPO_ROOT, "cli.py");
const MCP_PATH = path.join(REPO_ROOT, "mcp_server.py");
const PYTHON_BIN = process.env["PYTHON_BIN"] || "python3";
const REMOTE_BACKEND_URL = (process.env["BRAHMASTRA_BACKEND_URL"] || "").trim().replace(/\/+$/, "");

interface PythonFinding {
  id: string;
  title: string;
  module: string;
  severity: string;
  target: string;
  description: string;
  evidence?: string;
  remediation?: string;
  owasp_category?: string;
  cwe_id?: string;
  cvss_score?: number;
  cvss_vector?: string;
  llm_category?: string | null;
  confidence?: string;
  request_proof?: string;
  response_proof?: string;
  fingerprint?: string;
}

interface PythonReport {
  tool?: string;
  version?: string;
  target?: string;
  files_scanned?: number;
  modules_run?: string[];
  executive_summary?: {
    total_findings?: number;
    suppressed_findings?: number;
    files_scanned?: number;
    total_risk_score?: number;
    counts_by_severity?: Record<string, number>;
  };
  findings?: PythonFinding[];
  business_logic_checklist?: unknown[];
  errors?: string[];
}

function mapSeverity(raw: string | undefined): ServerFinding["severity"] {
  const s = (raw || "low").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  return "low";
}

function mapConfidence(raw: string | undefined): ServerFinding["confidence"] {
  const c = (raw || "medium").toLowerCase();
  if (c === "confirmed") return "confirmed";
  if (c === "high") return "high";
  if (c === "low" || c === "informational") return "low";
  return "medium";
}

export function normalizePythonReport(
  pyReport: PythonReport,
  fallbackTarget: string,
  ref: string,
  startedAt: number,
  mode: "drop" | "live" = "drop"
): ServerScanReport {
  const rawFindings = Array.isArray(pyReport.findings) ? pyReport.findings : [];
  const findings: ServerFinding[] = rawFindings.map((f) => ({
    id: f.id || "BM-FINDING",
    fingerprint: f.fingerprint || `bm-${(f.id || "unknown").toLowerCase()}`,
    title: f.title || f.id || "Finding",
    severity: mapSeverity(f.severity),
    cvssScore: typeof f.cvss_score === "number" ? f.cvss_score : 0,
    cvssVector: f.cvss_vector || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    confidence: mapConfidence(f.confidence),
    moduleId: f.module || "MOD-02",
    moduleName: f.module || "Brahmastra Python Engine",
    cwe: f.cwe_id || "CWE-16",
    owasp: f.owasp_category || "A05:2021 - Security Misconfiguration",
    llmTag: f.llm_category || undefined,
    location: f.target || fallbackTarget,
    description: f.description || "",
    remediation: f.remediation || "",
    proofRequest: f.request_proof || undefined,
    proofResponse: f.response_proof || f.evidence || undefined,
    sourceFile: f.target || undefined,
    baselineStatus: "new",
    evidenceSource: mode === "live" ? "passive-http" : "static",
  }));

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] += 1;

  const realFilesScanned =
    typeof pyReport.executive_summary?.files_scanned === "number"
      ? pyReport.executive_summary.files_scanned
      : typeof pyReport.files_scanned === "number"
        ? pyReport.files_scanned
        : 0;

  return {
    id: `py-${Date.now().toString(36)}`,
    timestamp: Date.now(),
    durationMs: Date.now() - startedAt,
    target: pyReport.target || fallbackTarget,
    mode: mode === "live" ? "url" : "drop",
    activeStaging: false,
    oobCanary: false,
    endpointsCrawled: 0,
    filesScanned: realFilesScanned,
    modulesExecuted: Array.isArray(pyReport.modules_run) ? pyReport.modules_run.length : 0,
    suppressedCount: pyReport.executive_summary?.suppressed_findings ?? 0,
    riskScore: pyReport.executive_summary?.total_risk_score ?? 0,
    findings,
    fixedCount: 0,
    newCount: findings.length,
    openCount: findings.length,
    fixedFindings: [],
    ignoreRules: [],
    summary: {
      total: findings.length,
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      skippedSymlinks: 0,
      skippedUnsafePaths: 0,
      ref,
    },
  };
}

function runPythonCli(
  args: string[],
  envOverrides: Record<string, string>,
  timeoutMs = 120_000
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON_BIN, [CLI_PATH, ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, ...envOverrides },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Brahmastra Python scan timed out after ${timeoutMs / 1000}s.`));
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdout.length < 1024 * 1024) stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < 128 * 1024) stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

async function fetchRemoteJson(
  url: string,
  init: RequestInit,
  timeoutMs = 120_000
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { ...init, signal: controller.signal });
    const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
    return { ok: resp.ok, status: resp.status, data };
  } finally {
    clearTimeout(timer);
  }
}

export async function getPythonBackendStatus(): Promise<{
  available: boolean;
  mode: "remote" | "local";
  backendUrl?: string;
  cliPath: string;
  mcpPath: string;
  pythonVersion: string | null;
  engine: string;
  mcpConfig: Record<string, unknown>;
}> {
  if (REMOTE_BACKEND_URL) {
    try {
      const remote = await fetchRemoteJson(`${REMOTE_BACKEND_URL}/api/backend/status`, { method: "GET" }, 10_000);
      return {
        available: remote.ok && Boolean(remote.data["available"]),
        mode: "remote",
        backendUrl: REMOTE_BACKEND_URL,
        cliPath: `${REMOTE_BACKEND_URL}/api/backend/status`,
        mcpPath: MCP_PATH,
        pythonVersion: typeof remote.data["pythonVersion"] === "string" ? remote.data["pythonVersion"] : null,
        engine: typeof remote.data["engine"] === "string" ? remote.data["engine"] : "brahmastra-python-v0.3",
        mcpConfig: {
          mcpServers: {
            "brahmastra-github": {
              command: PYTHON_BIN,
              args: [MCP_PATH],
              env: {
                GITHUB_TOKEN: "<your_read_only_github_token>",
              },
            },
          },
        },
      };
    } catch {
      return {
        available: false,
        mode: "remote",
        backendUrl: REMOTE_BACKEND_URL,
        cliPath: `${REMOTE_BACKEND_URL}/api/backend/status`,
        mcpPath: MCP_PATH,
        pythonVersion: null,
        engine: "brahmastra-python-v0.3",
        mcpConfig: {},
      };
    }
  }

  let cliExists = false;
  try {
    await fs.access(CLI_PATH);
    cliExists = true;
  } catch {
    cliExists = false;
  }

  let pythonVersion: string | null = null;
  if (cliExists) {
    try {
      const check = await new Promise<string | null>((resolve) => {
        const proc = spawn(PYTHON_BIN, ["--version"], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        proc.stdout.on("data", (c: Buffer) => (out += c.toString("utf8")));
        proc.stderr.on("data", (c: Buffer) => (out += c.toString("utf8")));
        proc.on("error", () => resolve(null));
        proc.on("close", (code) => resolve(code === 0 ? out.trim() : null));
      });
      pythonVersion = check;
    } catch {
      pythonVersion = null;
    }
  }

  return {
    available: cliExists && Boolean(pythonVersion),
    mode: "local",
    cliPath: CLI_PATH,
    mcpPath: MCP_PATH,
    pythonVersion,
    engine: "brahmastra-python-v0.3",
    mcpConfig: {
      mcpServers: {
        "brahmastra-github": {
          command: PYTHON_BIN,
          args: [MCP_PATH],
          env: {
            GITHUB_TOKEN: "<your_read_only_github_token>",
          },
        },
      },
    },
  };
}

export async function runPythonGitHubScan(opts: {
  token: string;
  fullName: string;
  ref?: string;
  firebaseIdToken?: string;
}): Promise<ServerScanReport> {
  const startedAt = Date.now();
  if (REMOTE_BACKEND_URL) {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-GitHub-Token": opts.token,
    };
    if (opts.firebaseIdToken) {
      headers["X-Firebase-Token"] = opts.firebaseIdToken;
    }
    const remote = await fetchRemoteJson(`${REMOTE_BACKEND_URL}/api/github/scan`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        full_name: opts.fullName,
        ref: opts.ref,
        confirm_ownership: true,
      }),
    });
    if (!remote.ok) {
      throw new Error(
        typeof remote.data["error"] === "string"
          ? remote.data["error"]
          : `Remote backend returned HTTP ${remote.status}.`
      );
    }
    return normalizePythonReport(remote.data as PythonReport, `github:${opts.fullName}`, opts.ref || "HEAD", startedAt, "drop");
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "brahmastra-ui-gh-"));
  const outFile = path.join(tmpDir, "report.json");
  try {
    const args = [
      "--github-repo",
      opts.fullName,
      "--confirm-ownership",
      "--github-token",
      "env:BRAHMASTRA_GH_TOKEN",
      "--out",
      outFile,
    ];
    if (opts.ref) {
      args.push("--github-ref", opts.ref);
    }

    const res = await runPythonCli(args, { BRAHMASTRA_GH_TOKEN: opts.token });
    if (res.code === 2) {
      throw new Error(res.stderr.trim() || "Brahmastra rejected the GitHub scan request.");
    }
    const raw = await fs.readFile(outFile, "utf8");
    const parsed = JSON.parse(raw) as PythonReport;
    return normalizePythonReport(parsed, `github:${opts.fullName}`, opts.ref || "HEAD", startedAt, "drop");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function runPythonLiveScan(opts: {
  url: string;
  confirmOwnership: boolean;
  activeMode?: boolean;
  oob?: boolean;
  scopeHosts?: string[];
}): Promise<ServerScanReport> {
  if (!opts.confirmOwnership) {
    throw new Error("Explicit ownership confirmation is required before running a live scan.");
  }
  const startedAt = Date.now();
  if (REMOTE_BACKEND_URL) {
    const remote = await fetchRemoteJson(`${REMOTE_BACKEND_URL}/api/backend/scan/live`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: opts.url,
        confirm_ownership: true,
        active_mode: opts.activeMode === true,
        oob: opts.oob === true,
        scope_hosts: opts.scopeHosts,
      }),
    });
    if (!remote.ok) {
      throw new Error(
        typeof remote.data["error"] === "string"
          ? remote.data["error"]
          : `Remote backend returned HTTP ${remote.status}.`
      );
    }
    return normalizePythonReport(remote.data as PythonReport, opts.url, "live", startedAt, "live");
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "brahmastra-ui-live-"));
  const outFile = path.join(tmpDir, "report.json");
  try {
    const args = ["--url", opts.url, "--confirm-ownership", "--out", outFile];
    if (opts.activeMode) args.push("--active-mode");
    if (opts.oob) args.push("--oob");
    for (const host of opts.scopeHosts || []) {
      if (host.trim()) args.push("--scope-host", host.trim());
    }
    const res = await runPythonCli(args, {});
    if (res.code === 2) {
      throw new Error(res.stderr.trim() || "Brahmastra rejected the live scan request.");
    }
    const raw = await fs.readFile(outFile, "utf8");
    const parsed = JSON.parse(raw) as PythonReport;
    return normalizePythonReport(parsed, opts.url, "live", startedAt, "live");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
