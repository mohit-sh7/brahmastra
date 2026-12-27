import express from "express";
import cookieParser from "cookie-parser";
import path from "path";
import dns from "dns/promises";
import net from "net";
import { fileURLToPath } from "url";
import { createServer as createViteServer } from "vite";
import {
  CALLBACK_PATH,
  GITHUB_SESSION_COOKIE,
  GITHUB_STATE_COOKIE,
  beginAuthorization,
  completeAuthorization,
  createSession,
  deleteSession,
  downloadRepoZipball,
  fetchRepositories,
  fetchViewer,
  getAppUrl,
  getOAuthConfig,
  getSession,
  getValidTokenForSession,
  isAllowedRequestOrigin,
  renderOAuthCallbackHtml,
  revokeGrant,
  validateGitRef,
  validateRepoSpec,
} from "./server/githubOAuth.ts";
import { scanRepoZipballBuffer } from "./server/githubScanner.ts";
import {
  getPythonBackendStatus,
  runPythonGitHubScan,
  runPythonLiveScan,
} from "./server/pythonBridge.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
// Required behind Nginx TLS termination so Secure cookies emit reliably
app.set("trust proxy", 1);
app.use(express.json({ limit: "64kb" }));
app.use(cookieParser());

function isSecureRequest(req: express.Request): boolean {
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "").toLowerCase();
  return proto.includes("https") || req.secure;
}

function getCookieOptions(req: express.Request, cookiePath: string) {
  const secure = isSecureRequest(req);
  return {
    httpOnly: true,
    secure,
    sameSite: (secure ? "none" : "lax") as "none" | "lax",
    path: cookiePath,
  };
}

const SESSION_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: getAppUrl().startsWith("https://"),
  sameSite: (getAppUrl().startsWith("https://") ? "none" : "lax") as "none" | "lax",
  path: "/",
};

const STATE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: getAppUrl().startsWith("https://"),
  sameSite: (getAppUrl().startsWith("https://") ? "none" : "lax") as "none" | "lax",
  path: "/auth",
};

// ---------------------------------------------------------------------------
// GitHub OAuth 2.0 + PKCE (S256) Endpoints
// ---------------------------------------------------------------------------
app.get("/api/github/auth/url", (_req, res) => {
  const config = getOAuthConfig();
  if (!config) {
    res.status(400).json({
      configured: false,
      error: "GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET are not configured in Settings > Secrets.",
      redirectUri: `${getAppUrl()}${CALLBACK_PATH}`,
    });
    return;
  }

  const { authorizeUrl, nonce } = beginAuthorization(config);
  res.cookie(GITHUB_STATE_COOKIE, nonce, {
    ...STATE_COOKIE_OPTIONS,
    maxAge: 10 * 60 * 1000,
  });
  res.json({ configured: true, url: authorizeUrl, redirectUri: config.redirectUri });
});

app.get("/auth/github/start", (_req, res) => {
  const config = getOAuthConfig();
  if (!config) {
    res
      .status(400)
      .type("html")
      .send(renderOAuthCallbackHtml(false, "GitHub OAuth credentials are not configured on the server."));
    return;
  }

  const { authorizeUrl, nonce } = beginAuthorization(config);
  res.cookie(GITHUB_STATE_COOKIE, nonce, {
    ...STATE_COOKIE_OPTIONS,
    maxAge: 10 * 60 * 1000,
  });
  res.redirect(302, authorizeUrl);
});

app.get(
  ["/auth/callback", "/auth/callback/", "/auth/github/callback", "/auth/github/callback/"],
  async (req, res) => {
    const errorParam = typeof req.query["error"] === "string" ? req.query["error"] : undefined;
    const errorDesc =
      typeof req.query["error_description"] === "string" ? req.query["error_description"] : undefined;
    const code = typeof req.query["code"] === "string" ? req.query["code"] : undefined;
    const state = typeof req.query["state"] === "string" ? req.query["state"] : undefined;
    const stateNonce = req.cookies?.[GITHUB_STATE_COOKIE] as string | undefined;

    res.clearCookie(GITHUB_STATE_COOKIE, STATE_COOKIE_OPTIONS);

    if (errorParam) {
      const msg =
        errorParam === "access_denied"
          ? "Access was denied on GitHub. You can try connecting again whenever you're ready."
          : errorDesc || errorParam;
      res.status(400).type("html").send(renderOAuthCallbackHtml(false, msg));
      return;
    }

    const config = getOAuthConfig();
    if (!config) {
      res
        .status(500)
        .type("html")
        .send(renderOAuthCallbackHtml(false, "GitHub OAuth credentials are not configured."));
      return;
    }

    try {
      const token = await completeAuthorization(config, code, state, stateNonce);
      const viewer = await fetchViewer(token);
      const previousSid = req.cookies?.[GITHUB_SESSION_COOKIE] as string | undefined;
      if (previousSid) deleteSession(previousSid);

      const sessionId = createSession(token, viewer);
      res.cookie(GITHUB_SESSION_COOKIE, sessionId, {
        ...SESSION_COOKIE_OPTIONS,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });
      res.status(200).type("html").send(renderOAuthCallbackHtml(true));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "GitHub token exchange failed.";
      console.error("GitHub OAuth callback failed:", msg);
      res.status(400).type("html").send(renderOAuthCallbackHtml(false, msg));
    }
  }
);

app.get("/api/github/status", async (req, res) => {
  const config = getOAuthConfig();
  const sid = req.cookies?.[GITHUB_SESSION_COOKIE] as string | undefined;
  const session = getSession(sid);
  const redirectUri = `${getAppUrl()}${CALLBACK_PATH}`;

  if (!session) {
    res.json({ configured: Boolean(config), connected: false, viewer: null, redirectUri });
    return;
  }

  const token = await getValidTokenForSession(sid, config);
  if (!token) {
    res.clearCookie(GITHUB_SESSION_COOKIE, SESSION_COOKIE_OPTIONS);
    res.json({ configured: Boolean(config), connected: false, viewer: null, redirectUri });
    return;
  }

  if (!session.viewer) {
    try {
      session.viewer = await fetchViewer(token);
    } catch {
      deleteSession(sid);
      res.clearCookie(GITHUB_SESSION_COOKIE, SESSION_COOKIE_OPTIONS);
      res.json({ configured: Boolean(config), connected: false, viewer: null, redirectUri });
      return;
    }
  }

  res.json({
    configured: Boolean(config),
    connected: true,
    viewer: session.viewer,
    redirectUri,
  });
});

app.get("/api/github/repos", async (req, res) => {
  const config = getOAuthConfig();
  const sid = req.cookies?.[GITHUB_SESSION_COOKIE] as string | undefined;
  const token = await getValidTokenForSession(sid, config);
  if (!token) {
    res.status(401).json({ error: "Not connected to GitHub." });
    return;
  }

  try {
    const repos = await fetchRepositories(token);
    res.json({ repos });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Unable to load GitHub repositories.";
    console.error("GitHub repos error:", msg);
    res.status(400).json({ error: msg });
  }
});

app.post("/auth/github/disconnect", async (req, res) => {
  if (!isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: "Forbidden origin." });
    return;
  }

  const config = getOAuthConfig();
  const sid = req.cookies?.[GITHUB_SESSION_COOKIE] as string | undefined;
  const removed = deleteSession(sid);
  res.clearCookie(GITHUB_SESSION_COOKIE, SESSION_COOKIE_OPTIONS);

  if (removed && config) {
    await revokeGrant(config, removed.token);
  }
  res.json({ ok: true });
});

app.post("/api/github/scan", async (req, res) => {
  if (!isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: "Forbidden origin." });
    return;
  }

  const config = getOAuthConfig();
  const sid = req.cookies?.[GITHUB_SESSION_COOKIE] as string | undefined;
  const token = await getValidTokenForSession(sid, config);
  if (!token) {
    res.status(401).json({ error: "Please connect your GitHub account before scanning." });
    return;
  }

  const confirmOwnership = req.body?.confirm_ownership === true;
  if (!confirmOwnership) {
    res.status(400).json({
      error: "Explicit permission confirmation is required before scanning a repository.",
    });
    return;
  }

  const fullNameRaw = typeof req.body?.full_name === "string" ? req.body.full_name : "";
  const refRaw = typeof req.body?.ref === "string" ? req.body.ref : undefined;

  let fullName: string;
  let safeRef: string | undefined;
  try {
    const spec = validateRepoSpec(fullNameRaw);
    fullName = `${spec.owner}/${spec.repo}`;
    safeRef = validateGitRef(refRaw);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid repository parameters." });
    return;
  }

  const startedAt = Date.now();
  try {
    const preferPython = process.env["BRAHMASTRA_USE_PYTHON"] !== "0";
    if (preferPython) {
      try {
        const pyReport = await runPythonGitHubScan({
          token: token.accessToken,
          fullName,
          ref: safeRef,
        });
        res.json({ report: pyReport, engine: "python" });
        return;
      } catch (pyErr) {
        const pyMsg = pyErr instanceof Error ? pyErr.message : String(pyErr);
        console.warn("Python backend scan failed, falling back to JS scanner:", pyMsg);
      }
    }
    const zipBuffer = await downloadRepoZipball(token, fullName, safeRef);
    const report = await scanRepoZipballBuffer(zipBuffer, fullName, safeRef || "HEAD", startedAt);
    res.json({ report, engine: "js-fallback" });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Repository scan could not be completed.";
    console.error("GitHub repo scan error:", msg);
    res.status(400).json({ error: msg });
  }
});

// ---------------------------------------------------------------------------
// Python Brahmastra Backend Bridge Endpoints
// ---------------------------------------------------------------------------
app.get("/api/backend/status", async (_req, res) => {
  const status = await getPythonBackendStatus();
  res.json(status);
});

app.post("/api/backend/scan/live", async (req, res) => {
  if (!isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: "Forbidden origin." });
    return;
  }
  if (req.body?.confirm_ownership !== true) {
    res.status(400).json({
      error: "Explicit ownership confirmation (confirm_ownership: true) is required for live scans.",
    });
    return;
  }
  const rawUrl = typeof req.body?.url === "string" ? req.body.url.trim() : "";
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    res.status(400).json({ error: "Invalid target URL." });
    return;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    res.status(400).json({ error: "Only http:// and https:// URLs are supported." });
    return;
  }
  try {
    const report = await runPythonLiveScan({
      url: parsed.toString(),
      confirmOwnership: true,
      activeMode: req.body?.active_mode === true,
      oob: req.body?.oob === true,
      scopeHosts: Array.isArray(req.body?.scope_hosts)
        ? req.body.scope_hosts.filter((h: unknown): h is string => typeof h === "string")
        : [parsed.hostname],
    });
    res.json({ report, engine: "python" });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Python live scan failed.";
    res.status(400).json({ error: msg });
  }
});

/** Strict SSRF protection: reject loopback, private RFC1918, link-local, multicast, and cloud metadata IPs */
function isPrivateOrBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    if (norm === "::1" || norm === "::") return true;
    if (norm.startsWith("fc") || norm.startsWith("fd")) return true;
    if (norm.startsWith("fe80")) return true;
    if (norm.startsWith("::ffff:")) {
      return isPrivateOrBlockedIp(norm.replace("::ffff:", ""));
    }
    return false;
  }
  return true;
}

function makeFingerprint(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `bm-${(h >>> 0).toString(16).padStart(12, "0")}`;
}

app.post("/api/scan/passive", async (req, res) => {
  const rawUrl = String(req.body?.url || "").trim();
  const started = Date.now();

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    res.status(400).json({ reachable: false, url: rawUrl, headers: {}, elapsedMs: 0, error: "Invalid URL", findings: [] });
    return;
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    res.status(400).json({ reachable: false, url: rawUrl, headers: {}, elapsedMs: 0, error: "Unsupported protocol", findings: [] });
    return;
  }

  if (parsed.hostname.toLowerCase() === "localhost") {
    res.json({
      reachable: false,
      url: rawUrl,
      headers: {},
      elapsedMs: Date.now() - started,
      error: "SSRF guard blocked loopback hostname",
      findings: [],
    });
    return;
  }

  try {
    const lookup = await dns.lookup(parsed.hostname, { all: true });
    if (!lookup.length || lookup.some((rec) => isPrivateOrBlockedIp(rec.address))) {
      res.json({
        reachable: false,
        url: rawUrl,
        headers: {},
        elapsedMs: Date.now() - started,
        error: "SSRF guard blocked private or reserved IP address",
        findings: [],
      });
      return;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(parsed.toString(), {
      method: "HEAD",
      redirect: "manual",
      signal: controller.signal,
      headers: { "User-Agent": "BRAHMASTRA-Passive-Header-Audit/1.0" },
    });
    clearTimeout(timer);

    const headers: Record<string, string> = {};
    response.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v.slice(0, 320);
    });

    const findings = [];
    const headerSummary = Object.entries(headers)
      .slice(0, 12)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");

    if (!headers["strict-transport-security"]) {
      const fp = makeFingerprint(`hsts-${parsed.hostname}`);
      findings.push({
        id: fp.slice(3, 11).toUpperCase(),
        fingerprint: fp,
        title: "Missing Strict-Transport-Security (HSTS) Header",
        severity: "medium",
        cvssScore: 5.9,
        cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        confidence: "confirmed",
        moduleId: "MOD-01",
        moduleName: "Headers/TLS",
        cwe: "CWE-319",
        owasp: "A05:2021 Security Misconfiguration",
        location: parsed.toString(),
        description: "The target did not return a Strict-Transport-Security header during passive read-only inspection.",
        remediation: "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` on HTTPS responses.",
        proofRequest: `HEAD ${parsed.toString()} HTTP/1.1`,
        proofResponse: `HTTP ${response.status}\n${headerSummary}`,
        evidenceSource: "passive-http",
      });
    }

    if (!headers["content-security-policy"]) {
      const fp = makeFingerprint(`csp-${parsed.hostname}`);
      findings.push({
        id: fp.slice(3, 11).toUpperCase(),
        fingerprint: fp,
        title: "Missing Content-Security-Policy (CSP) Header",
        severity: "medium",
        cvssScore: 6.1,
        cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        confidence: "confirmed",
        moduleId: "MOD-01",
        moduleName: "Headers/TLS",
        cwe: "CWE-693",
        owasp: "A05:2021 Security Misconfiguration",
        location: parsed.toString(),
        description: "No Content-Security-Policy header was returned, increasing exposure to injected scripts and unauthorized data exfiltration.",
        remediation: "Define a strict default-src 'self' policy with nonces for inline scripts.",
        proofRequest: `HEAD ${parsed.toString()} HTTP/1.1`,
        proofResponse: `HTTP ${response.status}\n${headerSummary}`,
        evidenceSource: "passive-http",
      });
    }

    if (headers["access-control-allow-origin"] === "*") {
      const fp = makeFingerprint(`cors-${parsed.hostname}`);
      findings.push({
        id: fp.slice(3, 11).toUpperCase(),
        fingerprint: fp,
        title: "Wildcard CORS Policy Returned (Access-Control-Allow-Origin: *)",
        severity: "medium",
        cvssScore: 5.3,
        cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        confidence: "confirmed",
        moduleId: "MOD-01",
        moduleName: "Headers/TLS",
        cwe: "CWE-942",
        owasp: "A05:2021 Security Misconfiguration",
        location: parsed.toString(),
        description: "Responses permit cross-origin reads from any origin via wildcard CORS header.",
        remediation: "Restrict Access-Control-Allow-Origin to explicit trusted origins if responses contain sensitive data.",
        proofRequest: `HEAD ${parsed.toString()} HTTP/1.1`,
        proofResponse: `access-control-allow-origin: *`,
        evidenceSource: "passive-http",
      });
    }

    if (!headers["x-content-type-options"]) {
      const fp = makeFingerprint(`xcto-${parsed.hostname}`);
      findings.push({
        id: fp.slice(3, 11).toUpperCase(),
        fingerprint: fp,
        title: "Missing X-Content-Type-Options: nosniff Header",
        severity: "low",
        cvssScore: 3.4,
        cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        confidence: "confirmed",
        moduleId: "MOD-01",
        moduleName: "Headers/TLS",
        cwe: "CWE-693",
        owasp: "A05:2021 Security Misconfiguration",
        location: parsed.toString(),
        description: "Missing nosniff header allows legacy browsers to MIME-sniff untrusted responses.",
        remediation: "Add header `X-Content-Type-Options: nosniff` to all HTTP responses.",
        proofRequest: `HEAD ${parsed.toString()} HTTP/1.1`,
        proofResponse: `HTTP ${response.status} — X-Content-Type-Options header absent`,
        evidenceSource: "passive-http",
      });
    }

    res.json({
      reachable: true,
      url: parsed.toString(),
      statusCode: response.status,
      server: headers["server"],
      contentType: headers["content-type"],
      headers,
      elapsedMs: Date.now() - started,
      findings,
    });
  } catch (err) {
    res.json({
      reachable: false,
      url: parsed.toString(),
      headers: {},
      elapsedMs: Date.now() - started,
      error: err instanceof Error ? err.message : "Remote request failed",
      findings: [],
    });
  }
});

const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === "production";

async function start() {
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`BRAHMASTRA server listening on port ${PORT}`);
  });
}

start();
