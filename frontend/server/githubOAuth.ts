import crypto from "node:crypto";

const GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
const GITHUB_API_BASE = "https://api.github.com";
const GITHUB_SCOPES = "read:user repo";

const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_PENDING_STATES = 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_SESSIONS = 5000;
const MAX_ZIPBALL_BYTES = 15 * 1024 * 1024; // 15 MB hard cap
const ALLOWED_ARCHIVE_HOSTS = new Set([
  "api.github.com",
  "codeload.github.com",
  "github.com",
]);

export const GITHUB_STATE_COOKIE = "gh_oauth_state_nonce";
export const GITHUB_SESSION_COOKIE = "gh_oauth_session";
export const CALLBACK_PATH = "/auth/callback";

export interface OAuthConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export interface OAuthToken {
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
  scope?: string;
  tokenType?: string;
}

export interface GitHubViewer {
  login: string;
  name: string | null;
  avatar_url: string | null;
  html_url: string;
}

export interface GitHubRepoSummary {
  id: number;
  full_name: string;
  owner: string;
  name: string;
  private: boolean;
  default_branch: string;
  description: string | null;
  language: string | null;
  updated_at: string;
  archived: boolean;
  size: number;
}

interface PendingStateEntry {
  nonceHash: string;
  codeVerifier: string;
  expiresAt: number;
}

interface SessionEntry {
  token: OAuthToken;
  viewer?: GitHubViewer;
  expiresAt: number;
}

const globalStore = globalThis as typeof globalThis & {
  __brahmastraGhStates?: Map<string, PendingStateEntry>;
  __brahmastraGhSessions?: Map<string, SessionEntry>;
};

const pendingStates = (globalStore.__brahmastraGhStates ??= new Map());
const sessions = (globalStore.__brahmastraGhSessions ??= new Map());

/** Always redact token material before any log or diagnostic serialization */
export function tokenToSafeDict(token: OAuthToken): Record<string, string | number | undefined> {
  return {
    access_token: "<redacted>",
    refresh_token: token.refreshToken ? "<redacted>" : undefined,
    token_type: token.tokenType || "bearer",
    scope: token.scope,
    expires_at: token.expiresAt,
  };
}

export function getAppUrl(): string {
  const raw = process.env["APP_URL"] || "http://localhost:3000";
  return raw.replace(/\/+$/, "");
}

export function getExpectedOrigin(): string {
  return new URL(getAppUrl()).origin;
}

export function isAllowedRequestOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) return false;
  try {
    return new URL(originHeader).origin === getExpectedOrigin();
  } catch {
    return false;
  }
}

export function getOAuthConfig(): OAuthConfig | null {
  const clientId = (process.env["GITHUB_CLIENT_ID"] || "").trim();
  const clientSecret = (process.env["GITHUB_CLIENT_SECRET"] || "").trim();
  if (!clientId || !clientSecret) return null;
  return {
    clientId,
    clientSecret,
    redirectUri: `${getAppUrl()}${CALLBACK_PATH}`,
  };
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function base64Url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pruneExpired<T extends { expiresAt: number }>(map: Map<string, T>, maxEntries: number): void {
  const now = Date.now();
  for (const [key, entry] of map.entries()) {
    if (entry.expiresAt <= now) map.delete(key);
  }
  while (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (!oldest) break;
    map.delete(oldest);
  }
}

export function beginAuthorization(config: OAuthConfig): {
  authorizeUrl: string;
  state: string;
  nonce: string;
} {
  pruneExpired(pendingStates, MAX_PENDING_STATES);

  const state = base64Url(crypto.randomBytes(32));
  const nonce = base64Url(crypto.randomBytes(32));
  const codeVerifier = base64Url(crypto.randomBytes(48));
  const codeChallenge = base64Url(
    crypto.createHash("sha256").update(codeVerifier, "ascii").digest()
  );

  pendingStates.set(state, {
    nonceHash: sha256Hex(nonce),
    codeVerifier,
    expiresAt: Date.now() + STATE_TTL_MS,
  });

  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: "code",
    scope: GITHUB_SCOPES,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });

  return {
    authorizeUrl: `${GITHUB_AUTHORIZE_URL}?${params.toString()}`,
    state,
    nonce,
  };
}

function consumeState(incomingState: string | undefined, cookieNonce: string | undefined): string | null {
  if (!incomingState || !cookieNonce) return null;
  const entry = pendingStates.get(incomingState);
  if (!entry) return null;
  pendingStates.delete(incomingState); // Single-use strictly enforced
  if (entry.expiresAt <= Date.now()) return null;

  const expected = Buffer.from(entry.nonceHash, "utf8");
  const actual = Buffer.from(sha256Hex(cookieNonce), "utf8");
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    return null;
  }
  return entry.codeVerifier;
}

export async function completeAuthorization(
  config: OAuthConfig,
  code: string | undefined,
  state: string | undefined,
  cookieNonce: string | undefined
): Promise<OAuthToken> {
  if (!code || typeof code !== "string" || code.length > 512) {
    throw new Error("Missing or invalid authorization code.");
  }

  const codeVerifier = consumeState(state, cookieNonce);
  if (!codeVerifier) {
    throw new Error("Security state verification failed or expired. Please try connecting again.");
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);

  let resp: Response;
  try {
    resp = await fetch(GITHUB_TOKEN_URL, {
      method: "POST",
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        code,
        redirect_uri: config.redirectUri,
        code_verifier: codeVerifier,
      }),
    });
  } finally {
    clearTimeout(timer);
  }

  const data = (await resp.json().catch(() => ({}))) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
    token_type?: string;
    error?: string;
    error_description?: string;
  };

  if (!resp.ok || !data.access_token) {
    throw new Error(data.error_description || data.error || "GitHub token exchange failed.");
  }

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    expiresAt: typeof data.expires_in === "number" ? Date.now() + data.expires_in * 1000 : undefined,
    scope: data.scope,
    tokenType: data.token_type || "bearer",
  };
}

export async function refreshAccessToken(config: OAuthConfig, refreshToken: string): Promise<OAuthToken> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  let resp: Response;
  try {
    resp = await fetch(GITHUB_TOKEN_URL, {
      method: "POST",
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      }),
    });
  } finally {
    clearTimeout(timer);
  }

  const data = (await resp.json().catch(() => ({}))) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
    token_type?: string;
  };

  if (!resp.ok || !data.access_token) {
    throw new Error("GitHub session expired. Please reconnect your account.");
  }

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || refreshToken,
    expiresAt: typeof data.expires_in === "number" ? Date.now() + data.expires_in * 1000 : undefined,
    scope: data.scope,
    tokenType: data.token_type || "bearer",
  };
}

export function createSession(token: OAuthToken, viewer?: GitHubViewer): string {
  pruneExpired(sessions, MAX_SESSIONS);
  const sessionId = crypto.randomBytes(32).toString("hex");
  sessions.set(sessionId, {
    token,
    viewer,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return sessionId;
}

export function getSession(sessionId: string | undefined): SessionEntry | null {
  if (!sessionId || typeof sessionId !== "string") return null;
  const entry = sessions.get(sessionId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    sessions.delete(sessionId);
    return null;
  }
  return entry;
}

export function deleteSession(sessionId: string | undefined): SessionEntry | null {
  if (!sessionId) return null;
  const entry = sessions.get(sessionId) ?? null;
  sessions.delete(sessionId);
  return entry;
}

export async function getValidTokenForSession(
  sessionId: string | undefined,
  config: OAuthConfig | null
): Promise<OAuthToken | null> {
  const entry = getSession(sessionId);
  if (!entry) return null;

  if (
    entry.token.expiresAt &&
    entry.token.expiresAt - Date.now() < 60_000 &&
    entry.token.refreshToken &&
    config
  ) {
    try {
      const refreshed = await refreshAccessToken(config, entry.token.refreshToken);
      entry.token = refreshed;
    } catch {
      deleteSession(sessionId);
      return null;
    }
  }
  return entry.token;
}

function githubHeaders(accessToken: string): Record<string, string> {
  return {
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "BRAHMASTRA-Scanner/1.0",
  };
}

export async function fetchViewer(token: OAuthToken): Promise<GitHubViewer> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(`${GITHUB_API_BASE}/user`, {
      signal: controller.signal,
      headers: githubHeaders(token.accessToken),
    });
    if (!resp.ok) {
      throw new Error(`GitHub viewer lookup failed (HTTP ${resp.status}).`);
    }
    const data = (await resp.json()) as {
      login?: string;
      name?: string | null;
      avatar_url?: string | null;
      html_url?: string;
    };
    if (!data.login) throw new Error("GitHub returned an unexpected user profile.");
    return {
      login: data.login,
      name: data.name ?? null,
      avatar_url: data.avatar_url ?? null,
      html_url: data.html_url || `https://github.com/${encodeURIComponent(data.login)}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchRepositories(token: OAuthToken): Promise<GitHubRepoSummary[]> {
  const results: GitHubRepoSummary[] = [];
  for (let page = 1; page <= 2; page++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const url = `${GITHUB_API_BASE}/user/repos?per_page=100&page=${page}&sort=updated&affiliation=owner,collaborator,organization_member`;
      const resp = await fetch(url, {
        signal: controller.signal,
        headers: githubHeaders(token.accessToken),
      });
      if (!resp.ok) {
        throw new Error(`Could not fetch repositories from GitHub (HTTP ${resp.status}).`);
      }
      const list = (await resp.json()) as Array<{
        id: number;
        full_name: string;
        owner?: { login?: string };
        name: string;
        private: boolean;
        default_branch: string;
        description: string | null;
        language: string | null;
        updated_at: string;
        archived?: boolean;
        size?: number;
      }>;
      if (!Array.isArray(list) || list.length === 0) break;
      for (const r of list) {
        results.push({
          id: r.id,
          full_name: r.full_name,
          owner: r.owner?.login || r.full_name.split("/")[0] || "",
          name: r.name,
          private: Boolean(r.private),
          default_branch: r.default_branch || "main",
          description: r.description ? r.description.slice(0, 240) : null,
          language: r.language || null,
          updated_at: r.updated_at,
          archived: Boolean(r.archived),
          size: typeof r.size === "number" ? r.size : 0,
        });
      }
      if (list.length < 100) break;
    } finally {
      clearTimeout(timer);
    }
  }
  return results;
}

export async function revokeGrant(config: OAuthConfig, token: OAuthToken): Promise<void> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const basic = Buffer.from(`${config.clientId}:${config.clientSecret}`, "utf8").toString("base64");
    await fetch(`${GITHUB_API_BASE}/applications/${encodeURIComponent(config.clientId)}/grant`, {
      method: "DELETE",
      signal: controller.signal,
      headers: {
        Authorization: `Basic ${basic}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "BRAHMASTRA-Scanner/1.0",
      },
      body: JSON.stringify({ access_token: token.accessToken }),
    });
  } catch {
    // Best-effort revocation; caller always clears server session regardless
  } finally {
    clearTimeout(timer);
  }
}

const REPO_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;
const REF_SAFE_RE = /^[a-zA-Z0-9._/\-]+$/;

export function validateRepoSpec(fullName: string): { owner: string; repo: string } {
  const trimmed = String(fullName || "").trim();
  const parts = trimmed.split("/");
  if (parts.length !== 2) {
    throw new Error("Invalid repository identifier. Expected owner/repo.");
  }
  const [owner, repo] = parts;
  if (
    !REPO_SEGMENT_RE.test(owner) ||
    !REPO_SEGMENT_RE.test(repo) ||
    owner === "." ||
    owner === ".." ||
    repo === "." ||
    repo === ".."
  ) {
    throw new Error("Repository identifier contains disallowed characters.");
  }
  return { owner, repo };
}

export function validateGitRef(ref: string | undefined): string | undefined {
  if (!ref) return undefined;
  const trimmed = ref.trim();
  if (!trimmed) return undefined;
  if (
    trimmed.length > 128 ||
    trimmed.startsWith("-") ||
    trimmed.startsWith("/") ||
    trimmed.includes("..") ||
    !REF_SAFE_RE.test(trimmed)
  ) {
    throw new Error("Invalid branch or ref name.");
  }
  return trimmed;
}

/** Downloads a GitHub repo zipball safely with strict host allowlist, manual redirect check, and 15 MB cap */
export async function downloadRepoZipball(
  token: OAuthToken,
  fullName: string,
  ref?: string
): Promise<Buffer> {
  const { owner, repo } = validateRepoSpec(fullName);
  const safeRef = validateGitRef(ref);
  const refPath = safeRef ? `/${encodeURIComponent(safeRef)}` : "";
  let currentUrl = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball${refPath}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  try {
    let response: Response | null = null;
    for (let hop = 0; hop < 4; hop++) {
      const parsed = new URL(currentUrl);
      if (parsed.protocol !== "https:" || !ALLOWED_ARCHIVE_HOSTS.has(parsed.hostname)) {
        throw new Error("Blocked unexpected archive redirect host.");
      }
      const headers: Record<string, string> =
        parsed.hostname === "api.github.com"
          ? githubHeaders(token.accessToken)
          : { "User-Agent": "BRAHMASTRA-Scanner/1.0" };

      const res = await fetch(parsed.toString(), {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers,
      });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get("location");
        if (!location) throw new Error("Archive redirect missing Location header.");
        currentUrl = new URL(location, parsed).toString();
        continue;
      }

      response = res;
      break;
    }

    if (!response || !response.ok) {
      throw new Error(
        response?.status === 404
          ? "Repository or branch not found, or access was denied."
          : `Failed to download repository snapshot (HTTP ${response?.status ?? 0}).`
      );
    }

    const contentLen = Number(response.headers.get("content-length") || "0");
    if (contentLen > MAX_ZIPBALL_BYTES) {
      throw new Error("Repository archive exceeds the 15 MB snapshot scan limit.");
    }

    const reader = response.body?.getReader();
    if (!reader) {
      throw new Error("Repository archive stream unavailable.");
    }

    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_ZIPBALL_BYTES) {
          await reader.cancel();
          throw new Error("Repository archive exceeds the 15 MB snapshot scan limit.");
        }
        chunks.push(value);
      }
    }

    return Buffer.concat(chunks.map((c) => Buffer.from(c)));
  } finally {
    clearTimeout(timer);
  }
}

export function renderOAuthCallbackHtml(success: boolean, errorMessage?: string): string {
  const safeError = (errorMessage || "GitHub authorization could not be completed.").slice(0, 220);
  const payload = success
    ? { type: "OAUTH_AUTH_SUCCESS" }
    : { type: "OAUTH_AUTH_ERROR", error: safeError };
  const safeJson = JSON.stringify(payload).replace(/</g, "\\u003c");
  const fallbackHref = success
    ? "/?github=connected"
    : `/?github_error=${encodeURIComponent(safeError)}`;
  const statusText = success
    ? "GitHub connected. This window will close automatically."
    : "GitHub authorization was not completed. You can close this window and try again.";

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>BRAHMASTRA — GitHub Authorization</title>
    <style>
      body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #06080C; color: #F4F7FA; display: flex; min-height: 100vh; align-items: center; justify-content: center; padding: 24px; text-align: center; }
      p { max-width: 360px; font-size: 14px; line-height: 1.5; color: #A9B3C4; }
    </style>
  </head>
  <body>
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          try {
            window.opener.postMessage(msg, window.location.origin);
          } catch (e) {}
          window.close();
        } else {
          window.location.href = ${JSON.stringify(fallbackHref)};
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}
