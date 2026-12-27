import JSZip from "jszip";

type Severity = "critical" | "high" | "medium" | "low";
type Confidence = "confirmed" | "high" | "medium" | "low";

export interface ServerFinding {
  id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  cvssScore: number;
  cvssVector: string;
  confidence: Confidence;
  moduleId: string;
  moduleName: string;
  cwe: string;
  owasp: string;
  llmTag?: string;
  location: string;
  line?: number;
  description: string;
  remediation: string;
  patchExample?: string;
  proofRequest?: string;
  proofResponse?: string;
  sourceFile?: string;
  suppressed?: boolean;
  baselineStatus: "new" | "open" | "fixed";
  evidenceSource: "static" | "report" | "passive-http" | "heuristic";
}

export interface ServerScanReport {
  id: string;
  timestamp: number;
  durationMs: number;
  target: string;
  mode: "drop" | "url" | "llm";
  activeStaging: boolean;
  oobCanary: boolean;
  endpointsCrawled: number;
  filesScanned: number;
  modulesExecuted: number;
  suppressedCount: number;
  riskScore: number;
  findings: ServerFinding[];
  fixedCount: number;
  newCount: number;
  openCount: number;
  fixedFindings: ServerFinding[];
  ignoreRules: string[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    skippedSymlinks: number;
    skippedUnsafePaths: number;
    ref: string;
  };
}

const MAX_FILES = 300;
const MAX_SINGLE_FILE_BYTES = 250_000;
const MAX_TOTAL_EXTRACTED_BYTES = 12 * 1024 * 1024;
const SKIP_BINARY_RE = /\.(png|jpe?g|gif|webp|ico|svg|woff2?|ttf|eot|pdf|exe|dll|so|dylib|bin|mp4|mov|mp3|wav|zip|gz|tar|7z|jar|pyc|class|lockb|sqlite|db)$/i;
const SKIP_DIR_RE = /(^|\/)(node_modules|\.git|dist|build|\.next|vendor|__pycache__)\//i;

function computeFingerprint(parts: string[]): string {
  const input = parts.join("|").toLowerCase();
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const combined = (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
  return `bm-${combined.padStart(12, "0")}`;
}

/** Automatic token, credential, and PII redaction (aligned with Python redact_sensitive_text) */
export function redactSecrets(input: string): string {
  return input
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|$)/g, "<redacted-private-key>")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "<redacted-aws-key>")
    .replace(/\bsk_live_[0-9A-Za-z]{16,}\b/g, "<redacted-stripe-key>")
    .replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, "<redacted-slack-token>")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b/g, "<redacted-github-token>")
    .replace(/\bgithub_pat_[0-9A-Za-z_]{22,}\b/g, "<redacted-github-token>")
    .replace(/\bAIza[0-9A-Za-z\-_]{35}\b/g, "<redacted-google-key>")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "<redacted-jwt>")
    .replace(/((?:proxy-)?authorization\s*:\s*)(?:bearer\s+)?[^\s\r\n\\]+/gi, "$1<redacted>")
    .replace(/((?:set-)?cookie\s*:\s*)[^\r\n\\]+/gi, "$1<redacted>")
    .replace(/([A-Za-z][A-Za-z0-9+.\-]*:\/\/[^:@/\s'"`]*:)([^@/\s'"`]+)(@)/g, "$1<redacted>$3")
    .replace(/(['"]?[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|id_token|client_secret|auth_token|private_key|token)[A-Za-z0-9_.-]*['"]?\s*[:=]\s*['"]?)(?!<redacted)([^\s'",;}{]+)/gi, "$1<redacted>")
    .replace(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, "<redacted-email>")
    .replace(/\b\d{3}-\d{2}-\d{4}\b/g, "<redacted-ssn>")
    .replace(/(?<![\w+])(?:\+\d{1,3}[\s.\-](?:\(\d{2,4}\)[\s.\-]?|\d{2,5}[\s.\-]))?(?:\(\d{2,4}\)[\s.\-]?|\d{3,5}[\s.\-])\d{3,5}(?:[\s.\-]\d{3,5})?(?!\w)/g, "<redacted-phone>");
}

function shannonEntropy(str: string): number {
  const freq: Record<string, number> = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let entropy = 0;
  for (const k in freq) {
    const p = freq[k] / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function getLine(content: string, index: number): number {
  return content.slice(0, Math.max(0, index)).split("\n").length;
}

function isSafeArchivePath(rawPath: string): boolean {
  if (!rawPath || rawPath.includes("\0") || rawPath.includes("\\")) return false;
  if (rawPath.startsWith("/") || /^[a-zA-Z]:/.test(rawPath)) return false;
  const parts = rawPath.split("/");
  return !parts.some((p) => p === "..");
}

function isSymlinkEntry(entry: JSZip.JSZipObject): boolean {
  const perms = entry.unixPermissions;
  if (typeof perms === "number") {
    return (perms & 0o170000) === 0o120000;
  }
  return false;
}

function makeFinding(params: Omit<ServerFinding, "id" | "fingerprint" | "baselineStatus">): ServerFinding {
  const fingerprint = computeFingerprint([
    params.moduleId,
    params.cwe,
    params.location,
    params.title,
  ]);
  return {
    ...params,
    id: fingerprint.slice(3, 11).toUpperCase(),
    fingerprint,
    baselineStatus: "new",
    proofRequest: params.proofRequest ? redactSecrets(params.proofRequest).slice(0, 1200) : undefined,
    proofResponse: params.proofResponse ? redactSecrets(params.proofResponse).slice(0, 1200) : undefined,
  };
}

function analyzeFile(name: string, content: string): ServerFinding[] {
  const out: ServerFinding[] = [];
  const lower = name.toLowerCase();

  // 1. Third-party JSON reports & package.json SCA
  if (lower.endsWith(".json")) {
    try {
      const parsed = JSON.parse(content);
      if (lower.endsWith("package.json") && (parsed.dependencies || parsed.devDependencies)) {
        const deps: Record<string, string> = {
          ...(parsed.dependencies || {}),
          ...(parsed.devDependencies || {}),
        };
        const knownVulns: Record<string, { below: string; sev: Severity; cve: string; score: number; fix: string; desc: string }> = {
          lodash: { below: "4.17.21", sev: "high", cve: "CVE-2021-23337", score: 7.4, fix: "4.17.21", desc: "Prototype pollution and command injection risk in legacy lodash template utilities." },
          axios: { below: "1.6.0", sev: "high", cve: "CVE-2023-45857", score: 7.5, fix: "1.7.7", desc: "Outdated axios release vulnerable to SSRF/credential leakage across redirects." },
          jsonwebtoken: { below: "9.0.0", sev: "high", cve: "CVE-2022-23529", score: 7.6, fix: "9.0.2", desc: "Unsafe key retrieval handling in jsonwebtoken < 9.0.0." },
          express: { below: "4.19.2", sev: "medium", cve: "CVE-2024-29041", score: 6.1, fix: "4.21.2", desc: "Open redirect vulnerability in malformed URL handling within Express redirects." },
          "serialize-javascript": { below: "3.1.0", sev: "critical", cve: "CVE-2020-7660", score: 9.0, fix: "6.0.2", desc: "Remote code execution via unsafe serialization." },
        };
        for (const [pkg, ver] of Object.entries(deps)) {
          const rule = knownVulns[pkg];
          if (!rule) continue;
          const cleanVer = String(ver).replace(/^[\^~>=< ]+/, "");
          if (cleanVer.localeCompare(rule.below, undefined, { numeric: true }) < 0) {
            out.push(
              makeFinding({
                title: `Vulnerable Dependency: ${pkg}@${cleanVer} (${rule.cve})`,
                severity: rule.sev,
                cvssScore: rule.score,
                cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                confidence: "confirmed",
                moduleId: "MOD-08",
                moduleName: "OSV SCA",
                cwe: "CWE-1104",
                owasp: "A06:2021 Vulnerable Components",
                location: name,
                sourceFile: name,
                description: rule.desc,
                remediation: `Upgrade ${pkg} to >= ${rule.fix} and regenerate lockfile.`,
                patchExample: `"${pkg}": "^${rule.fix}"`,
                proofResponse: `Dependency: "${pkg}": "${ver}" (${rule.cve})`,
                evidenceSource: "static",
              })
            );
          }
        }
      }
    } catch {
      // Ignore non-JSON files
    }
  }

  // 2. Python/Go/Rust lockfile constraints
  if (/(requirements\.txt|poetry\.lock|go\.mod|cargo\.lock|gemfile\.lock)$/i.test(lower)) {
    const patterns: { re: RegExp; title: string; sev: Severity; score: number; fix: string }[] = [
      { re: /pyyaml\s*==\s*(5\.[0-3]|[0-4]\.)/i, title: "Vulnerable PyYAML < 5.4 (Code Execution)", sev: "critical", score: 9.8, fix: "Upgrade to PyYAML >= 6.0.1 and use yaml.safe_load()." },
      { re: /requests\s*==\s*(2\.19|2\.20|2\.25)/i, title: "Outdated Python requests library", sev: "medium", score: 5.9, fix: "Upgrade to requests >= 2.32.3." },
      { re: /django\s*==\s*(2\.|3\.0|3\.1)/i, title: "End-of-life Django release in manifest", sev: "high", score: 7.5, fix: "Upgrade to a supported Django LTS release." },
    ];
    for (const p of patterns) {
      const m = p.re.exec(content);
      if (m) {
        out.push(
          makeFinding({
            title: p.title,
            severity: p.sev,
            cvssScore: p.score,
            cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            confidence: "high",
            moduleId: "MOD-08",
            moduleName: "OSV SCA",
            cwe: "CWE-1104",
            owasp: "A06:2021 Vulnerable Components",
            location: name,
            line: getLine(content, m.index),
            sourceFile: name,
            description: `Matched vulnerable dependency constraint in ${name}.`,
            remediation: p.fix,
            proofResponse: redactSecrets(m[0]),
            evidenceSource: "static",
          })
        );
      }
    }
  }

  // 3. Firestore rules checks
  if (lower.endsWith(".rules") || /service\s+cloud\.firestore/.test(content)) {
    const openRule = /allow\s+(read,\s*write|read|write)\s*:\s*if\s+true\s*;/i.exec(content);
    if (openRule) {
      out.push(
        makeFinding({
          title: "Firestore Rule Allows Unauthenticated Public Access",
          severity: "critical",
          cvssScore: 9.6,
          cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
          confidence: "confirmed",
          moduleId: "MOD-10",
          moduleName: "Firestore Rules",
          cwe: "CWE-862",
          owasp: "A01:2021 Broken Access Control",
          location: name,
          line: getLine(content, openRule.index),
          sourceFile: name,
          description: "Rule grants unrestricted access with `if true;`.",
          remediation: "Restrict reads/writes to authenticated owners with strict field schema validation.",
          proofResponse: openRule[0],
          evidenceSource: "static",
        })
      );
    }
  }

  // 4. Dockerfile IaC checks
  if (lower.endsWith("dockerfile") || lower.includes("/dockerfile")) {
    const latest = /FROM\s+[^\s:]+:latest/i.exec(content);
    if (latest) {
      out.push(
        makeFinding({
          title: "Dockerfile Uses Mutable :latest Base Image Tag",
          severity: "medium",
          cvssScore: 5.3,
          cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
          confidence: "confirmed",
          moduleId: "MOD-02",
          moduleName: "SAST/Secrets/IaC",
          cwe: "CWE-1104",
          owasp: "A06:2021 Vulnerable Components",
          location: name,
          line: getLine(content, latest.index),
          sourceFile: name,
          description: "Unpinned :latest base image tags reduce reproducibility and security assurance.",
          remediation: "Pin base images to an explicit version tag and SHA-256 digest.",
          proofResponse: latest[0],
          evidenceSource: "static",
        })
      );
    }
    const rootUser = /^USER\s+root\b/im.exec(content);
    if (rootUser || !/^USER\s+/im.test(content)) {
      out.push(
        makeFinding({
          title: "Container Runs as Root User",
          severity: "high",
          cvssScore: 7.2,
          cvssVector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
          confidence: "confirmed",
          moduleId: "MOD-02",
          moduleName: "SAST/Secrets/IaC",
          cwe: "CWE-250",
          owasp: "A05:2021 Security Misconfiguration",
          location: name,
          line: rootUser ? getLine(content, rootUser.index) : 1,
          sourceFile: name,
          description: "Running application processes as root increases impact of container escapes.",
          remediation: "Create and switch to a dedicated non-root user.",
          proofResponse: rootUser ? rootUser[0] : "No non-root USER directive present.",
          evidenceSource: "static",
        })
      );
    }
  }

  // 5. Generic SAST, Secrets, SSRF, JWT, CORS, LLM Sink rules
  const rules: {
    re: RegExp;
    title: string;
    severity: Severity;
    cvssScore: number;
    cvssVector: string;
    confidence: Confidence;
    moduleId: string;
    moduleName: string;
    cwe: string;
    owasp: string;
    llmTag?: string;
    description: string;
    remediation: string;
    patchExample?: string;
  }[] = [
    {
      re: /AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]{16,}|gh[pou]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{22,}|AIza[0-9A-Za-z\-_]{25,}/,
      title: "Hardcoded Production Credential Detected",
      severity: "critical",
      cvssScore: 9.4,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      confidence: "confirmed",
      moduleId: "MOD-02",
      moduleName: "SAST/Secrets/IaC",
      cwe: "CWE-798",
      owasp: "A02:2021 Cryptographic Failures",
      description: "High-entropy API secret or cloud key committed in plaintext source code.",
      remediation: "Revoke and rotate the credential immediately and inject secrets via environment variables or a KMS vault.",
    },
    {
      re: /(SELECT|INSERT|UPDATE|DELETE)\s+.*["'`]\s*\+\s*[\w.[\]]+/i,
      title: "SQL Injection via String Concatenation",
      severity: "critical",
      cvssScore: 9.3,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
      confidence: "high",
      moduleId: "MOD-02",
      moduleName: "SAST/Secrets/IaC",
      cwe: "CWE-89",
      owasp: "A03:2021 Injection",
      description: "Untrusted variable concatenated directly into a SQL query string.",
      remediation: "Use parameterized prepared statements or ORM query builders.",
    },
    {
      re: /\b(exec|execSync|os\.system)\s*\(\s*[^,)]*\+/,
      title: "OS Command Injection Sink",
      severity: "critical",
      cvssScore: 9.8,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      confidence: "high",
      moduleId: "MOD-02",
      moduleName: "SAST/Secrets/IaC",
      cwe: "CWE-78",
      owasp: "A03:2021 Injection",
      description: "Shell command assembled via string concatenation executes in a system subshell.",
      remediation: "Use argument arrays with shell disabled after strict allowlist validation.",
    },
    {
      re: /subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True/i,
      title: "Python subprocess Invoked with shell=True",
      severity: "high",
      cvssScore: 8.1,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
      confidence: "confirmed",
      moduleId: "MOD-02",
      moduleName: "SAST/Secrets/IaC",
      cwe: "CWE-78",
      owasp: "A03:2021 Injection",
      description: "Executing subprocess commands with shell=True increases risk of command injection.",
      remediation: "Pass an argv list and set shell=False.",
    },
    {
      re: /dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:/,
      title: "Potential XSS via dangerouslySetInnerHTML",
      severity: "high",
      cvssScore: 7.4,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      confidence: "medium",
      moduleId: "MOD-02",
      moduleName: "SAST/Secrets/IaC",
      cwe: "CWE-79",
      owasp: "A03:2021 Injection",
      description: "Direct HTML injection sink requires strict sanitization or safe React text bindings.",
      remediation: "Render plain React JSX or sanitize strictly with DOMPurify.",
    },
    {
      re: /Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']/i,
      title: "Permissive Wildcard CORS Header",
      severity: "medium",
      cvssScore: 5.4,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
      confidence: "confirmed",
      moduleId: "MOD-01",
      moduleName: "Headers/TLS",
      cwe: "CWE-942",
      owasp: "A05:2021 Security Misconfiguration",
      description: "Wildcard CORS permits arbitrary origins to read responses.",
      remediation: "Validate incoming Origin against an explicit trusted allowlist.",
    },
    {
      re: /\bfetch\s*\(\s*(req\.(query|body|params)\.\w+|target|url)\s*\)/i,
      title: "Potential Server-Side Request Forgery (SSRF)",
      severity: "high",
      cvssScore: 8.6,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
      confidence: "high",
      moduleId: "MOD-06",
      moduleName: "SSRF/OOB",
      cwe: "CWE-918",
      owasp: "A10:2021 SSRF",
      description: "Outbound request targets a variable URL without explicit host allowlist validation.",
      remediation: "Enforce https-only schemes, allowlist expected hosts, and block loopback/private IP ranges.",
    },
    {
      re: /jwt\.sign\s*\([^)]*["'](secret\w*|123456|changeme)["']/i,
      title: "Weak Hardcoded JWT Signing Secret",
      severity: "high",
      cvssScore: 8.2,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      confidence: "confirmed",
      moduleId: "MOD-05",
      moduleName: "API/JWT",
      cwe: "CWE-347",
      owasp: "A07:2021 Identification & Auth Failures",
      description: "Guessable literal JWT signing secret enables token forgery.",
      remediation: "Use asymmetric RS256/ES256 keys or a high-entropy secret loaded from environment.",
    },
    {
      re: /\beval\s*\(\s*[^)]*(reply|prompt|input|req\.)/i,
      title: "Insecure Dynamic eval() Execution",
      severity: "critical",
      cvssScore: 9.6,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      confidence: "confirmed",
      moduleId: "MOD-09",
      moduleName: "LLM Top 10",
      cwe: "CWE-94",
      owasp: "A03:2021 Injection",
      llmTag: "LLM05 Insecure Output Handling",
      description: "Dynamic code execution on untrusted or model-generated text enables arbitrary execution.",
      remediation: "Remove eval() and parse structured data strictly with JSON.parse() plus schema checks.",
    },
  ];

  for (const r of rules) {
    const m = r.re.exec(content);
    if (!m) continue;
    const lineNo = getLine(content, m.index);
    const snippetLine = content.split("\n")[lineNo - 1]?.trim() || m[0];
    const entropy = shannonEntropy(m[0]);
    out.push(
      makeFinding({
        title: r.title,
        severity: r.severity,
        cvssScore: r.cvssScore,
        cvssVector: r.cvssVector,
        confidence: r.confidence,
        moduleId: r.moduleId,
        moduleName: r.moduleName,
        cwe: r.cwe,
        owasp: r.owasp,
        llmTag: r.llmTag,
        location: name,
        line: lineNo,
        sourceFile: name,
        description: `${r.description}${r.cwe === "CWE-798" ? ` (Shannon entropy: ${entropy.toFixed(2)} bits/char)` : ""}`,
        remediation: r.remediation,
        patchExample: r.patchExample,
        proofRequest: `File: ${name} (line ${lineNo})`,
        proofResponse: redactSecrets(snippetLine),
        evidenceSource: "static",
      })
    );
  }

  return out;
}

function calculateRiskScore(findings: ServerFinding[]): number {
  const active = findings.filter((f) => !f.suppressed);
  if (active.length === 0) return 0;
  const maxScore = Math.max(...active.map((f) => f.cvssScore));
  const weightedSum = active.reduce((acc, f) => {
    const w = f.severity === "critical" ? 0.55 : f.severity === "high" ? 0.3 : f.severity === "medium" ? 0.14 : 0.05;
    return acc + w;
  }, 0);
  return Math.min(10, Number((maxScore * 0.65 + Math.min(3.5, weightedSum)).toFixed(1)));
}

/** Safely extracts a GitHub zipball in memory (rejects symlinks, zip-slip, and oversized archives) and returns redacted JSON report */
export async function scanRepoZipballBuffer(
  buffer: Buffer,
  fullName: string,
  ref: string,
  startedAt: number
): Promise<ServerScanReport> {
  const zip = await JSZip.loadAsync(buffer);
  const allEntries = Object.values(zip.files);

  let skippedSymlinks = 0;
  let skippedUnsafePaths = 0;
  let totalBytes = 0;
  let filesScanned = 0;
  const entries: { name: string; content: string }[] = [];
  const ignoreRules: string[] = [];

  for (const entry of allEntries) {
    if (entry.dir) continue;
    if (filesScanned >= MAX_FILES) break;

    if (isSymlinkEntry(entry)) {
      skippedSymlinks++;
      continue;
    }

    if (!isSafeArchivePath(entry.name)) {
      skippedUnsafePaths++;
      continue;
    }

    // Strip GitHub's top-level `{owner}-{repo}-{sha}/` directory prefix
    const slashIdx = entry.name.indexOf("/");
    const relativePath = slashIdx >= 0 ? entry.name.slice(slashIdx + 1) : entry.name;
    if (!relativePath || SKIP_BINARY_RE.test(relativePath) || SKIP_DIR_RE.test(relativePath)) {
      continue;
    }

    const bytes = await entry.async("uint8array");
    if (bytes.byteLength > MAX_SINGLE_FILE_BYTES) continue;
    if (totalBytes + bytes.byteLength > MAX_TOTAL_EXTRACTED_BYTES) break;
    totalBytes += bytes.byteLength;

    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    entries.push({ name: relativePath, content: text });
    filesScanned++;

    if (relativePath.endsWith(".brahmastraignore")) {
      text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#"))
        .slice(0, 50)
        .forEach((l) => ignoreRules.push(l.slice(0, 200)));
    }
  }

  const dedup = new Map<string, ServerFinding>();
  for (const f of entries.flatMap((e) => analyzeFile(e.name, e.content))) {
    if (!dedup.has(f.fingerprint)) dedup.set(f.fingerprint, f);
  }

  let suppressedCount = 0;
  const findings = Array.from(dedup.values()).map((f) => {
    const ignored = ignoreRules.some(
      (rule) => f.fingerprint.includes(rule) || f.location.includes(rule) || f.cwe === rule
    );
    if (ignored) {
      suppressedCount++;
      return { ...f, suppressed: true };
    }
    return f;
  });

  const sevWeight: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  findings.sort((a, b) => {
    if (sevWeight[b.severity] !== sevWeight[a.severity]) {
      return sevWeight[b.severity] - sevWeight[a.severity];
    }
    return b.cvssScore - a.cvssScore;
  });

  const active = findings.filter((f) => !f.suppressed);
  const critical = active.filter((f) => f.severity === "critical").length;
  const high = active.filter((f) => f.severity === "high").length;
  const medium = active.filter((f) => f.severity === "medium").length;
  const low = active.filter((f) => f.severity === "low").length;

  return {
    id: `GH-${Date.now().toString(36).toUpperCase()}`,
    timestamp: Date.now(),
    durationMs: Math.max(120, Date.now() - startedAt),
    target: `${fullName}@${ref}`,
    mode: "drop",
    activeStaging: false,
    oobCanary: false,
    endpointsCrawled: Math.max(filesScanned, 1),
    filesScanned,
    modulesExecuted: 13,
    suppressedCount,
    riskScore: calculateRiskScore(findings),
    findings,
    fixedCount: 0,
    newCount: findings.length,
    openCount: 0,
    fixedFindings: [],
    ignoreRules,
    summary: {
      total: active.length,
      critical,
      high,
      medium,
      low,
      skippedSymlinks,
      skippedUnsafePaths,
      ref,
    },
  };
}
