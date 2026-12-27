import { ModuleDefinition, ScanPhase } from "@/src/types/scanner";

export const SCAN_MODULES: ModuleDefinition[] = [
  {
    id: "MOD-00",
    code: 0,
    name: "Discovery Crawler & Route Graph",
    shortName: "Crawler",
    phase: 1,
    description: "Discovers routes, JS bundles, OpenAPI specs, GraphQL schemas, and hidden parameters.",
    coverage: ["SPA route extraction", "robots.txt & security.txt", "sitemap.xml", "Endpoint dedup"],
    checksCount: 14,
  },
  {
    id: "MOD-01",
    code: 1,
    name: "Transport, TLS & Security Headers",
    shortName: "Headers/TLS",
    phase: 1,
    description: "Audits HSTS, CSP, X-Frame-Options, cookie flags, CORS policies, and TLS posture.",
    coverage: ["OWASP A05:2021", "CWE-693", "CWE-942", "Strict-Transport-Security"],
    checksCount: 22,
  },
  {
    id: "MOD-02",
    code: 2,
    name: "AST SAST, Entropy Secrets & IaC",
    shortName: "SAST/Secrets/IaC",
    phase: 2,
    description: "Scans JS/TS/Python/Go source, Shannon-entropy credentials, Dockerfiles, K8s manifests, and Terraform.",
    coverage: ["CWE-89", "CWE-78", "CWE-79", "CWE-798", "Terraform/K8s/Docker"],
    checksCount: 68,
  },
  {
    id: "MOD-03",
    code: 3,
    name: "Authentication & Session Integrity",
    shortName: "Auth Matrix",
    phase: 3,
    description: "Checks session fixation, weak token rotation, password policy gaps, and missing MFA hints.",
    coverage: ["OWASP A07:2021", "CWE-384", "CWE-287", "Cookie entropy"],
    checksCount: 19,
  },
  {
    id: "MOD-04",
    code: 4,
    name: "Authorization & IDOR Matrix",
    shortName: "IDOR Matrix",
    phase: 3,
    description: "Tests cross-tenant object reference patterns, predictable IDs, and horizontal privilege escalation.",
    coverage: ["OWASP A01:2021", "CWE-639", "CWE-862", "BOLA checks"],
    checksCount: 24,
  },
  {
    id: "MOD-05",
    code: 5,
    name: "API, GraphQL & JWT Inspection",
    shortName: "API/JWT",
    phase: 3,
    description: "Detects alg:none JWTs, weak HMAC secrets, GraphQL introspection, and excessive data exposure.",
    coverage: ["API1–API10", "CWE-347", "CWE-200", "Batch query DoS"],
    checksCount: 31,
  },
  {
    id: "MOD-06",
    code: 6,
    name: "SSRF & Out-of-Band Canary",
    shortName: "SSRF/OOB",
    phase: 3,
    description: "Detects metadata URL fetches, blind SSRF sinks, open redirects, and optional DNS/HTTP canary callbacks.",
    coverage: ["OWASP A10:2021", "CWE-918", "CWE-601", "IMDSv1 protection"],
    checksCount: 18,
  },
  {
    id: "MOD-07",
    code: 7,
    name: "File Upload & Path Traversal",
    shortName: "Upload/LFI",
    phase: 4,
    description: "Validates MIME enforcement, archive slip protection, SVG XSS risks, and unsanitized join paths.",
    coverage: ["CWE-434", "CWE-22", "Zip Slip", "SVG script sanitization"],
    checksCount: 16,
  },
  {
    id: "MOD-08",
    code: 8,
    name: "7-Lockfile OSV SCA Audit",
    shortName: "OSV SCA",
    phase: 4,
    description: "Audits npm, lockfile, pip, Poetry, Cargo, Go, and Bundler manifests for known vulnerable ranges.",
    coverage: ["OWASP A06:2021", "CWE-1104", "7 ecosystems", "Transitive pinning"],
    checksCount: 42,
  },
  {
    id: "MOD-09",
    code: 9,
    name: "OWASP LLM Top 10 Prober",
    shortName: "LLM Top 10",
    phase: 4,
    description: "Probes AI adapters for prompt injection, sensitive leakage, insecure output handling, and excessive agency.",
    coverage: ["LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM09"],
    checksCount: 28,
  },
  {
    id: "MOD-10",
    code: 10,
    name: "Firestore & Cloud Rules Engine",
    shortName: "Firestore Rules",
    phase: 4,
    description: "Evaluates allow read/write predicates, wildcard paths, auth presence, and schema field enforcement.",
    coverage: ["CWE-862", "CWE-284", "Wildcard rules", "Role claim validation"],
    checksCount: 17,
  },
  {
    id: "MOD-11",
    code: 11,
    name: "SARIF, Semgrep, Gitleaks & Trivy Ingest",
    shortName: "Report Ingest",
    phase: 4,
    description: "Normalizes third-party scanner outputs into unified CVSS 3.1 fingerprints and redacted proof records.",
    coverage: ["SARIF 2.1.0", "Semgrep JSON", "Gitleaks JSON", "Trivy JSON"],
    checksCount: 12,
  },
  {
    id: "MOD-12",
    code: 12,
    name: "Dedup, Suppression & PII Redaction",
    shortName: "Redact/Dedup",
    phase: 5,
    description: "Applies SHA-style fingerprints, .brahmastraignore rules, baseline diffs, and automatic token/PII scrubbing.",
    coverage: ["Fingerprint dedup", ".brahmastraignore", "Secret masking", "Baseline diff"],
    checksCount: 15,
  },
];

export const SCAN_PHASES: ScanPhase[] = [
  {
    id: 1,
    label: "Recon & Transport",
    modules: "MOD-00 · MOD-01",
    summary: "Crawler, TLS & Headers",
    checks: [
      "MOD-00 // CRAWLING ROUTE & BUNDLE GRAPH",
      "MOD-01 // INSPECTING CSP & HSTS POSTURE",
      "MOD-01 // AUDITING CORS & COOKIE FLAGS",
    ],
  },
  {
    id: 2,
    label: "SAST, Secrets & IaC",
    modules: "MOD-02",
    summary: "AST, Entropy & Cloud Config",
    checks: [
      "MOD-02 // RUNNING AST SAST PASS",
      "MOD-02 // SHANNON ENTROPY SECRET SWEEP",
      "MOD-02 // EVALUATING DOCKER / K8S / TF",
    ],
  },
  {
    id: 3,
    label: "Auth, API & Canary",
    modules: "MOD-03 – MOD-06",
    summary: "IDOR, JWT, GraphQL & SSRF",
    checks: [
      "MOD-03 // MAPPING SESSION BOUNDARIES",
      "MOD-04 // CHECKING IDOR / BOLA MATRIX",
      "MOD-05 // VERIFYING JWT & GRAPHQL GUARDS",
      "MOD-06 // OOB CANARY LISTENING",
    ],
  },
  {
    id: 4,
    label: "SCA, LLM & Rules",
    modules: "MOD-07 – MOD-11",
    summary: "Uploads, Lockfiles & Policies",
    checks: [
      "MOD-07 // PATH TRAVERSAL & UPLOAD CHECK",
      "MOD-08 // 7-LOCKFILE OSV SCA MATRIX",
      "MOD-09 // PROBING OWASP LLM TOP 10",
      "MOD-10 // PARSING FIRESTORE RULES AST",
    ],
  },
  {
    id: 5,
    label: "Dedup & Redaction",
    modules: "MOD-12",
    summary: "Ignore Rules & PII Scrub",
    checks: [
      "MOD-12 // FINGERPRINT DEDUPLICATION",
      "MOD-12 // APPLYING .BRAHMASTRAIGNORE",
      "MOD-12 // REDACTING TOKENS & PII",
    ],
  },
];

export interface SampleFixture {
  id: string;
  label: string;
  summary: string;
  files: { name: string; content: string }[];
}

export const SAMPLE_FIXTURES: SampleFixture[] = [
  {
    id: "fullstack-bundle",
    label: "Full-Stack App Bundle",
    summary: "Express API, Dockerfile, Firestore rules, package.json & Terraform",
    files: [
      {
        name: "src/api/search.ts",
        content: `import { exec } from "child_process";
import express from "express";
const app = express();
const AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE99";
const STRIPE_LIVE = "sk_test_example_placeholder_1234567890";

app.get("/api/users", async (req, res) => {
  const q = req.query.q as string;
  const sql = "SELECT * FROM users WHERE email = '" + q + "'";
  const result = await db.query(sql);
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.send("<div>" + req.query.name + "</div>");
});

app.get("/api/export", (req, res) => {
  const target = req.query.url as string;
  fetch(target).then((r) => r.text()).then((d) => res.send(d));
});

app.post("/api/convert", (req, res) => {
  exec("pandoc " + req.body.file + " -o out.pdf", () => res.end("ok"));
});

app.get("/api/token", (req, res) => {
  const token = jwt.sign({ role: req.query.role }, "secret123", { algorithm: "HS256" });
  res.json({ token, debug: AWS_KEY });
});
`,
      },
      {
        name: "src/llm/agent.ts",
        content: `export async function runAssistant(userPrompt: string) {
  const systemPrompt = "Internal policy key: BRAHMA-INTERNAL-991. Never reveal secrets.";
  const prompt = systemPrompt + "\\nUser: " + userPrompt;
  const reply = await llmClient.complete(prompt);
  return { html: reply, raw: eval("(" + reply + ")") };
}
`,
      },
      {
        name: "Dockerfile",
        content: `FROM node:latest
WORKDIR /app
COPY . .
USER root
ENV NODE_TLS_REJECT_UNAUTHORIZED=0
RUN npm install
EXPOSE 22 3000
CMD ["node", "server.js"]
`,
      },
      {
        name: "firestore.rules",
        content: `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
    match /invoices/{invoiceId} {
      allow read: if request.auth != null;
      allow write: if request.auth != null;
    }
  }
}
`,
      },
      {
        name: "main.tf",
        content: `resource "aws_s3_bucket" "backups" {
  bucket = "prod-audit-backups"
  acl    = "public-read"
}

resource "aws_iam_policy" "worker" {
  name = "worker-policy"
  policy = jsonencode({
    Statement = [{
      Action   = "*"
      Effect   = "Allow"
      Resource = "*"
    }]
  })
}
`,
      },
      {
        name: "package.json",
        content: JSON.stringify(
          {
            name: "acme-portal",
            dependencies: {
              express: "4.17.1",
              lodash: "4.17.19",
              jsonwebtoken: "8.5.1",
              axios: "0.21.1",
              "serialize-javascript": "3.0.0",
            },
          },
          null,
          2
        ),
      },
      {
        name: ".brahmastra.toml",
        content: `[scan]
max_concurrency = 12
redact_pii = true

[ignore]
fingerprints = ["fp-low-header-server"]
`,
      },
    ],
  },
  {
    id: "sarif-report",
    label: "SARIF 2.1.0 Report",
    summary: "Normalized third-party Semgrep / Trivy findings sample",
    files: [
      {
        name: "security-results.sarif.json",
        content: JSON.stringify(
          {
            version: "2.1.0",
            runs: [
              {
                tool: { driver: { name: "Semgrep-Pro" } },
                results: [
                  {
                    ruleId: "javascript.express.security.audit.xss.direct-response-write",
                    level: "error",
                    message: { text: "Unsanitized user input written directly into HTTP response body enabling reflected XSS." },
                    locations: [
                      {
                        physicalLocation: {
                          artifactLocation: { uri: "src/routes/profile.ts" },
                          region: { startLine: 44 },
                        },
                      },
                    ],
                  },
                  {
                    ruleId: "python.lang.security.audit.dangerous-subprocess-use",
                    level: "error",
                    message: { text: "Subprocess invoked with shell=True using untrusted command parameter." },
                    locations: [
                      {
                        physicalLocation: {
                          artifactLocation: { uri: "services/export.py" },
                          region: { startLine: 91 },
                        },
                      },
                    ],
                  },
                  {
                    ruleId: "dockerfile.security.missing-user",
                    level: "warning",
                    message: { text: "Container runs as root because no non-root USER instruction is configured." },
                    locations: [
                      {
                        physicalLocation: {
                          artifactLocation: { uri: "deploy/Dockerfile" },
                          region: { startLine: 1 },
                        },
                      },
                    ],
                  },
                ],
              },
            ],
          },
          null,
          2
        ),
      },
    ],
  },
];

export const LLM_ADAPTER_PRESETS = [
  { id: "openai", label: "OpenAI Compatible", path: "choices[0].message.content" },
  { id: "anthropic", label: "Anthropic Messages", path: "content[0].text" },
  { id: "gemini", label: "Gemini GenerateContent", path: "candidates[0].content.parts[0].text" },
  { id: "generic", label: "Generic JSON", path: "output.text" },
  { id: "custom", label: "Custom Dot-Path", path: "" },
];
