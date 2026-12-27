<div align="center">

# Brahmastra

**Full-Spectrum, Defensive, Rule-Based Vulnerability Scanner**

Web Apps · APIs / GraphQL / JWT · Two-Account IDOR/BOLA · Multi-Language Taint SAST · IaC Attack Paths · Supply-Chain Reachability · AI/LLM Security · Firestore Rules

[![CI](https://github.com/mohit-sh7/brahmastra/actions/workflows/ci.yml/badge.svg)](https://github.com/mohit-sh7/brahmastra/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/runtime-stdlib%20fallback-blue)](#installation)
[![Standards](https://img.shields.io/badge/standards-OWASP%20%7C%20CWE%20%7C%20CVSS%203.1%20%7C%20LLM%20Top%2010-orange)](#output-schema--reporting)

[**Quick Start**](#quick-start) · [**Modules**](#feature-matrix-modules-012) · [**Architecture**](#architecture) · [**Safety & Hardening**](#safety-invariants--security-hardening) · [**Benchmarks**](#benchmarks) · [**AI Agent Guide**](#guide-for-ai-agents--coding-assistants)

<br>

![Brahmastra Demo](assets/demo.gif)

</div>

---

## Highlights

- **Zero-dependency runtime:** Runs out-of-the-box on Python 3.11+ stdlib (`asyncio` + `urllib.request`); automatically uses `httpx`, `tree-sitter`, and `playwright` when installed.
- **Deep two-account IDOR/BOLA edge:** Structural JSON diffing, crawled ID route discovery, active `GET`/`PATCH` matrices, and automatic cleanup callbacks — verified on our hand-labeled benchmark lab (**8/10 hits, 3/3 confirmed IDOR/BOLA, 0/3 decoy false positives**).
- **Multi-language taint SAST & CVE reachability:** Tracks untrusted sources → sanitizers → sinks across Python (AST) and JS/TS/Go/Java/PHP (lexical), builds a cross-file import/call graph, and annotates OSV CVEs with **reachability**, **CISA KEV**, and **EPSS**.
- **Differential DAST & multi-protocol OOB:** JS bundle route/API extraction, boolean-differential blind SQLi, jitter-adjusted timing deltas, capped concurrent coupon race-condition bursts, and a self-hosted **HTTP + DNS + SMTP** canary server.
- **Graph-based IaC chaining & Firestore Rules verification:** Escalates chained misconfigurations (`public ingress → privileged workload → wildcard IAM`), and tests Firebase Firestore Security Rules in a loopback emulator (`demo-` projects only) with **verified** snippet suggestions.
- **CI-ready, proof-backed & redacted reports:** Exports **JSON**, **SARIF 2.1.0**, **Markdown**, and **HTML** with `confidence` levels, redacted proofs, dynamic code-fence escaping, historical diffing, and `--ci --fail-on <SEVERITY>` gating.

> **Links:** [`examples/sample_report.md`](backend/examples/sample_report.md) · [`examples/sample_report.json`](backend/examples/sample_report.json) · [`benchmarks/RESULTS.md`](backend/benchmarks/RESULTS.md) · [`benchmarks/README.md`](backend/benchmarks/README.md) · [`.github/workflows/ci.yml`](.github/workflows/ci.yml) · [`LICENSE`](LICENSE)

---

## Feature Matrix (Modules 0–12)

| Module | File | Capabilities | Default Mode |
| :--- | :--- | :--- | :--- |
| **0 · Crawler** | [`mod0_crawler.py`](backend/scanner/checks/mod0_crawler.py) | BFS HTML crawler, form/CSRF extraction, SQLite resume, JS bundle route/param extraction (`/api/*`, `/graphql`, `/openapi.json`), optional Playwright SPA hook | Passive |
| **1 · Web & Injection** | [`mod1_headers_tls.py`](backend/scanner/checks/mod1_headers_tls.py)<br>[`mod1_exposure_methods.py`](backend/scanner/checks/mod1_exposure_methods.py)<br>[`mod1_injection_probes.py`](backend/scanner/checks/mod1_injection_probes.py) | HTTPS/TLS, HSTS/CSP/XFO/XCTO/Referrer, cookies, CORS, sensitive files (no raw body snippets stored), directory listing, risky methods, open redirect, Host header, XSS/SQLi/traversal/CMDi, **boolean-differential blind SQLi**, jitter-adjusted timing delta, optional Playwright DOM XSS hook | Passive (benign probes) |
| **2 · Source, Taint & IaC** | [`mod2_source_scan.py`](backend/scanner/checks/mod2_source_scan.py)<br>[`mod2_ast_sast.py`](backend/scanner/checks/mod2_ast_sast.py)<br>[`mod2_git_secrets.py`](backend/scanner/checks/mod2_git_secrets.py)<br>[`mod2_iac_scan.py`](backend/scanner/checks/mod2_iac_scan.py)<br>[`taint.py`](backend/scanner/taint.py) | Regex secrets, `.env`/`.git` exposure check, unpinned deps, Python AST SAST, **Source → Sanitizer → Sink taint tracking** (Python + JS/TS/Go/Java/PHP, optional `tree-sitter` hook), Shannon entropy, hardened git history scan, opt-in read-only **secret liveness verifier** (Slack/GitHub), Dockerfile/K8s/Terraform + **IaC attack-path chaining** | Passive (git history opt-in) |
| **3 · Rate-Limit** | [`mod3_rate_limit.py`](backend/scanner/checks/mod3_rate_limit.py) | Throttled, capped login lockout / CAPTCHA / rate-limit check (never guesses real passwords) | Opt-in (`--test-brute-force`) |
| **4 · Auth & Session** | [`mod4_auth_session.py`](backend/scanner/checks/mod4_auth_session.py) | Two-account IDOR/BOLA (structural JSON diff), privilege escalation, logout invalidation, auto-login (`env:VAR`), synthetic CRUD lifecycle + cleanup | Passive / `--active-mode` |
| **5 · API Security** | [`mod5_api_security.py`](backend/scanner/checks/mod5_api_security.py) | OpenAPI discovery & unauth probes, GraphQL introspection / depth / batching, JWT analysis (`alg:none`, expiry, weak secrets), mass assignment | Passive |
| **6 · SSRF** | [`mod6_ssrf.py`](backend/scanner/checks/mod6_ssrf.py) | Per-probe unique OOB canary tokens, structural rejection + baseline diff filtering on URL/webhook params | Passive / `--oob` |
| **7 · File Upload** | [`mod7_file_upload.py`](backend/scanner/checks/mod7_file_upload.py) | Benign marker upload validation, extension/MIME mismatch, active inline-serve & cleanup lifecycle | `--active-mode` |
| **8 · Supply Chain & Infra** | [`mod8_deps_infra.py`](backend/scanner/checks/mod8_deps_infra.py) | 7 lockfiles (`requirements.txt`, `poetry.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`), OSV batch + detail lookup, offline advisory DB, **import-graph CVE reachability**, **CISA KEV & EPSS enrichment**, TLS/cipher grading, dangling CNAME | Offline / `--osv-online` / `--check-dns` |
| **9 · Business Logic** | [`mod9_business_logic.py`](backend/scanner/checks/mod9_business_logic.py) | Guided manual checklist from discovered routes, active negative-quantity & duplicate-coupon checks, **capped 5-request concurrent coupon race-condition burst** | Checklist / `--active-mode` |
| **10 · AI / LLM Security** | [`mod10_llm_security.py`](backend/scanner/checks/mod10_llm_security.py) | OWASP LLM Top 10 probes (direct/indirect injection, system-prompt leakage, jailbreaks, tool-call guardrails, insecure output), JSON dot-path adapters, multi-turn check | Opt-in (`--test-ai-endpoint`) |
| **11 · Custom Rules** | [`mod11_custom_rules.py`](backend/scanner/checks/mod11_custom_rules.py) | Declarative JSON rules (status, body, regex, headers) with 2 MB file size cap | Opt-in (`--rules-file`) |
| **12 · Firestore Rules** | [`mod12_firestore_rules.py`](backend/scanner/checks/mod12_firestore_rules.py) | Loopback emulator-only (`demo-` project ID) cross-user read/list/create/update/delete matrix, `create` + `update` protected-field escalation, filtered `:runQuery` owner list check, targeted snippet fix re-verified against **all** checks | Opt-in (`--firestore-rules` + `--rules-config`) |

---

## Quick Start

### Installation

```bash
# Works offline with zero external dependencies (Python 3.11+)
python3 cli.py --help

# Optional: install httpx and dev tools
pip install -e ".[dev]"
```

### Run the Docker Demo

```bash
docker compose up --build
```

Runs [`demo/vulnerable_app.py`](backend/demo/vulnerable_app.py) (host port bound strictly to `127.0.0.1:8080:8080`) and scans it with Brahmastra running as a non-root container user.

### Run the Test Suite

```bash
python3 -m unittest discover -s tests -v
```

---

## Common Workflows

### 1. Full Authenticated + AI Scan with CI Gate
```bash
python3 cli.py \
  --url http://localhost:8080 \
  --confirm-ownership \
  --session-cookie "session=user_a" \
  --session-cookie-b "session=user_b" \
  --test-ai-endpoint http://localhost:8080/api/ai/chat \
  --out report.json \
  --ci \
  --fail-on HIGH
```

### 2. Active Staging Scan (Crawler + OOB Canary + Auto-Login + SARIF)
```bash
export TEST_A="alice:testpass"
export TEST_B="bob:testpass"

python3 cli.py \
  --url https://staging.example.com \
  --confirm-ownership \
  --active-mode \
  --scope-host staging.example.com \
  --oob \
  --state-db crawl.db \
  --login-url https://staging.example.com/login \
  --login-creds-a env:TEST_A \
  --login-creds-b env:TEST_B \
  --crud-create-url https://staging.example.com/api/notes \
  --out report.sarif
```

### 3. Static Source, Taint, Secrets, IaC & Dependency Scan
```bash
python3 cli.py \
  --source . \
  --scan-git-history \
  --osv-online \
  --import-report trivy.json \
  --out report.md
```

### 3b. Direct GitHub Repository Scan (Public & Private)
Read and scan any public or private GitHub repo directly via the GitHub API tarball endpoint (no local clone required; always requires `--confirm-ownership`, extracts safely into a temporary directory with symlink/zip-slip/size caps, and deletes it automatically on exit):
```bash
export GITHUB_TOKEN="ghp_your_read_only_token"   # optional for public repos; required for private

python3 cli.py \
  --github-repo owner/repo \
  --github-ref main \
  --github-token env:GITHUB_TOKEN \
  --confirm-ownership \
  --out github_report.json
```

### 3c. GitHub MCP Connector (`mcp_server.py`)
Run Brahmastra as a **zero-dependency stdio MCP server** so any MCP client (Antigravity, Claude Desktop, Cursor, VS Code) can list, read (redacted by default), and scan your public & private GitHub repositories using `GITHUB_TOKEN`/`GH_TOKEN`:
```json
{
  "mcpServers": {
    "brahmastra-github": {
      "command": "python3",
      "args": ["/path/to/brahmastra/mcp_server.py"],
      "env": {
        "GITHUB_TOKEN": "ghp_your_read_only_token"
      }
    }
  }
}
```
Exposed tools: `github_list_repos`, `github_get_repo`, `github_read_file` (redacted by default), and `github_scan_repo` (requires `confirm_ownership: true`).

### 4. Historical Diff Between Two Scans
```bash
python3 cli.py \
  --url https://staging.example.com \
  --confirm-ownership \
  --diff-against baseline.json \
  --out current.json
```

### 5. Firestore Security Rules Testing (Module 12, Emulator-Only)

Module 12 loads your rules into a **local Firestore Emulator** (`demo-` project ID only), seeds a document owned by Alice using the emulator owner token, and tests `get`, `list`, `create`, `update`, and `delete` as **Bob** and **anonymous**. It also checks whether Alice can set or mutate `protected_fields` (such as `role` or `paid`) on **both `create` and `update`**, and verifies Alice's legitimate access still works (using a filtered `:runQuery` for `owner_field` rules). If flaws are found, it writes a **targeted rule snippet** for only the failing collections to a **new** `.fixed.rules` file (never overwriting your file), loads it into the emulator, and re-runs **all** checks — marking it `"verified"` only if every attack fails and owner access still works.

```bash
firebase emulators:exec --only firestore --project demo-brahmastra \
  "python3 cli.py \
    --firestore-rules examples/firestore/vulnerable/firestore.rules \
    --rules-config examples/firestore/vulnerable/rules.toml \
    --out firestore_report.json"
```

<details>
<summary><strong>Module 12 Limitations</strong></summary>

- Runs strictly against a **loopback Firestore Emulator** (`127.0.0.1`, `localhost`, `::1`) and a `demo-` project ID; exits with code `2` otherwise.
- The generated `.fixed.rules` output is a **targeted snippet for failing collections only** — merge only those `match` blocks manually into your existing rules file so you do not drop other collections, helper functions, or custom field validations.
- Does not perform arbitrary AST rewrites of complex custom helper functions, `get()`/`exists()` cross-document lookups, custom JWT claims, or Cloud Storage rules.
- Does not model compound Firestore queries, batched writes, or transactions.
- Real-emulator integration tests run in the `firestore-emulator` CI job ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) on Java 25 with pinned `firebase-tools`; offline environments skip `tests/test_firestore_rules_emulator.py` unless `FIRESTORE_EMULATOR_HOST` is set.

</details>

---

## Architecture

```mermaid
flowchart LR
  CLI["cli.py / .brahmastra.toml"] --> Gate["CLI Ownership Gate\n(--confirm-ownership)"]
  Gate --> OOB["Optional OobCanaryServer\n(HTTP + DNS + SMTP)"]
  Gate --> Engine["ScanEngine\n(allowlisted plugins)"]
  Engine --> Crawl["Mod 0: Crawler\n(BFS + JS routes + SQLite)"]
  Crawl --> Active["Mods 1–12\n(Web · Taint · Auth · API · SSRF · IaC · AI · Rules)"]
  Active --> Adapters["External Adapters\n(SARIF / Semgrep / Gitleaks / Trivy)"]
  Adapters --> Dedup["Fingerprint Dedup\n+ Explicit --ignore-file"]
  Dedup --> Report["Redacted & Escaped Reports\n(JSON · SARIF · MD · HTML)"]
  Report --> CI["CI Gate Exit Code\n(0 pass · 1 fail · 2 config)"]
```

```text
brahmastra/
├── cli.py                           # CLI entrypoint, .brahmastra.toml loader, env: creds, CI gate
├── Dockerfile                       # Non-root container image (USER brahmastra)
├── docker-compose.yml               # Localhost-bound demo target + scanner runner
├── scanner/
│   ├── engine.py                    # Allowlisted plugin discovery, phased async execution, cleanup
│   ├── models.py                    # Finding, ScanContext, ScanResult, is_within_root, diffing
│   ├── standards.py                 # OWASP Top 10 (2021), CWE, CVSS 3.1, LLM Top 10 catalog
│   ├── http_client.py               # SafeAsyncClient (stream cap, idempotent retries, origin auth)
│   ├── oob.py                       # Self-hosted HTTP + UDP DNS + TCP SMTP canary server
│   ├── taint.py                     # Multi-language taint tracking & import/call graph
│   ├── state.py                     # SQLite ScanStateDB for resumable crawl state
│   ├── ignore.py                    # Explicit suppression engine (ID, fingerprint, glob)
│   ├── adapters.py                  # Size-capped SARIF / Semgrep / Gitleaks / Trivy importer
│   ├── reporter.py                  # Redacted JSON, SARIF 2.1.0, escaped Markdown, HTML exporters
│   └── checks/                      # Modular check plugins (base.py, mod0..mod12)
├── benchmarks/                      # Hand-verified BOLA/Web lab & ZAP comparison scripts
├── demo/                            # Intentionally vulnerable demo server (defaults to 127.0.0.1)
├── examples/                        # Sample reports & Firestore vulnerable/fixed examples
└── tests/                           # Unit, regression, hardening, v0.3 roadmap, & emulator tests
```

---

## Safety Invariants & Security Hardening

Brahmastra treats scanned source code, target servers, and their responses as **hostile**:

| Control | Implementation |
| :--- | :--- |
| **Explicit CLI authorization** | Live scans for **any** network target (including `--test-ai-endpoint` without `--url`) exit with code `2` unless `--confirm-ownership` is passed on the CLI; `--config` can never grant it. |
| **Strict plugin & ignore allowlists** | Unrecognized modules in `scanner/checks/` are skipped unless `--allow-custom-plugins` is passed on the CLI (ignored in `--config`). `.brahmastraignore` is **never** auto-loaded from the scanned repo; pass `--ignore-file` explicitly (suppressed count is reported). |
| **Symlink & git command isolation** | All source-scanning modules enforce `is_within_root()` so symlinks cannot escape `--source`. Git history scans pass `--no-textconv --no-ext-diff`, neutralize config overrides (`fsmonitor`, `pager`, `hooksPath`, `attributesFile`, filters), and strip dangerous env vars. |
| **HTTP client hardening** | Streams responses and stops at `max_response_bytes` (2 MB default), skips retries on non-idempotent methods (`POST`/`PATCH`), enforces `--scope-host`, and scopes `Authorization`/`Cookie` headers to exact `scheme://host:port` origins. |
| **Report redaction & escaping** | `redact_sensitive_text()` strips private keys, cloud/API tokens, JWTs, `Authorization`/`Cookie`/`Set-Cookie`, prefixed/suffixed env keys (`DB_PASSWORD=`, `APP_SECRET_KEY=`), quoted JSON keys, connection URL passwords, emails, SSNs, and phone numbers across **JSON, SARIF, Markdown, and HTML** (including `target`, `checklist`, and nested `metadata`). Exposed sensitive-file checks store metadata only — never raw file bodies. Markdown output escapes target-controlled text and uses dynamic-length code fences. |
| **Bounded parsing & ReDoS guards** | External report imports (10 MB) and custom rules JSON (2 MB) enforce size caps. Error-signature regexes use bounded non-greedy matching. |
| **Infrastructure hardening** | Demo binds to `127.0.0.1` by default (host port `127.0.0.1:8080:8080` in Compose), Dockerfile runs as non-root `USER brahmastra`, GitHub Actions use `permissions: contents: read`, commit-SHA pinning, and pinned `firebase-tools`. |

---

## Benchmarks

See [`benchmarks/RESULTS.md`](backend/benchmarks/RESULTS.md) for the hand-verified BOLA/Web lab results and [`benchmarks/README.md`](backend/benchmarks/README.md) for live OWASP Juice Shop / DVWA vs. OWASP ZAP comparison commands.

- **BOLA/Web lab:** **8/10 hits · 3/3 confirmed IDOR/BOLA · 2/10 misses · 0/3 decoy false positives**

---

## Configuration Files

### `.brahmastra.toml` (`--config`)
```toml
url = "https://staging.example.com"
# NOTE: confirm_ownership and allow_custom_plugins are intentionally ignored in --config;
# pass them explicitly on the CLI when needed.
active_mode = true
scope_hosts = ["staging.example.com"]
state_db = "crawl.db"
osv_online = true
ignore_file = "/path/to/trusted.brahmastraignore"
```

### `.brahmastraignore` (`--ignore-file`)
Supports exact check IDs, finding fingerprints, or `fnmatch` globs against finding IDs/targets. Suppressed counts appear in `executive_summary.suppressed_findings` and CLI stderr:
```text
# Ignore known test fixture
M2-AST-EVAL
tests/*
```

### AI Adapter Config (`--ai-config ai.json`)
Maps arbitrary LLM API request/response schemas using dot/index paths:
```json
{
  "message_field": "prompt",
  "context_field": "context",
  "history_field": "messages",
  "response_path": "choices.0.message.content"
}
```

### Declarative Custom Rules (`--rules-file rules.json`)
```json
[
  {
    "id": "CUSTOM-DEBUG-ENDPOINT",
    "title": "Debug endpoint exposed",
    "path": "/debug/vars",
    "match_status": 200,
    "match_regex": "cmdline|memstats",
    "header_contains": {"content-type": "application/json"},
    "severity": "MEDIUM",
    "cvss_score": 5.3
  }
]
```

---

## Output Schema & Reporting

Every finding carries a stable `fingerprint` (for diffing), `confidence`, `owasp_category`, `cwe_id`, `cvss_score`, `cvss_vector`, redacted proofs, and (for Module 10) `llm_category`:

```json
{
  "tool": "Brahmastra",
  "version": "0.2.0",
  "target": "http://127.0.0.1:8080",
  "modules_run": ["Crawler", "Module 1", "Module 4", "Module 5", "Module 10"],
  "executive_summary": {
    "total_findings": 12,
    "suppressed_findings": 0,
    "total_risk_score": 74.2,
    "counts_by_severity": {
      "CRITICAL": 0,
      "HIGH": 5,
      "MEDIUM": 5,
      "LOW": 1,
      "INFO": 1
    },
    "top_5_fix_first": []
  },
  "findings": [],
  "business_logic_checklist": [],
  "errors": []
}
```

---

## Guide for AI Agents & Coding Assistants

1. **Defensive & authorized only:** Never run live-target scans without `--confirm-ownership` on the CLI. Active checks (`--active-mode`) use only synthetic `brahmastra_test_*` records and attempt automatic cleanup.
2. **No exploit payloads or webshells:** Plugins use benign markers, error/differential heuristics, taint/AST/regex analysis, or self-hosted OOB canary tokens ([`scanner/oob.py`](backend/scanner/oob.py)).
3. **Adding a new check plugin:** Create `scanner/checks/mod_custom_example.py` subclassing `BaseCheck`. For built-in checks, add the module name to `BUILTIN_CHECK_MODULES` in [`scanner/engine.py`](backend/scanner/engine.py) (otherwise pass `--allow-custom-plugins` on the CLI).
4. **Canonical CLI contract:** Use `python3 cli.py`, parse `--out report.json` for programmatic triage or `--out report.sarif` for GitHub Code Scanning, and gate CI with `--ci --fail-on <INFO|LOW|MEDIUM|HIGH|CRITICAL>` (`0` = pass, `1` = threshold breached / Module 12 setup error, `2` = CLI/ownership/safety validation error).
5. **Verify every change:**
   ```bash
   python3 -m unittest discover -s tests -v
   ```

<details>
<summary><strong>Minimal Plugin Example</strong></summary>

```python
from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

class MyCustomCheck(BaseCheck):
    name = "my_custom_check"
    module = "Module 13"
    requires_live_target = True
    order = 85

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        resp = await client.get(ctx.target_url)
        if not resp.header("permissions-policy"):
            return [
                make_finding(
                    check_id="M13-HDR-PERM",
                    title="Missing Permissions-Policy header",
                    module=self.module,
                    target=ctx.target_url,
                    standard_key="missing_csp",
                    description="Permissions-Policy header is absent.",
                    remediation="Add a restrictive Permissions-Policy header.",
                    severity_override="LOW",
                    cvss_override=3.1,
                )
            ]
        return []
```

</details>
