# Brahmastra

> **Defensive, rule-based, full-spectrum self-service vulnerability scanner** covering web apps, source code, APIs/GraphQL/JWT, supply-chain dependencies, IaC, and AI/LLM endpoints — with OWASP Top 10 (2021), CWE, CVSS 3.1, and OWASP Top 10 for LLM Applications tagging.

```text
  Status:  v0.2.0 | License: MIT | Python >= 3.11 | CI: GitHub Actions
  Mode:    Passive/read-only by default | Opt-in --active-mode for staging
  Outputs: JSON | SARIF 2.1.0 | Markdown | HTML | Proof + Confidence Levels
  Edge:    Deep two-account IDOR/BOLA (structural JSON diff, GET/PATCH matrix, cleanup)
```

![Brahmastra Demo](assets/demo.gif)

- **Sample report:** [`examples/sample_report.md`](examples/sample_report.md) · [`examples/sample_report.json`](examples/sample_report.json)
- **Docker demo:** `docker compose up --build` (runs [`demo/vulnerable_app.py`](demo/vulnerable_app.py) + Brahmastra)
- **Benchmarks:** [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) (hand-verified BOLA/Web lab: **8/10 hits, 3/3 confirmed IDOR/BOLA, 2/10 misses, 0/3 decoy FPs**; live Juice Shop / DVWA vs ZAP commands in [`benchmarks/README.md`](benchmarks/README.md))
- **License:** [MIT](LICENSE) · **CI:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml)

---

## Quick Orientation for AI Agents & Coding Assistants

If you are an **AI agent** reading this repository to run scans, triage findings, extend checks, or integrate Brahmastra into a CI/CD pipeline:

1. **Read-only by default, strictly defensive:** Never run live-target scans without `--confirm-ownership`. Active staging checks (`--active-mode`) use only synthetic `brahmastra_test_*` records and attempt automatic cleanup.
2. **Do not invent exploit payloads or webshells:** All plugins in `scanner/checks/` use benign markers, error heuristics, static AST/regex analysis, or self-hosted OOB canary tokens (`scanner/oob.py`).
3. **One plugin = one file in `scanner/checks/`:** Subclass `BaseCheck` from `scanner/checks/base.py`. `ScanEngine` auto-discovers every non-abstract subclass sorted by `order` — no central registry edits required.
4. **Canonical CLI contract:** Use `python3 cli.py` (works offline with stdlib fallback, or automatically uses `httpx` when installed). Parse `--out report.json` for programmatic triage or `--out report.sarif` for GitHub Code Scanning.
5. **Verify every change with one command:**
   ```bash
   python3 -m unittest discover -s tests -v
   ```
6. **Non-interactive CI gating:** Use `--ci --fail-on <INFO|LOW|MEDIUM|HIGH|CRITICAL>`. Exit code `0` = pass, `1` = threshold breached, `2` = CLI/ownership validation error.

---

## Architecture

```text
brahmastra/
├── cli.py                           # CLI entrypoint, .brahmastra.toml loader, env: creds, CI gate
├── pyproject.toml                   # Packaging metadata (py-modules = ["cli"])
├── scanner/
│   ├── engine.py                    # Auto-discovery, phased async execution, dedup, ignore filtering
│   ├── models.py                    # Finding, ScanContext, ScanResult, ExecutiveSummary, diffing
│   ├── standards.py                 # OWASP Top 10 (2021), CWE, CVSS 3.1 vectors, LLM Top 10 catalog
│   ├── http_client.py               # SafeAsyncClient (httpx primary, stdlib asyncio fallback, scope, retries, size cap)
│   ├── oob.py                       # Self-hosted ephemeral HTTP canary server for blind SSRF/webhooks
│   ├── state.py                     # SQLite ScanStateDB for persistent/resumable crawl state
│   ├── ignore.py                    # .brahmastraignore suppression engine (ID, fingerprint, glob)
│   ├── adapters.py                  # Normalizes SARIF 2.1.0, Semgrep, Gitleaks, and Trivy JSON
│   ├── reporter.py                  # JSON, SARIF 2.1.0, Markdown, and HTML exporters
│   └── checks/
│       ├── base.py                  # BaseCheck abstract plugin interface
│       ├── mod0_crawler.py          # BFS HTML crawler + form/param extraction + optional Playwright SPA
│       ├── mod1_headers_tls.py      # HTTPS/TLS, HSTS/CSP/XFO/XCTO/Referrer, cookies, CORS, CSRF, errors
│       ├── mod1_exposure_methods.py # Sensitive files, directory listing, OPTIONS methods, redirect, Host header
│       ├── mod1_injection_probes.py # Benign XSS/SQLi/traversal/cmdi probes on baseline & crawled params
│       ├── mod2_source_scan.py      # Regex secrets, risky patterns, .env/.git root check, unpinned deps
│       ├── mod2_ast_sast.py         # Python AST analyzer with `# brahmastra: ignore` suppression
│       ├── mod2_git_secrets.py      # Shannon entropy secret detector + opt-in git history scan
│       ├── mod2_iac_scan.py         # Dockerfile, Kubernetes YAML, and Terraform checks
│       ├── mod3_rate_limit.py       # Opt-in throttled login lockout/CAPTCHA check (capped)
│       ├── mod4_auth_session.py     # IDOR/BOLA, priv-esc, logout invalidation, auto-login, CRUD matrix
│       ├── mod5_api_security.py     # OpenAPI discovery/unauth probe, GraphQL depth/batch/introspection, JWT, mass assign
│       ├── mod6_ssrf.py             # Baseline + crawled URL-param SSRF checks + OOB canary verification
│       ├── mod7_file_upload.py      # Benign marker upload checks + active inline-serve/delete lifecycle
│       ├── mod8_deps_infra.py       # 7 lockfiles, OSV batch+detail lookup, offline DB, TLS grading, DNS CNAME
│       ├── mod9_business_logic.py   # Guided manual checklist + active negative-qty / duplicate-coupon checks
│       ├── mod10_llm_security.py    # OWASP LLM Top 10 probes + JSON dot-path adapters + multi-turn check
│       └── mod11_custom_rules.py    # Declarative JSON rules (status, body, regex, headers)
└── tests/
    ├── test_brahmastra.py           # End-to-end Modules 1–10, ownership gate, reporting, diff, CLI
    ├── test_upgrades.py             # Ignore rules, SQLite, OOB, AST SAST, entropy/IaC, lockfiles, SARIF
    └── test_fixes.py                # Scope enforcement, dedup, Trivy adapter, auto-login, Module 10/11
```

### Execution Flow

```text
CLI / .brahmastra.toml
  -> Ownership Gate (--confirm-ownership required for --url)
  -> Optional OobCanaryServer (--oob)
  -> ScanEngine discovers scanner/checks/*.py
  -> Phase order: Crawler (5) -> Mod 1 (10–18) -> Mod 2 (20–23) -> Mod 3 (30)
                  -> Mod 4 (40) -> Mod 5 (45) -> Mod 6 (50) -> Mod 7 (55)
                  -> Mod 8 (60) -> Mod 10 (70) -> Mod 11 (80) -> Mod 9 (90)
  -> External Adapters (--import-report: SARIF / Semgrep / Gitleaks / Trivy)
  -> Fingerprint Deduplication -> .brahmastraignore Suppression
  -> Report Export (JSON / SARIF / MD / HTML) + Optional Diff -> CI Exit Code
```

---

## Safety Invariants (Non-Negotiable)

| Guarantee | Mechanism |
| :--- | :--- |
| Explicit authorization | Live scans for **any** network target (including `--test-ai-endpoint` without `--url`) fail with exit code `2` unless `--confirm-ownership` is passed on the CLI; `--config` cannot grant it. |
| Passive by default | State-modifying staging checks require `--active-mode`. |
| Synthetic data & cleanup | Active CRUD/upload/cart/coupon checks use `brahmastra_test_*` markers and issue cleanup `DELETE` requests. |
| Rate & resource caps | `SafeAsyncClient` enforces concurrency semaphore, RPS throttling, 2 MB response cap, and transient retry limits. |
| Strict scope allowlist | `--scope-host` blocks out-of-scope requests in `SafeAsyncClient` (OSV advisory queries bypass scope explicitly). |
| Opt-in sensitive probes | Login rate-limit (`--test-brute-force`), git history (`--scan-git-history`), DNS (`--check-dns`), and AI tests (`--test-ai-endpoint`) are off by default. |
| Secret hygiene | Credentials support environment variable indirection (`--login-creds-a env:USER_A_CREDS`). |

---

## Installation

Zero external packages are required to run in offline Python 3.11+ environments (`SafeAsyncClient` falls back to `asyncio` + `urllib.request`). For `httpx` and `pytest` support:

```bash
pip install -e ".[dev]"
```

---

## Common Workflows

### 1. Full Live + Authenticated + AI Scan (JSON + CI Gate)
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

### 3. Static Source, Secrets, IaC & Dependency Scan
```bash
python3 cli.py \
  --source . \
  --scan-git-history \
  --osv-online \
  --import-report trivy.json \
  --out report.md
```

### 4. Historical Diff Between Two Scans
```bash
python3 cli.py \
  --url https://staging.example.com \
  --confirm-ownership \
  --diff-against baseline.json \
  --out current.json
```

### 5. Firestore Security Rules Authorization Testing (Module 12, Emulator-Only)

In plain language: Module 12 loads your Firestore Security Rules into a **local Firestore Emulator** (`demo-` project ID only), seeds a sample document owned by Alice using the emulator owner token, and then tries five actions (`get`, `list`, `create`, `update`, `delete`) as **Bob** and as an **anonymous stranger**. It also checks whether Alice can set or tamper with locked-down `protected_fields` (like `role` or `paid`) on **both `create` and `update`**, and verifies that Alice's legitimate access still works (using a filtered `:runQuery` for `owner_field` rules). If it finds flaws, it writes a **targeted rule snippet** for only the failing collections to a **new** `.fixed.rules` file (never overwriting your file), loads it into the emulator, and re-runs **all** checks — marking it `"verified"` only if every attack fails and owner access still works.

```bash
firebase emulators:exec --only firestore --project demo-brahmastra \
  "python3 cli.py \
    --firestore-rules examples/firestore/vulnerable/firestore.rules \
    --rules-config examples/firestore/vulnerable/rules.toml \
    --out firestore_report.json"
```

**Module 12 Limitations:**
- Runs strictly against a **loopback Firestore Emulator** (`127.0.0.1`, `localhost`, `::1`) and a `demo-` project ID; exits with code `2` otherwise.
- The generated `.fixed.rules` output is a **targeted snippet for failing collections only** — merge only those `match` blocks manually into your existing rules file rather than replacing it wholesale, so you do not drop other collections, helper functions, or custom field validations.
- Does not perform arbitrary AST rewrites of complex custom helper functions, `get()`/`exists()` cross-document lookups, custom JWT claims, or Cloud Storage rules.
- Does not model compound Firestore queries, batched writes, or transactions.
- Tests requiring a **real** Firestore Emulator run in the `firestore-emulator` CI job ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)); offline environments skip `tests/test_firestore_rules_emulator.py` unless `FIRESTORE_EMULATOR_HOST` is set.

---

## Configuration Files

### `.brahmastra.toml` (`--config`)
```toml
url = "https://staging.example.com"
# NOTE: confirm_ownership is intentionally ignored in --config; pass --confirm-ownership on the CLI.
active_mode = true
scope_hosts = ["staging.example.com"]
state_db = "crawl.db"
osv_online = true
ignore_file = "/path/to/trusted.brahmastraignore"
```

### `.brahmastraignore` (`--ignore-file`)
Brahmastra **never** auto-loads `.brahmastraignore` from the scanned repository. Pass `--ignore-file <path>` explicitly to suppress findings; the suppressed count is reported in the executive summary and CLI stderr. Supports exact check IDs, finding fingerprints, or `fnmatch` globs against finding IDs/targets:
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

## Output Schema (`report.json`)

Every finding carries a stable `fingerprint` (for diffing), `owasp_category`, `cwe_id`, `cvss_score`, `cvss_vector`, and (for Module 10) `llm_category`:

```json
{
  "tool": "Brahmastra",
  "version": "0.2.0",
  "target": "http://127.0.0.1:8080",
  "modules_run": ["Crawler", "Module 1", "Module 4", "Module 5", "Module 10"],
  "executive_summary": {
    "total_findings": 12,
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

## Extending Brahmastra (Plugin Recipe for Humans & AI)

Create a new file `scanner/checks/mod_custom_example.py`:

```python
from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

class MyCustomCheck(BaseCheck):
    name = "my_custom_check"
    module = "Module 12"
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
                    check_id="M12-HDR-PERM",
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

`ScanEngine` discovers and runs it automatically on the next invocation.
