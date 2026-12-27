"""Core data models: Finding, ScanResult, ScanContext, and diffing helpers."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .standards import SEVERITY_ORDER, STANDARDS_CATALOG, severity_from_cvss


@dataclass
class Finding:
    """Single security finding produced by a scanner check plugin."""

    id: str
    title: str
    module: str
    severity: str
    target: str
    description: str
    evidence: str = ""
    remediation: str = ""
    owasp_category: str = ""
    cwe_id: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    llm_category: str | None = None
    confidence: str = "potential"  # "confirmed" | "potential" | "informational"
    request_proof: str = ""
    response_proof: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identifier used for historical scan diffing."""
        raw = f"{self.module}|{self.id}|{self.target}|{self.cwe_id}|{self.title}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        known = {
            k: v
            for k, v in data.items()
            if k in cls.__dataclass_fields__
        }
        return cls(**known)


def make_finding(
    *,
    check_id: str,
    title: str,
    module: str,
    target: str,
    description: str,
    standard_key: str,
    evidence: str = "",
    remediation: str = "",
    severity_override: str | None = None,
    cvss_override: float | None = None,
    confidence: str | None = None,
    request_proof: str = "",
    response_proof: str = "",
    metadata: dict[str, Any] | None = None,
) -> Finding:
    """Construct a Finding populated with OWASP/CWE/CVSS (or LLM Top 10) tags and proof."""
    ref = STANDARDS_CATALOG.get(standard_key)
    if ref is not None:
        owasp = ref.owasp_category
        cwe = ref.cwe_id
        cvss = cvss_override if cvss_override is not None else ref.cvss_score
        vector = ref.cvss_vector
        llm_cat = ref.llm_category
    else:
        owasp = "A05:2021 - Security Misconfiguration"
        cwe = "CWE-16"
        cvss = cvss_override if cvss_override is not None else 0.0
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        llm_cat = None

    severity = severity_override or severity_from_cvss(cvss)
    resolved_confidence = confidence or ("informational" if severity.upper() == "INFO" else "potential")
    return Finding(
        id=check_id,
        title=title,
        module=module,
        severity=severity.upper(),
        target=target,
        description=description,
        evidence=evidence,
        remediation=remediation,
        owasp_category=owasp,
        cwe_id=cwe,
        cvss_score=round(float(cvss), 1),
        cvss_vector=vector,
        llm_category=llm_cat,
        confidence=resolved_confidence,
        request_proof=request_proof,
        response_proof=response_proof,
        metadata=metadata or {},
    )


@dataclass
class ScanContext:
    """Configuration and shared state passed to every check plugin."""

    target_url: str | None = None
    source_path: Path | None = None
    confirm_ownership: bool = False
    session_cookie: str | None = None
    session_cookie_b: str | None = None
    bearer_token: str | None = None
    bearer_token_b: str | None = None
    login_url: str | None = None
    test_brute_force: bool = False
    brute_force_attempts: int = 5
    test_ai_endpoint: str | None = None
    upload_endpoint: str | None = None
    object_urls: list[str] = field(default_factory=list)
    admin_urls: list[str] = field(default_factory=list)
    logout_url: str | None = None
    ssrf_canary_url: str | None = None
    check_dns: bool = False
    osv_online: bool = False
    # Active / stateful testing options (opt-in via --active-mode)
    active_mode: bool = False
    scope_hosts: list[str] = field(default_factory=list)
    crawl_max_pages: int = 20
    crawl_use_playwright: bool = False
    state_db_path: str | None = None
    login_creds_a: tuple[str, str] | None = None
    login_creds_b: tuple[str, str] | None = None
    crud_create_url: str | None = None
    coupon_url: str | None = None
    cart_url: str | None = None
    oob_enabled: bool = False
    oob_host: str = "127.0.0.1"
    oob_port: int = 0
    oob_public_url: str | None = None
    oob_server: Any = None
    allow_custom_plugins: bool = False
    include_tests: bool = False
    scan_git_history: bool = False
    osv_offline_db: str | None = None
    ai_config_path: str | None = None
    rules_file: str | None = None
    firestore_rules_path: str | None = None
    firestore_config_path: str | None = None
    firestore_fix_out: str | None = None
    ignore_file: str | None = None
    external_reports: list[str] = field(default_factory=list)
    cleanup_callbacks: list[Any] = field(default_factory=list)
    concurrency: int = 5
    rate_limit_rps: float = 10.0
    timeout: float = 8.0
    verify_tls: bool = True
    block_private_ips: bool = False
    # Shared discovery cache populated by checks as they run
    discovered_endpoints: set[str] = field(default_factory=set)
    discovered_params: dict[str, set[str]] = field(default_factory=dict)
    discovered_forms: list[dict[str, Any]] = field(default_factory=list)
    # Optional httpx AsyncTransport (used by tests to run in-process without sockets)
    transport: Any = None


def extract_nested(payload: Any, keys: tuple[str, ...]) -> Any:
    """Extract the first matching key from a JSON response, including common wrapper objects."""
    if not isinstance(payload, dict):
        return None
    for key in keys:
        if key in payload and payload[key] is not None:
            return payload[key]
    for wrapper in ("data", "result", "item", "resource", "file", "upload", "note", "user", "order"):
        nested = payload.get(wrapper)
        if isinstance(nested, dict):
            val = extract_nested(nested, keys)
            if val is not None:
                return val
    return None


def is_spa_fallback(resp: Any, spa_html_body: str | None) -> bool:
    """Return True if an HTTP response matches a catch-all SPA index.html fallback."""
    if not spa_html_body:
        return False
    ctype = resp.header("content-type").lower()
    if "text/html" not in ctype:
        return False
    body = resp.text.strip()
    return bool(body) and body == spa_html_body


async def fetch_spa_baseline(client: Any, base_url: str) -> str | None:
    """Fetch a random nonexistent route once to fingerprint catch-all SPA HTML fallbacks."""
    import uuid

    try:
        probe = await client.get(f"{base_url.rstrip('/')}/__brahmastra_spa_check_{uuid.uuid4().hex[:10]}")
        if probe.status_code == 200 and "text/html" in probe.header("content-type").lower():
            return probe.text.strip()
    except Exception:
        pass
    return None


TEST_PATH_DIRS = frozenset({"tests", "test", "fixtures", "fixture", "mocks", "mock", "examples", "example", "__tests__"})


def is_test_path(rel_path: Path) -> bool:
    """Return True if path looks like a test, fixture, mock, or example file."""
    lower_parts = {p.lower() for p in rel_path.parts[:-1]}
    if lower_parts & TEST_PATH_DIRS:
        return True
    name = rel_path.name.lower()
    return name.startswith("test_") or name.endswith("_test.py") or name.endswith(".test.js") or name.endswith(".spec.ts")


def format_request_proof(method: str, url: str, headers: dict[str, str] | None = None) -> str:
    """Format a safe, redacted HTTP request snippet for finding proof."""
    lines = [f"{method.upper()} {url}"]
    for k, v in (headers or {}).items():
        if k.lower() in ("authorization", "cookie", "proxy-authorization", "x-api-key"):
            lines.append(f"{k}: <redacted>")
        else:
            lines.append(f"{k}: {v}")
    return "\n".join(lines)


def format_response_proof(resp: Any, max_body: int = 240) -> str:
    """Format a concise HTTP response snippet for finding proof."""
    ctype = resp.header("content-type")
    snippet = resp.text[:max_body].replace("\r", "").replace("\n", "\\n")
    head = f"HTTP {resp.status_code}"
    if ctype:
        head += f" ({ctype})"
    return f"{head}\n{snippet}"


def is_within_root(path: Path, root: Path) -> bool:
    """Return True if path resolves inside root (blocks symlink traversal outside --source)."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_path = path.resolve(strict=True)
        resolved_path.relative_to(resolved_root)
        return True
    except (OSError, ValueError):
        return False


def has_network_target(ctx: ScanContext) -> bool:
    """Return True if ScanContext specifies any live network target URL."""
    return bool(
        ctx.target_url
        or ctx.test_ai_endpoint
        or ctx.login_url
        or ctx.logout_url
        or ctx.upload_endpoint
        or ctx.object_urls
        or ctx.admin_urls
        or ctx.crud_create_url
        or ctx.cart_url
        or ctx.coupon_url
        or ctx.ssrf_canary_url
    )


@dataclass
class ScanResult:
    """Aggregated result of a Brahmastra scan."""

    target: str
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""
    findings: list[Finding] = field(default_factory=list)
    checklist: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    modules_run: list[str] = field(default_factory=list)
    suppressed_count: int = 0

    def executive_summary(self) -> dict[str, Any]:
        counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        total_risk = 0.0
        for f in self.findings:
            sev = f.severity.upper()
            counts[sev] = counts.get(sev, 0) + 1
            total_risk += f.cvss_score

        top_5 = sorted(
            [f for f in self.findings if f.cvss_score > 0],
            key=lambda x: (-x.cvss_score, -SEVERITY_ORDER.get(x.severity.upper(), 0)),
        )[:5]

        return {
            "total_findings": len(self.findings),
            "suppressed_findings": self.suppressed_count,
            "total_risk_score": round(total_risk, 1),
            "counts_by_severity": counts,
            "top_5_fix_first": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "cvss_score": f.cvss_score,
                    "cwe_id": f.cwe_id,
                    "owasp_category": f.owasp_category,
                    "llm_category": f.llm_category,
                    "target": f.target,
                }
                for f in top_5
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "Brahmastra",
            "version": "0.2.0",
            "target": self.target,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "modules_run": self.modules_run,
            "executive_summary": self.executive_summary(),
            "findings": [f.to_dict() for f in self.findings],
            "business_logic_checklist": self.checklist,
            "errors": self.errors,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        return cls(
            target=data.get("target", ""),
            started_at=data.get("started_at", ""),
            completed_at=data.get("completed_at", ""),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
            checklist=list(data.get("business_logic_checklist", [])),
            errors=list(data.get("errors", [])),
            modules_run=list(data.get("modules_run", [])),
        )


def diff_scan_results(baseline: ScanResult, current: ScanResult) -> dict[str, Any]:
    """Compare two scans of the same target: new, fixed, and still-open findings."""
    base_map = {f.fingerprint: f for f in baseline.findings}
    curr_map = {f.fingerprint: f for f in current.findings}

    new_fps = [fp for fp in curr_map if fp not in base_map]
    fixed_fps = [fp for fp in base_map if fp not in curr_map]
    open_fps = [fp for fp in curr_map if fp in base_map]

    return {
        "baseline_target": baseline.target,
        "current_target": current.target,
        "baseline_completed_at": baseline.completed_at,
        "current_completed_at": current.completed_at,
        "summary": {
            "new": len(new_fps),
            "fixed": len(fixed_fps),
            "still_open": len(open_fps),
        },
        "new_findings": [curr_map[fp].to_dict() for fp in new_fps],
        "fixed_findings": [base_map[fp].to_dict() for fp in fixed_fps],
        "still_open_findings": [curr_map[fp].to_dict() for fp in open_fps],
    }
