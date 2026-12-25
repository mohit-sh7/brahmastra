"""Module 2: Static source code scanner (secrets, risky patterns, .env/.git, unpinned deps)."""

from __future__ import annotations

import re
from pathlib import Path

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key", "M2-SEC-AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Secret Key", "M2-SEC-STRIPE", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("Slack Token", "M2-SEC-SLACK", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API Key", "M2-SEC-GOOGLE", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private Key Block", "M2-SEC-PRIVKEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded Password", "M2-SEC-PWD", re.compile(r'(?i)\b(?:password|passwd|secret_key|api_key)\s*=\s*["\'][^"\']{6,}["\']')),
]

RISKY_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("Use of eval()", "M2-CODE-EVAL", "risky_code_pattern", re.compile(r"\beval\s*\(")),
    ("Use of exec()", "M2-CODE-EXEC", "risky_code_pattern", re.compile(r"\bexec\s*\(")),
    ("Unsafe pickle deserialization", "M2-CODE-PICKLE", "risky_code_pattern", re.compile(r"\bpickle\.loads?\s*\(")),
    ("subprocess with shell=True", "M2-CODE-SHELL", "risky_code_pattern", re.compile(r"shell\s*=\s*True")),
    ("String-formatted SQL query", "M2-CODE-SQL", "risky_code_pattern", re.compile(r'(?i)(?:execute|cursor\.execute)\(\s*f["\'](?:SELECT|INSERT|UPDATE|DELETE)')),
    ("Dangerous DOM sink (innerHTML/dangerouslySetInnerHTML)", "M2-CODE-DOM", "risky_code_pattern", re.compile(r"\b(?:innerHTML|dangerouslySetInnerHTML)\b")),
    ("TLS verification disabled (verify=False)", "M2-CODE-TLS", "tls_invalid", re.compile(r"\bverify\s*=\s*False\b")),
    ("Debug mode enabled", "M2-CODE-DEBUG", "verbose_error", re.compile(r"\bDEBUG\s*=\s*True\b")),
    ("Weak MD5 hash usage", "M2-CODE-MD5", "weak_crypto", re.compile(r"\bhashlib\.md5\s*\(")),
]

SCAN_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".yaml", ".yml", ".json", ".cfg", ".ini"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


class SourceCodeScanCheck(BaseCheck):
    name = "source_code_scan"
    module = "Module 2"
    requires_source = True
    order = 20

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.source_path is not None
        root = Path(ctx.source_path)
        findings: list[Finding] = []
        if not root.exists():
            result.errors.append(f"[Module 2] Source path not found: {root}")
            return findings

        # Check exposed .env or .git in project root
        for sensitive in (".env", ".git"):
            if (root / sensitive).exists():
                findings.append(
                    make_finding(
                        check_id=f"M2-ROOT-{sensitive.strip('.')}",
                        title=f"Sensitive `{sensitive}` present in project root",
                        module=self.module,
                        target=str(root / sensitive),
                        standard_key="sensitive_file",
                        description=f"`{sensitive}` exists at the project root; ensure it is excluded from deployments and repos.",
                        remediation=f"Add `{sensitive}` to `.gitignore` and `.dockerignore` and use secret management.",
                    )
                )

        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in SCAN_EXTENSIONS and path.name != "requirements.txt":
                continue

            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            rel = str(path.relative_to(root))

            # Unpinned requirements.txt check
            if path.name == "requirements.txt":
                for lineno, line in enumerate(text.splitlines(), start=1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                        continue
                    if "==" not in stripped:
                        findings.append(
                            make_finding(
                                check_id="M2-DEP-UNPINNED",
                                title=f"Unpinned dependency in {rel}:{lineno}",
                                module=self.module,
                                target=f"{rel}:{lineno}",
                                standard_key="unpinned_dependency",
                                description=f"Dependency `{stripped}` is not pinned to an exact version (`==`).",
                                evidence=stripped,
                                remediation="Pin dependencies with exact versions and hashes.",
                            )
                        )
                continue

            for label, cid, pat in SECRET_PATTERNS:
                m = pat.search(text)
                if m:
                    masked = m.group(0)[:6] + "..." if len(m.group(0)) > 8 else "***"
                    findings.append(
                        make_finding(
                            check_id=cid,
                            title=f"{label} detected in {rel}",
                            module=self.module,
                            target=rel,
                            standard_key="hardcoded_secret",
                            description=f"Pattern matching `{label}` was found hardcoded in source.",
                            evidence=f"Match preview: {masked}",
                            remediation="Rotate the exposed credential immediately and load secrets from environment/vault.",
                        )
                    )

            for label, cid, std_key, pat in RISKY_PATTERNS:
                m = pat.search(text)
                if m:
                    findings.append(
                        make_finding(
                            check_id=cid,
                            title=f"{label} in {rel}",
                            module=self.module,
                            target=rel,
                            standard_key=std_key,
                            description=f"Risky code pattern `{label}` detected.",
                            evidence=m.group(0)[:100],
                            remediation="Replace with a safe alternative per OWASP ASVS Level 2.",
                        )
                    )

        return findings
