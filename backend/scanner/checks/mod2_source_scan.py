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

        from ..models import is_test_path, is_within_root

        # Flag .env or .git only when actually exposed (not excluded by .gitignore / .dockerignore)
        gitignore_text = ""
        gi_path = root / ".gitignore"
        if gi_path.is_file() and is_within_root(gi_path, root):
            gitignore_text = gi_path.read_text(encoding="utf-8", errors="replace")
        dockerignore_text = ""
        di_path = root / ".dockerignore"
        if di_path.is_file() and is_within_root(di_path, root):
            dockerignore_text = di_path.read_text(encoding="utf-8", errors="replace")
        df_path = root / "Dockerfile"
        has_dockerfile = df_path.is_file() and is_within_root(df_path, root)

        env_path = root / ".env"
        if env_path.exists() and is_within_root(env_path, root):
            env_ignored = any(
                ln.strip().lstrip("/") in (".env", ".env*", "*.env")
                for ln in gitignore_text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            )
            if not env_ignored:
                findings.append(
                    make_finding(
                        check_id="M2-ROOT-env",
                        title="Exposed `.env` in project root (missing from `.gitignore`)",
                        module=self.module,
                        target=str(env_path),
                        standard_key="sensitive_file",
                        confidence="confirmed",
                        description="`.env` exists at the project root and is not excluded in `.gitignore`.",
                        remediation="Add `.env` to `.gitignore` and `.dockerignore` and use secret management.",
                    )
                )

        git_path = root / ".git"
        if git_path.exists() and is_within_root(git_path, root) and has_dockerfile:
            git_ignored = any(
                ln.strip().lstrip("/").rstrip("/") == ".git"
                for ln in dockerignore_text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            )
            if not git_ignored:
                findings.append(
                    make_finding(
                        check_id="M2-ROOT-git",
                        title="`.git` may be copied into container image (missing from `.dockerignore`)",
                        module=self.module,
                        target=str(git_path),
                        standard_key="sensitive_file",
                        confidence="potential",
                        description="A `Dockerfile` is present but `.git` is not excluded in `.dockerignore`.",
                        remediation="Add `.git` to `.dockerignore` to prevent leaking repository history into images.",
                    )
                )

        for path in root.rglob("*"):
            if not is_within_root(path, root) or not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            rel_path = path.relative_to(root)
            if not ctx.include_tests and is_test_path(rel_path):
                continue
            if path.suffix.lower() not in SCAN_EXTENSIONS and path.name != "requirements.txt":
                continue

            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            rel = str(rel_path)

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

            # Delegate Python risky-code checks to AST analyzer (mod2_ast_sast.py) to cut regex noise
            if path.suffix.lower() == ".py":
                continue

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
