"""Module 2 (IaC): Basic Dockerfile, Kubernetes, and Terraform misconfiguration scan."""

from __future__ import annotations

import re
from pathlib import Path

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


class IacScanCheck(BaseCheck):
    name = "iac_misconfig_scan"
    module = "Module 2"
    requires_source = True
    order = 23

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.source_path is not None
        root = Path(ctx.source_path)
        if not root.exists():
            return []
        findings: list[Finding] = []

        from ..models import is_within_root

        for path in root.rglob("*"):
            if not is_within_root(path, root) or not path.is_file() or any(p in SKIP_DIRS for p in path.parts):
                continue
            rel = str(path.relative_to(root))
            name_l = path.name.lower()

            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            # Dockerfile checks
            if name_l == "dockerfile" or name_l.startswith("dockerfile."):
                if re.search(r"^\s*FROM\s+\S+:latest\b", text, flags=re.M | re.I):
                    findings.append(
                        make_finding(
                            check_id="M2-IAC-DOCKER-LATEST",
                            title=f"Dockerfile uses mutable `:latest` tag ({rel})",
                            module=self.module,
                            target=rel,
                            standard_key="unpinned_dependency",
                            description="Base image uses `:latest` rather than a pinned version or digest.",
                            remediation="Pin the base image to an explicit version tag or SHA-256 digest.",
                        )
                    )
                if re.search(r"^\s*USER\s+root\b", text, flags=re.M | re.I) or not re.search(
                    r"^\s*USER\s+", text, flags=re.M | re.I
                ):
                    findings.append(
                        make_finding(
                            check_id="M2-IAC-DOCKER-ROOT",
                            title=f"Container may run as root ({rel})",
                            module=self.module,
                            target=rel,
                            standard_key="privilege_escalation",
                            description="Dockerfile lacks a non-root `USER` directive (or explicitly sets `USER root`).",
                            remediation="Create and switch to an unprivileged non-root `USER`.",
                        )
                    )

            # Kubernetes YAML checks
            if path.suffix.lower() in (".yaml", ".yml") and "kind:" in text and "apiVersion:" in text:
                if re.search(r"privileged\s*:\s*true", text, flags=re.I):
                    findings.append(
                        make_finding(
                            check_id="M2-IAC-K8S-PRIV",
                            title=f"Kubernetes privileged container enabled ({rel})",
                            module=self.module,
                            target=rel,
                            standard_key="privilege_escalation",
                            description="Container securityContext sets `privileged: true`.",
                            remediation="Set `privileged: false` and drop unnecessary Linux capabilities.",
                        )
                    )
                if re.search(r"runAsNonRoot\s*:\s*false", text, flags=re.I):
                    findings.append(
                        make_finding(
                            check_id="M2-IAC-K8S-ROOT",
                            title=f"Kubernetes `runAsNonRoot: false` ({rel})",
                            module=self.module,
                            target=rel,
                            standard_key="privilege_escalation",
                            description="Manifest explicitly permits running containers as root.",
                            remediation="Set `runAsNonRoot: true` and specify a non-zero `runAsUser`.",
                        )
                    )

            # Terraform checks
            if path.suffix.lower() == ".tf":
                if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', text):
                    findings.append(
                        make_finding(
                            check_id="M2-IAC-TF-OPEN-CIDR",
                            title=f"Terraform ingress/egress open to 0.0.0.0/0 ({rel})",
                            module=self.module,
                            target=rel,
                            standard_key="cors_misconfig",
                            description="Security group rule allows unrestricted traffic from `0.0.0.0/0`.",
                            remediation="Restrict CIDR blocks to the minimum required source ranges.",
                            severity_override="MEDIUM",
                            cvss_override=5.3,
                        )
                    )

        return findings
