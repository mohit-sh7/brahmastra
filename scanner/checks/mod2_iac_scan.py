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

        # Graph-based IaC attack-path chaining (ingress -> privileged workload -> broad IAM)
        for chain in analyze_iac_attack_paths(root):
            findings.append(
                make_finding(
                    check_id=chain["id"],
                    title=chain["title"],
                    module=self.module,
                    target=chain["target"],
                    standard_key="privilege_escalation",
                    confidence="confirmed",
                    description=chain["description"],
                    evidence=" -> ".join(chain["nodes"]),
                    remediation="Break the attack path: restrict public ingress, drop privileged mode, and apply least-privilege IAM.",
                    severity_override="CRITICAL",
                    cvss_override=9.1,
                    metadata={"attack_path": chain["nodes"]},
                )
            )

        return findings


def analyze_iac_attack_paths(root: Path) -> list[dict]:
    """Build a lightweight IaC resource graph linking public ingress, workloads, and IAM."""
    from ..models import is_within_root

    public_ingress: list[str] = []
    privileged_workloads: list[str] = []
    broad_iam: list[str] = []

    for path in root.rglob("*"):
        if not is_within_root(path, root) or not path.is_file() or any(p in SKIP_DIRS for p in path.parts):
            continue
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ext = path.suffix.lower()
        name_l = path.name.lower()

        if ext in (".yaml", ".yml") and "kind:" in text and "apiVersion:" in text:
            if re.search(r"kind\s*:\s*Ingress\b", text, flags=re.I) or re.search(r"type\s*:\s*LoadBalancer\b", text, flags=re.I):
                public_ingress.append(f"ingress:{rel}")
            if re.search(r"privileged\s*:\s*true", text, flags=re.I) or re.search(r"runAsNonRoot\s*:\s*false", text, flags=re.I):
                privileged_workloads.append(f"workload:{rel}")
        elif ext == ".tf":
            if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', text):
                public_ingress.append(f"tf_open_cidr:{rel}")
            if re.search(r'\\?"Action\\?"\s*:\s*\\?"\*\\?"', text) or re.search(r"actions\s*=\s*\[\s*\"\*\"\s*\]", text):
                broad_iam.append(f"iam_wildcard:{rel}")
        elif name_l == "dockerfile" or name_l.startswith("dockerfile."):
            if re.search(r"^\s*USER\s+root\b", text, flags=re.M | re.I) or not re.search(r"^\s*USER\s+", text, flags=re.M | re.I):
                privileged_workloads.append(f"container_root:{rel}")

    chains: list[dict] = []
    if public_ingress and privileged_workloads and broad_iam:
        nodes = [public_ingress[0], privileged_workloads[0], broad_iam[0]]
        chains.append(
            {
                "id": "M2-IAC-CHAIN-CRIT",
                "title": "Chained IaC attack path: public ingress -> privileged workload -> wildcard IAM",
                "target": nodes[0],
                "nodes": nodes,
                "description": (
                    "Separate IaC misconfigurations combine into a critical exposure path: "
                    f"{' -> '.join(nodes)}."
                ),
            }
        )
    return chains
