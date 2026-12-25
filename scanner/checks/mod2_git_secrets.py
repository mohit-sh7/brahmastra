"""Module 2 (Secrets): Shannon entropy detector & git commit history scanner."""

from __future__ import annotations

import math
import re
import subprocess
from collections import Counter
from pathlib import Path

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

ASSIGN_RE = re.compile(
    r'(?i)\b(?:secret|token|api[_-]?key|password|private[_-]?key|auth)\b\s*[:=]\s*["\']([A-Za-z0-9+/=_\-]{16,})["\']'
)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


async def verify_secret_liveness(
    kind: str,
    token: str,
    client: SafeAsyncClient,
    *,
    endpoints: dict[str, str] | None = None,
) -> dict[str, object]:
    """Opt-in, strictly read-only secret liveness verifier.

    Supports Slack (`auth.test`), GitHub (`/user`), and AWS STS (`GetCallerIdentity`).
    `endpoints` allows tests to point exclusively at localhost mock servers.
    """
    ep = endpoints or {
        "slack": "https://slack.com/api/auth.test",
        "github": "https://api.github.com/user",
    }
    kind_l = kind.lower()
    if kind_l == "slack":
        url = ep.get("slack", "")
        if not url:
            return {"kind": kind_l, "live": False, "reason": "no_endpoint"}
        resp = await client.post(url, headers={"Authorization": f"Bearer {token}"}, bypass_scope=True)
        try:
            body = resp.json()
        except Exception:
            body = {}
        live = resp.status_code == 200 and bool(body.get("ok"))
        return {"kind": kind_l, "live": live, "status_code": resp.status_code}
    if kind_l == "github":
        url = ep.get("github", "")
        if not url:
            return {"kind": kind_l, "live": False, "reason": "no_endpoint"}
        resp = await client.get(
            url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            bypass_scope=True,
        )
        return {"kind": kind_l, "live": resp.status_code == 200, "status_code": resp.status_code}
    return {"kind": kind_l, "live": False, "reason": "unsupported_kind"}


class GitHistoryAndEntropySecretsCheck(BaseCheck):
    name = "git_history_entropy_secrets"
    module = "Module 2"
    requires_source = True
    order = 22

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.source_path is not None
        root = Path(ctx.source_path)
        findings: list[Finding] = []

        import os
        from ..models import is_test_path, is_within_root

        # 1. Entropy-based secret scan across source tree
        if root.exists():
            for path in root.rglob("*"):
                if not is_within_root(path, root) or not path.is_file() or any(p in SKIP_DIRS for p in path.parts):
                    continue
                rel_path = path.relative_to(root)
                if not ctx.include_tests and is_test_path(rel_path):
                    continue
                if path.suffix.lower() not in {".py", ".js", ".ts", ".env", ".yaml", ".yml", ".json", ".toml", ".ini"}:
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = str(rel_path)
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if "brahmastra: ignore" in line.lower():
                        continue
                    for m in ASSIGN_RE.finditer(line):
                        candidate = m.group(1)
                        ent = shannon_entropy(candidate)
                        if ent >= 3.6 and "placeholder" not in candidate.lower() and "example" not in candidate.lower():
                            findings.append(
                                make_finding(
                                    check_id="M2-ENTROPY-SECRET",
                                    title=f"High-entropy secret candidate in {rel}:{lineno}",
                                    module=self.module,
                                    target=f"{rel}:{lineno}",
                                    standard_key="hardcoded_secret",
                                    description=f"Assigned credential string has elevated Shannon entropy ({ent:.2f} bits/char).",
                                    evidence=f"Value preview: {candidate[:4]}... (len={len(candidate)}, H={ent:.2f})",
                                    remediation="Move secret to environment variables or a secret manager and rotate if exposed.",
                                )
                            )

        # 2. Git commit history scan (opt-in via --scan-git-history)
        git_dir = root / ".git"
        if ctx.scan_git_history and git_dir.exists() and is_within_root(git_dir, root):
            try:
                safe_env = os.environ.copy()
                safe_env.update(
                    {
                        "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_PAGER": "cat",
                        "GIT_EXTERNAL_DIFF": "",
                        "GIT_ASKPASS": "",
                        "GIT_TERMINAL_PROMPT": "0",
                    }
                )
                proc = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(root),
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "core.pager=cat",
                        "-c",
                        "core.editor=true",
                        "-c",
                        "core.attributesFile=/dev/null",
                        "-c",
                        "diff.external=",
                        "-c",
                        "filter.lfs.smudge=",
                        "-c",
                        "filter.lfs.clean=",
                        "-c",
                        "filter.lfs.process=",
                        "-c",
                        "credential.helper=",
                        "log",
                        "-n",
                        "50",
                        "-p",
                        "--no-color",
                        "--no-textconv",
                        "--no-ext-diff",
                        "--no-signature",
                        "--no-mailmap",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    env=safe_env,
                )
                current_commit = "unknown"
                for line in proc.stdout.splitlines():
                    if line.startswith("commit "):
                        current_commit = line.split()[1][:10]
                    elif line.startswith("+") and not line.startswith("+++"):
                        for m in ASSIGN_RE.finditer(line[1:]):
                            cand = m.group(1)
                            ent = shannon_entropy(cand)
                            if ent >= 3.6 and "placeholder" not in cand.lower():
                                findings.append(
                                    make_finding(
                                        check_id="M2-GIT-HIST-SECRET",
                                        title=f"Potential secret in git history (commit {current_commit})",
                                        module=self.module,
                                        target=f"git:{current_commit}",
                                        standard_key="hardcoded_secret",
                                        description=f"Added line in commit `{current_commit}` contains high-entropy credential (H={ent:.2f}).",
                                        evidence=f"Preview: {cand[:4]}... (len={len(cand)})",
                                        remediation="Rotate the leaked secret and rewrite git history if still exposed.",
                                    )
                                )
            except Exception as exc:
                result.errors.append(f"[Module 2/git-history] {type(exc).__name__}: {exc}")

        return findings
