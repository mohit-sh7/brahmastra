"""Module 8: Dependency CVE lookup (OSV.dev), TLS/cipher grading, and DNS/CNAME hygiene."""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.parse
from pathlib import Path

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

OSV_API_URL = "https://api.osv.dev/v1/query"
DANGLING_CNAME_SUFFIXES = (
    ".github.io",
    ".herokuapp.com",
    ".s3.amazonaws.com",
    ".azurewebsites.net",
    ".cloudfront.net",
)
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")


def parse_lockfile_packages(root: Path) -> list[tuple[str, str, str]]:
    """Extract (ecosystem, name, version) tuples from common lockfiles."""
    from ..models import is_within_root

    packages: list[tuple[str, str, str]] = []

    req_file = root / "requirements.txt"
    if req_file.is_file() and is_within_root(req_file, root):
        for line in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-+]+)", line)
            if m:
                packages.append(("PyPI", m.group(1), m.group(2)))

    pkg_lock = root / "package-lock.json"
    if pkg_lock.is_file() and is_within_root(pkg_lock, root):
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="replace"))
            deps = data.get("dependencies", {})
            if isinstance(deps, dict):
                for name, meta in deps.items():
                    if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                        packages.append(("npm", name, meta["version"]))
        except Exception:
            pass

    poetry_lock = root / "poetry.lock"
    if poetry_lock.is_file() and is_within_root(poetry_lock, root):
        text = poetry_lock.read_text(encoding="utf-8", errors="replace")
        for block in text.split("[[package]]")[1:]:
            nm = re.search(r'^\s*name\s*=\s*"([^"]+)"', block, flags=re.M)
            vm = re.search(r'^\s*version\s*=\s*"([^"]+)"', block, flags=re.M)
            if nm and vm:
                packages.append(("PyPI", nm.group(1), vm.group(1)))

    yarn_lock = root / "yarn.lock"
    if yarn_lock.is_file() and is_within_root(yarn_lock, root):
        text = yarn_lock.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'^"?(@?[^@\s"]+)@[^":\n]+"?:\s*\n\s+version\s+"([^"]+)"', text, flags=re.M):
            packages.append(("npm", m.group(1), m.group(2)))

    pnpm_lock = root / "pnpm-lock.yaml"
    if pnpm_lock.is_file() and is_within_root(pnpm_lock, root):
        text = pnpm_lock.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"^\s*'?/?(@?[^@:\s']+)@([0-9][A-Za-z0-9.\-+]*)", text, flags=re.M):
            packages.append(("npm", m.group(1), m.group(2)))

    cargo_lock = root / "Cargo.lock"
    if cargo_lock.is_file() and is_within_root(cargo_lock, root):
        text = cargo_lock.read_text(encoding="utf-8", errors="replace")
        for block in text.split("[[package]]")[1:]:
            nm = re.search(r'^\s*name\s*=\s*"([^"]+)"', block, flags=re.M)
            vm = re.search(r'^\s*version\s*=\s*"([^"]+)"', block, flags=re.M)
            if nm and vm:
                packages.append(("crates.io", nm.group(1), vm.group(1)))

    go_sum = root / "go.sum"
    if go_sum.is_file() and is_within_root(go_sum, root):
        seen_go: set[tuple[str, str]] = set()
        for line in go_sum.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                mod, ver = parts[0], parts[1].split("/")[0].lstrip("v")
                if (mod, ver) not in seen_go:
                    seen_go.add((mod, ver))
                    packages.append(("Go", mod, ver))

    return packages


def enrich_vuln_exploitability(
    vuln_id: str,
    kev_set: set[str] | None = None,
    epss_map: dict[str, float] | None = None,
) -> dict[str, object]:
    """Enrich a CVE/OSV ID with CISA KEV status and EPSS exploitability probability."""
    vid = vuln_id.upper()
    in_kev = bool(kev_set and vid in {k.upper() for k in kev_set})
    epss = float(epss_map.get(vid, 0.0)) if epss_map else 0.0
    priority = "CRITICAL" if in_kev or epss >= 0.7 else ("HIGH" if epss >= 0.3 else "NORMAL")
    return {"in_kev": in_kev, "epss_score": round(epss, 4), "priority": priority}


class DepsAndInfraCheck(BaseCheck):
    name = "deps_and_infra"
    module = "Module 8"
    order = 60

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.source_path or ctx.target_url)

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Dependency CVE lookup (offline JSON DB or OSV.dev /v1/querybatch)
        if ctx.source_path and (ctx.osv_online or ctx.osv_offline_db):
            from ..taint import build_import_call_graph

            root = Path(ctx.source_path)
            pkgs = parse_lockfile_packages(root)
            call_graph = build_import_call_graph(root)
            if ctx.osv_offline_db and Path(ctx.osv_offline_db).is_file():
                try:
                    db = json.loads(Path(ctx.osv_offline_db).read_text(encoding="utf-8"))
                    kev_set = set(db.get("_kev", [])) if isinstance(db, dict) else set()
                    epss_map = db.get("_epss", {}) if isinstance(db, dict) else {}
                    for eco, name, version in pkgs:
                        key = f"{eco}:{name}=={version}"
                        reachable = call_graph.is_package_reachable(name)
                        for vuln in db.get(key, []):
                            vid = vuln.get("id", "OSV-OFFLINE")
                            enrich = enrich_vuln_exploitability(vid, kev_set=kev_set, epss_map=epss_map)
                            findings.append(
                                make_finding(
                                    check_id=f"M8-OSV-{vid}",
                                    title=f"Vulnerable dependency: {name}=={version} ({vid})",
                                    module=self.module,
                                    target=key,
                                    standard_key="vulnerable_dependency",
                                    description=vuln.get("summary", f"Known advisory in {name}=={version}"),
                                    evidence=(
                                        f"Offline advisory DB: {vid} | reachable={reachable} "
                                        f"| in_kev={enrich['in_kev']} | epss={enrich['epss_score']}"
                                    ),
                                    remediation=f"Upgrade `{name}` to a patched version per {vid}.",
                                    severity_override="CRITICAL" if enrich["in_kev"] else None,
                                    metadata={"reachable": reachable, **enrich},
                                )
                            )
                except Exception as exc:
                    result.errors.append(f"[Module 8/offline-db] {exc}")
            elif ctx.osv_online and pkgs:
                batch_url = "https://api.osv.dev/v1/querybatch"
                for i in range(0, len(pkgs), 100):
                    chunk = pkgs[i : i + 100]
                    queries = [
                        {"version": v, "package": {"name": n, "ecosystem": e}}
                        for e, n, v in chunk
                    ]
                    try:
                        resp = await client.post(batch_url, json_body={"queries": queries}, bypass_scope=True)
                        if resp.status_code == 200:
                            results = resp.json().get("results", [])
                            enriched_count = 0
                            for (eco, name, version), res_item in zip(chunk, results):
                                for vuln in res_item.get("vulns", [])[:3]:
                                    vid = vuln.get("id", "OSV-UNKNOWN")
                                    summary = vuln.get("summary")
                                    if not summary and enriched_count < 15:
                                        enriched_count += 1
                                        try:
                                            detail_r = await client.get(
                                                f"https://api.osv.dev/v1/vulns/{vid}",
                                                bypass_scope=True,
                                            )
                                            if detail_r.status_code == 200:
                                                summary = detail_r.json().get("summary")
                                        except Exception as exc:
                                            result.errors.append(f"[Module 8/osv-detail/{vid}] {type(exc).__name__}: {exc}")
                                    findings.append(
                                        make_finding(
                                            check_id=f"M8-OSV-{vid}",
                                            title=f"Vulnerable dependency: {name}=={version} ({vid})",
                                            module=self.module,
                                            target=f"{eco}:{name}=={version}",
                                            standard_key="vulnerable_dependency",
                                            description=summary or f"Known advisory in {name}=={version}",
                                            evidence=f"OSV.dev batch advisory {vid}",
                                            remediation=f"Upgrade `{name}` to a patched version per {vid}.",
                                        )
                                    )
                        else:
                            result.errors.append(f"[Module 8/osv-batch] HTTP {resp.status_code}")
                    except Exception as exc:
                        result.errors.append(f"[Module 8/osv-batch] {type(exc).__name__}: {exc}")
                        continue

        # 2. TLS version / cipher suite grading (for HTTPS targets)
        if ctx.target_url:
            parsed = urllib.parse.urlparse(ctx.target_url)
            host = parsed.hostname
            port = parsed.port or 443
            if parsed.scheme == "https" and host:
                try:
                    connect_host = host
                    if ctx.block_private_ips:
                        from ..http_client import resolve_and_validate_host

                        connect_host = resolve_and_validate_host(host, port)
                    tls_ctx = ssl.create_default_context()
                    with socket.create_connection((connect_host, port), timeout=ctx.timeout) as sock:
                        with tls_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                            proto = ssock.version() or ""
                            cipher_info = ssock.cipher()
                            cipher_name = cipher_info[0] if cipher_info else ""
                            if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                                findings.append(
                                    make_finding(
                                        check_id="M8-TLS-PROTO",
                                        title=f"Deprecated TLS protocol negotiated: {proto}",
                                        module=self.module,
                                        target=ctx.target_url,
                                        standard_key="tls_deprecated",
                                        description=f"Server negotiated deprecated protocol `{proto}`.",
                                        evidence=f"Negotiated: {proto}, cipher: {cipher_name}",
                                        remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                                    )
                                )
                            if any(tok in cipher_name.upper() for tok in WEAK_CIPHER_TOKENS):
                                findings.append(
                                    make_finding(
                                        check_id="M8-TLS-CIPHER",
                                        title=f"Weak TLS cipher negotiated: {cipher_name}",
                                        module=self.module,
                                        target=ctx.target_url,
                                        standard_key="tls_deprecated",
                                        description=f"Server negotiated a weak cipher suite: `{cipher_name}`.",
                                        remediation="Restrict ciphers to modern AEAD suites (AES-GCM, ChaCha20-Poly1305).",
                                    )
                                )
                except Exception:
                    pass

            # 3. DNS / dangling CNAME hygiene (opt-in via check_dns)
            if ctx.check_dns and host and host not in ("localhost", "127.0.0.1"):
                try:
                    import dns.resolver  # type: ignore

                    answers = dns.resolver.resolve(host, "CNAME", lifetime=ctx.timeout)
                    for rdata in answers:
                        cname_target = str(rdata.target).rstrip(".").lower()
                        if any(cname_target.endswith(suf) for suf in DANGLING_CNAME_SUFFIXES):
                            try:
                                dns.resolver.resolve(cname_target, "A", lifetime=ctx.timeout)
                            except dns.resolver.NXDOMAIN:
                                findings.append(
                                    make_finding(
                                        check_id="M8-DNS-CNAME",
                                        title=f"Potential dangling CNAME: {host} -> {cname_target}",
                                        module=self.module,
                                        target=host,
                                        standard_key="dangling_cname",
                                        description="CNAME points to a cloud-provider hostname that returned NXDOMAIN (subdomain takeover risk).",
                                        evidence=f"{host} CNAME {cname_target} (NXDOMAIN)",
                                        remediation="Remove the stale DNS record or reclaim the target cloud resource.",
                                    )
                                )
                except Exception:
                    pass

        return findings
