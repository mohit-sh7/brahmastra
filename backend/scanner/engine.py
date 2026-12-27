"""Plugin discovery and async execution engine for Brahmastra."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import pkgutil
from datetime import datetime, timezone
from typing import Any

from . import checks as checks_pkg
from .checks.base import BaseCheck
from .http_client import SafeAsyncClient
from .models import ScanContext, ScanResult


BUILTIN_CHECK_MODULES: frozenset[str] = frozenset(
    {
        "mod0_crawler",
        "mod1_headers_tls",
        "mod1_exposure_methods",
        "mod1_injection_probes",
        "mod2_source_scan",
        "mod2_ast_sast",
        "mod2_git_secrets",
        "mod2_iac_scan",
        "mod3_rate_limit",
        "mod4_auth_session",
        "mod5_api_security",
        "mod6_ssrf",
        "mod7_file_upload",
        "mod8_deps_infra",
        "mod9_business_logic",
        "mod10_llm_security",
        "mod11_custom_rules",
        "mod12_firestore_rules",
    }
)


def discover_checks(
    *,
    allow_custom_plugins: bool = False,
    skipped_out: list[str] | None = None,
) -> list[BaseCheck]:
    """Discover and instantiate BaseCheck subclasses in `scanner/checks/`.

    By default only built-in modules in `BUILTIN_CHECK_MODULES` are imported so
    untrusted `.py` files dropped into `scanner/checks/` cannot execute unless
    `allow_custom_plugins=True` is explicitly passed.
    """
    instances: list[BaseCheck] = []
    seen_classes: set[type[BaseCheck]] = set()

    for mod_info in sorted(pkgutil.iter_modules(checks_pkg.__path__), key=lambda m: m.name):
        if mod_info.name.startswith("_") or mod_info.name == "base":
            continue
        if not allow_custom_plugins and mod_info.name not in BUILTIN_CHECK_MODULES:
            if skipped_out is not None:
                skipped_out.append(mod_info.name)
            continue
        module = importlib.import_module(f"{checks_pkg.__name__}.{mod_info.name}")
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(obj, BaseCheck)
                and obj is not BaseCheck
                and not inspect.isabstract(obj)
                and obj not in seen_classes
            ):
                seen_classes.add(obj)
                instances.append(obj())

    instances.sort(key=lambda c: (c.order, c.module, c.name))
    return instances


class ScanEngine:
    """Runs applicable check plugins against a target URL and/or source tree."""

    def __init__(
        self,
        plugins: list[BaseCheck] | None = None,
        *,
        allow_custom_plugins: bool = False,
    ) -> None:
        self._skipped_plugins: list[str] = []
        self.plugins = (
            plugins
            if plugins is not None
            else discover_checks(
                allow_custom_plugins=allow_custom_plugins,
                skipped_out=self._skipped_plugins,
            )
        )

    async def run(self, ctx: ScanContext) -> ScanResult:
        from .models import has_network_target

        if has_network_target(ctx) and not ctx.confirm_ownership:
            raise ValueError(
                "Live-target scanning requires --confirm-ownership to verify authorization."
            )

        target_label = (
            ctx.target_url
            or ctx.test_ai_endpoint
            or (str(ctx.source_path) if ctx.source_path else "unknown")
        )
        result = ScanResult(target=target_label)

        for skipped in self._skipped_plugins:
            result.errors.append(
                f"[Engine/plugin-allowlist] Skipped unrecognized check module '{skipped}' "
                "(pass --allow-custom-plugins to enable)."
            )

        applicable = [p for p in self.plugins if p.is_applicable(ctx)]

        started_oob = None
        if ctx.oob_enabled and ctx.oob_server is None:
            from .oob import OobCanaryServer

            started_oob = OobCanaryServer(
                host=ctx.oob_host,
                port=ctx.oob_port,
                public_url=ctx.oob_public_url,
            )
            started_oob.start()
            ctx.oob_server = started_oob

        try:
            from urllib.parse import urlparse

            primary_url = ctx.target_url or ctx.test_ai_endpoint or ""
            target_host = (urlparse(primary_url).hostname or "").lower() if primary_url else ""
            if not target_host and ctx.firestore_config_path:
                try:
                    from .checks.mod12_firestore_rules import load_firestore_config

                    fs_cfg = load_firestore_config(ctx.firestore_config_path)
                    target_host = fs_cfg.emulator_host.strip("[]").lower()
                except Exception:
                    target_host = ""
            allowed_hosts = {h.lower() for h in ctx.scope_hosts} if ctx.scope_hosts else (
                {target_host} if target_host else None
            )
            auth_hosts = {target_host} if target_host else allowed_hosts
            auth_origins: set[str] | None = None
            if primary_url:
                parsed_p = urlparse(primary_url)
                if parsed_p.scheme and parsed_p.hostname:
                    eff_port = parsed_p.port or (443 if parsed_p.scheme.lower() == "https" else 80)
                    auth_origins = {f"{parsed_p.scheme.lower()}://{parsed_p.hostname.lower()}:{eff_port}"}

            async with SafeAsyncClient(
                concurrency=ctx.concurrency,
                rate_limit_rps=ctx.rate_limit_rps,
                timeout=ctx.timeout,
                verify_tls=ctx.verify_tls,
                transport=ctx.transport,
                allowed_hosts=allowed_hosts,
                auth_hosts=auth_hosts,
                auth_origins=auth_origins,
                block_private_ips=ctx.block_private_ips,
            ) as client:
                try:
                    order_groups: dict[int, list[BaseCheck]] = {}
                    for plugin in applicable:
                        order_groups.setdefault(plugin.order, []).append(plugin)

                    for order_key in sorted(order_groups):
                        group = order_groups[order_key]
                        tasks = [self._run_one(p, ctx, client, result) for p in group]
                        await asyncio.gather(*tasks)
                finally:
                    # Run cleanup callbacks while SafeAsyncClient is still open
                    for cb in list(ctx.cleanup_callbacks):
                        try:
                            res = cb(client) if inspect.signature(cb).parameters else cb()
                            if inspect.isawaitable(res):
                                await res
                        except Exception as exc:
                            result.errors.append(f"[Cleanup] {type(exc).__name__}: {exc}")
                    ctx.cleanup_callbacks.clear()
        finally:
            if started_oob is not None:
                started_oob.stop()
                ctx.oob_server = None

        # Ingest optional external tool reports (SARIF, Semgrep, Gitleaks)
        if ctx.external_reports:
            from .adapters import load_external_report

            for ext_path in ctx.external_reports:
                try:
                    result.findings.extend(load_external_report(ext_path))
                except Exception as exc:
                    result.errors.append(f"[Adapter/{ext_path}] {exc}")

        # Deduplicate findings with identical fingerprints (keeping highest CVSS / richer evidence)
        dedup_map: dict[str, Any] = {}
        for f in result.findings:
            fp = f.fingerprint
            existing = dedup_map.get(fp)
            if existing is None or (f.cvss_score, len(f.evidence)) > (existing.cvss_score, len(existing.evidence)):
                dedup_map[fp] = f
        result.findings = list(dedup_map.values())

        # Apply suppression rules ONLY when explicitly requested via --ignore-file (never auto-load from scanned repo)
        if ctx.ignore_file:
            from pathlib import Path
            from .ignore import IgnoreRules

            rules = IgnoreRules.from_file(Path(ctx.ignore_file))
            result.findings, result.suppressed_count = rules.filter_findings(result.findings)

        result.modules_run = sorted(set(result.modules_run))
        result.completed_at = datetime.now(timezone.utc).isoformat()
        return result

    async def _run_one(
        self,
        plugin: BaseCheck,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> None:
        try:
            findings = await plugin.run(ctx, client, result)
            result.modules_run.append(plugin.module)
            if findings:
                result.findings.extend(findings)
        except Exception as exc:  # pragma: no cover - defensive isolation
            result.errors.append(f"[{plugin.module}/{plugin.name}] {type(exc).__name__}: {exc}")
