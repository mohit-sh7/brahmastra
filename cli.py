#!/usr/bin/env python3
"""Brahmastra CLI — full-spectrum defensive vulnerability scanner."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from scanner.engine import ScanEngine
from scanner.models import ScanContext, ScanResult, diff_scan_results
from scanner.reporter import render_json, write_report
from scanner.standards import meets_threshold


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="brahmastra",
        description="Defensive, rule-based, self-service vulnerability scanner (OWASP / CWE / CVSS 3.1 / LLM Top 10).",
    )
    p.add_argument("--url", help="Target base URL (requires --confirm-ownership).")
    p.add_argument("--source", help="Path to local source directory for static analysis (Module 2 & 8).")
    p.add_argument("--github-repo", help="GitHub repository to scan directly (`owner/repo` or `https://github.com/owner/repo`; requires --confirm-ownership).")
    p.add_argument("--github-ref", help="Optional branch, tag, or commit SHA for --github-repo (defaults to default_branch).")
    p.add_argument("--github-token", help="GitHub token for private/rate-limited repos (prefer `env:GITHUB_TOKEN`; falls back to GITHUB_TOKEN/GH_TOKEN env vars).")
    p.add_argument(
        "--confirm-ownership",
        action="store_true",
        help="Required flag confirming authorization to scan --url or --github-repo.",
    )
    p.add_argument("--session-cookie", help="Session cookie for Account A (Module 4/5/6/7/10).")
    p.add_argument("--session-cookie-b", help="Session cookie for Account B (different privilege level).")
    p.add_argument("--bearer-token", help="Bearer JWT token for Account A.")
    p.add_argument("--bearer-token-b", help="Bearer JWT token for Account B.")
    p.add_argument("--object-url", action="append", default=[], help="Object URL to test for IDOR/BOLA (repeatable).")
    p.add_argument("--admin-url", action="append", default=[], help="Admin URL to test for privilege escalation (repeatable).")
    p.add_argument("--logout-url", help="Logout URL to verify session invalidation (Module 4).")
    p.add_argument("--login-url", help="Login URL for opt-in Module 3 rate-limit test.")
    p.add_argument("--test-brute-force", action="store_true", help="Opt-in: send throttled wrong login attempts (Module 3).")
    p.add_argument("--brute-force-attempts", type=int, default=5, help="Max login attempts for Module 3 (default 5, cap 10).")
    p.add_argument("--upload-endpoint", help="Explicit file upload endpoint URL (Module 7).")
    p.add_argument("--ssrf-canary-url", help="Optional canary callback URL for Module 6 SSRF check.")
    p.add_argument("--test-ai-endpoint", help="Opt-in: AI/LLM endpoint URL for Module 10 checks.")
    p.add_argument("--check-dns", action="store_true", help="Enable DNS/dangling CNAME hygiene check (Module 8).")
    p.add_argument("--osv-online", action="store_true", help="Enable live OSV.dev batch CVE lookup for lockfiles (Module 8).")
    p.add_argument("--osv-offline-db", help="Path to local offline JSON advisory DB for Module 8.")
    p.add_argument("--active-mode", action="store_true", help="Enable opt-in active/stateful staging checks (synthetic data + cleanup).")
    p.add_argument("--scope-host", action="append", default=[], help="Allowed hostname for crawler scope (repeatable).")
    p.add_argument("--crawl-max-pages", type=int, default=20, help="Max pages for BFS crawler (default 20).")
    p.add_argument("--crawl-playwright", action="store_true", help="Use Playwright headless browser for SPA route discovery.")
    p.add_argument("--state-db", help="Path to SQLite file for persisting crawl state.")
    p.add_argument("--crud-create-url", help="Staging POST endpoint for synthetic CRUD IDOR matrix (Module 4).")
    p.add_argument("--cart-url", help="Staging cart endpoint for active negative-quantity test (Module 9).")
    p.add_argument("--coupon-url", help="Staging coupon endpoint for active duplicate-coupon test (Module 9).")
    p.add_argument("--oob", action="store_true", help="Start self-hosted OOB canary server for blind SSRF verification.")
    p.add_argument("--oob-host", default="127.0.0.1", help="Bind host for OOB canary server (default 127.0.0.1; use 0.0.0.0 to expose).")
    p.add_argument("--oob-port", type=int, default=0, help="Bind port for OOB canary server (default 0 for ephemeral).")
    p.add_argument("--oob-public-url", help="External reachable callback base URL for OOB server behind NAT/proxy/tunnel.")
    p.add_argument("--allow-custom-plugins", action="store_true", help="Allow loading unrecognized .py check modules in scanner/checks/.")
    p.add_argument("--include-tests", action="store_true", help="Include test/fixture/mock files during source scanning (skipped by default).")
    p.add_argument("--scan-git-history", action="store_true", help="Scan recent git commit history for high-entropy secrets (Module 2).")
    p.add_argument("--login-creds-a", help="Test Account A credentials as `user:pass` or `env:VAR_NAME`.")
    p.add_argument("--login-creds-b", help="Test Account B credentials as `user:pass` or `env:VAR_NAME`.")
    p.add_argument("--config", help="Path to `.brahmastra.toml` config file.")
    p.add_argument("--rules-file", help="Path to JSON declarative custom rules file (Module 11).")
    p.add_argument("--firestore-rules", help="Path to Firestore Security Rules file (Module 12, emulator-only).")
    p.add_argument("--rules-config", help="Path to TOML config for Module 12 Firestore rules checks.")
    p.add_argument("--firestore-fix-out", help="Optional output path for suggested Firestore rules fix (never overwrites input).")
    p.add_argument("--ai-config", help="Path to JSON adapter config for custom AI endpoint field mapping (Module 10).")
    p.add_argument("--ignore-file", help="Path to `.brahmastraignore` suppression file.")
    p.add_argument("--import-report", action="append", default=[], help="External SARIF/Semgrep/Gitleaks/Trivy JSON report to merge.")
    p.add_argument("--concurrency", type=int, default=5, help="Max concurrent HTTP requests (default 5).")
    p.add_argument("--rate-limit", type=float, default=10.0, help="Max requests per second (default 10).")
    p.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout in seconds (default 8).")
    p.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification on HTTP requests.")
    p.add_argument("--out", help="Output report file (.json, .md, .html, or .sarif).")
    p.add_argument("--diff-against", help="Path to a previous JSON report to compute new/fixed/still-open diff.")
    p.add_argument("--ci", action="store_true", help="CI/CD mode: exit non-zero if any finding meets --fail-on threshold.")
    p.add_argument(
        "--fail-on",
        default="HIGH",
        choices=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        help="Severity threshold for --ci exit code (default HIGH).",
    )
    return p


def _parse_creds(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    import os

    if raw.startswith("env:"):
        var_name = raw[4:].strip()
        if not var_name:
            raise ValueError("Invalid credential reference 'env:': missing variable name.")
        if var_name not in os.environ or not os.environ[var_name].strip():
            raise ValueError(f"Environment variable '{var_name}' referenced by 'env:{var_name}' is not set or empty.")
        value = os.environ[var_name]
    else:
        value = raw

    if ":" not in value:
        raise ValueError(f"Credentials must be in 'username:password' format (got malformed value for '{raw}').")
    u, pw = value.split(":", 1)
    if not u:
        raise ValueError(f"Credentials missing username in '{raw}'.")
    return (u, pw)


def load_toml_config(path: str | Path) -> dict:
    """Load optional `.brahmastra.toml` defaults using Python 3.12 stdlib `tomllib`."""
    import tomllib

    p = Path(path)
    if not p.is_file():
        return {}
    return tomllib.loads(p.read_text(encoding="utf-8"))


async def run_cli(args: argparse.Namespace) -> int:
    cfg = load_toml_config(args.config) if getattr(args, "config", None) else {}
    url = args.url or cfg.get("url")
    source = args.source or cfg.get("source")
    if cfg.get("confirm_ownership"):
        print(
            "Warning: ignoring 'confirm_ownership' in --config; pass --confirm-ownership on the CLI.",
            file=sys.stderr,
        )
    confirm = bool(args.confirm_ownership)

    test_ai_endpoint = args.test_ai_endpoint or cfg.get("test_ai_endpoint")
    login_url = args.login_url or cfg.get("login_url")
    logout_url = args.logout_url or cfg.get("logout_url")
    upload_endpoint = args.upload_endpoint or cfg.get("upload_endpoint")
    object_urls = args.object_url or list(cfg.get("object_urls", []))
    admin_urls = args.admin_url or list(cfg.get("admin_urls", []))
    crud_create_url = args.crud_create_url or cfg.get("crud_create_url")
    cart_url = args.cart_url or cfg.get("cart_url")
    coupon_url = args.coupon_url or cfg.get("coupon_url")
    ssrf_canary_url = args.ssrf_canary_url or cfg.get("ssrf_canary_url")
    any_network_target = bool(
        url
        or test_ai_endpoint
        or login_url
        or logout_url
        or upload_endpoint
        or object_urls
        or admin_urls
        or crud_create_url
        or cart_url
        or coupon_url
        or ssrf_canary_url
    )

    firestore_rules = getattr(args, "firestore_rules", None) or cfg.get("firestore_rules")
    rules_config = getattr(args, "rules_config", None) or cfg.get("rules_config")
    firestore_fix_out = getattr(args, "firestore_fix_out", None) or cfg.get("firestore_fix_out")

    github_repo = getattr(args, "github_repo", None) or cfg.get("github_repo")
    github_ref = getattr(args, "github_ref", None) or cfg.get("github_ref")
    github_token_spec = getattr(args, "github_token", None)

    if not any_network_target and not source and not github_repo and not firestore_rules and not rules_config:
        print("Error: provide at least --url, a network target, --source, --github-repo, or --firestore-rules/--rules-config.", file=sys.stderr)
        return 2
    if (any_network_target or github_repo) and not confirm:
        print("Error: live-target and GitHub repository scanning require --confirm-ownership.", file=sys.stderr)
        return 2
    if source and github_repo:
        print("Error: pass either --source or --github-repo, not both.", file=sys.stderr)
        return 2

    if firestore_rules or rules_config:
        if not firestore_rules or not rules_config:
            print("Error: both --firestore-rules and --rules-config are required for Module 12.", file=sys.stderr)
            return 2
        from scanner.checks.mod12_firestore_rules import (
            FirestoreConfigError,
            FirestoreSafetyError,
            load_firestore_config,
        )

        try:
            load_firestore_config(rules_config)
        except (FirestoreSafetyError, FirestoreConfigError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    try:
        creds_a = _parse_creds(getattr(args, "login_creds_a", None))
        creds_b = _parse_creds(getattr(args, "login_creds_b", None))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if cfg.get("allow_custom_plugins"):
        print(
            "Warning: ignoring 'allow_custom_plugins' in --config; pass --allow-custom-plugins on the CLI.",
            file=sys.stderr,
        )
    allow_custom = bool(getattr(args, "allow_custom_plugins", False))

    def _build_ctx(effective_source: Path | None) -> ScanContext:
        return ScanContext(
            target_url=url,
            source_path=effective_source,
            confirm_ownership=confirm,
            session_cookie=args.session_cookie,
            session_cookie_b=args.session_cookie_b,
            bearer_token=args.bearer_token,
            bearer_token_b=args.bearer_token_b,
            login_creds_a=creds_a,
            login_creds_b=creds_b,
            object_urls=args.object_url or list(cfg.get("object_urls", [])),
            admin_urls=args.admin_url or list(cfg.get("admin_urls", [])),
            logout_url=args.logout_url or cfg.get("logout_url"),
            login_url=args.login_url or cfg.get("login_url"),
            test_brute_force=args.test_brute_force or bool(cfg.get("test_brute_force", False)),
            brute_force_attempts=args.brute_force_attempts,
            upload_endpoint=args.upload_endpoint or cfg.get("upload_endpoint"),
            ssrf_canary_url=args.ssrf_canary_url or cfg.get("ssrf_canary_url"),
            test_ai_endpoint=args.test_ai_endpoint or cfg.get("test_ai_endpoint"),
            check_dns=args.check_dns or bool(cfg.get("check_dns", False)),
            osv_online=args.osv_online or bool(cfg.get("osv_online", False)),
            osv_offline_db=args.osv_offline_db or cfg.get("osv_offline_db"),
            active_mode=args.active_mode or bool(cfg.get("active_mode", False)),
            scope_hosts=args.scope_host or list(cfg.get("scope_hosts", [])),
            crawl_max_pages=args.crawl_max_pages,
            crawl_use_playwright=args.crawl_playwright or bool(cfg.get("crawl_playwright", False)),
            state_db_path=args.state_db or cfg.get("state_db"),
            crud_create_url=args.crud_create_url or cfg.get("crud_create_url"),
            cart_url=args.cart_url or cfg.get("cart_url"),
            coupon_url=args.coupon_url or cfg.get("coupon_url"),
            oob_enabled=args.oob or bool(cfg.get("oob", False)),
            oob_host=getattr(args, "oob_host", None) or cfg.get("oob_host", "127.0.0.1"),
            oob_port=int(getattr(args, "oob_port", 0) or cfg.get("oob_port", 0)),
            oob_public_url=getattr(args, "oob_public_url", None) or cfg.get("oob_public_url"),
            allow_custom_plugins=allow_custom,
            include_tests=bool(getattr(args, "include_tests", False) or cfg.get("include_tests", False)),
            scan_git_history=args.scan_git_history or bool(cfg.get("scan_git_history", False)),
            ai_config_path=args.ai_config or cfg.get("ai_config"),
            rules_file=getattr(args, "rules_file", None) or cfg.get("rules_file"),
            firestore_rules_path=firestore_rules,
            firestore_config_path=rules_config,
            firestore_fix_out=firestore_fix_out,
            ignore_file=args.ignore_file or cfg.get("ignore_file"),
            external_reports=args.import_report or list(cfg.get("external_reports", [])),
            concurrency=args.concurrency,
            rate_limit_rps=args.rate_limit,
            timeout=args.timeout,
            verify_tls=not args.insecure,
        )

    engine = ScanEngine(allow_custom_plugins=allow_custom)
    if github_repo:
        from scanner.github_connector import (
            GitHubConnectorError,
            clone_github_repo_snapshot,
            resolve_github_token,
        )

        try:
            gh_token = resolve_github_token(github_token_spec)
            with clone_github_repo_snapshot(
                github_repo,
                ref=github_ref,
                token=gh_token,
                timeout=max(10.0, float(args.timeout)),
            ) as snap:
                ctx = _build_ctx(snap.root_path)
                result = await engine.run(ctx)
                if not url:
                    result.target = f"github:{snap.owner}/{snap.repo}@{snap.ref}"
        except GitHubConnectorError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    else:
        ctx = _build_ctx(Path(source) if source else None)
        result = await engine.run(ctx)

    diff = None
    if args.diff_against:
        prev_data = json.loads(Path(args.diff_against).read_text(encoding="utf-8"))
        prev_result = ScanResult.from_dict(prev_data)
        diff = diff_scan_results(prev_result, result)

    if args.out:
        out_file = write_report(result, args.out, diff=diff)
        print(f"Report written to {out_file}")
    else:
        print(render_json(result, diff=diff))

    summary = result.executive_summary()
    suppressed = summary.get("suppressed_findings", 0)
    sup_txt = f" | suppressed={suppressed}" if suppressed else ""
    print(
        f"Summary: {summary['total_findings']} findings{sup_txt} | "
        f"risk={summary['total_risk_score']} | "
        f"counts={summary['counts_by_severity']}",
        file=sys.stderr,
    )

    setup_errors = [
        e for e in result.errors
        if e.startswith("[Module 12/setup]") or e.startswith("[Module 12/untested]")
    ]
    if setup_errors:
        print(
            f"MODULE 12 FAILURE: {len(setup_errors)} setup/untested error(s) — refusing to report pass.",
            file=sys.stderr,
        )
        for err in setup_errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    if args.ci:
        failing = [f for f in result.findings if meets_threshold(f.severity, args.fail_on)]
        if failing:
            print(
                f"CI GATE FAILED: {len(failing)} finding(s) at or above {args.fail_on}.",
                file=sys.stderr,
            )
            return 1
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    sys.exit(asyncio.run(run_cli(args)))


if __name__ == "__main__":
    main()
