"""Stateful BFS HTML crawler, form parser, and optional Playwright SPA adapter."""

from __future__ import annotations

import re
import urllib.parse
from collections import deque
from typing import Any

from ..http_client import SafeAsyncClient, auth_headers
from ..models import Finding, ScanContext, ScanResult
from ..state import ScanStateDB
from .base import BaseCheck

HREF_RE = re.compile(r'href=["\']([^"\'#]+)["\']', re.I)
FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.I | re.S)
ACTION_RE = re.compile(r'action=["\']([^"\']*)["\']', re.I)
METHOD_RE = re.compile(r'method=["\']?([a-zA-Z]+)["\']?', re.I)
INPUT_NAME_RE = re.compile(r'<input\b[^>]*name=["\']([^"\']+)["\']', re.I)


def in_scope(url: str, allowed_hosts: set[str]) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() in allowed_hosts


JS_ROUTE_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|open)\(\s*['"`]((?:/|https?://)[^'"`\s)]+)['"`]""",
    re.I,
)
JS_API_PATH_RE = re.compile(r"""['"`](/(?:api|v\d+|graphql|openapi\.json|swagger\.json)[/A-Za-z0-9_.\-?&={}:]*)['"`]""")
SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*src=["']([^"']+)["']""", re.I)


def extract_js_routes_and_params(base_url: str, js_text: str) -> tuple[set[str], dict[str, set[str]]]:
    """Extract hidden API routes, GraphQL/OpenAPI paths, and query params from bundled JS."""
    urls: set[str] = set()
    params: dict[str, set[str]] = {}
    for raw in list(JS_ROUTE_RE.findall(js_text)) + list(JS_API_PATH_RE.findall(js_text)):
        cleaned = raw.strip().split("${", 1)[0]
        if not cleaned or len(cleaned) > 200:
            continue
        full = urllib.parse.urljoin(base_url, cleaned)
        parsed = urllib.parse.urlparse(full)
        base_ep = urllib.parse.urlunparse(parsed._replace(query="", fragment=""))
        urls.add(full)
        q_keys = [k for k, _ in urllib.parse.parse_qsl(parsed.query)]
        if q_keys:
            params.setdefault(base_ep, set()).update(q_keys)
    return urls, params


def extract_links_and_forms(base_url: str, html_text: str) -> tuple[list[str], list[dict[str, Any]]]:
    links: list[str] = []
    for raw in HREF_RE.findall(html_text):
        links.append(urllib.parse.urljoin(base_url, raw.strip()))

    forms: list[dict[str, Any]] = []
    for form_html in FORM_RE.findall(html_text):
        action_m = ACTION_RE.search(form_html)
        method_m = METHOD_RE.search(form_html)
        action = urllib.parse.urljoin(base_url, action_m.group(1)) if action_m else base_url
        method = method_m.group(1).upper() if method_m else "GET"
        fields = INPUT_NAME_RE.findall(form_html)
        has_csrf = any(
            tok in f.lower() for f in fields for tok in ("csrf", "_token", "authenticity_token")
        )
        forms.append({"action": action, "method": method, "fields": fields, "has_csrf": has_csrf})
    return links, forms


class StatefulCrawlerCheck(BaseCheck):
    name = "stateful_crawler"
    module = "Crawler"
    requires_live_target = True
    order = 5  # Runs before all active/passive endpoint checks

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        root_parsed = urllib.parse.urlparse(ctx.target_url)
        allowed_hosts = {h.lower() for h in ctx.scope_hosts} if ctx.scope_hosts else set()
        if root_parsed.hostname:
            allowed_hosts.add(root_parsed.hostname.lower())

        db = ScanStateDB(ctx.state_db_path or ":memory:")
        hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)

        # Resume/seed discovery cache from any previously persisted SQLite crawl state
        visited: set[str] = set()
        for row in db.list_endpoints():
            ctx.discovered_endpoints.add(row["url"])
            if row["params"]:
                ctx.discovered_params.setdefault(row["url"].split("?", 1)[0], set()).update(row["params"])
        for frow in db.list_forms():
            if not any(f["action"] == frow["action"] and f["method"] == frow["method"] for f in ctx.discovered_forms):
                ctx.discovered_forms.append(frow)

        # Optional Playwright SPA route discovery
        if ctx.crawl_use_playwright:
            try:
                spa_urls = await self._crawl_playwright(ctx.target_url, allowed_hosts, ctx.timeout)
                for u in spa_urls:
                    ctx.discovered_endpoints.add(u)
                    db.add_endpoint(u, source="playwright")
            except Exception as exc:
                result.errors.append(f"[Crawler/playwright] {type(exc).__name__}: {exc}")

        queue: deque[str] = deque([ctx.target_url])
        max_pages = max(1, min(ctx.crawl_max_pages, 100))

        while queue and len(visited) < max_pages:
            url = queue.popleft()
            if url in visited or not in_scope(url, allowed_hosts):
                continue
            visited.add(url)

            parsed = urllib.parse.urlparse(url)
            clean_url = urllib.parse.urlunparse(parsed._replace(fragment=""))
            q_params = [k for k, _ in urllib.parse.parse_qsl(parsed.query)]
            if q_params:
                ctx.discovered_params.setdefault(clean_url.split("?", 1)[0], set()).update(q_params)
            ctx.discovered_endpoints.add(clean_url)
            db.add_endpoint(clean_url, params=q_params)

            try:
                resp = await client.get(clean_url, headers=hdr)
            except Exception:
                continue

            if "text/html" not in resp.header("content-type").lower():
                continue

            links, forms = extract_links_and_forms(clean_url, resp.text)
            for link in links:
                lp = urllib.parse.urlparse(link)
                norm = urllib.parse.urlunparse(lp._replace(fragment=""))
                if norm not in visited and in_scope(norm, allowed_hosts):
                    queue.append(norm)

            for form in forms:
                if not any(f["action"] == form["action"] and f["method"] == form["method"] for f in ctx.discovered_forms):
                    ctx.discovered_forms.append(form)
                ctx.discovered_endpoints.add(form["action"])
                db.add_form(form["action"], form["method"], form["fields"], form["has_csrf"])
                if form["fields"]:
                    ctx.discovered_params.setdefault(form["action"], set()).update(form["fields"])

        db.close()
        return []

    async def _crawl_playwright(
        self, start_url: str, allowed_hosts: set[str], timeout: float
    ) -> set[str]:
        from playwright.async_api import async_playwright  # type: ignore

        found: set[str] = set()
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            page.on(
                "request",
                lambda req: found.add(req.url) if in_scope(req.url, allowed_hosts) else None,
            )
            await page.goto(start_url, timeout=int(timeout * 1000), wait_until="networkidle")
            hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            for h in hrefs:
                if in_scope(h, allowed_hosts):
                    found.add(h)
            await browser.close()
        return found
