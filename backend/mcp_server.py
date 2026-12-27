#!/usr/bin/env python3
"""Zero-dependency MCP (Model Context Protocol) stdio connector for GitHub + Brahmastra.

Exposes read-only GitHub repository tools and Brahmastra scanning over JSON-RPC 2.0
stdio so any MCP client (Antigravity, Claude Desktop, Cursor, VS Code) can connect
to public and private GitHub repositories using the user's `GITHUB_TOKEN`/`GH_TOKEN`.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from scanner.engine import ScanEngine
from scanner.github_connector import (
    GITHUB_API_BASE,
    GitHubConnectorError,
    _build_opener,
    _read_capped,
    clone_github_repo_snapshot,
    fetch_repo_metadata,
    parse_github_repo,
    resolve_github_token,
)
from scanner.models import ScanContext
from scanner.reporter import redact_sensitive_text, render_json

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "brahmastra-github-mcp", "version": "0.3.0"}
MAX_FILE_BYTES = 512 * 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "github_list_repos",
        "description": "List GitHub repositories accessible with the configured token (public and private).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "visibility": {
                    "type": "string",
                    "enum": ["all", "public", "private"],
                    "default": "all",
                },
                "per_page": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
        },
    },
    {
        "name": "github_get_repo",
        "description": "Fetch read-only metadata for a GitHub repository (`owner/repo` or URL).",
        "inputSchema": {
            "type": "object",
            "properties": {"repo": {"type": "string", "description": "owner/repo or https://github.com/owner/repo"}},
            "required": ["repo"],
        },
    },
    {
        "name": "github_read_file",
        "description": "Read a single file from a public or private GitHub repository (redacted by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "owner/repo"},
                "path": {"type": "string", "description": "Path inside the repository"},
                "ref": {"type": "string", "description": "Optional branch, tag, or commit SHA"},
                "redact": {"type": "boolean", "default": True},
            },
            "required": ["repo", "path"],
        },
    },
    {
        "name": "github_scan_repo",
        "description": "Scan a public or private GitHub repository with Brahmastra (Modules 2 & 8). Requires confirm_ownership=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "owner/repo or https://github.com/owner/repo"},
                "ref": {"type": "string", "description": "Optional branch, tag, or commit SHA"},
                "confirm_ownership": {"type": "boolean", "description": "Must be true to confirm permission to scan."},
            },
            "required": ["repo", "confirm_ownership"],
        },
    },
]


def _gh_get_json(url: str, *, token: str | None, api_base: str, timeout: float = 15.0) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Brahmastra-GitHub-MCP/0.3",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = _build_opener(api_base)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = _read_capped(resp, 2 * 1024 * 1024)
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise GitHubConnectorError(f"GitHub API returned HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise GitHubConnectorError(f"GitHub API connection failed: {exc.reason}") from exc


def _text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def call_tool(
    name: str,
    arguments: dict[str, Any] | None,
    *,
    api_base: str = GITHUB_API_BASE,
    token: str | None = None,
) -> dict[str, Any]:
    args = arguments or {}
    eff_token = token if token is not None else resolve_github_token(None)

    try:
        if name == "github_list_repos":
            if not eff_token:
                return _text_result(
                    "GITHUB_TOKEN (or GH_TOKEN) is required to list your public and private repositories.",
                    is_error=True,
                )
            vis = str(args.get("visibility", "all"))
            if vis not in ("all", "public", "private"):
                vis = "all"
            per_page = max(1, min(int(args.get("per_page", 30)), 100))
            url = f"{api_base.rstrip('/')}/user/repos?visibility={vis}&per_page={per_page}&sort=updated"
            data = _gh_get_json(url, token=eff_token, api_base=api_base)
            items = [
                {
                    "full_name": r.get("full_name"),
                    "private": bool(r.get("private", False)),
                    "default_branch": r.get("default_branch"),
                    "description": r.get("description"),
                    "html_url": r.get("html_url"),
                }
                for r in (data if isinstance(data, list) else [])
            ]
            return _text_result(json.dumps(items, indent=2))

        if name == "github_get_repo":
            owner, repo = parse_github_repo(str(args.get("repo", "")))
            meta = fetch_repo_metadata(owner, repo, token=eff_token, api_base=api_base)
            summary = {
                "full_name": meta.get("full_name", f"{owner}/{repo}"),
                "private": bool(meta.get("private", False)),
                "default_branch": meta.get("default_branch"),
                "description": meta.get("description"),
                "language": meta.get("language"),
                "html_url": meta.get("html_url"),
                "updated_at": meta.get("updated_at"),
            }
            return _text_result(json.dumps(summary, indent=2))

        if name == "github_read_file":
            owner, repo = parse_github_repo(str(args.get("repo", "")))
            rel_path = str(args.get("path", "")).lstrip("/")
            if not rel_path or ".." in rel_path.split("/"):
                return _text_result("Invalid repository file path.", is_error=True)
            ref = args.get("ref")
            redact = bool(args.get("redact", True))
            q_path = urllib.parse.quote(rel_path, safe="/")
            url = f"{api_base.rstrip('/')}/repos/{owner}/{repo}/contents/{q_path}"
            if ref:
                url += f"?ref={urllib.parse.quote(str(ref), safe='')}"
            data = _gh_get_json(url, token=eff_token, api_base=api_base)
            if not isinstance(data, dict) or data.get("encoding") != "base64":
                return _text_result(f"Unsupported or non-file response for '{rel_path}'.", is_error=True)
            raw_bytes = base64.b64decode(data.get("content", ""))
            if len(raw_bytes) > MAX_FILE_BYTES:
                return _text_result(f"File exceeds {MAX_FILE_BYTES} byte limit.", is_error=True)
            text = raw_bytes.decode("utf-8", errors="replace")
            if redact:
                text = redact_sensitive_text(text)
            return _text_result(text)

        if name == "github_scan_repo":
            if not bool(args.get("confirm_ownership", False)):
                return _text_result(
                    "Refusing to scan without confirm_ownership=true (explicit user permission required).",
                    is_error=True,
                )
            repo_spec = str(args.get("repo", ""))
            ref = str(args["ref"]) if args.get("ref") else None
            with clone_github_repo_snapshot(repo_spec, ref=ref, token=eff_token, api_base=api_base) as snap:
                ctx = ScanContext(source_path=snap.root_path, confirm_ownership=True)
                result = asyncio.run(ScanEngine().run(ctx))
                result.target = f"github:{snap.owner}/{snap.repo}@{snap.ref}"
                return _text_result(render_json(result))

        return _text_result(f"Unknown tool: {name}", is_error=True)
    except GitHubConnectorError as exc:
        return _text_result(str(exc), is_error=True)


def handle_request(
    msg: dict[str, Any],
    *,
    api_base: str = GITHUB_API_BASE,
    token: str | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if msg_id is None:
        return None  # Notification (e.g. notifications/initialized)

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") or {}
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": call_tool(tool_name, tool_args, api_base=api_base, token=token),
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
