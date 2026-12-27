#!/usr/bin/env python3
"""Zero-dependency HTTP API server for deploying Brahmastra backend on Cloud Run."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from scanner.engine import BUILTIN_CHECK_MODULES, ScanEngine
from scanner.github_connector import (
    GitHubConnectorError,
    clone_github_repo_snapshot,
    resolve_github_token,
)
from scanner.models import ScanContext
from scanner.reporter import redact_sensitive_text, render_json

MAX_BODY_BYTES = 512 * 1024  # 512 KB cap for JSON API requests


class BrahmastraApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Any) -> None:
        raw = (payload if isinstance(payload, str) else json.dumps(payload, indent=2)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds {MAX_BODY_BYTES} bytes limit.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path in ("/", "/health", "/api/health"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "brahmastra-backend",
                    "engine": "brahmastra-python-v0.3",
                    "pythonVersion": sys.version.split()[0],
                    "modulesCount": len(BUILTIN_CHECK_MODULES),
                    "modules": sorted(BUILTIN_CHECK_MODULES),
                    "endpoints": [
                        "GET /health",
                        "GET /api/backend/status",
                        "POST /api/scan/code",
                        "POST /api/github/scan",
                        "POST /api/backend/scan/live",
                    ],
                },
            )
            return

        if path == "/api/backend/status":
            self._send_json(
                200,
                {
                    "available": True,
                    "engine": "brahmastra-python-v0.3",
                    "pythonVersion": f"Python {sys.version.split()[0]}",
                    "modulesCount": len(BUILTIN_CHECK_MODULES),
                    "modules": sorted(BUILTIN_CHECK_MODULES),
                    "oauthConfigured": bool(
                        os.environ.get("GITHUB_CLIENT_ID") and os.environ.get("GITHUB_CLIENT_SECRET")
                    ),
                },
            )
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            body = self._read_json()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body."})
            return

        if path == "/api/scan/code":
            files = body.get("files")
            if not isinstance(files, list) or not files:
                self._send_json(400, {"error": "Provide a non-empty 'files' array of {name, content}."})
                return
            if len(files) > 50:
                self._send_json(400, {"error": "Maximum 50 files per request."})
                return
            with tempfile.TemporaryDirectory(prefix="brahmastra_code_") as td:
                root = Path(td).resolve()
                for item in files:
                    if not isinstance(item, dict):
                        continue
                    rel = str(item.get("name", "")).strip().lstrip("/")
                    content = str(item.get("content", ""))
                    if not rel or ".." in Path(rel).parts or "\\" in rel:
                        self._send_json(400, {"error": f"Invalid file path: {rel!r}"})
                        return
                    target = (root / rel).resolve()
                    try:
                        target.relative_to(root)
                    except ValueError:
                        self._send_json(400, {"error": f"File path escapes temp root: {rel!r}"})
                        return
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                ctx = ScanContext(source_path=root, include_tests=True)
                result = asyncio.run(ScanEngine().run(ctx))
                result.target = str(body.get("target") or "api:inline-source")
                self._send_json(200, render_json(result))
            return

        if path == "/api/github/scan":
            if body.get("confirm_ownership") is not True:
                self._send_json(
                    400,
                    {"error": "Explicit permission confirmation (confirm_ownership: true) is required."},
                )
                return
            repo_spec = str(body.get("full_name") or body.get("repo") or "").strip()
            ref = str(body["ref"]).strip() if body.get("ref") else None
            auth_hdr = self.headers.get("Authorization", "")
            tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else resolve_github_token(None)
            try:
                with clone_github_repo_snapshot(repo_spec, ref=ref, token=tok) as snap:
                    ctx = ScanContext(source_path=snap.root_path, confirm_ownership=True)
                    result = asyncio.run(ScanEngine().run(ctx))
                    result.target = f"github:{snap.owner}/{snap.repo}@{snap.ref}"
                    self._send_json(200, render_json(result))
            except GitHubConnectorError as exc:
                self._send_json(400, {"error": redact_sensitive_text(str(exc))})
            return

        if path == "/api/backend/scan/live":
            if body.get("confirm_ownership") is not True:
                self._send_json(
                    400,
                    {"error": "Explicit ownership confirmation (confirm_ownership: true) is required."},
                )
                return
            url = str(body.get("url", "")).strip()
            if not (url.startswith("https://") or url.startswith("http://")):
                self._send_json(400, {"error": "Only http:// and https:// URLs are supported."})
                return
            ctx = ScanContext(
                target_url=url,
                confirm_ownership=True,
                active_mode=body.get("active_mode") is True,
                oob_enabled=False,
            )
            result = asyncio.run(ScanEngine().run(ctx))
            self._send_json(200, render_json(result))
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    srv = ThreadingHTTPServer((host, port), BrahmastraApiHandler)
    print(f"Brahmastra API server listening on http://{host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
