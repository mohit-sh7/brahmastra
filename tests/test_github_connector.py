"""Tests for direct read-only GitHub repository scanning (public & private repos)."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import cli
from scanner.engine import ScanEngine
from scanner.github_connector import (
    GitHubConnectorError,
    clone_github_repo_snapshot,
    parse_github_repo,
    resolve_github_token,
    safe_extract_tarball,
)
from scanner.models import ScanContext
from scanner.reporter import redact_sensitive_text


def _make_tarball(files: dict[str, bytes], *, prefix: str = "acme-demo-abc1234", add_symlink: bool = False, add_traversal: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if add_symlink:
            sym = tarfile.TarInfo(name=f"{prefix}/evil_link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
        if add_traversal:
            trav = tarfile.TarInfo(name="../escape.txt")
            trav.size = 4
            tf.addfile(trav, io.BytesIO(b"nope"))
    return buf.getvalue()


class TestGitHubConnector(unittest.TestCase):
    def test_parse_github_repo_valid_and_invalid(self):
        self.assertEqual(parse_github_repo("octocat/hello-world"), ("octocat", "hello-world"))
        self.assertEqual(parse_github_repo("https://github.com/octocat/hello-world.git"), ("octocat", "hello-world"))
        self.assertEqual(parse_github_repo("https://github.com/octocat/hello-world/tree/main"), ("octocat", "hello-world"))
        for bad in ("onlyone", "../evil", "https://evil.example/a/b", "http://github.com/a/b", "a/b/c"):
            with self.assertRaises(GitHubConnectorError):
                parse_github_repo(bad)

    def test_resolve_github_token_strict_env(self):
        with patch.dict(os.environ, {"MY_GH_TOK": "ghp_test1234567890abcdef"}, clear=False):
            self.assertEqual(resolve_github_token("env:MY_GH_TOK"), "ghp_test1234567890abcdef")
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(GitHubConnectorError):
                resolve_github_token("env:MISSING_GH_VAR")
            self.assertIsNone(resolve_github_token(None))

    def test_cli_requires_confirm_ownership_for_github_repo(self):
        parser = cli.build_parser()
        args = parser.parse_args(["--github-repo", "octocat/hello-world"])
        self.assertEqual(asyncio.run(cli.run_cli(args)), 2)

        # Reject passing both --source and --github-repo
        args_both = parser.parse_args(["--source", ".", "--github-repo", "octocat/hello-world", "--confirm-ownership"])
        self.assertEqual(asyncio.run(cli.run_cli(args_both)), 2)

    def test_safe_extract_blocks_symlink_traversal_and_limits(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(GitHubConnectorError):
                safe_extract_tarball(_make_tarball({"a.py": b"x=1"}, add_symlink=True), Path(td))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(GitHubConnectorError):
                safe_extract_tarball(_make_tarball({"a.py": b"x=1"}, add_traversal=True), Path(td))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(GitHubConnectorError):
                safe_extract_tarball(_make_tarball({"a.py": b"X" * 200}), Path(td), max_extracted_bytes=50)

    def test_public_and_private_repo_scan_via_mock_api(self):
        valid_token = "ghp_validtoken1234567890abcd"
        pub_tar = _make_tarball({"app.py": b'AWS = "AKIAIOSFODNN7EXAMPLE"\neval("1+1")\n'})
        priv_tar = _make_tarball({"secret.py": b'def f(request):\n    eval(request.args.get("x"))\n'})

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, code: int, obj: dict):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if self.path == "/repos/acme/public":
                    return self._send_json(200, {"full_name": "acme/public", "private": False, "default_branch": "main"})
                if self.path == "/repos/acme/public/tarball/main":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Length", str(len(pub_tar)))
                    self.end_headers()
                    self.wfile.write(pub_tar)
                    return
                if self.path == "/repos/acme/private":
                    if auth != f"Bearer {valid_token}":
                        return self._send_json(404, {"message": "Not Found"})
                    return self._send_json(200, {"full_name": "acme/private", "private": True, "default_branch": "dev"})
                if self.path == "/repos/acme/private/tarball/dev":
                    if auth != f"Bearer {valid_token}":
                        return self._send_json(401, {"message": "Bad credentials"})
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Length", str(len(priv_tar)))
                    self.end_headers()
                    self.wfile.write(priv_tar)
                    return
                return self._send_json(404, {"message": "Not Found"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # Public repo scan works without token and finds secret + eval
            with clone_github_repo_snapshot("acme/public", api_base=base) as snap:
                self.assertFalse(snap.private)
                self.assertEqual(snap.ref, "main")
                res = asyncio.run(ScanEngine().run(ScanContext(source_path=snap.root_path)))
                ids = {f.id for f in res.findings}
                self.assertIn("M2-SEC-AWS", ids)
                self.assertIn("M2-AST-EVAL", ids)
                extracted_path = snap.root_path
            self.assertFalse(extracted_path.exists(), "Temp snapshot directory was not cleaned up!")

            # Private repo fails cleanly without token
            with self.assertRaises(GitHubConnectorError) as ctx_err:
                with clone_github_repo_snapshot("acme/private", api_base=base):
                    pass
            self.assertIn("private repo", str(ctx_err.exception))

            # Private repo succeeds with valid token and detects taint finding
            with clone_github_repo_snapshot("acme/private", token=valid_token, api_base=base) as snap:
                self.assertTrue(snap.private)
                self.assertEqual(snap.ref, "dev")
                res = asyncio.run(ScanEngine().run(ScanContext(source_path=snap.root_path)))
                ids = {f.id for f in res.findings}
                self.assertIn("M2-TAINT-EVAL", ids)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_github_tokens_redacted_in_reports(self):
        classic = "ghp_1234567890abcdefghijklmnop"
        fine = "github_pat_11ABCDEFG0123456789_abcdef"
        red = redact_sensitive_text(f"tok1={classic} tok2={fine}")
        self.assertNotIn(classic, red)
        self.assertNotIn(fine, red)


if __name__ == "__main__":
    unittest.main()
