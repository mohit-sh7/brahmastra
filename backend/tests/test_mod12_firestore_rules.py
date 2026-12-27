"""Unit tests for Module 12 (Firestore Security Rules authorization testing)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.checks.mod12_firestore_rules import (
    FirestoreConfigError,
    FirestoreSafetyError,
    load_firestore_config,
)
from scanner.engine import BUILTIN_CHECK_MODULES, discover_checks


class TestModule12ConfigAndSafety(unittest.TestCase):
    def test_registered_in_builtin_allowlist(self):
        self.assertIn("mod12_firestore_rules", BUILTIN_CHECK_MODULES)
        names = {p.name for p in discover_checks()}
        self.assertIn("firestore_rules_authz", names)

    def test_rejects_non_demo_project_id(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "prod-app"\n'
                'emulator_host = "127.0.0.1"\n'
                'emulator_port = 8080\n'
                '[[collections]]\n'
                'path = "users/{uid}"\n'
                'access = "owner"\n'
                'owner_path_segment = "uid"\n',
                encoding="utf-8",
            )
            with self.assertRaises(FirestoreSafetyError):
                load_firestore_config(cfg)

    def test_rejects_non_loopback_host(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "demo-app"\n'
                'emulator_host = "firestore.googleapis.com"\n'
                'emulator_port = 443\n'
                '[[collections]]\n'
                'path = "users/{uid}"\n'
                'access = "owner"\n'
                'owner_path_segment = "uid"\n',
                encoding="utf-8",
            )
            with self.assertRaises(FirestoreSafetyError):
                load_firestore_config(cfg)

    def test_rejects_missing_explicit_access(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "demo-app"\n'
                'emulator_host = "127.0.0.1"\n'
                'emulator_port = 8080\n'
                '[[collections]]\n'
                'path = "users/{uid}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(FirestoreConfigError):
                load_firestore_config(cfg)

    def test_cli_exits_2_on_unsafe_project_id(self):
        with tempfile.TemporaryDirectory() as td:
            rules = Path(td) / "firestore.rules"
            rules.write_text("rules_version = '2'; service cloud.firestore {}", encoding="utf-8")
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "my-real-project"\n'
                'emulator_host = "127.0.0.1"\n'
                'emulator_port = 8080\n'
                '[[collections]]\n'
                'path = "users/{uid}"\n'
                'access = "owner"\n'
                'owner_path_segment = "uid"\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(PROJECT_ROOT / "cli.py"), "--firestore-rules", str(rules), "--rules-config", str(cfg)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("demo-", proc.stderr)

    def test_valid_nested_config_loads(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "demo-brahmastra"\n'
                'emulator_host = "localhost"\n'
                'emulator_port = 8080\n'
                '[[collections]]\n'
                'path = "users/{uid}/orders"\n'
                'access = "owner"\n'
                'owner_path_segment = "uid"\n'
                'protected_fields = ["role", "paid"]\n',
                encoding="utf-8",
            )
            parsed = load_firestore_config(cfg)
            self.assertEqual(parsed.project_id, "demo-brahmastra")
            self.assertEqual(parsed.collections[0].protected_fields, ["role", "paid"])


class _FakeFirestoreEmulatorHandler:
    """Factory creating a minimal Firestore Emulator REST protocol handler for unit tests."""

    @staticmethod
    def make(break_owner_on_fix: bool = False):
        import json
        import urllib.parse
        from http.server import BaseHTTPRequestHandler

        state = {"rules": "", "docs": {}}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, body: dict):
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _actor(self) -> str:
                import base64

                auth = self.headers.get("Authorization", "")
                if auth == "Bearer owner":
                    return "owner"
                if auth.startswith("Bearer "):
                    tok = auth[7:].split(".")
                    if len(tok) == 3:
                        padded = tok[1] + "=" * ((4 - len(tok[1]) % 4) % 4)
                        return json.loads(base64.urlsafe_b64decode(padded)).get("user_id", "anon")
                return "anon"

            def _is_fixed(self) -> bool:
                return "affectedKeys()" in state["rules"]

            def _allow(self, actor: str, op: str, path: str, body: dict) -> bool:
                if actor == "owner":
                    return True
                if not self._is_fixed():
                    # Vulnerable: any signed-in user can read/write/update protected fields
                    return actor != "anon"
                if break_owner_on_fix and actor == "alice":
                    return False
                # Fixed: owner-only + protected field guard on both create and update
                if actor == "alice":
                    if op in ("PATCH", "POST") and "role" in (body.get("fields") or {}):
                        return False
                    return True
                return False

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                files = data.get("rules", {}).get("files", [])
                state["rules"] = files[0]["content"] if files else ""
                self._send(200, {"loaded": True})

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                actor = self._actor()
                if self._allow(actor, "GET", parsed.path, {}):
                    self._send(200, state["docs"].get(parsed.path, {"documents": []}))
                else:
                    self._send(403, {"error": {"status": "PERMISSION_DENIED"}})

            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                actor = self._actor()
                if parsed.path.endswith(":runQuery"):
                    if self._allow(actor, "LIST", parsed.path, data):
                        self._send(200, {"results": []})
                    else:
                        self._send(403, {"error": {"status": "PERMISSION_DENIED"}})
                    return
                doc_id = urllib.parse.parse_qs(parsed.query).get("documentId", ["doc"])[0]
                full = f"{parsed.path}/{doc_id}"
                if self._allow(actor, "POST", full, data):
                    state["docs"][full] = data
                    self._send(200, data)
                else:
                    self._send(403, {"error": {"status": "PERMISSION_DENIED"}})

            def do_PATCH(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                actor = self._actor()
                if self._allow(actor, "PATCH", parsed.path, data):
                    state["docs"][parsed.path] = data
                    self._send(200, data)
                else:
                    self._send(403, {"error": {"status": "PERMISSION_DENIED"}})

            def do_DELETE(self):
                parsed = urllib.parse.urlparse(self.path)
                actor = self._actor()
                if self._allow(actor, "DELETE", parsed.path, {}):
                    state["docs"].pop(parsed.path, None)
                    self._send(200, {})
                else:
                    self._send(403, {"error": {"status": "PERMISSION_DENIED"}})

        return Handler


class TestModule12ProtocolAndFixVerification(unittest.TestCase):
    def _run_against_fake(self, break_owner_on_fix: bool = False):
        import asyncio
        import threading
        from http.server import ThreadingHTTPServer
        from scanner.checks.mod12_firestore_rules import FirestoreRulesCheck
        from scanner.http_client import SafeAsyncClient
        from scanner.models import ScanContext, ScanResult

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeFirestoreEmulatorHandler.make(break_owner_on_fix))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                rules_p = Path(td) / "firestore.rules"
                orig_rules = "rules_version = '2'; service cloud.firestore { match /users/{id} { allow read, write: if request.auth != null; } }"
                rules_p.write_text(orig_rules, encoding="utf-8")
                cfg_p = Path(td) / "rules.toml"
                cfg_p.write_text(
                    f'project_id = "demo-test"\nemulator_host = "127.0.0.1"\nemulator_port = {port}\n'
                    '[[collections]]\npath = "users"\naccess = "owner"\nowner_field = "ownerId"\n'
                    'protected_fields = ["role"]\nallowed_update_fields = ["note"]\n',
                    encoding="utf-8",
                )
                ctx = ScanContext(firestore_rules_path=str(rules_p), firestore_config_path=str(cfg_p))
                res = ScanResult("demo-test")

                async def _go():
                    async with SafeAsyncClient(rate_limit_rps=100, allowed_hosts={"127.0.0.1"}, auth_hosts={"127.0.0.1"}) as c:
                        return await FirestoreRulesCheck().run(ctx, c, res)

                findings = asyncio.run(_go())
                # Original rules file must NEVER be overwritten
                self.assertEqual(rules_p.read_text(encoding="utf-8"), orig_rules)
                fix_file = rules_p.with_name("firestore.fixed.rules")
                self.assertTrue(fix_file.is_file())
                return findings, res, fix_file.read_text(encoding="utf-8")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_detects_three_bugs_and_verifies_fix(self):
        findings, res, fix_text = self._run_against_fake(break_owner_on_fix=False)
        ids = {f.id for f in findings}
        self.assertIn("M12-FS-USER_B-GET", ids)
        self.assertIn("M12-FS-USER_B-UPDATE", ids)
        self.assertIn("M12-FS-CREATE-PROTECTED-ROLE", ids)
        self.assertIn("M12-FS-PROTECTED-ROLE", ids)
        summary = next(f for f in findings if f.id == "M12-FS-FIX-SUMMARY")
        self.assertEqual(summary.metadata["fix_status"], "verified")
        self.assertEqual(summary.metadata["fix_scope"], "failing_collections_snippet")
        self.assertIn("DO NOT REPLACE YOUR FULL firestore.rules WHOLESALE", fix_text)
        self.assertIn("!request.resource.data.keys().hasAny(['role'])", fix_text)
        self.assertEqual(res.errors, [])

    def test_fix_not_marked_verified_if_owner_access_broken(self):
        findings, _, _ = self._run_against_fake(break_owner_on_fix=True)
        summary = next(f for f in findings if f.id == "M12-FS-FIX-SUMMARY")
        self.assertEqual(summary.metadata["fix_status"], "unverified")

    def test_setup_failure_gives_nonzero_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            rules = Path(td) / "firestore.rules"
            rules.write_text("rules_version = '2'; service cloud.firestore {}", encoding="utf-8")
            cfg = Path(td) / "rules.toml"
            cfg.write_text(
                'project_id = "demo-unreachable"\n'
                'emulator_host = "127.0.0.1"\n'
                'emulator_port = 1\n'
                '[[collections]]\n'
                'path = "users"\n'
                'access = "owner"\n'
                'owner_field = "ownerId"\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(PROJECT_ROOT / "cli.py"), "--firestore-rules", str(rules), "--rules-config", str(cfg)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("MODULE 12 FAILURE", proc.stderr)


if __name__ == "__main__":
    unittest.main()
