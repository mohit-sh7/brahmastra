"""Integration tests against a real Firestore Emulator (skipped unless FIRESTORE_EMULATOR_HOST is set).

Run in CI (or locally with the emulator running) via:
    FIRESTORE_EMULATOR_HOST=127.0.0.1:8080 python3 -m unittest tests/test_firestore_rules_emulator.py -v
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.checks.mod12_firestore_rules import FirestoreRulesCheck
from scanner.http_client import SafeAsyncClient
from scanner.models import ScanContext, ScanResult

EMULATOR_HOST = os.environ.get("FIRESTORE_EMULATOR_HOST", "").strip()


@unittest.skipUnless(EMULATOR_HOST, "FIRESTORE_EMULATOR_HOST not set; run in CI job or with local Firestore Emulator.")
class TestFirestoreRulesRealEmulator(unittest.TestCase):
    def _cfg_for_example(self, subdir: str, port: int, host: str) -> tuple[Path, Path, tempfile.TemporaryDirectory]:
        rules_src = PROJECT_ROOT / "examples" / "firestore" / subdir / "firestore.rules"
        cfg_src = (PROJECT_ROOT / "examples" / "firestore" / subdir / "rules.toml").read_text(encoding="utf-8")
        td = tempfile.TemporaryDirectory()
        cfg_text = cfg_src.replace('emulator_host = "127.0.0.1"', f'emulator_host = "{host}"').replace(
            "emulator_port = 8080", f"emulator_port = {port}"
        )
        cfg_p = Path(td.name) / "rules.toml"
        cfg_p.write_text(cfg_text, encoding="utf-8")
        fix_p = Path(td.name) / "suggested.fixed.rules"
        return rules_src, cfg_p, fix_p, td  # type: ignore[return-value]

    def _run_check(self, subdir: str):
        host, port_s = EMULATOR_HOST.rsplit(":", 1)
        port = int(port_s)
        rules_p, cfg_p, fix_p, td = self._cfg_for_example(subdir, port, host)
        try:
            ctx = ScanContext(
                firestore_rules_path=str(rules_p),
                firestore_config_path=str(cfg_p),
                firestore_fix_out=str(fix_p),
            )
            res = ScanResult("demo-brahmastra")

            async def _go():
                async with SafeAsyncClient(
                    rate_limit_rps=100,
                    allowed_hosts={host.strip("[]").lower()},
                    auth_hosts={host.strip("[]").lower()},
                ) as c:
                    return await FirestoreRulesCheck().run(ctx, c, res)

            findings = asyncio.run(_go())
            return findings, res, fix_p
        finally:
            td.cleanup()

    def test_vulnerable_example_detects_all_three_bugs_and_verifies_fix(self):
        findings, res, _ = self._run_check("vulnerable")
        self.assertEqual(res.errors, [], f"Unexpected setup/untested errors: {res.errors}")
        ids = {f.id for f in findings}
        self.assertIn("M12-FS-USER_B-GET", ids)             # Cross-user read
        self.assertIn("M12-FS-USER_B-UPDATE", ids)          # Cross-user write
        self.assertIn("M12-FS-CREATE-PROTECTED-ROLE", ids)  # Role escalation on create
        self.assertIn("M12-FS-PROTECTED-ROLE", ids)         # Role escalation on update
        summary = next(f for f in findings if f.id == "M12-FS-FIX-SUMMARY")
        self.assertEqual(summary.metadata["fix_status"], "verified")

    def test_fixed_example_has_zero_findings(self):
        findings, res, _ = self._run_check("fixed")
        self.assertEqual(res.errors, [], f"Unexpected setup/untested errors: {res.errors}")
        self.assertEqual(findings, [], f"Expected zero findings on fixed rules, got: {[f.id for f in findings]}")


@unittest.skipUnless(EMULATOR_HOST, "FIRESTORE_EMULATOR_HOST not set; run in CI job or with local Firestore Emulator.")
class TestFrontendFirestoreRulesListValidation(unittest.TestCase):
    """Verify frontend/firestore.rules validates every item in ignoreRules (0..49)."""

    def _load_frontend_rules(self) -> None:
        import json
        import urllib.request

        rules_path = PROJECT_ROOT.parent / "frontend" / "firestore.rules"
        rules_src = rules_path.read_text(encoding="utf-8")
        req = urllib.request.Request(
            f"http://{EMULATOR_HOST}/emulator/v1/projects/demo-brahmastra:securityRules",
            data=json.dumps({"rules": {"files": [{"name": "firestore.rules", "content": rules_src}]}}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)

    def _create_scan_summary(self, scan_id: str, ignore_rules: list) -> tuple[int, str]:
        import json
        import urllib.error
        import urllib.request

        from scanner.checks.mod12_firestore_rules import make_emulator_jwt

        token = make_emulator_jwt("demo-brahmastra", "alice", "alice@example.test")
        doc_path = f"projects/demo-brahmastra/databases/(default)/documents/users/alice/scans/{scan_id}"

        def _str_val(v):
            return {"stringValue": v} if isinstance(v, str) else {"integerValue": str(v)}

        payload = {
            "writes": [
                {
                    "update": {
                        "name": doc_path,
                        "fields": {
                            "ownerId": {"stringValue": "alice"},
                            "scanId": {"stringValue": scan_id},
                            "target": {"stringValue": "https://example.test"},
                            "mode": {"stringValue": "url"},
                            "activeStaging": {"booleanValue": False},
                            "oobCanary": {"booleanValue": False},
                            "durationMs": {"integerValue": "100"},
                            "endpointsCrawled": {"integerValue": "1"},
                            "filesScanned": {"integerValue": "0"},
                            "modulesExecuted": {"integerValue": "1"},
                            "suppressedCount": {"integerValue": "0"},
                            "riskScore": {"integerValue": "0"},
                            "newCount": {"integerValue": "0"},
                            "openCount": {"integerValue": "0"},
                            "fixedCount": {"integerValue": "0"},
                            "findingsCount": {"integerValue": "0"},
                            "criticalCount": {"integerValue": "0"},
                            "highCount": {"integerValue": "0"},
                            "ignoreRules": {"arrayValue": {"values": [_str_val(x) for x in ignore_rules]}},
                        },
                    },
                    "updateTransforms": [
                        {"fieldPath": "createdAt", "setToServerValue": "REQUEST_TIME"},
                        {"fieldPath": "updatedAt", "setToServerValue": "REQUEST_TIME"},
                    ],
                }
            ]
        }
        req = urllib.request.Request(
            f"http://{EMULATOR_HOST}/v1/projects/demo-brahmastra/databases/(default)/documents:commit",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")

    def test_rejects_invalid_non_first_list_items_and_accepts_valid_list(self):
        self._load_frontend_rules()
        st, body = self._create_scan_summary("scan-valid", ["r0", "r1"])
        self.assertEqual(st, 200, f"Expected 200 for valid list, got {st}: {body}")
        st, body = self._create_scan_summary("scan-bad-type", ["r0", 123])
        self.assertEqual(st, 403, f"Expected 403 for non-string item at idx 1, got {st}: {body}")
        st, body = self._create_scan_summary("scan-bad-len", ["r0", "x" * 201])
        self.assertEqual(st, 403, f"Expected 403 for over-length item at idx 1, got {st}: {body}")
        bad_last = ["ok"] * 49 + ["x" * 201]
        st, body = self._create_scan_summary("scan-bad-last", bad_last)
        self.assertEqual(st, 403, f"Expected 403 for over-length item at idx 49, got {st}: {body}")


if __name__ == "__main__":
    unittest.main()
