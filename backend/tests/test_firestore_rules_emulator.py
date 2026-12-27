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


if __name__ == "__main__":
    unittest.main()
