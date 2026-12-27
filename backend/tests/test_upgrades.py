"""Verification tests for the 10 active/extended Brahmastra upgrades."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.adapters import load_external_report
from scanner.checks.mod2_ast_sast import PythonAstSastCheck
from scanner.checks.mod2_git_secrets import GitHistoryAndEntropySecretsCheck
from scanner.checks.mod2_iac_scan import IacScanCheck
from scanner.checks.mod8_deps_infra import DepsAndInfraCheck, parse_lockfile_packages
from scanner.ignore import IgnoreRules
from scanner.models import ScanContext, ScanResult, make_finding
from scanner.oob import OobCanaryServer
from scanner.reporter import render_sarif
from scanner.state import ScanStateDB


class TestBrahmastraUpgrades(unittest.TestCase):
    def test_ignore_rules(self):
        f1 = make_finding(
            check_id="M2-AST-EVAL", title="eval", module="Module 2",
            target="app.py:1", description="d", standard_key="risky_code_pattern",
        )
        f2 = make_finding(
            check_id="M2-AST-EXEC", title="exec", module="Module 2",
            target="tests/helper.py:2", description="d", standard_key="risky_code_pattern",
        )
        rules = IgnoreRules(["M2-AST-EVAL", "tests/*"])
        kept, suppressed = rules.filter_findings([f1, f2])
        self.assertEqual(len(kept), 0)
        self.assertEqual(suppressed, 2)

    def test_sqlite_state_db(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "state.db"
            db = ScanStateDB(db_path)
            db.add_endpoint("http://example.local/api/items", params=["q"])
            db.add_form("http://example.local/submit", "POST", ["name"], False)
            eps = db.list_endpoints()
            forms = db.list_forms()
            db.close()
            self.assertEqual(len(eps), 1)
            self.assertEqual(eps[0]["params"], ["q"])
            self.assertEqual(len(forms), 1)
            self.assertFalse(forms[0]["has_csrf"])

    def test_oob_canary_server(self):
        srv = OobCanaryServer()
        srv.start()
        try:
            tok, url = srv.mint_canary_url("ssrf")
            self.assertFalse(srv.was_hit(tok))
            with urllib.request.urlopen(url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertTrue(srv.was_hit(tok))
        finally:
            srv.stop()

    def test_ast_sast_and_inline_suppression(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(
                "import pickle\n"
                "eval('1+1')\n"
                "exec('x=1')  # brahmastra: ignore\n"
                "pickle.loads(b'x')\n",
                encoding="utf-8",
            )
            ctx = ScanContext(source_path=Path(td))
            findings = asyncio.run(PythonAstSastCheck().run(ctx, None, ScanResult("src")))  # type: ignore
            ids = [f.id for f in findings]
            self.assertIn("M2-AST-EVAL", ids)
            self.assertIn("M2-AST-PICKLE", ids)
            self.assertNotIn("M2-AST-EXEC", ids)

    def test_entropy_and_iac_scans(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config.py").write_text('api_key = "a9F2kL8mQ4xZ7pR1wT6vN3"\n', encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:latest\nRUN echo ok\n", encoding="utf-8")
            (root / "deploy.yaml").write_text("apiVersion: v1\nkind: Pod\nprivileged: true\n", encoding="utf-8")
            (root / "main.tf").write_text('cidr_blocks = ["0.0.0.0/0"]\n', encoding="utf-8")

            ctx = ScanContext(source_path=root)
            sec_f = asyncio.run(GitHistoryAndEntropySecretsCheck().run(ctx, None, ScanResult("src")))  # type: ignore
            iac_f = asyncio.run(IacScanCheck().run(ctx, None, ScanResult("src")))  # type: ignore

            self.assertTrue(any(f.id == "M2-ENTROPY-SECRET" for f in sec_f))
            iac_ids = {f.id for f in iac_f}
            self.assertIn("M2-IAC-DOCKER-LATEST", iac_ids)
            self.assertIn("M2-IAC-DOCKER-ROOT", iac_ids)
            self.assertIn("M2-IAC-K8S-PRIV", iac_ids)
            self.assertIn("M2-IAC-TF-OPEN-CIDR", iac_ids)

    def test_expanded_lockfiles_and_offline_osv(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text('[[package]]\nname = "serde"\nversion = "1.0.0"\n', encoding="utf-8")
            (root / "go.sum").write_text("github.com/gin-gonic/gin v1.9.1 h1:abc=\n", encoding="utf-8")
            (root / "requirements.txt").write_text("demo==1.0.0\n", encoding="utf-8")
            pkgs = parse_lockfile_packages(root)
            self.assertIn(("crates.io", "serde", "1.0.0"), pkgs)
            self.assertIn(("Go", "github.com/gin-gonic/gin", "1.9.1"), pkgs)

            db_path = root / "osv_offline.json"
            db_path.write_text(json.dumps({"PyPI:demo==1.0.0": [{"id": "OSV-TEST-1", "summary": "Test advisory"}]}), encoding="utf-8")
            ctx = ScanContext(source_path=root, osv_offline_db=str(db_path))
            findings = asyncio.run(DepsAndInfraCheck().run(ctx, None, ScanResult("src")))  # type: ignore
            self.assertTrue(any(f.id == "M8-OSV-OSV-TEST-1" for f in findings))

    def test_sarif_export_and_external_adapters(self):
        f = make_finding(
            check_id="M1-TEST", title="Test finding", module="Module 1",
            target="http://example.local", description="desc", standard_key="missing_csp",
        )
        res = ScanResult(target="http://example.local", findings=[f])
        sarif_text = render_sarif(res)
        sarif_obj = json.loads(sarif_text)
        self.assertEqual(sarif_obj["version"], "2.1.0")
        self.assertEqual(len(sarif_obj["runs"][0]["results"]), 1)

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "report.sarif"
            sp.write_text(sarif_text, encoding="utf-8")
            imported = load_external_report(sp)
            self.assertEqual(len(imported), 1)
            self.assertIn("EXT-BRAHMASTRA-M1-TEST", imported[0].id)


if __name__ == "__main__":
    unittest.main()
