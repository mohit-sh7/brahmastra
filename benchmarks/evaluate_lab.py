#!/usr/bin/env python3
"""Run Brahmastra against benchmarks/bola_lab.py and score hits, misses, and false positives."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from bola_lab import GROUND_TRUTH

ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = ROOT / "benchmarks" / "brahmastra_bola_lab.json"
PORT = 18091
BASE = f"http://127.0.0.1:{PORT}"


def match_finding(findings: list[dict], gt: dict) -> dict | None:
    ep = gt["endpoint"]
    if gt["id"] == "GT-01":
        return next((f for f in findings if f["id"] == "M4-IDOR-001" and "/api/orders/101" in f["target"]), None)
    if gt["id"] == "GT-02":
        return next((f for f in findings if f["id"] == "M4-IDOR-CRUD-READ"), None)
    if gt["id"] == "GT-03":
        return next((f for f in findings if f["id"] == "M4-IDOR-CRUD-WRITE"), None)
    if gt["id"] == "GT-04":
        return next((f for f in findings if f["id"] == "M4-PRIVESC-001" and "/api/admin/users" in f["target"]), None)
    if gt["id"] == "GT-05":
        return next((f for f in findings if f["id"] == "M5-MASS-001"), None)
    if gt["id"] == "GT-06":
        return next((f for f in findings if f["id"] == "M1-XSS-001"), None)
    if gt["id"] == "GT-07":
        return next((f for f in findings if f["id"].startswith(("M1-HDR-", "M1-COOKIE-", "M1-CLICKJACK"))), None)
    if gt["id"] == "GT-08":
        return next((f for f in findings if f["id"] == "M1-METH-001"), None)
    if gt["id"] == "GT-09":
        return next((f for f in findings if "/api/reports/export" in f["target"]), None)
    if gt["id"] == "GT-10":
        return next((f for f in findings if "/comments" in f["target"] and f["cwe_id"] == "CWE-79"), None)
    if gt["id"].startswith("DEC-"):
        return next((f for f in findings if ep in f["target"] and f["severity"] != "INFO"), None)
    return None


def main() -> None:
    srv = subprocess.Popen([sys.executable, str(ROOT / "benchmarks" / "bola_lab.py"), str(PORT)])
    time.sleep(0.6)
    try:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "cli.py"),
                "--url",
                BASE,
                "--confirm-ownership",
                "--active-mode",
                "--session-cookie",
                "sid=alice",
                "--session-cookie-b",
                "sid=bob",
                "--object-url",
                f"{BASE}/api/orders/101",
                "--object-url",
                f"{BASE}/api/invoices/1",
                "--admin-url",
                f"{BASE}/api/admin/users",
                "--admin-url",
                f"{BASE}/api/admin/billing",
                "--crud-create-url",
                f"{BASE}/api/notes",
                "--rate-limit",
                "50",
                "--out",
                str(OUT_JSON),
            ],
            check=True,
        )
    finally:
        srv.terminate()
        srv.wait(timeout=3)

    data = json.loads(OUT_JSON.read_text(encoding="utf-8"))
    findings = data["findings"]
    print(f"\nTotal raw findings: {len(findings)} | Cleanup/scan errors: {len(data['errors'])}")
    if data["errors"]:
        print("Errors:", data["errors"])

    hits = misses = fps = tns = 0
    print("\n--- Ground-Truth Evaluation ---")
    for gt in GROUND_TRUTH:
        m = match_finding(findings, gt)
        if gt["kind"] == "vuln":
            if m:
                hits += 1
                print(f"[HIT]  {gt['id']} {gt['title']} -> {m['id']} ({m['confidence']})")
            else:
                misses += 1
                print(f"[MISS] {gt['id']} {gt['title']}")
        else:
            if m:
                fps += 1
                print(f"[FP]   {gt['id']} {gt['title']} -> {m['id']} ({m['confidence']})")
            else:
                tns += 1
                print(f"[TN]   {gt['id']} {gt['title']}")

    print(f"\nScore: hits={hits}/10 | misses={misses}/10 | false_positives={fps}/3 | true_negatives={tns}/3")
    print("\nAll findings emitted:")
    for f in findings:
        print(f"  - {f['id']:22s} [{f['severity']:8s} | {f['confidence']:13s}] {f['target']} — {f['title']}")


if __name__ == "__main__":
    main()
