#!/usr/bin/env python3
"""Compare Brahmastra and OWASP ZAP JSON reports against a ground-truth list."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def summarize_brahmastra(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    return {
        "tool": "Brahmastra",
        "total": len(findings),
        "confirmed": sum(1 for f in findings if f.get("confidence") == "confirmed"),
        "potential": sum(1 for f in findings if f.get("confidence") == "potential"),
        "cwes": sorted({f.get("cwe_id", "") for f in findings if f.get("cwe_id")}),
    }


def summarize_zap(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    alerts = []
    for site in data.get("site", []):
        alerts.extend(site.get("alerts", []))
    cwes = sorted({f"CWE-{a['cweid']}" for a in alerts if a.get("cweid") and str(a["cweid"]) != "-1"})
    return {
        "tool": "OWASP ZAP",
        "total": len(alerts),
        "cwes": cwes,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Compare Brahmastra vs OWASP ZAP reports.")
    p.add_argument("--brahmastra", required=True, help="Path to Brahmastra JSON report.")
    p.add_argument("--zap", help="Optional path to OWASP ZAP JSON report.")
    p.add_argument("--expected-cwes", help="Optional comma-separated ground-truth CWE list (e.g. CWE-639,CWE-79).")
    args = p.parse_args()

    b_sum = summarize_brahmastra(Path(args.brahmastra))
    out: dict = {"brahmastra": b_sum}
    if args.zap:
        out["zap"] = summarize_zap(Path(args.zap))
    if args.expected_cwes:
        expected = {c.strip().upper() for c in args.expected_cwes.split(",") if c.strip()}
        b_cwes = set(b_sum["cwes"])
        out["ground_truth"] = {
            "expected": sorted(expected),
            "brahmastra_caught": sorted(expected & b_cwes),
            "brahmastra_missed": sorted(expected - b_cwes),
            "brahmastra_extra": sorted(b_cwes - expected),
        }
        if "zap" in out:
            z_cwes = set(out["zap"]["cwes"])
            out["ground_truth"]["zap_caught"] = sorted(expected & z_cwes)
            out["ground_truth"]["zap_missed"] = sorted(expected - z_cwes)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
