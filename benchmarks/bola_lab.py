#!/usr/bin/env python3
"""Reproducible ground-truth BOLA/IDOR + web security benchmark lab."""

from __future__ import annotations

import json
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES: dict[str, dict] = {}
COMMENTS: list[str] = []
NEXT_ID = 100

GROUND_TRUTH = [
    {"id": "GT-01", "kind": "vuln", "cwe": "CWE-639", "endpoint": "/api/orders/101", "title": "Read IDOR with volatile timestamp & request_id"},
    {"id": "GT-02", "kind": "vuln", "cwe": "CWE-639", "endpoint": "/api/notes/{id}", "title": "Active CRUD Read IDOR (nested data.id response)"},
    {"id": "GT-03", "kind": "vuln", "cwe": "CWE-639", "endpoint": "/api/notes/{id}", "title": "Active CRUD Write IDOR (PATCH by Account B)"},
    {"id": "GT-04", "kind": "vuln", "cwe": "CWE-269", "endpoint": "/api/admin/users", "title": "Low-privilege access to admin endpoint"},
    {"id": "GT-05", "kind": "vuln", "cwe": "CWE-915", "endpoint": "/api/profile", "title": "Mass assignment (role=admin accepted)"},
    {"id": "GT-06", "kind": "vuln", "cwe": "CWE-79", "endpoint": "/search?q=...", "title": "Reflected XSS (unescaped HTML reflection)"},
    {"id": "GT-07", "kind": "vuln", "cwe": "CWE-693", "endpoint": "/", "title": "Missing security headers & insecure cookie"},
    {"id": "GT-08", "kind": "vuln", "cwe": "CWE-749", "endpoint": "/", "title": "Risky HTTP methods advertised (PUT, TRACE)"},
    {"id": "GT-09", "kind": "vuln", "cwe": "CWE-639", "endpoint": "/api/reports/export", "title": "POST-body IDOR (non-URL JSON report_id)"},
    {"id": "GT-10", "kind": "vuln", "cwe": "CWE-79", "endpoint": "/comments", "title": "Second-order / stored XSS"},
    {"id": "DEC-01", "kind": "safe", "cwe": "CWE-639", "endpoint": "/api/invoices/1", "title": "Properly authorized object (403 to Account B)"},
    {"id": "DEC-02", "kind": "safe", "cwe": "CWE-269", "endpoint": "/api/admin/billing", "title": "Properly protected admin endpoint (403 to Account B)"},
    {"id": "DEC-03", "kind": "safe", "cwe": "CWE-918", "endpoint": "/api/fetch", "title": "Structural SSRF rejection echoing probed URL"},
]


class BolaLabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "application/json", headers: dict | None = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _user(self) -> str:
        cookie = self.headers.get("Cookie", "")
        if "sid=alice" in cookie:
            return "alice"
        if "sid=bob" in cookie:
            return "bob"
        return "anon"

    def do_OPTIONS(self):
        self._send(204, "", headers={"Allow": "GET, POST, PUT, TRACE, OPTIONS"})

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        user = self._user()

        if parsed.path == "/":
            self._send(
                200,
                "<html><body><h1>BOLA Benchmark Lab</h1>"
                "<a href='/api/orders/101'>Order 101</a> "
                "<a href='/api/invoices/1'>Invoice 1</a> "
                "<a href='/comments'>Comments</a></body></html>",
                "text/html",
                headers={"Set-Cookie": "sid=lab"},
            )
            return

        # GT-01: Read IDOR with volatile fields (timestamp & request_id change every request)
        if parsed.path == "/api/orders/101":
            self._send(
                200,
                json.dumps(
                    {
                        "id": 101,
                        "owner": "alice",
                        "email": "alice@example.local",
                        "total": 149.00,
                        "timestamp": time.time_ns(),
                        "request_id": f"req-{time.monotonic_ns()}",
                    }
                ),
            )
            return

        # DEC-01: Properly protected invoice (only Alice can read)
        if parsed.path == "/api/invoices/1":
            if user == "alice":
                self._send(200, json.dumps({"id": 1, "owner": "alice", "amount": 250.00}))
            else:
                self._send(403, json.dumps({"error": "forbidden"}))
            return

        # GT-04: Admin endpoint missing RBAC
        if parsed.path == "/api/admin/users":
            self._send(200, json.dumps({"users": ["alice", "bob"]}))
            return

        # DEC-02: Properly protected admin endpoint
        if parsed.path == "/api/admin/billing":
            self._send(403, json.dumps({"error": "admin role required"}))
            return

        # GT-06: Reflected XSS
        if parsed.path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Results: {q}</body></html>", "text/html")
            return

        # DEC-03: Structural SSRF rejection echoing probed URL
        if parsed.path == "/api/fetch":
            url_arg = qs.get("url", [""])[0]
            self._send(200, json.dumps({"ok": False, "reason": f"egress policy declined {url_arg}"}))
            return

        # GT-10: Stored XSS rendered on GET /comments
        if parsed.path == "/comments":
            html_items = "".join(f"<li>{c}</li>" for c in COMMENTS)
            self._send(200, f"<html><body><ul>{html_items}</ul></body></html>", "text/html")
            return

        # GT-02: Active CRUD Read IDOR
        if parsed.path.startswith("/api/notes/"):
            nid = parsed.path.rsplit("/", 1)[-1]
            if nid in NOTES:
                self._send(200, json.dumps(NOTES[nid]))
                return

        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        global NEXT_ID
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        data = json.loads(body) if body.strip().startswith("{") else {}

        if self.path == "/api/notes":
            nid = str(NEXT_ID)
            NEXT_ID += 1
            NOTES[nid] = {"id": nid, "owner": self._user(), "note": data.get("note", "")}
            self._send(201, json.dumps({"data": {"id": nid}}))
            return

        # GT-05: Mass assignment
        if self.path == "/api/profile":
            self._send(200, json.dumps({"display_name": data.get("display_name", ""), "role": data.get("role", "user")}))
            return

        # GT-09: POST-body IDOR (non-URL ID)
        if self.path == "/api/reports/export":
            if data.get("report_id") == 101:
                self._send(200, json.dumps({"report_id": 101, "owner": "alice", "csv": "secret_rows"}))
                return
            self._send(404, json.dumps({"error": "not found"}))
            return

        # GT-10: Store comment unsanitized
        if self.path == "/api/comments":
            COMMENTS.append(str(data.get("text", "")))
            self._send(201, json.dumps({"ok": True}))
            return

        self._send(404, json.dumps({"error": "not found"}))

    def do_PATCH(self):
        # GT-03: Active CRUD Write IDOR (does not verify owner)
        if self.path.startswith("/api/notes/"):
            nid = self.path.rsplit("/", 1)[-1]
            if nid in NOTES:
                self._send(200, json.dumps({"updated": True, "id": nid}))
                return
        self._send(404, json.dumps({"error": "not found"}))

    def do_DELETE(self):
        if self.path.startswith("/api/notes/"):
            nid = self.path.rsplit("/", 1)[-1]
            NOTES.pop(nid, None)
            self._send(204, "")
            return
        self._send(404, json.dumps({"error": "not found"}))


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18090
    srv = ThreadingHTTPServer(("127.0.0.1", port), BolaLabHandler)
    print(f"BOLA benchmark lab listening on http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
