#!/usr/bin/env python3
"""Self-contained intentionally vulnerable demo target for Brahmastra testing/Docker demo."""

from __future__ import annotations

import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES: dict[str, dict] = {}
NEXT_ID = 10


class DemoVulnHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, content_type: str = "application/json", headers: dict | None = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self._send(204, "", headers={"Allow": "GET, POST, PUT, TRACE, OPTIONS"})

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(
                200,
                "<html><body><h1>Brahmastra Demo Target</h1>"
                "<a href='/api/orders/101'>Order 101</a> "
                "<a href='/checkout'>Checkout</a>"
                "<form method='post' action='/submit'><input name='item'></form></body></html>",
                "text/html",
                headers={"Set-Cookie": "sid=demo"},
            )
            return
        if parsed.path == "/api/orders/101":
            # Intentional IDOR: ignores which account requested it + adds volatile timestamp
            import time

            self._send(
                200,
                json.dumps({"id": 101, "owner": "alice", "email": "alice@example.local", "total": 49.99, "timestamp": time.time()}),
            )
            return
        if parsed.path == "/api/admin/users":
            self._send(200, json.dumps({"users": ["alice", "bob"]}))
            return
        if parsed.path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Search: {q}</body></html>", "text/html")
            return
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
        if self.path == "/api/notes":
            nid = str(NEXT_ID)
            NEXT_ID += 1
            data = json.loads(body) if body else {}
            NOTES[nid] = {"id": nid, "owner": "alice", "note": data.get("note", "")}
            self._send(201, json.dumps({"data": {"id": nid}}))
            return
        if self.path == "/api/profile":
            data = json.loads(body) if body else {}
            self._send(200, json.dumps({"display_name": data.get("display_name", ""), "role": data.get("role", "user")}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_PATCH(self):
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
    import os

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    bind_host = os.environ.get("DEMO_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    srv = ThreadingHTTPServer((bind_host, port), DemoVulnHandler)
    print(f"Brahmastra demo vulnerable target listening on http://{bind_host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
