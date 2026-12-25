"""Self-hosted Out-of-Band (OOB) canary HTTP callback server for blind SSRF/webhook checks."""

from __future__ import annotations

import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class OobCanaryServer:
    """Lightweight ephemeral local HTTP server that records incoming canary hits."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        public_url: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.public_url = public_url.rstrip("/") if public_url else None
        self._hits: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                token = self.path.strip("/").split("/", 1)[0]
                if token:
                    with parent._lock:
                        parent._hits[token] = {
                            "path": self.path,
                            "client": self.client_address[0],
                            "user_agent": self.headers.get("User-Agent", ""),
                        }
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"brahmastra_oob_canary_ok")

        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    @property
    def base_url(self) -> str:
        if self.public_url:
            return self.public_url
        display_host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{display_host}:{self.port}"

    def mint_canary_url(self, label: str = "probe") -> tuple[str, str]:
        token = f"{label}-{uuid.uuid4().hex[:12]}"
        return token, f"{self.base_url}/{token}"

    def was_hit(self, token: str) -> bool:
        with self._lock:
            return token in self._hits

    def hit_details(self, token: str) -> dict[str, str] | None:
        with self._lock:
            return self._hits.get(token)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
