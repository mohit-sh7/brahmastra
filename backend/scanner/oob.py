"""Self-hosted Out-of-Band (OOB) canary server (HTTP + DNS + SMTP) for blind SSRF/XXE/CMDi checks."""

from __future__ import annotations

import socket
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _parse_dns_qname(packet: bytes) -> str:
    """Extract the queried domain name from a raw RFC 1035 DNS query packet."""
    if len(packet) < 12:
        return ""
    labels: list[str] = []
    idx = 12
    while idx < len(packet):
        length = packet[idx]
        if length == 0:
            break
        if length > 63 or idx + 1 + length > len(packet):
            break
        labels.append(packet[idx + 1 : idx + 1 + length].decode("ascii", errors="ignore"))
        idx += 1 + length
    return ".".join(labels).lower()


class OobCanaryServer:
    """Lightweight ephemeral local HTTP/DNS/SMTP server recording incoming canary hits."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        public_url: str | None = None,
        dns_port: int = 0,
        smtp_port: int = 0,
        canary_domain: str = "oob.brahmastra.local",
    ) -> None:
        self.host = host
        self.port = port
        self.dns_port = dns_port
        self.smtp_port = smtp_port
        self.canary_domain = canary_domain.strip(".").lower()
        self.public_url = public_url.rstrip("/") if public_url else None
        self._hits: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._dns_sock: socket.socket | None = None
        self._dns_stop = threading.Event()
        self._smtp_sock: socket.socket | None = None
        self._smtp_stop = threading.Event()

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
                            "protocol": "http",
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

    def start_dns(self) -> int:
        """Start an ephemeral UDP DNS canary listener recording unique per-probe subdomains."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.host, self.dns_port))
        sock.settimeout(0.2)
        self.dns_port = sock.getsockname()[1]
        self._dns_sock = sock
        self._dns_stop.clear()

        def _loop() -> None:
            while not self._dns_stop.is_set():
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                qname = _parse_dns_qname(data)
                if qname:
                    token = qname.split(".", 1)[0]
                    with self._lock:
                        self._hits[token] = {
                            "protocol": "dns",
                            "qname": qname,
                            "client": addr[0],
                        }
                # Return minimal DNS NOERROR response (no records) echoing transaction ID + flags
                if len(data) >= 12:
                    resp = data[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:]
                    try:
                        sock.sendto(resp, addr)
                    except OSError:
                        pass

        threading.Thread(target=_loop, daemon=True).start()
        return self.dns_port

    def start_smtp(self) -> int:
        """Start an ephemeral TCP SMTP canary listener capturing RCPT TO / DATA tokens."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.smtp_port))
        sock.listen(8)
        sock.settimeout(0.2)
        self.smtp_port = sock.getsockname()[1]
        self._smtp_sock = sock
        self._smtp_stop.clear()

        def _handle(conn: socket.socket, addr: tuple[str, int]) -> None:
            try:
                conn.sendall(b"220 brahmastra-oob ESMTP\r\n")
                conn.settimeout(2.0)
                buf = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    text = buf.decode("utf-8", errors="ignore")
                    if "QUIT" in text.upper():
                        conn.sendall(b"221 Bye\r\n")
                        break
                    conn.sendall(b"250 OK\r\n")
                text = buf.decode("utf-8", errors="ignore")
                for part in text.replace("<", " ").replace(">", " ").replace("@", " ").split():
                    if part.startswith("dns-") or part.startswith("smtp-") or part.startswith("probe-"):
                        with self._lock:
                            self._hits[part] = {"protocol": "smtp", "client": addr[0]}
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        def _loop() -> None:
            while not self._smtp_stop.is_set():
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle, args=(conn, addr), daemon=True).start()

        threading.Thread(target=_loop, daemon=True).start()
        return self.smtp_port

    @property
    def base_url(self) -> str:
        if self.public_url:
            return self.public_url
        display_host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{display_host}:{self.port}"

    def mint_canary_url(self, label: str = "probe") -> tuple[str, str]:
        token = f"{label}-{uuid.uuid4().hex[:12]}"
        return token, f"{self.base_url}/{token}"

    def mint_canary_domain(self, label: str = "dns") -> tuple[str, str]:
        token = f"{label}-{uuid.uuid4().hex[:12]}"
        return token, f"{token}.{self.canary_domain}"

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
        if self._dns_sock is not None:
            self._dns_stop.set()
            try:
                self._dns_sock.close()
            except OSError:
                pass
            self._dns_sock = None
        if self._smtp_sock is not None:
            self._smtp_stop.set()
            try:
                self._smtp_sock.close()
            except OSError:
                pass
            self._smtp_sock = None
