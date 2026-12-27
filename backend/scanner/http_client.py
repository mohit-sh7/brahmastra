"""Async rate-limited HTTP client (prefers httpx, falls back to stdlib asyncio)."""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

try:
    import httpx  # type: ignore

    HAS_HTTPX = True
except ImportError:  # pragma: no cover - used when httpx is unavailable
    httpx = None
    HAS_HTTPX = False


@dataclass
class HttpResponse:
    """Normalized HTTP response returned by SafeAsyncClient."""

    url: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def header(self, name: str, default: str = "") -> str:
        lower = name.lower()
        for k, v in self.headers.items():
            if k.lower() == lower:
                return v
        return default

    def get_all_headers(self, name: str) -> list[str]:
        lower = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == lower]

    def json(self) -> Any:
        return json.loads(self.text)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE"})


def _normalize_origin(url: str) -> str:
    """Return canonical 'scheme://host:port' origin key for strict credential scoping."""
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return ""
    port = parsed.port or (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{port}"


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_MAX_SSRF_REDIRECTS = 5


def is_blocked_ip(ip_str: str) -> bool:
    """Return True for loopback, private, link-local, CGNAT, metadata, multicast, or reserved IPs."""
    raw = ip_str.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_blocked_ip(str(addr.ipv4_mapped))
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
})


def resolve_and_validate_host(host: str, port: int) -> str:
    """Resolve host and verify every returned IP is public; return the pinned IP string."""
    norm_host = host.strip().lower().strip("[]").rstrip(".")
    if (
        not norm_host
        or norm_host == "localhost"
        or norm_host.endswith(".localhost")
        or norm_host in _BLOCKED_METADATA_HOSTS
    ):
        raise ValueError(f"SSRF guard blocked loopback or metadata hostname: {host}")
    try:
        literal = ipaddress.ip_address(norm_host)
        if is_blocked_ip(str(literal)):
            raise ValueError(f"SSRF guard blocked private/reserved IP: {norm_host}")
        return str(literal)
    except ValueError as exc:
        if "SSRF guard blocked" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Failed to resolve host {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No IP addresses resolved for host {host!r}")
    ips = [str(info[4][0]) for info in infos]
    for ip in ips:
        if is_blocked_ip(ip):
            raise ValueError(f"SSRF guard blocked private/reserved IP {ip} for host {host}")
    return ips[0]


def _make_pinned_handlers(pinned_ip: str, verify_tls: bool, sni_hostname: str) -> list[Any]:
    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection(
                (pinned_ip, self.port),
                self.timeout,
                self.source_address,
            )
            if self._tunnel_host:
                self._tunnel()

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            sock = socket.create_connection(
                (pinned_ip, self.port),
                self.timeout,
                self.source_address,
            )
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
            ctx = self._context
            self.sock = ctx.wrap_socket(sock, server_hostname=sni_hostname)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_PinnedHTTPConnection, req)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def __init__(self, context: ssl.SSLContext):
            super().__init__(context=context)
            self._ssl_ctx = context

        def https_open(self, req):
            return self.do_open(
                lambda host, **kw: _PinnedHTTPSConnection(host, context=self._ssl_ctx, **kw),
                req,
            )

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return [_PinnedHTTPHandler(), _PinnedHTTPSHandler(ctx)]


class SafeAsyncClient:
    """Rate-limited, concurrency-capped async HTTP client.

    Uses `httpx.AsyncClient` when installed; otherwise falls back to
    `urllib.request` executed in the asyncio threadpool so the scanner
    remains runnable in zero-dependency/offline environments.
    """

    def __init__(
        self,
        *,
        concurrency: int = 5,
        rate_limit_rps: float = 10.0,
        timeout: float = 8.0,
        verify_tls: bool = True,
        transport: Any = None,
        allowed_hosts: set[str] | None = None,
        auth_hosts: set[str] | None = None,
        auth_origins: set[str] | None = None,
        max_response_bytes: int = 2 * 1024 * 1024,
        max_retries: int = 1,
        block_private_ips: bool = False,
    ) -> None:
        self.concurrency = max(1, concurrency)
        self.rate_limit_rps = max(0.2, rate_limit_rps)
        self.min_interval = 1.0 / self.rate_limit_rps
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.transport = transport
        self.allowed_hosts = {h.lower() for h in allowed_hosts} if allowed_hosts else None
        self.auth_hosts = {h.lower() for h in auth_hosts} if auth_hosts else self.allowed_hosts
        self.auth_origins = (
            {_normalize_origin(o) for o in auth_origins if _normalize_origin(o)}
            if auth_origins
            else None
        )
        self.max_response_bytes = max_response_bytes
        self.max_retries = max(0, max_retries)
        self.block_private_ips = block_private_ips
        self._sem = asyncio.Semaphore(self.concurrency)
        self._rate_lock = asyncio.Lock()
        self._last_request_ts = 0.0
        self._httpx_client: Any = None

    def _check_scope(self, url: str, bypass_scope: bool = False) -> None:
        if bypass_scope or not self.allowed_hosts:
            return
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host and host not in self.allowed_hosts:
            raise ValueError(f"Request blocked by scope_hosts allowlist: {host}")

    def _sanitize_headers_for_target(
        self, url: str, headers: dict[str, str] | None
    ) -> dict[str, str] | None:
        """Never send Authorization or Cookie headers to any origin outside auth_origins/auth_hosts."""
        if not headers:
            return headers
        strip = False
        if self.auth_origins is not None:
            origin = _normalize_origin(url)
            if origin not in self.auth_origins:
                strip = True
        elif self.auth_hosts:
            host = (urllib.parse.urlparse(url).hostname or "").lower()
            if host and host not in self.auth_hosts:
                strip = True
        if strip:
            return {
                k: v
                for k, v in headers.items()
                if k.lower() not in ("authorization", "cookie", "proxy-authorization")
            }
        return headers

    async def __aenter__(self) -> "SafeAsyncClient":
        if HAS_HTTPX:
            kwargs: dict[str, Any] = {
                "timeout": self.timeout,
                "verify": self.verify_tls,
                "follow_redirects": False,
                "headers": {"User-Agent": "Brahmastra-Defensive-Scanner/0.2"},
            }
            if self.transport is not None:
                kwargs["transport"] = self.transport
            self._httpx_client = httpx.AsyncClient(**kwargs)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._httpx_client is not None:
            await self._httpx_client.aclose()
            self._httpx_client = None

    async def _throttle(self) -> None:
        async with self._rate_lock:
            now = time.monotonic()
            wait = self.min_interval - (now - self._last_request_ts)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_ts = time.monotonic()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        data: Any = None,
        json_body: Any = None,
        content: bytes | None = None,
        follow_redirects: bool = False,
        timeout: float | None = None,
        bypass_scope: bool = False,
    ) -> HttpResponse:
        self._check_scope(url, bypass_scope=bypass_scope)
        headers = self._sanitize_headers_for_target(url, headers)
        upper_method = method.upper()
        effective_retries = self.max_retries if upper_method in IDEMPOTENT_METHODS else 0
        use_pinned_urllib = self.block_private_ips and self.transport is None
        last_resp: HttpResponse | None = None
        for attempt in range(effective_retries + 1):
            async with self._sem:
                await self._throttle()
                started = time.monotonic()
                if use_pinned_urllib or not (HAS_HTTPX and self._httpx_client is not None):
                    cur_method = upper_method
                    cur_url = url
                    cur_headers = headers
                    cur_params = params
                    cur_data = data
                    cur_json = json_body
                    cur_content = content
                    hops = 0
                    while True:
                        pinned_ip: str | None = None
                        if self.block_private_ips:
                            parsed_cur = urllib.parse.urlparse(cur_url)
                            if parsed_cur.scheme.lower() not in ("http", "https"):
                                raise ValueError(f"SSRF guard blocked non-HTTP scheme: {parsed_cur.scheme!r}")
                            port = parsed_cur.port or (443 if parsed_cur.scheme.lower() == "https" else 80)
                            pinned_ip = resolve_and_validate_host(parsed_cur.hostname or "", port)
                        last_resp = await asyncio.to_thread(
                            self._urllib_request,
                            cur_method,
                            cur_url,
                            headers=cur_headers,
                            params=cur_params,
                            data=cur_data,
                            json_body=cur_json,
                            content=cur_content,
                            follow_redirects=False if self.block_private_ips else follow_redirects,
                            timeout=timeout or self.timeout,
                            started=started,
                            pinned_ip=pinned_ip,
                        )
                        if (
                            self.block_private_ips
                            and follow_redirects
                            and last_resp.status_code in (301, 302, 303, 307, 308)
                        ):
                            location = last_resp.header("location")
                            if not location:
                                break
                            if hops >= _MAX_SSRF_REDIRECTS:
                                raise ValueError(f"Exceeded max redirects ({_MAX_SSRF_REDIRECTS})")
                            hops += 1
                            next_url = urllib.parse.urljoin(cur_url, location)
                            next_scheme = urllib.parse.urlparse(next_url).scheme.lower()
                            if next_scheme not in ("http", "https"):
                                raise ValueError(f"SSRF guard blocked redirect to scheme: {next_scheme!r}")
                            self._check_scope(next_url, bypass_scope=bypass_scope)
                            cur_headers = self._sanitize_headers_for_target(next_url, cur_headers)
                            if last_resp.status_code == 303 or (
                                last_resp.status_code in (301, 302) and cur_method == "POST"
                            ):
                                cur_method = "GET"
                                cur_data = None
                                cur_json = None
                                cur_content = None
                            cur_url = next_url
                            cur_params = None
                            continue
                        break
                else:
                    async with self._httpx_client.stream(
                        upper_method,
                        url,
                        headers=headers,
                        params=params,
                        data=data,
                        json=json_body,
                        content=content,
                        follow_redirects=follow_redirects,
                        timeout=timeout or self.timeout,
                    ) as resp:
                        buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            remaining = self.max_response_bytes - len(buf)
                            if remaining <= 0:
                                break
                            buf.extend(chunk[:remaining])
                        raw = [(k, v) for k, v in resp.headers.multi_items()]
                        last_resp = HttpResponse(
                            url=str(resp.url),
                            status_code=resp.status_code,
                            headers=dict(resp.headers),
                            text=bytes(buf).decode("utf-8", errors="replace"),
                            raw_headers=raw,
                            elapsed_ms=(time.monotonic() - started) * 1000.0,
                        )
            if last_resp.status_code not in (502, 503, 504) or attempt >= effective_retries:
                return last_resp
            await asyncio.sleep(0.2 * (attempt + 1))
        assert last_resp is not None
        return last_resp

    def _urllib_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        params: dict[str, str] | None,
        data: Any,
        json_body: Any,
        content: bytes | None,
        follow_redirects: bool,
        timeout: float,
        started: float,
        pinned_ip: str | None = None,
    ) -> HttpResponse:
        if params:
            parsed = urllib.parse.urlparse(url)
            q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            q.extend(params.items())
            url = urllib.parse.urlunparse(
                parsed._replace(query=urllib.parse.urlencode(q))
            )

        req_headers = {"User-Agent": "Brahmastra-Defensive-Scanner/0.2"}
        if headers:
            req_headers.update(headers)

        body: bytes | None = None
        if content is not None:
            body = content
        elif json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            if isinstance(data, dict):
                body = urllib.parse.urlencode(data).encode("utf-8")
                req_headers.setdefault(
                    "Content-Type", "application/x-www-form-urlencoded"
                )
            elif isinstance(data, str):
                body = data.encode("utf-8")
            else:
                body = bytes(data)

        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        handlers: list[Any] = []
        if pinned_ip is not None:
            sni_host = (urllib.parse.urlparse(url).hostname or "").strip("[]")
            handlers.extend(_make_pinned_handlers(pinned_ip, self.verify_tls, sni_host))
        elif not self.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if not follow_redirects:
            handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)

        try:
            with opener.open(req, timeout=timeout) as resp:
                raw_bytes = resp.read(self.max_response_bytes)
                raw_hdrs = list(resp.headers.items())
                return HttpResponse(
                    url=resp.geturl(),
                    status_code=resp.status,
                    headers={k: v for k, v in raw_hdrs},
                    text=raw_bytes.decode("utf-8", errors="replace"),
                    raw_headers=raw_hdrs,
                    elapsed_ms=(time.monotonic() - started) * 1000.0,
                )
        except urllib.error.HTTPError as exc:
            raw_bytes = exc.read(self.max_response_bytes) if exc.fp else b""
            raw_hdrs = list(exc.headers.items()) if exc.headers else []
            return HttpResponse(
                url=exc.geturl() or url,
                status_code=exc.code,
                headers={k: v for k, v in raw_hdrs},
                text=raw_bytes.decode("utf-8", errors="replace"),
                raw_headers=raw_hdrs,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )

    async def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("POST", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("HEAD", url, **kwargs)


def auth_headers(
    cookie: str | None = None,
    bearer: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if cookie:
        hdrs["Cookie"] = cookie
    if bearer:
        hdrs["Authorization"] = (
            bearer if bearer.lower().startswith("bearer ") else f"Bearer {bearer}"
        )
    if extra:
        hdrs.update(extra)
    return hdrs


def build_multipart(
    field_name: str, filename: str, content_type: str, data: bytes
) -> tuple[bytes, str]:
    """Build a minimal multipart/form-data payload using stdlib only."""
    boundary = "----BrahmastraBoundary7MA4YWxkTrZu0gW"
    lines = [
        f"--{boundary}\r\n".encode("utf-8"),
        (
            f'Content-Disposition: form-data; name="{field_name}"; '
            f'filename="{filename}"\r\n'
        ).encode("utf-8"),
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"),
        data,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(lines), f"multipart/form-data; boundary={boundary}"
