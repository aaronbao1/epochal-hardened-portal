"""Stdlib streaming HTTP LLM & Time Portal proxy (F-01, F-02, F-03, F-05)."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import secrets
import ssl
import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from epochal_hardened_portal.firewall import (
    FirewallConfig,
    FirewallViolation,
    RequestFirewall,
)
from epochal_hardened_portal.scrubber import (
    ScrubConfig,
    StreamingScrubber,
    UnsupportedEncodingError,
    scrub_headers_strict,
)


def _neutral_http_error(status: int, rule: str, detail: str, *, stealth: bool) -> bytes:
    if stealth:
        msg_map = {
            400: "Invalid request.",
            401: "Unauthorized.",
            403: "Forbidden.",
            404: "Not found.",
            413: "Payload too large.",
            502: "Bad gateway.",
        }
        payload = {
            "error": {"type": "invalid_request_error", "message": msg_map.get(status, "Error.")}
        }
    else:
        payload = {"error": {"type": rule, "message": detail}}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _join_upstream_path(base_path: str, req_path_and_query: str) -> str:
    clean_base = base_path.rstrip("/")
    if not clean_base or clean_base == "/":
        return req_path_and_query
    if clean_base.endswith("/v1") and req_path_and_query.startswith("/v1/"):
        return clean_base + req_path_and_query[3:]
    if req_path_and_query.startswith("/"):
        return clean_base + req_path_and_query
    return clean_base + "/" + req_path_and_query


class _ProxyThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        proxy: HardenedLLMProxyServer,
    ) -> None:
        self.proxy = proxy
        super().__init__(server_address, handler_cls)


class _HardenedProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _ProxyThreadingHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def send_response(self, code: int, message: str | None = None) -> None:
        """Override to suppress default Server and wall-clock Date headers."""
        self.send_response_only(code, message)

    def _read_request_body(self, max_bytes: int) -> bytes:
        te_vals = self.headers.get_all("Transfer-Encoding", [])
        cl_vals = self.headers.get_all("Content-Length", [])

        if te_vals and cl_vals:
            raise FirewallViolation(
                status=400,
                rule="invalid_request_headers",
                detail="conflicting Transfer-Encoding and Content-Length headers",
            )

        if te_vals:
            te_lower = ",".join(te_vals).lower()
            if "chunked" not in te_lower:
                raise FirewallViolation(
                    status=400,
                    rule="invalid_transfer_encoding",
                    detail="unsupported Transfer-Encoding header",
                )
            buf = bytearray()
            while True:
                size_line = self.rfile.readline(64)
                if not size_line or not size_line.endswith(b"\n"):
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_chunked_body",
                        detail="truncated or malformed chunk size line",
                    )
                size_str = size_line.split(b";", 1)[0].strip()
                if not size_str or any(c not in b"0123456789abcdefABCDEF" for c in size_str):
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_chunked_body",
                        detail="invalid hexadecimal chunk size",
                    )
                try:
                    chunk_len = int(size_str, 16)
                except ValueError as exc:
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_chunked_body",
                        detail="invalid hexadecimal chunk size",
                    ) from exc
                if chunk_len == 0:
                    while True:
                        trailer = self.rfile.readline(256)
                        if not trailer:
                            raise FirewallViolation(
                                status=400,
                                rule="invalid_chunked_body",
                                detail="truncated chunked trailers",
                            )
                        if trailer in (b"\r\n", b"\n"):
                            break
                    break
                if len(buf) + chunk_len > max_bytes:
                    raise FirewallViolation(
                        status=413,
                        rule="body_too_large",
                        detail="request body exceeds maximum allowed size",
                    )
                data = self.rfile.read(chunk_len)
                if len(data) != chunk_len:
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_chunked_body",
                        detail="truncated chunked request body",
                    )
                crlf = self.rfile.read(2)
                if crlf != b"\r\n":
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_chunked_body",
                        detail="missing CRLF after chunk payload",
                    )
                buf.extend(data)
            return bytes(buf)

        if not cl_vals:
            return b""
        if len(cl_vals) > 1:
            raise FirewallViolation(
                status=400,
                rule="invalid_content_length",
                detail="multiple Content-Length headers are forbidden",
            )
        raw_len = cl_vals[0].strip()
        if not raw_len or not raw_len.isascii() or not raw_len.isdigit():
            raise FirewallViolation(
                status=400,
                rule="invalid_content_length",
                detail="Content-Length must be a non-negative integer",
            )
        length = int(raw_len)
        if length > max_bytes:
            raise FirewallViolation(
                status=413,
                rule="body_too_large",
                detail="request body exceeds maximum allowed size",
            )
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise FirewallViolation(
                status=400,
                rule="truncated_body",
                detail="request body truncated before Content-Length",
            )
        return data

    def _send_json_error(self, status: int, rule: str, detail: str) -> None:
        body = _neutral_http_error(status, rule, detail, stealth=self.server.proxy.stealth)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def _write_chunk(self, data: bytes) -> None:
        header = f"{len(data):x}\r\n".encode("ascii")
        self.wfile.write(header)
        if data:
            self.wfile.write(data)
        self.wfile.write(b"\r\n")
        self.wfile.flush()

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def _dispatch(self, method: str) -> None:
        proxy = self.server.proxy
        max_bytes = proxy.firewall.config.max_body_bytes
        inbound_headers = list(self.headers.items())
        try:
            raw_body = self._read_request_body(max_bytes)
            inspected = proxy.firewall.inspect(method, self.path, inbound_headers, raw_body)
        except FirewallViolation as exc:
            self._send_json_error(exc.status, exc.rule, exc.detail)
            return

        upstream_url = proxy.resolve_upstream_url(inspected.path)
        parsed_up = urlsplit(upstream_url)
        up_path = _join_upstream_path(parsed_up.path, inspected.path)

        fwd_headers: dict[str, str] = dict(inspected.headers)
        fwd_headers["host"] = parsed_up.netloc
        fwd_headers["content-length"] = str(len(inspected.body))
        proxy.apply_upstream_auth(inspected.path, fwd_headers)

        conn: http.client.HTTPConnection | None = None
        try:
            if parsed_up.scheme == "https":
                conn = http.client.HTTPSConnection(
                    parsed_up.hostname or "127.0.0.1",
                    parsed_up.port or 443,
                    timeout=proxy.timeout,
                    context=proxy.ssl_context,
                )
            else:
                conn = http.client.HTTPConnection(
                    parsed_up.hostname or "127.0.0.1",
                    parsed_up.port or 80,
                    timeout=proxy.timeout,
                )
            conn.request(method, up_path, body=inspected.body, headers=fwd_headers)
            up_resp = conn.getresponse()

            up_headers = up_resp.getheaders()
            try:
                clean_headers = scrub_headers_strict(
                    up_headers,
                    as_of_epoch=proxy.as_of_epoch,
                    pin_date=proxy.pin_date_header,
                    allow_memento_datetime=proxy.allow_memento_datetime,
                )
            except UnsupportedEncodingError as exc:
                self._send_json_error(502, "unsupported_upstream_encoding", str(exc))
                return

            content_type = next((v for k, v in clean_headers if k == "content-type"), None)
            is_sse = content_type is not None and "text/event-stream" in content_type.lower()
            scrubber = StreamingScrubber(
                ScrubConfig(
                    as_of_epoch=proxy.as_of_epoch,
                    session_secret=proxy.session_secret,
                    pinned_model=inspected.guest_model,
                    model_aliases=dict(proxy.firewall.config.model_aliases),
                ),
                content_type=content_type,
            )

            if is_sse:
                self.send_response(up_resp.status)
                for hk, hv in clean_headers:
                    self.send_header(hk, hv)
                if not proxy.stealth:
                    self.send_header("x-portal-hardened", "true")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = up_resp.read1(4096) if hasattr(up_resp, "read1") else up_resp.read(4096)
                    if not chunk:
                        break
                    scrubbed = scrubber.push(chunk)
                    if scrubbed:
                        self._write_chunk(scrubbed)
                tail = scrubber.finish()
                if tail:
                    self._write_chunk(tail)
                self._write_chunk(b"")
                self.wfile.flush()
                self.close_connection = True
            else:
                out_buf = bytearray()
                while True:
                    chunk = up_resp.read1(8192) if hasattr(up_resp, "read1") else up_resp.read(8192)
                    if not chunk:
                        break
                    scrubbed = scrubber.push(chunk)
                    if scrubbed:
                        out_buf.extend(scrubbed)
                tail = scrubber.finish()
                if tail:
                    out_buf.extend(tail)

                self.send_response(up_resp.status)
                for hk, hv in clean_headers:
                    self.send_header(hk, hv)
                if not proxy.stealth:
                    self.send_header("x-portal-hardened", "true")
                self.send_header("Content-Length", str(len(out_buf)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(out_buf)
                self.wfile.flush()
                self.close_connection = True
        except (OSError, http.client.HTTPException) as exc:
            self._send_json_error(502, "proxy_error", f"upstream request failed: {exc}")
        finally:
            if conn is not None:
                conn.close()


class HardenedLLMProxyServer:
    """Local HTTP proxy enforcing :class:`RequestFirewall` and :class:`StreamingScrubber`."""

    def __init__(
        self,
        *,
        upstream_base_url: str,
        as_of: str | None = None,
        as_of_epoch: int | None = None,
        upstream_api_key: str = "",
        anthropic_api_key: str | None = None,
        openai_api_key: str | None = None,
        gemini_api_key: str | None = None,
        anthropic_base_url: str | None = None,
        openai_base_url: str | None = None,
        gemini_base_url: str | None = None,
        host: str = "127.0.0.1",
        port: int = 8787,
        firewall_config: FirewallConfig | None = None,
        session_secret: bytes | None = None,
        stealth: bool = True,
        pin_date_header: bool = False,
        allow_memento_datetime: bool = False,
        timeout: float = 60.0,
        ssl_context: ssl.SSLContext | None = None,
        extra_upstream_headers: Mapping[str, str] | None = None,
    ) -> None:
        fallback_epoch = (
            firewall_config.as_of_epoch
            if as_of is None and as_of_epoch is None and firewall_config is not None
            else None
        )
        resolved_epoch = normalize_as_of_epoch(
            as_of=as_of,
            as_of_epoch=as_of_epoch if as_of_epoch is not None else fallback_epoch,
        )
        self.upstream_base_url = upstream_base_url.rstrip("/")
        self.as_of_epoch = resolved_epoch
        self.upstream_api_key = upstream_api_key
        self.anthropic_api_key = anthropic_api_key
        self.openai_api_key = openai_api_key
        self.gemini_api_key = gemini_api_key
        self.anthropic_base_url = anthropic_base_url.rstrip("/") if anthropic_base_url else None
        self.openai_base_url = openai_base_url.rstrip("/") if openai_base_url else None
        self.gemini_base_url = gemini_base_url.rstrip("/") if gemini_base_url else None
        self.host = host
        self.port = port
        self.session_secret = session_secret or secrets.token_bytes(32)
        self.stealth = stealth
        self.pin_date_header = pin_date_header
        self.allow_memento_datetime = allow_memento_datetime
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.extra_upstream_headers = dict(extra_upstream_headers or {})

        cfg = firewall_config or FirewallConfig(as_of_epoch=resolved_epoch)
        if cfg.as_of_epoch is None:
            cfg.as_of_epoch = resolved_epoch
        self.firewall = RequestFirewall(cfg)

        self._httpd: _ProxyThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def server_port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self.port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.server_port}"

    def resolve_upstream_url(self, path_and_query: str) -> str:
        path = path_and_query.split("?", 1)[0]
        if self.anthropic_base_url and path.startswith("/v1/messages"):
            return self.anthropic_base_url
        if self.gemini_base_url and (
            ":generateContent" in path or ":streamGenerateContent" in path
        ):
            return self.gemini_base_url
        if self.openai_base_url and (
            path.startswith("/v1/responses") or path.startswith("/v1/chat/completions")
        ):
            return self.openai_base_url
        return self.upstream_base_url

    def apply_upstream_auth(self, path_and_query: str, headers: dict[str, str]) -> None:
        path = path_and_query.split("?", 1)[0]
        if path.startswith("/v1/messages"):
            key = self.anthropic_api_key or self.upstream_api_key
            if key:
                headers["x-api-key"] = key
        elif ":generateContent" in path or ":streamGenerateContent" in path:
            key = self.gemini_api_key or self.upstream_api_key
            if key:
                headers["x-goog-api-key"] = key
        elif path.startswith(("/v1/responses", "/v1/chat/completions")):
            key = self.openai_api_key or self.upstream_api_key
            if key:
                headers["authorization"] = f"Bearer {key}"
        else:
            if self.upstream_api_key:
                headers["x-api-key"] = self.upstream_api_key
        for ek, ev in self.extra_upstream_headers.items():
            headers[ek] = ev

    def bind(self) -> HardenedLLMProxyServer:
        """Binds the listening socket without starting the accept loop."""
        if self._httpd is None:
            self._httpd = _ProxyThreadingHTTPServer(
                (self.host, self.port), _HardenedProxyHandler, self
            )
        return self

    def start(self) -> HardenedLLMProxyServer:
        """Starts the proxy server in a background daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self
        self.bind()
        assert self._httpd is not None
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="epochal-hardened-proxy",
            daemon=True,
        )
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        """Starts the proxy server and blocks until shut down."""
        self.bind()
        assert self._httpd is not None
        self._httpd.serve_forever()

    def stop(self) -> None:
        """Stops the proxy server and joins its background thread."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def close(self) -> None:
        self.stop()

    def __enter__(self) -> HardenedLLMProxyServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()


def normalize_as_of_epoch(as_of: str | None = None, as_of_epoch: int | None = None) -> int:
    """Resolves an ``as_of`` string or epoch seconds into a UTC Unix epoch."""
    if as_of_epoch is not None:
        return int(as_of_epoch)
    if as_of:
        candidate = as_of.strip()
        if candidate.endswith(("z", "Z")):
            candidate = candidate[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.UTC)
        return int(parsed.astimezone(dt.UTC).timestamp())
    raise ValueError("either as_of or as_of_epoch must be provided")
