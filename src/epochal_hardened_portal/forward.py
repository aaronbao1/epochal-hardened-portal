"""HTTP-aware forwarding proxy for sandbox port forwarding (F-04)."""

from __future__ import annotations

import contextlib
import datetime as dt
import email.utils
import secrets
import socket
import socketserver
import threading
from types import TracebackType
from typing import Any, Literal

from epochal_hardened_portal.firewall import parse_temporal_instant
from epochal_hardened_portal.scrubber import (
    ScrubConfig,
    StreamingScrubber,
    UnsupportedEncodingError,
)

ForwardMode = Literal["strip", "pin"]

_STRIPPED_HTTP_HEADERS: frozenset[str] = frozenset(
    {
        "date",
        "server",
        "last-modified",
        "age",
        "etag",
        "cf-ray",
        "cf-cache-status",
        "x-request-id",
        "anthropic-request-id",
        "x-ratelimit-reset",
        "x-ratelimit-reset-requests",
        "x-ratelimit-reset-tokens",
        "anthropic-ratelimit-tokens-reset",
        "anthropic-ratelimit-requests-reset",
        "ratelimit-reset",
        "memento-datetime",
        "x-fetch-status-code",
        "x-fetch-status-message",
        "via",
        "expires",
        "set-cookie",
        "openai-version",
    }
)

_MAX_HEADER_BYTES = 64 * 1024


class _BufferedSocketReader:
    """Line-and-byte buffered reader over a blocking TCP socket."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()
        self.eof = False

    def read_until(self, delimiter: bytes, max_bytes: int = _MAX_HEADER_BYTES) -> bytes | None:
        while True:
            idx = self._buf.find(delimiter)
            if idx != -1:
                end = idx + len(delimiter)
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if len(self._buf) > max_bytes:
                raise ValueError("HTTP header section exceeded limit")
            chunk = self._sock.recv(8192)
            if not chunk:
                self.eof = True
                if not self._buf:
                    return None
                out = bytes(self._buf)
                self._buf.clear()
                return out
            self._buf.extend(chunk)

    def read_line(self, max_bytes: int = 16384) -> bytes | None:
        return self.read_until(b"\n", max_bytes=max_bytes)

    def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        while len(self._buf) < n:
            chunk = self._sock.recv(max(8192, n - len(self._buf)))
            if not chunk:
                self.eof = True
                break
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[: len(out)]
        return out

    def read_chunk(self, max_bytes: int = 16384) -> bytes:
        if self._buf:
            out = bytes(self._buf[:max_bytes])
            del self._buf[: len(out)]
            return out
        if self.eof:
            return b""
        chunk = self._sock.recv(max_bytes)
        if not chunk:
            self.eof = True
            return b""
        return chunk


def _parse_headers(lines: list[bytes]) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for raw in lines:
        line = raw.rstrip(b"\r\n")
        if not line or b":" not in line:
            continue
        k, v = line.split(b":", 1)
        headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
    return headers


class _BadHttpRequestError(ValueError):
    """Raised when an inbound HTTP request violates framing invariants."""


def _get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


def _connection_tokens(headers: list[tuple[str, str]]) -> set[str]:
    tokens: set[str] = set()
    for k, v in headers:
        if k.lower() == "connection":
            for part in v.split(","):
                tok = part.strip().lower()
                if tok:
                    tokens.add(tok)
    return tokens


def _validate_request_framing(headers: list[tuple[str, str]]) -> tuple[bool, int | None]:
    te_vals = [v for k, v in headers if k.lower() == "transfer-encoding"]
    cl_vals = [v for k, v in headers if k.lower() == "content-length"]
    if te_vals and cl_vals:
        raise _BadHttpRequestError("conflicting Transfer-Encoding and Content-Length headers")
    if te_vals:
        if "chunked" not in ",".join(te_vals).lower():
            raise _BadHttpRequestError("unsupported Transfer-Encoding")
        return True, None
    if cl_vals:
        if len(cl_vals) > 1:
            raise _BadHttpRequestError("multiple Content-Length headers are forbidden")
        trimmed = cl_vals[0].strip()
        if not trimmed or not trimmed.isascii() or not trimmed.isdigit():
            raise _BadHttpRequestError("invalid Content-Length header")
        return False, int(trimmed)
    return False, None


def _get_content_length(headers: list[tuple[str, str]]) -> int | None:
    val = _get_header(headers, "content-length")
    if val is None:
        return None
    try:
        parsed = int(val.strip())
    except ValueError:
        return None
    return max(0, parsed)


def _is_chunked(headers: list[tuple[str, str]]) -> bool:
    te = _get_header(headers, "transfer-encoding")
    return te is not None and "chunked" in te.lower()


def _resolve_as_of_epoch(as_of: str | dt.datetime | None, as_of_epoch: int | None) -> int | None:
    if as_of_epoch is not None:
        return int(as_of_epoch)
    if as_of is None:
        return None
    if isinstance(as_of, dt.datetime):
        aware = as_of if as_of.tzinfo is not None else as_of.replace(tzinfo=dt.UTC)
        return int(aware.astimezone(dt.UTC).timestamp())
    parsed = parse_temporal_instant(as_of)
    if parsed is None:
        raise ValueError(f"invalid as_of instant: {as_of!r}")
    return int(parsed.timestamp())


def _format_http_date(epoch: int) -> str:
    return email.utils.format_datetime(dt.datetime.fromtimestamp(epoch, tz=dt.UTC), usegmt=True)


def _send_chunk(sock: socket.socket, data: bytes) -> None:
    sock.sendall(f"{len(data):x}\r\n".encode("ascii"))
    if data:
        sock.sendall(data)
    sock.sendall(b"\r\n")


def _forward_chunked_raw(
    reader: _BufferedSocketReader,
    dst: socket.socket,
    *,
    strip_trailers: bool = False,
) -> None:
    while True:
        size_line = reader.read_line()
        if size_line is None:
            return
        size_token = size_line.split(b";", 1)[0].strip()
        chunk_len = int(size_token, 16)
        dst.sendall(size_line)
        if chunk_len == 0:
            while True:
                trailer = reader.read_line()
                if trailer is None:
                    return
                if trailer in (b"\r\n", b"\n"):
                    dst.sendall(trailer)
                    return
                if strip_trailers and b":" in trailer:
                    t_name = trailer.split(b":", 1)[0].decode("latin-1").strip().lower()
                    if t_name in _STRIPPED_HTTP_HEADERS:
                        continue
                dst.sendall(trailer)
        payload = reader.read_exact(chunk_len)
        dst.sendall(payload)
        crlf = reader.read_exact(2)
        if crlf:
            dst.sendall(crlf)


def _read_chunked_all(reader: _BufferedSocketReader) -> bytes:
    buf = bytearray()
    while True:
        size_line = reader.read_line()
        if size_line is None:
            break
        size_token = size_line.split(b";", 1)[0].strip()
        chunk_len = int(size_token, 16)
        if chunk_len == 0:
            while True:
                trailer = reader.read_line()
                if trailer is None or trailer in (b"\r\n", b"\n"):
                    break
            break
        buf.extend(reader.read_exact(chunk_len))
        _ = reader.read_exact(2)
    return bytes(buf)


def _forward_exact(reader: _BufferedSocketReader, dst: socket.socket, length: int) -> None:
    remaining = length
    while remaining > 0:
        piece = reader.read_exact(min(remaining, 16384))
        if not piece:
            break
        dst.sendall(piece)
        remaining -= len(piece)


class _ForwardThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[socketserver.BaseRequestHandler],
        proxy: HttpForwardingProxy,
    ) -> None:
        self.proxy = proxy
        super().__init__(server_address, handler_cls)


class _HttpForwardHandler(socketserver.BaseRequestHandler):
    server: _ForwardThreadingTCPServer

    def handle(self) -> None:
        proxy = self.server.proxy
        client_sock: socket.socket = self.request
        client_sock.settimeout(proxy.timeout)

        try:
            upstream_sock = socket.create_connection(proxy.to, timeout=proxy.timeout)
        except OSError:
            client_sock.sendall(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            return

        client_reader = _BufferedSocketReader(client_sock)
        upstream_reader = _BufferedSocketReader(upstream_sock)

        try:
            while True:
                req_head = client_reader.read_until(b"\r\n\r\n")
                if req_head is None:
                    break
                if not req_head.endswith(b"\r\n\r\n"):
                    break

                req_lines = req_head[:-4].split(b"\r\n")
                if not req_lines:
                    break
                req_line_bytes = req_lines[0]
                req_parts = req_line_bytes.decode("latin-1").split(" ", 2)
                req_method = req_parts[0].upper() if req_parts else "GET"
                req_version = req_parts[2].strip().upper() if len(req_parts) >= 3 else "HTTP/1.1"
                req_headers = _parse_headers(req_lines[1:])

                req_is_chunked, req_cl = _validate_request_framing(req_headers)

                # Force identity encoding if scrubbing response bodies
                out_req_head = bytearray(req_line_bytes + b"\r\n")
                for hk, hv in req_headers:
                    if proxy.scrub_body and hk.lower() == "accept-encoding":
                        continue
                    out_req_head.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                if proxy.scrub_body:
                    out_req_head.extend(b"Accept-Encoding: identity\r\n")
                out_req_head.extend(b"\r\n")
                upstream_sock.sendall(out_req_head)

                if req_is_chunked:
                    _forward_chunked_raw(client_reader, upstream_sock)
                elif req_cl is not None and req_cl > 0:
                    _forward_exact(client_reader, upstream_sock, req_cl)

                req_tokens = _connection_tokens(req_headers)

                # Read upstream response (loop over 1xx interim responses if any)
                while True:
                    resp_head = upstream_reader.read_until(b"\r\n\r\n")
                    if resp_head is None or not resp_head.endswith(b"\r\n\r\n"):
                        return
                    resp_lines = resp_head[:-4].split(b"\r\n")
                    status_line = resp_lines[0]
                    status_parts = status_line.decode("latin-1").split(" ", 2)
                    resp_version = status_parts[0].strip().upper() if status_parts else "HTTP/1.1"
                    if len(status_parts) < 2:
                        client_sock.sendall(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        return
                    try:
                        status_code = int(status_parts[1])
                    except ValueError:
                        client_sock.sendall(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        return
                    if 100 <= status_code < 200 and status_code != 101:
                        client_sock.sendall(resp_head)
                        continue
                    resp_headers = _parse_headers(resp_lines[1:])
                    break

                resp_tokens = _connection_tokens(resp_headers)
                no_body = req_method == "HEAD" or status_code in (204, 304)
                chunked_resp = _is_chunked(resp_headers)
                resp_cl = _get_content_length(resp_headers)

                if proxy.scrub_body and not no_body:
                    ce = _get_header(resp_headers, "content-encoding")
                    if ce and ce.strip() and ce.strip().lower() != "identity":
                        raise UnsupportedEncodingError(ce.strip())

                sanitized_headers: list[tuple[str, str]] = []
                for hk, hv in resp_headers:
                    hlow = hk.lower()
                    if hlow in _STRIPPED_HTTP_HEADERS:
                        continue
                    if proxy.scrub_body and hlow in ("content-length", "transfer-encoding"):
                        continue
                    sanitized_headers.append((hk, hv))

                if proxy.mode == "pin" and proxy.as_of_epoch is not None:
                    sanitized_headers.append(("Date", _format_http_date(proxy.as_of_epoch)))

                if no_body:
                    head_out = bytearray(status_line + b"\r\n")
                    for hk, hv in sanitized_headers:
                        head_out.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                    head_out.extend(b"\r\n")
                    client_sock.sendall(head_out)
                elif proxy.scrub_body:
                    ct = _get_header(resp_headers, "content-type")
                    scrubber = StreamingScrubber(
                        ScrubConfig(
                            as_of_epoch=proxy.as_of_epoch or 0,
                            session_secret=proxy.session_secret,
                        ),
                        content_type=ct,
                    )
                    if chunked_resp:
                        head_out = bytearray(status_line + b"\r\n")
                        for hk, hv in sanitized_headers:
                            head_out.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                        head_out.extend(b"Transfer-Encoding: chunked\r\n\r\n")
                        client_sock.sendall(head_out)
                        while True:
                            size_line = upstream_reader.read_line()
                            if size_line is None:
                                break
                            chunk_len = int(size_line.split(b";", 1)[0].strip(), 16)
                            if chunk_len == 0:
                                while True:
                                    trailer = upstream_reader.read_line()
                                    if trailer is None or trailer in (b"\r\n", b"\n"):
                                        break
                                break
                            payload = upstream_reader.read_exact(chunk_len)
                            _ = upstream_reader.read_exact(2)
                            scrubbed = scrubber.push(payload)
                            if scrubbed:
                                _send_chunk(client_sock, scrubbed)
                        tail = scrubber.finish()
                        if tail:
                            _send_chunk(client_sock, tail)
                        client_sock.sendall(b"0\r\n\r\n")
                    elif resp_cl is not None:
                        raw_body = upstream_reader.read_exact(resp_cl)
                        scrubbed_body = scrubber.push(raw_body) + scrubber.finish()
                        head_out = bytearray(status_line + b"\r\n")
                        for hk, hv in sanitized_headers:
                            head_out.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                        head_out.extend(
                            f"Content-Length: {len(scrubbed_body)}\r\n\r\n".encode("latin-1")
                        )
                        client_sock.sendall(head_out)
                        if scrubbed_body:
                            client_sock.sendall(scrubbed_body)
                    else:
                        raw_chunks = bytearray()
                        while True:
                            piece = upstream_reader.read_chunk(16384)
                            if not piece:
                                break
                            raw_chunks.extend(piece)
                        scrubbed_body = scrubber.push(bytes(raw_chunks)) + scrubber.finish()
                        head_out = bytearray(status_line + b"\r\n")
                        for hk, hv in sanitized_headers:
                            if hk.lower() == "connection":
                                continue
                            head_out.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                        head_out.extend(b"Connection: close\r\n\r\n")
                        client_sock.sendall(head_out)
                        if scrubbed_body:
                            client_sock.sendall(scrubbed_body)
                        break
                else:
                    head_out = bytearray(status_line + b"\r\n")
                    for hk, hv in sanitized_headers:
                        head_out.extend(f"{hk}: {hv}\r\n".encode("latin-1"))
                    head_out.extend(b"\r\n")
                    client_sock.sendall(head_out)
                    if chunked_resp:
                        _forward_chunked_raw(upstream_reader, client_sock, strip_trailers=True)
                    elif resp_cl is not None:
                        if resp_cl > 0:
                            _forward_exact(upstream_reader, client_sock, resp_cl)
                    else:
                        while True:
                            piece = upstream_reader.read_chunk(16384)
                            if not piece:
                                break
                            client_sock.sendall(piece)
                        break

                if (
                    "close" in req_tokens
                    or "close" in resp_tokens
                    or (resp_version == "HTTP/1.0" and "keep-alive" not in resp_tokens)
                    or (req_version == "HTTP/1.0" and "keep-alive" not in req_tokens)
                ):
                    break
        except _BadHttpRequestError:
            with contextlib.suppress(OSError):
                client_sock.sendall(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            return
        except UnsupportedEncodingError:
            with contextlib.suppress(OSError):
                client_sock.sendall(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            return
        except (OSError, ValueError):
            return
        finally:
            upstream_sock.close()


class HttpForwardingProxy:
    """HTTP-aware forwarding proxy that strips/pins temporal headers (F-04)."""

    def __init__(
        self,
        to: tuple[str, int],
        *,
        as_of: str | dt.datetime | None = None,
        as_of_epoch: int | None = None,
        mode: ForwardMode = "strip",
        scrub_body: bool = False,
        session_secret: bytes | None = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        timeout: float = 30.0,
    ) -> None:
        if mode not in ("strip", "pin"):
            raise ValueError(f"mode must be 'strip' or 'pin', got {mode!r}")
        self.to = to
        self.mode: ForwardMode = mode
        self.as_of_epoch = _resolve_as_of_epoch(as_of, as_of_epoch)
        if mode == "pin" and self.as_of_epoch is None:
            raise ValueError("as_of or as_of_epoch is required when mode='pin'")
        self.scrub_body = scrub_body
        if scrub_body and self.as_of_epoch is None:
            raise ValueError("as_of or as_of_epoch is required when scrub_body=True")
        self.session_secret = session_secret or secrets.token_bytes(32)
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.timeout = timeout

        self._server: _ForwardThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        if self._server is not None:
            host, port = self._server.server_address[:2]
            return (str(host), int(port))
        return (self.listen_host, self.listen_port)

    @property
    def port(self) -> int:
        return self.address[1]

    def start(self) -> HttpForwardingProxy:
        if self._server is not None:
            return self
        self._server = _ForwardThreadingTCPServer(
            (self.listen_host, self.listen_port), _HttpForwardHandler, self
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="epochal-http-forward",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def close(self) -> None:
        self.stop()

    def __enter__(self) -> HttpForwardingProxy:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()


class HardenedTunnel:
    """Combined sandbox relay tunnel + local :class:`HttpForwardingProxy`."""

    def __init__(self, tunnel: Any, proxy: HttpForwardingProxy) -> None:
        self.tunnel = tunnel
        self.proxy = proxy

    @property
    def running(self) -> bool:
        return bool(getattr(self.tunnel, "running", True))

    def close(self) -> None:
        try:
            if hasattr(self.tunnel, "close"):
                self.tunnel.close()
        finally:
            self.proxy.stop()

    def __enter__(self) -> HardenedTunnel:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


class AsyncHardenedTunnel:
    """Async counterpart to :class:`HardenedTunnel`."""

    def __init__(self, tunnel: Any, proxy: HttpForwardingProxy) -> None:
        self.tunnel = tunnel
        self.proxy = proxy

    @property
    def running(self) -> bool:
        return bool(getattr(self.tunnel, "running", True))

    async def close(self) -> None:
        try:
            if hasattr(self.tunnel, "close"):
                await self.tunnel.close()
        finally:
            self.proxy.stop()

    async def __aenter__(self) -> AsyncHardenedTunnel:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()


def hardened_forward(
    sandbox: Any,
    port: int,
    *,
    to: tuple[str, int],
    as_of: str | dt.datetime | None = None,
    as_of_epoch: int | None = None,
    mode: ForwardMode = "strip",
    scrub_body: bool = False,
    session_secret: bytes | None = None,
) -> HardenedTunnel:
    """HTTP-aware replacement for ``sandbox.forward(port, to=...)`` (F-04)."""
    proxy = HttpForwardingProxy(
        to=to,
        as_of=as_of,
        as_of_epoch=as_of_epoch,
        mode=mode,
        scrub_body=scrub_body,
        session_secret=session_secret,
    ).start()
    try:
        tunnel = sandbox.forward(port, to=proxy.address)
    except BaseException:
        proxy.stop()
        raise
    return HardenedTunnel(tunnel, proxy)


async def async_hardened_forward(
    sandbox: Any,
    port: int,
    *,
    to: tuple[str, int],
    as_of: str | dt.datetime | None = None,
    as_of_epoch: int | None = None,
    mode: ForwardMode = "strip",
    scrub_body: bool = False,
    session_secret: bytes | None = None,
) -> AsyncHardenedTunnel:
    """Async HTTP-aware replacement for ``await sandbox.forward(port, to=...)`` (F-04)."""
    proxy = HttpForwardingProxy(
        to=to,
        as_of=as_of,
        as_of_epoch=as_of_epoch,
        mode=mode,
        scrub_body=scrub_body,
        session_secret=session_secret,
    ).start()
    try:
        tunnel = await sandbox.forward(port, to=proxy.address)
    except BaseException:
        proxy.stop()
        raise
    return AsyncHardenedTunnel(tunnel, proxy)
