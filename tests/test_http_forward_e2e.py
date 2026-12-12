"""End-to-end TCP HTTP tests for HttpForwardingProxy, hardened_forward, and async_hardened_forward."""

from __future__ import annotations

import asyncio
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from epochal_hardened_portal.forward import (
    HttpForwardingProxy,
    async_hardened_forward,
    hardened_forward,
)

AS_OF_STR = "2025-03-01T23:59:59Z"
AS_OF_EPOCH = 1_740_873_599


class _LeakyTargetHTTPServer:
    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/chunked":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Date", "Fri, 11 Dec 2026 10:00:00 GMT")
                    self.send_header("Server", "TargetHost/2026")
                    self.send_header("CF-Ray", "a6828167ee3ad8a7-SJC")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    chunks = [b'{"created":', b"1795916409}"]
                    for ch in chunks:
                        self.wfile.write(f"{len(ch):x}\r\n".encode("ascii"))
                        self.wfile.write(ch + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return

                payload = json.dumps(
                    {
                        "created": 1795916409,
                        "message": "ok",
                        "ts": "2026-12-11T07:30:00Z",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Date", "Fri, 11 Dec 2026 10:00:00 GMT")
                self.send_header("Server", "TargetHost/2026")
                self.send_header("Last-Modified", "Fri, 11 Dec 2026 09:00:00 GMT")
                self.send_header("Age", "42")
                self.send_header("ETag", '"2026-tag"')
                self.send_header("CF-Ray", "a6828167ee3ad8a7-SJC")
                self.send_header("X-Request-Id", "req_011Cgpbk3vJbJgHYddFj3tgZ")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                self.wfile.flush()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.httpd.server_address[:2]
        return (str(host), int(port))

    def __enter__(self) -> _LeakyTargetHTTPServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


class _DummyTunnel:
    def __init__(self, target: tuple[str, int]) -> None:
        self.target = target
        self.closed = False

    @property
    def running(self) -> bool:
        return not self.closed

    def close(self) -> None:
        self.closed = True


class _DummySandbox:
    def __init__(self) -> None:
        self.forwarded_to: tuple[str, int] | None = None

    def forward(self, port: int, *, to: tuple[str, int]) -> _DummyTunnel:
        self.forwarded_to = to
        return _DummyTunnel(to)


class _DummyAsyncTunnel:
    def __init__(self, target: tuple[str, int]) -> None:
        self.target = target
        self.closed = False

    @property
    def running(self) -> bool:
        return not self.closed

    async def close(self) -> None:
        self.closed = True


class _DummyAsyncSandbox:
    def __init__(self) -> None:
        self.forwarded_to: tuple[str, int] | None = None

    async def forward(self, port: int, *, to: tuple[str, int]) -> _DummyAsyncTunnel:
        self.forwarded_to = to
        return _DummyAsyncTunnel(to)


def test_http_forwarding_proxy_strip_pin_keepalive_and_body_scrub() -> None:
    with _LeakyTargetHTTPServer() as target:
        # 1. Strip mode + keep-alive reuse across Content-Length and chunked responses
        with HttpForwardingProxy(to=target.address, mode="strip") as proxy:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5.0)
            conn.request("GET", "/one")
            r1 = conn.getresponse()
            body1 = json.loads(r1.read().decode("utf-8"))
            h1 = {k.lower(): v for k, v in r1.getheaders()}
            assert r1.status == 200
            for leaked in (
                "date",
                "server",
                "last-modified",
                "age",
                "etag",
                "cf-ray",
                "x-request-id",
            ):
                assert leaked not in h1
            assert body1["created"] == 1795916409

            # Second request on same keep-alive connection (chunked)
            conn.request("GET", "/chunked")
            r2 = conn.getresponse()
            body2 = json.loads(r2.read().decode("utf-8"))
            h2 = {k.lower(): v for k, v in r2.getheaders()}
            assert r2.status == 200
            assert "date" not in h2
            assert "cf-ray" not in h2
            assert body2["created"] == 1795916409
            conn.close()

        # 2. Pin mode + scrub_body=True across Content-Length and chunked
        with HttpForwardingProxy(
            to=target.address, as_of=AS_OF_STR, mode="pin", scrub_body=True
        ) as proxy:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5.0)
            conn.request("GET", "/one")
            r1 = conn.getresponse()
            body1 = json.loads(r1.read().decode("utf-8"))
            h1 = {k.lower(): v for k, v in r1.getheaders()}
            assert h1["date"] == "Sat, 01 Mar 2025 23:59:59 GMT"
            assert "server" not in h1
            assert body1["created"] == AS_OF_EPOCH
            assert body1["ts"] == AS_OF_STR

            conn.request("GET", "/chunked")
            r2 = conn.getresponse()
            body2 = json.loads(r2.read().decode("utf-8"))
            h2 = {k.lower(): v for k, v in r2.getheaders()}
            assert h2["date"] == "Sat, 01 Mar 2025 23:59:59 GMT"
            assert body2["created"] == AS_OF_EPOCH
            conn.close()


def test_hardened_forward_and_async_hardened_forward_wrappers() -> None:
    with _LeakyTargetHTTPServer() as target:
        sb = _DummySandbox()
        with hardened_forward(
            sb, 9000, to=target.address, as_of=AS_OF_STR, mode="pin", scrub_body=True
        ) as ht:
            assert ht.running is True
            assert sb.forwarded_to == ht.proxy.address
            conn = http.client.HTTPConnection(ht.proxy.address[0], ht.proxy.address[1], timeout=5.0)
            conn.request("GET", "/one")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            assert hdrs["date"] == "Sat, 01 Mar 2025 23:59:59 GMT"
            assert body["created"] == AS_OF_EPOCH
        assert ht.running is False

        async def _run_async() -> None:
            asb = _DummyAsyncSandbox()
            async with await async_hardened_forward(
                asb, 9000, to=target.address, as_of=AS_OF_STR, mode="strip"
            ) as aht:
                assert aht.running is True
                assert asb.forwarded_to == aht.proxy.address
                conn = http.client.HTTPConnection(
                    aht.proxy.address[0], aht.proxy.address[1], timeout=5.0
                )
                conn.request("GET", "/one")
                resp = conn.getresponse()
                _ = resp.read()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                conn.close()
                assert "date" not in hdrs
                assert "server" not in hdrs
            assert aht.running is False

        asyncio.run(_run_async())
