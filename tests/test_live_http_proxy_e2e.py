"""End-to-end TCP HTTP tests for HardenedLLMProxyServer and CLI."""

from __future__ import annotations

import gzip
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from epochal_hardened_portal.cli import build_parser
from epochal_hardened_portal.firewall import FirewallConfig
from epochal_hardened_portal.proxy import HardenedLLMProxyServer

AS_OF_EPOCH = 1_740_873_599  # 2025-03-01T23:59:59Z


class _MockUpstreamServer:
    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                parent.received.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": json.loads(body.decode("utf-8")),
                    }
                )
                if self.path == "/v1/messages" and body_is_stream(body):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Date", "Fri, 11 Dec 2026 10:00:00 GMT")
                    self.send_header("CF-Ray", "a6828167ee3ad8a7-SJC")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    frames = [
                        b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_011Cgpbk3vJbJgHYddFj3tgZ","model":"claude-sonnet-5-5-20260929","cre',
                        b'ated_at":1795916409}}\n\n',
                        b"data: [DONE]\n\n",
                    ]
                    for frame in frames:
                        self.wfile.write(f"{len(frame):x}\r\n".encode("ascii"))
                        self.wfile.write(frame + b"\r\n")
                        self.wfile.flush()
                        time.sleep(0.01)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return

                if self.path == "/v1/chat/completions":
                    gz = gzip.compress(b'{"created":1795916409}')
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(gz)))
                    self.end_headers()
                    self.wfile.write(gz)
                    return

                resp_bytes = json.dumps(
                    {
                        "id": "msg_011Cgpbk3vJbJgHYddFj3tgZ",
                        "model": "claude-sonnet-5-5-20260929",
                        "created": 1795916409,
                        "system_fingerprint": "fp_20261211",
                        "trace_uuid": "01a1e664-d942-7e73-bdb5-937a9a06d4da",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Date", "Fri, 11 Dec 2026 10:00:00 GMT")
                self.send_header("Server", "UpstreamEdge/2026")
                self.send_header("X-Request-Id", "req_upstream_2026")
                self.send_header("X-Ratelimit-Reset", "1795916409")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        def body_is_stream(raw: bytes) -> bool:
            try:
                return bool(json.loads(raw.decode("utf-8")).get("stream"))
            except ValueError:
                return False

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self) -> _MockUpstreamServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


def test_live_http_proxy_json_aliasing_sse_blocking_and_gzip_refusal() -> None:
    with _MockUpstreamServer() as upstream:
        fw_cfg = FirewallConfig.strict_preset(
            as_of_epoch=AS_OF_EPOCH,
            model_aliases={"assistant": "claude-sonnet-5-5"},
            required_auth_token="local-proxy-token",
        )
        with HardenedLLMProxyServer(
            upstream_base_url=upstream.base_url,
            as_of_epoch=AS_OF_EPOCH,
            anthropic_api_key="real-upstream-anthropic-key",
            openai_api_key="real-upstream-openai-key",
            host="127.0.0.1",
            port=0,
            firewall_config=fw_cfg,
            stealth=True,
        ) as proxy:
            # 1. JSON request with model alias translation + response scrubbing
            conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5.0)
            conn.request(
                "POST",
                "/v1/messages",
                body=json.dumps(
                    {
                        "model": "assistant",
                        "max_tokens": 128,
                        "messages": [{"role": "user", "content": "hi"}],
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": "local-proxy-token",
                    "anthropic-version": "2023-06-01",
                    "Accept-Encoding": "identity",
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()

            assert resp.status == 200
            assert "date" not in hdrs
            assert "server" not in hdrs
            assert "x-request-id" not in hdrs
            assert "x-ratelimit-reset" not in hdrs
            assert "x-portal-hardened" not in hdrs

            parsed = json.loads(raw.decode("utf-8"))
            assert parsed["model"] == "assistant"
            assert parsed["created"] == AS_OF_EPOCH
            assert parsed["system_fingerprint"] == "fp_neutral"
            assert not parsed["id"].endswith("1Cgpbk3vJbJgHYddFj3tgZ")
            assert parsed["trace_uuid"][14] == "4"

            assert upstream.received[-1]["body"]["model"] == "claude-sonnet-5-5"
            assert upstream.received[-1]["headers"]["x-api-key"] == "real-upstream-anthropic-key"
            assert upstream.received[-1]["headers"]["accept-encoding"] == "identity"

            # 2. SSE streaming request
            conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5.0)
            conn.request(
                "POST",
                "/v1/messages",
                body=json.dumps(
                    {
                        "model": "assistant",
                        "stream": True,
                        "messages": [{"role": "user", "content": "stream"}],
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": "local-proxy-token",
                    "anthropic-version": "2023-06-01",
                },
            )
            sse_resp = conn.getresponse()
            sse_body = sse_resp.read().decode("utf-8")
            sse_hdrs = {k.lower(): v for k, v in sse_resp.getheaders()}
            conn.close()

            assert sse_resp.status == 200
            assert "date" not in sse_hdrs
            assert "cf-ray" not in sse_hdrs
            assert "1795916409" not in sse_body
            assert "20260929" not in sse_body
            assert "1Cgpbk" not in sse_body
            assert str(AS_OF_EPOCH) in sse_body
            assert '"model":"assistant"' in sse_body

            # 3. Firewall rejects server-side web_search before touching upstream
            before_count = len(upstream.received)
            conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5.0)
            conn.request(
                "POST",
                "/v1/responses",
                body=json.dumps(
                    {
                        "model": "assistant",
                        "tools": [{"type": "web_search"}],
                        "input": "news",
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer local-proxy-token",
                },
            )
            blocked = conn.getresponse()
            blocked_body = blocked.read().decode("utf-8")
            blocked_hdrs = {k.lower(): v for k, v in blocked.getheaders()}
            conn.close()

            assert blocked.status == 403
            assert "date" not in blocked_hdrs
            assert "server" not in blocked_hdrs
            assert len(upstream.received) == before_count
            assert "web_search" not in blocked_body

            # 4. Upstream gzip response refused with 502
            conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5.0)
            conn.request(
                "POST",
                "/v1/chat/completions",
                body=json.dumps(
                    {"model": "assistant", "messages": [{"role": "user", "content": "hi"}]}
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer local-proxy-token",
                },
            )
            gz_resp = conn.getresponse()
            _ = gz_resp.read()
            conn.close()
            assert gz_resp.status == 502


def test_cli_parser_parses_aliases_and_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "--port",
            "8888",
            "--as-of",
            "2025-03-01T23:59:59Z",
            "--model-alias",
            "assistant=claude-sonnet-5-5",
            "--portal-tools",
            "--gemini-paths",
            "--strict-fields",
            "--pin-date",
        ]
    )
    assert args.port == 8888
    assert args.model_alias == ["assistant=claude-sonnet-5-5"]
    assert args.portal_tools is True
    assert args.gemini_paths is True
    assert args.strict_fields is True
    assert args.pin_date is True
