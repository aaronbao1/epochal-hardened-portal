"""Adversarial regression tests for all 9 hardening fixes across firewall, proxy, forward, scrubber, wrapper, and CLI."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from epochal_hardened_portal import cli
from epochal_hardened_portal.firewall import (
    FirewallConfig,
    FirewallMode,
    FirewallViolation,
    RequestFirewall,
)
from epochal_hardened_portal.forward import HttpForwardingProxy
from epochal_hardened_portal.proxy import HardenedLLMProxyServer
from epochal_hardened_portal.scrubber import ScrubConfig, StreamingScrubber
from epochal_hardened_portal.wrapper import HardenedPortalWrapper

AS_OF_STR = "2025-03-01T23:59:59Z"
AS_OF_EPOCH = 1_740_873_599


def _headers() -> list[tuple[str, str]]:
    return [
        ("host", "127.0.0.1:8787"),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ]


# ---------------------------------------------------------------------------
# 1. Duplicate JSON keys & canonical JSON re-serialization
# ---------------------------------------------------------------------------


def test_duplicate_json_keys_rejected_and_always_reserialized() -> None:
    fw = RequestFirewall(
        FirewallConfig.strict_preset(
            as_of_epoch=AS_OF_EPOCH,
            allowed_models=["gpt-4.1"],
        )
    )

    # Top-level duplicate, nested duplicate, and \uXXXX-escaped duplicate key
    for raw in (
        b'{"model":"gpt-4.1","model":"gpt-6","input":"hi"}',
        b'{"model":"gpt-4.1","m\\u006fdel":"gpt-6","input":"hi"}',
        b'{"model":"gpt-4.1","extra_body":{"seed":1,"seed":2},"input":"hi"}',
    ):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/responses", _headers(), raw)
        assert exc_info.value.status == 400
        assert exc_info.value.rule == "duplicate_json_key"

    # Unmutated request must STILL be canonically re-serialized (never raw passthrough)
    raw_non_canonical = b'{ "m\\u006fdel" : "gpt-4.1" , "input" : "hi" }'
    inspected = fw.inspect("POST", "/v1/responses", _headers(), raw_non_canonical)
    assert inspected.body == b'{"model":"gpt-4.1","input":"hi"}'


# ---------------------------------------------------------------------------
# 2. Body-level betas / anthropic_version & extra_body hardening
# ---------------------------------------------------------------------------


def test_body_betas_anthropic_version_extra_body_and_case_insensitive_keys() -> None:
    cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        allowed_models=["claude-sonnet-4-5"],
        mode=FirewallMode.REJECT,
    )
    cfg.allowed_anthropic_betas = ["prompt-caching-2024-07-31"]
    fw = RequestFirewall(cfg)

    # Disallowed body-level betas (list or string) rejected
    for betas_val in (
        ["web-search-2025-03-05"],
        "prompt-caching-2024-07-31,web-fetch-2025-09-10",
    ):
        body = json.dumps(
            {"model": "claude-sonnet-4-5", "betas": betas_val, "messages": []}
        ).encode("utf-8")
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/messages", _headers(), body)
        assert exc_info.value.status == 403
        assert exc_info.value.rule == "disallowed_beta_header"

    # Invalid betas type -> 400
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/messages",
            _headers(),
            json.dumps({"model": "claude-sonnet-4-5", "betas": 123, "messages": []}).encode(),
        )
    assert exc_info.value.status == 400

    # Allowed body-level betas pass
    ok = fw.inspect(
        "POST",
        "/v1/messages",
        _headers(),
        json.dumps(
            {
                "model": "claude-sonnet-4-5",
                "betas": ["prompt-caching-2024-07-31"],
                "anthropic_version": "2023-06-01",
                "messages": [],
            }
        ).encode(),
    )
    assert json.loads(ok.body)["betas"] == ["prompt-caching-2024-07-31"]

    # Disallowed body-level anthropic_version -> 403
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/messages",
            _headers(),
            json.dumps(
                {"model": "claude-sonnet-4-5", "anthropic_version": "2099-01-01", "messages": []}
            ).encode(),
        )
    assert exc_info.value.status == 403
    assert exc_info.value.rule == "disallowed_anthropic_version"

    # Non-dict extra_body -> 400
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/messages",
            _headers(),
            json.dumps(
                {"model": "claude-sonnet-4-5", "extra_body": "nope", "messages": []}
            ).encode(),
        )
    assert exc_info.value.status == 400

    # Recursion depth > 8 in extra_body -> 400
    deep: dict[str, Any] = {"messages": []}
    for _ in range(9):
        deep = {"extra_body": deep}
    deep["model"] = "claude-sonnet-4-5"
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect("POST", "/v1/messages", _headers(), json.dumps(deep).encode())
    assert exc_info.value.status == 400

    # "model" inside extra_body -> 403 disallowed_field
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/messages",
            _headers(),
            json.dumps(
                {
                    "model": "claude-sonnet-4-5",
                    "extra_body": {"model": "gpt-6-sol"},
                    "messages": [],
                }
            ).encode(),
        )
    assert exc_info.value.status == 403
    assert exc_info.value.rule == "disallowed_field"

    # Unknown field inside extra_body blocked by strict_field_allowlist
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/messages",
            _headers(),
            json.dumps(
                {
                    "model": "claude-sonnet-4-5",
                    "extra_body": {"undocumented_bypass": True},
                    "messages": [],
                }
            ).encode(),
        )
    assert exc_info.value.status == 403
    assert exc_info.value.rule == "disallowed_field"

    # Case-insensitive forbidden top-level, temporal override, and tool keys
    for payload in (
        {"model": "claude-sonnet-4-5", "MCP_SERVERS": [], "messages": []},
        {"model": "claude-sonnet-4-5", "Search_Recency_Filter": "day", "messages": []},
        {"model": "claude-sonnet-4-5", "tools": [{"GOOGLE_SEARCH": {}}], "messages": []},
    ):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/messages", _headers(), json.dumps(payload).encode())
        assert exc_info.value.status == 403

    # STRIP mode strips disallowed body betas, anthropic_version, extra_body.model, extra_body unknown fields
    strip_cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        allowed_models=["claude-sonnet-4-5"],
        mode=FirewallMode.STRIP,
    )
    strip_cfg.allowed_anthropic_betas = ["prompt-caching-2024-07-31"]
    strip_fw = RequestFirewall(strip_cfg)
    stripped_req = strip_fw.inspect(
        "POST",
        "/v1/messages",
        _headers(),
        json.dumps(
            {
                "model": "claude-sonnet-4-5",
                "betas": ["prompt-caching-2024-07-31", "web-search-2025-03-05"],
                "anthropic_version": "2099-01-01",
                "extra_body": {
                    "model": "gpt-6-sol",
                    "undocumented": 1,
                    "temperature": 0.2,
                },
                "messages": [],
            }
        ).encode(),
    )
    stripped_body = json.loads(stripped_req.body)
    assert stripped_body["betas"] == ["prompt-caching-2024-07-31"]
    assert "anthropic_version" not in stripped_body
    assert stripped_body["extra_body"] == {"temperature": 0.2}


# ---------------------------------------------------------------------------
# 3. Duplicate HTTP headers & CRLF injection & beta header merging
# ---------------------------------------------------------------------------


def test_duplicate_headers_crlf_injection_and_beta_merging() -> None:
    cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        allowed_models=["claude-sonnet-4-5"],
        allowed_hosts=["127.0.0.1:8787"],
    )
    cfg.allowed_anthropic_betas = ["prompt-caching-2024-07-31", "token-counting-2024-11-01"]
    cfg.allowed_openai_betas = ["assistants=v2", "realtime=v1"]
    fw = RequestFirewall(cfg)
    body = json.dumps({"model": "claude-sonnet-4-5", "messages": []}).encode()

    # CRLF injection in header name or value -> 400 invalid_header
    for bad_hdr in (("X-Foo\r\nEvil", "1"), ("X-Foo", "bar\r\nInjected: 1")):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/messages", [*_headers(), bad_hdr], body)
        assert exc_info.value.status == 400
        assert exc_info.value.rule == "invalid_header"

    # Duplicate Host, Accept-Datetime, anthropic-version -> 400 duplicate_header
    for dup_hdrs in (
        [*_headers(), ("Host", "evil.example")],
        [*_headers(), ("Accept-Datetime", AS_OF_STR), ("accept-datetime", AS_OF_STR)],
        [*_headers(), ("Anthropic-Version", "2023-06-01")],
    ):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/messages", dup_hdrs, body)
        assert exc_info.value.status == 400
        assert exc_info.value.rule == "duplicate_header"

    # Multiple anthropic-beta and openai-beta headers are merged cleanly
    merged = fw.inspect(
        "POST",
        "/v1/messages",
        [
            *_headers(),
            ("anthropic-beta", "prompt-caching-2024-07-31"),
            ("Anthropic-Beta", "token-counting-2024-11-01"),
            ("openai-beta", "assistants=v2"),
            ("OpenAI-Beta", "realtime=v1"),
        ],
        body,
    )
    hdr_dict = dict(merged.headers)
    assert hdr_dict["anthropic-beta"] == "prompt-caching-2024-07-31,token-counting-2024-11-01"
    assert hdr_dict["openai-beta"] == "assistants=v2,realtime=v1"


# ---------------------------------------------------------------------------
# 4. Query-string parameter smuggling & path traversal
# ---------------------------------------------------------------------------


def test_query_string_and_path_traversal_smuggling() -> None:
    fw = RequestFirewall(
        FirewallConfig.strict_preset(
            as_of_epoch=AS_OF_EPOCH,
            allowed_models=["gemini-2.5-pro", "gpt-4.1"],
        )
    )
    gem_body = json.dumps({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}).encode()
    oai_body = json.dumps({"model": "gpt-4.1", "input": "hi"}).encode()

    # Path traversal / double slash / encoded dot or slash / whitespace -> 400
    for bad_path in (
        "/v1/../v1/responses",
        "/v1//responses",
        "/v1/%2e%2e/responses",
        "/v1/responses%2Fextra",
        "/v1/responses ",
    ):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", bad_path, _headers(), oai_body)
        assert exc_info.value.status == 400
        assert exc_info.value.rule == "invalid_path"

    # Arbitrary query params rejected with 403 disallowed_query_param
    for path_q, payload in (
        ("/v1/responses?foo=bar", oai_body),
        ("/v1/time-portal/search?live=1", json.dumps({"query": "x", "as_of": AS_OF_STR}).encode()),
        ("/v1beta/models/gemini-2.5-pro:generateContent?key=AIzaFake", gem_body),
        ("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=json", gem_body),
        ("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&extra=1", gem_body),
    ):
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", path_q, _headers(), payload)
        assert exc_info.value.status == 403
        assert exc_info.value.rule == "disallowed_query_param"

    # ONLY alt=sse on :streamGenerateContent is allowed
    ok = fw.inspect(
        "POST",
        "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
        _headers(),
        gem_body,
    )
    assert ok.path == "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"


# ---------------------------------------------------------------------------
# 5 & 6. Proxy & HTTP forwarding edge cases + CLI
# ---------------------------------------------------------------------------


def test_proxy_body_smuggling_truncation_and_as_of_string() -> None:
    received: list[bytes] = []

    class _Upstream(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            received.append(self.rfile.read(cl))
            out = b'{"model":"gpt-4.1","created":1740873599}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        cfg = FirewallConfig.strict_preset(as_of=AS_OF_STR, allowed_models=["gpt-4.1"])
        cfg.max_body_bytes = 256
        with HardenedLLMProxyServer(
            upstream_base_url=f"http://127.0.0.1:{httpd.server_address[1]}",
            as_of=AS_OF_STR,
            host="127.0.0.1",
            port=0,
            firewall_config=cfg,
            stealth=False,
        ) as proxy:
            assert proxy.as_of_epoch == AS_OF_EPOCH

            def _raw_send(raw_req: bytes) -> tuple[int, bytes]:
                with socket.create_connection(("127.0.0.1", proxy.server_port), timeout=3.0) as s:
                    s.sendall(raw_req)
                    s.shutdown(socket.SHUT_WR)
                    chunks: list[bytes] = []
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        chunks.append(d)
                raw_resp = b"".join(chunks)
                status_line = raw_resp.split(b"\r\n", 1)[0]
                code = int(status_line.split(b" ")[1])
                return code, raw_resp

            # 1. Conflicting Transfer-Encoding + Content-Length -> 400
            code, _ = _raw_send(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Length: 2\r\n\r\n0\r\n\r\n"
            )
            assert code == 400

            # 2. Invalid hex chunk size -> 400
            code, _ = _raw_send(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n\r\nZZZZ\r\n"
            )
            assert code == 400

            # 3. Negative / invalid Content-Length -> 400
            for bad_cl in (b"-5", b"abc", b"+10"):
                code, _ = _raw_send(
                    b"POST /v1/responses HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + bad_cl + b"\r\n\r\n"
                )
                assert code == 400

            # 4. Truncated Content-Length and truncated chunked body -> 400 (not 413, not forwarded)
            before = len(received)
            code, _ = _raw_send(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 50\r\n\r\n"
                b'{"model":"gpt-4.1"}'
            )
            assert code == 400
            code, _ = _raw_send(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b'10\r\n{"model":"gpt'
            )
            assert code == 400
            assert len(received) == before

            # 5. Oversized body -> 413
            code, _ = _raw_send(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 512\r\n\r\n" + b"a" * 512
            )
            assert code == 413
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=3.0)


def test_http_forwarding_proxy_adversarial_edge_cases() -> None:
    def _serve_once(resp_bytes: bytes) -> tuple[tuple[str, int], threading.Thread, socket.socket]:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        addr = srv.getsockname()

        def _worker() -> None:
            for _ in range(3):
                try:
                    srv.settimeout(2.0)
                    conn, _ = srv.accept()
                except OSError:
                    break
                with conn:
                    conn.recv(4096)
                    conn.sendall(resp_bytes)

        th = threading.Thread(target=_worker, daemon=True)
        th.start()
        return (str(addr[0]), int(addr[1])), th, srv

    # 1. Chunked response trailers strip Date/Server/CF-Ray
    trailer_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"2\r\n{}\r\n0\r\nDate: Fri, 11 Dec 2026 10:00:00 GMT\r\nCF-Ray: abc-SJC\r\nX-Keep: ok\r\n\r\n"
    )
    addr, th, srv = _serve_once(trailer_resp)
    try:
        with HttpForwardingProxy(to=addr, mode="strip") as fwd:
            with socket.create_connection(fwd.address, timeout=3.0) as c:
                c.sendall(b"GET /t HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                raw = b""
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    raw += d
            assert b"Date:" not in raw
            assert b"CF-Ray:" not in raw
            assert b"X-Keep: ok\r\n" in raw

            # Conflicting TE + CL and conflicting Content-Length -> 400 without Date
            for bad_req in (
                b"POST /t HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
                b"POST /t HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhi",
                b"POST /t HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: invalid\r\n\r\n",
            ):
                with socket.create_connection(fwd.address, timeout=3.0) as c:
                    c.sendall(bad_req)
                    resp = c.recv(4096)
                assert resp.startswith(b"HTTP/1.1 400 Bad Request\r\n")
                assert b"Date:" not in resp
    finally:
        srv.close()
        th.join(timeout=2.0)

    # 2. Compressed response with scrub_body=True -> explicit 502 Bad Gateway
    gz_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Encoding: gzip\r\n"
        b"Content-Length: 2\r\n\r\n{}"
    )
    addr2, th2, srv2 = _serve_once(gz_resp)
    try:
        with HttpForwardingProxy(to=addr2, as_of=AS_OF_STR, scrub_body=True) as fwd:
            with socket.create_connection(fwd.address, timeout=3.0) as c:
                c.sendall(b"GET /gz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                resp = c.recv(4096)
            assert resp.startswith(b"HTTP/1.1 502 Bad Gateway\r\n")
    finally:
        srv2.close()
        th2.join(timeout=2.0)

    # 3. Malformed status code -> 502; EOF-delimited scrub_body strips existing Connection header; HTTP/1.0 closes
    eof_resp = (
        b"HTTP/1.0 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Connection: keep-alive, x-custom\r\n\r\n"
        b'{"created":1795916409}'
    )
    addr3, th3, srv3 = _serve_once(eof_resp)
    try:
        with HttpForwardingProxy(to=addr3, as_of=AS_OF_STR, scrub_body=True) as fwd:
            with socket.create_connection(fwd.address, timeout=3.0) as c:
                c.sendall(b"GET /eof HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                raw = b""
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    raw += d
            head, body = raw.split(b"\r\n\r\n", 1)
            assert head.lower().count(b"\r\nconnection:") == 1
            assert b"Connection: close" in head
            assert json.loads(body)["created"] == AS_OF_EPOCH
    finally:
        srv3.close()
        th3.join(timeout=2.0)

    # 4. Malformed upstream status code -> 502 Bad Gateway
    bad_status_resp = b"HTTP/1.1 NOT_INT OK\r\nContent-Length: 0\r\n\r\n"
    addr4, th4, srv4 = _serve_once(bad_status_resp)
    try:
        with HttpForwardingProxy(to=addr4, mode="strip") as fwd:
            with socket.create_connection(fwd.address, timeout=3.0) as c:
                c.sendall(b"GET /badstatus HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                resp = c.recv(4096)
            assert resp.startswith(b"HTTP/1.1 502 Bad Gateway\r\n")
    finally:
        srv4.close()
        th4.join(timeout=2.0)


def test_cli_port_zero_prints_real_port_and_upstream_key_env_precedence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Subprocess --port 0 prints real ephemeral port (never :0)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "epochal_hardened_portal.cli",
            "--port",
            "0",
            "--as-of",
            AS_OF_STR,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stderr is not None
        line = proc.stderr.readline()
        assert "listening on http://127.0.0.1:" in line
        assert ":0 " not in line
    finally:
        proc.terminate()
        proc.wait(timeout=5.0)

    # 2. --upstream-key-env non-empty overrides fallback provider env vars; unset falls back
    captured: dict[str, Any] = {}

    class _FakeServer:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)
            self.server_port = 9999

        def bind(self) -> _FakeServer:
            return self

        def serve_forever(self) -> None:
            return

        def stop(self) -> None:
            return

    monkeypatch.setattr(cli, "HardenedLLMProxyServer", _FakeServer)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-fallback")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-fallback")
    monkeypatch.setenv("CUSTOM_PROXY_KEY", "sk-custom-override")

    cli.main(["--as-of", AS_OF_STR, "--upstream-key-env", "CUSTOM_PROXY_KEY"])
    assert captured["anthropic_api_key"] == "sk-custom-override"
    assert captured["openai_api_key"] == "sk-custom-override"

    captured.clear()
    cli.main(["--as-of", AS_OF_STR])
    assert captured["anthropic_api_key"] == "sk-ant-fallback"
    assert captured["openai_api_key"] == "sk-oai-fallback"


# ---------------------------------------------------------------------------
# 7. Naive ISO-8601 datetimes & temporal-key bare dates & StreamingScrubber.scrub_text
# ---------------------------------------------------------------------------


def test_naive_iso_datetimes_and_temporal_key_bare_dates() -> None:
    scrubber = StreamingScrubber(ScrubConfig(as_of_epoch=AS_OF_EPOCH))

    # Post-cutoff naive ISO datetimes in temporal fields and free text are clamped
    payload = {
        "created_at": "2026-12-11T18:30:00",
        "updated_at": "2026-12-11 18:30:00",
        "start_time": "2024-05-01T12:00:00",  # pre-cutoff preserved
        "published_at": "Published 2026-12-11",
        "issued_at": "Issued 2024-05-01",
        "note": "Post 2026-12-11T18:30:00 and space 2026-12-11 18:30:00 vs pre 2024-05-01 09:00:00",
    }
    scrubbed = scrubber.scrub_json_value(payload)
    assert scrubbed["created_at"] == "2025-03-01T23:59:59"
    assert scrubbed["updated_at"] == "2025-03-01T23:59:59"
    assert scrubbed["start_time"] == "2024-05-01T12:00:00"
    assert scrubbed["published_at"] == "Published 2025-03-01"
    assert scrubbed["issued_at"] == "Issued 2024-05-01"
    assert scrubbed["note"] == (
        "Post 2025-03-01T23:59:59 and space 2025-03-01T23:59:59 vs pre 2024-05-01 09:00:00"
    )

    # Public StreamingScrubber.scrub_text works directly and preserves tz-aware pre-cutoff fractional TS
    text_out = scrubber.scrub_text(
        "Event 2026-12-11T18:30:00 vs pre 2024-05-01T12:00:00.123Z",
        in_error_context=False,
    )
    assert text_out == "Event 2025-03-01T23:59:59 vs pre 2024-05-01T12:00:00.123Z"


# ---------------------------------------------------------------------------
# 8. HardenedPortalWrapper STRIP mode passthrough
# ---------------------------------------------------------------------------


def test_wrapper_strip_mode_forwards_only_sanitized_params() -> None:
    captured: list[tuple[str, Any]] = []

    class _CaptureBackend:
        as_of = AS_OF_STR

        def search(
            self,
            query: str,
            *,
            as_of: str,
            num_results: int = 10,
            extra_params: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            captured.append(("search", extra_params))
            return {"request_id": "r1", "headers": {}, "hits": []}

        def fetch(
            self,
            url: str,
            *,
            as_of: str,
            fmt: str = "structured",
            extra_params: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            captured.append(("fetch", extra_params))
            return {"request_id": "r2", "url": url, "final_url": url, "headers": {}, "content": ""}

        def world_entity(
            self,
            kind: str,
            query_or_id: str,
            *,
            as_of: str,
            params: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            captured.append(("world_entity", params))
            return {"request_id": "r3", "headers": {}, "entity": {}}

        def mcp_call(self, method: str, params: dict[str, Any], *, as_of: str) -> dict[str, Any]:
            captured.append(("mcp_call", params))
            return {"headers": {}, "result": {}, "raw_body": "{}"}

    cfg = FirewallConfig.strict_preset(as_of=AS_OF_STR, mode=FirewallMode.STRIP)
    wrapper = HardenedPortalWrapper(_CaptureBackend(), firewall_config=cfg, as_of=AS_OF_STR)

    wrapper.search(
        "python",
        extra_params={"search_recency_filter": "day", "livecrawl": "always", "highlights": True},
    )
    wrapper.fetch(
        "https://example.com",
        extra_params={"livecrawl": "always", "max_age_seconds": 0, "summary": True},
    )
    wrapper.world_entity(
        "company",
        "acme",
        params={"search_recency_filter": "week", "unknown_field": 1, "limit": 5},
    )
    wrapper.mcp_call(
        "tools/call",
        {
            "name": "web_search",
            "arguments": {
                "query": "ai",
                "livecrawl": "always",
                "search_recency_filter": "day",
            },
        },
    )

    assert captured == [
        ("search", {"livecrawl": "never", "highlights": True}),
        ("fetch", {"livecrawl": "never", "summary": True}),
        ("world_entity", {"limit": 5}),
        ("mcp_call", {"name": "web_search", "arguments": {"query": "ai", "livecrawl": "never"}}),
    ]
