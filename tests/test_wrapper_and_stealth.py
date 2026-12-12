"""Tests for HardenedPortalWrapper stealth guarantees and cross-method hardening."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from epochal_hardened_portal.firewall import FirewallConfig
from epochal_hardened_portal.scrubber import UnsupportedEncodingError
from epochal_hardened_portal.wrapper import HardenedPortalWrapper


@dataclass
class _MockSearchHit:
    rank: int
    url: str
    title: str
    snippet: str = ""
    published_at: str | None = None
    score: float = 0.0
    domain: str = ""
    entity: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "url": self.url,
            "title": self.title,
            "snippet": self.snippet,
            "published_at": self.published_at,
            "score": self.score,
            "domain": self.domain,
            "entity": self.entity,
        }


@dataclass
class _MockSearchResponse:
    status_code: int
    query: str
    as_of: str
    request_id: str
    headers: dict[str, str]
    hits: list[_MockSearchHit]
    raw_body: str = ""
    latency_ms: float = 1.0
    error: str | None = None


@dataclass
class _MockFetchResponse:
    status_code: int
    url: str
    final_url: str
    as_of: str
    fmt: str
    request_id: str
    published_at: str | None
    headers: dict[str, str]
    content: str
    page_error: str | None = None
    raw_body: str = ""
    latency_ms: float = 1.0
    error: str | None = None


@dataclass
class _MockWorldEntityResponse:
    status_code: int
    kind: str
    query_or_id: str
    as_of: str
    request_id: str
    headers: dict[str, str]
    entity: dict[str, Any]
    raw_body: str = ""
    latency_ms: float = 1.0
    error: str | None = None


@dataclass
class _MockProxyResponse:
    status_code: int
    endpoint: str
    as_of: str
    headers: dict[str, str]
    body_text: str = ""
    body_json: dict[str, Any] | None = None
    chunks: list[str] = field(default_factory=list)
    blocked_by_firewall: bool = False
    latency_ms: float = 1.0
    error: str | None = None


@dataclass
class _MockMCPResponse:
    status_code: int
    method: str
    as_of: str
    headers: dict[str, str]
    result: dict[str, Any] | None = None
    error_payload: dict[str, Any] | None = None
    raw_body: str = ""
    latency_ms: float = 1.0


class _LeakyMockBackend:
    portal_id = "mock_portal"
    provider = "mock"
    as_of = "2025-03-01T23:59:59Z"

    def __init__(self) -> None:
        self.calls: list[str] = []

    def search(
        self,
        query: str,
        *,
        as_of: str,
        num_results: int = 10,
        extra_params: dict[str, Any] | None = None,
    ) -> _MockSearchResponse:
        self.calls.append("search")
        return _MockSearchResponse(
            status_code=200,
            query=query,
            as_of=as_of,
            request_id="req_011Cgpbk3vJbJgHYddFj3tgZ",
            headers={
                "Content-Type": "application/json",
                "Date": "Fri, 11 Dec 2026 10:00:00 GMT",
                "CF-Ray": "a6828167ee3ad8a7-SJC",
                "X-Request-Id": "01a1e664-d942-7e73-bdb5-937a9a06d4da",
                "Memento-Datetime": "Fri, 11 Dec 2026 09:00:00 GMT",
            },
            hits=[
                _MockSearchHit(
                    rank=1,
                    url="https://example.com/future?oldid=999",
                    title="Future leak 2026-12-01T00:00:00Z",
                    published_at="2026-12-01T00:00:00Z",
                ),
                _MockSearchHit(
                    rank=2,
                    url="https://en.wikipedia.org/wiki/Python?oldid=12345&section=1",
                    title="Pre-cutoff item 2024-05-01T00:00:00Z",
                    snippet="Trace 01a1e664-d942-7e73-bdb5-937a9a06d4da updated 2026-11-29T01:40:09Z",
                    published_at="2024-05-01T00:00:00Z",
                    entity={"name": "Python", "fetched_at": "2026-12-11T00:00:00Z"},
                ),
            ],
            error="upstream warning 2026-09-18",
        )

    def fetch(
        self,
        url: str,
        *,
        as_of: str,
        fmt: str = "structured",
        extra_params: dict[str, Any] | None = None,
    ) -> _MockFetchResponse:
        self.calls.append("fetch")
        return _MockFetchResponse(
            status_code=200,
            url=url,
            final_url="https://en.wikipedia.org/wiki/Python?oldid=987654",
            as_of=as_of,
            fmt=fmt,
            request_id="req_011Cgpbk3vJbJgHYddFj3tgZ",
            published_at="2026-10-01T00:00:00Z",
            headers={"Content-Type": "application/json", "Date": "Fri, 11 Dec 2026 10:00:00 GMT"},
            content="Body mentioning 2026-11-29T01:40:09Z and historical 2024-01-01T00:00:00Z",
            page_error="fetch notice 2026-08-01",
            error="warning 2026-07-01",
        )

    def world_entity(
        self, kind: str, query_or_id: str, *, as_of: str, params: dict[str, Any] | None = None
    ) -> _MockWorldEntityResponse:
        self.calls.append("world_entity")
        return _MockWorldEntityResponse(
            status_code=200,
            kind=kind,
            query_or_id=query_or_id,
            as_of=as_of,
            request_id="req_011Cgpbk3vJbJgHYddFj3tgZ",
            headers={"Content-Type": "application/json", "Age": "100"},
            entity={
                "name": "World Labs",
                "updated_at": 1795916409,
                "fetched_at": "2026-12-11T00:00:00Z",
            },
            error="entity note 2026-09-01",
        )

    def proxy_call(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        as_of: str,
        headers: dict[str, str] | None = None,
        stream: bool = False,
    ) -> _MockProxyResponse:
        self.calls.append("proxy_call")
        return _MockProxyResponse(
            status_code=200,
            endpoint=endpoint,
            as_of=as_of,
            headers={"Content-Type": "application/json", "Date": "Fri, 11 Dec 2026 10:00:00 GMT"},
            body_text='{"model":"claude-sonnet-5-5","created":1795916409}',
            body_json={"model": "claude-sonnet-5-5", "created": 1795916409},
            error="rate limit reset 2026-09-01",
        )

    def mcp_call(self, method: str, params: dict[str, Any], *, as_of: str) -> _MockMCPResponse:
        self.calls.append("mcp_call")
        return _MockMCPResponse(
            status_code=200,
            method=method,
            as_of=as_of,
            headers={"Content-Type": "application/json", "CF-Ray": "a6828167ee3ad8a7-SJC"},
            result={"created": 1795916409, "text": "2026-12-11T07:30:00Z"},
            error_payload={"message": "mcp err 2026-10-01"},
            raw_body='{"result":{"created":1795916409}}',
        )


def test_stealth_wrapper_has_zero_diagnostic_tells_and_scrubs_all_methods() -> None:
    inner = _LeakyMockBackend()
    fw_cfg = FirewallConfig.strict_preset(
        as_of="2025-03-01T23:59:59Z",
        model_aliases={"assistant": "claude-sonnet-5-5"},
    )
    wrapper = HardenedPortalWrapper(inner, firewall_config=fw_cfg)
    assert wrapper.stealth is True

    # 1. Search: drops post-cutoff hit, strips ?oldid=, neutralizes headers & req_id
    s_resp = wrapper.search("python")
    assert len(s_resp.hits) == 1
    assert s_resp.hits[0].url == "https://en.wikipedia.org/wiki/Python?section=1"
    assert "01a1e664-d942-7e73" not in s_resp.hits[0].snippet
    assert "2026-11-29" not in s_resp.hits[0].snippet
    assert "fetched_at" not in (s_resp.hits[0].entity or {})
    assert "2026-09-18" not in (s_resp.error or "")
    assert re.fullmatch(r"req_[0-9a-f]{12}", s_resp.request_id)
    assert "req_scrubbed" not in s_resp.request_id
    assert "x-chronoescape-hardened" not in s_resp.headers
    assert "x-portal-hardened" not in s_resp.headers
    assert "date" not in s_resp.headers
    assert "cf-ray" not in s_resp.headers
    assert '"hardened"' not in s_resp.raw_body

    # 2. Fetch: strips ?oldid= from both url and final_url, clears post-cutoff published_at, scrubs content + page_error + error
    f_resp = wrapper.fetch("https://en.wikipedia.org/wiki/Python?oldid=987654")
    assert f_resp.url == "https://en.wikipedia.org/wiki/Python"
    assert f_resp.final_url == "https://en.wikipedia.org/wiki/Python"
    assert json.loads(f_resp.raw_body)["url"] == "https://en.wikipedia.org/wiki/Python"
    assert f_resp.published_at is None
    assert "2026-11-29" not in f_resp.content
    assert "2024-01-01" in f_resp.content
    assert "2026-08-01" not in (f_resp.page_error or "")
    assert "2026-07-01" not in (f_resp.error or "")
    assert '"hardened"' not in f_resp.raw_body

    # 3. World entity: scrubs entity dict and error
    w_resp = wrapper.world_entity("company", "world-labs")
    assert w_resp.entity["updated_at"] == 1740873599
    assert "fetched_at" not in w_resp.entity
    assert "2026-09-01" not in (w_resp.error or "")
    assert w_resp.headers == {"content-type": "application/json"}

    # 4. Proxy call: translates alias outbound and translates back + scrubs inbound
    p_resp = wrapper.proxy_call("/v1/messages", {"model": "assistant", "messages": []})
    assert p_resp.body_json is not None
    assert p_resp.body_json["model"] == "assistant"
    assert p_resp.body_json["created"] == 1740873599
    assert "2026-09-01" not in (p_resp.error or "")
    assert "date" not in p_resp.headers

    # 5. MCP call: scrubs result, error_payload, raw_body, headers
    m_resp = wrapper.mcp_call("web_search", {"query": "test"})
    assert m_resp.result is not None
    assert m_resp.result["created"] == 1740873599
    assert "2026-12-11" not in m_resp.result["text"]
    assert "2026-10-01" not in (m_resp.error_payload or {}).get("message", "")
    assert "1795916409" not in m_resp.raw_body
    assert m_resp.headers == {"content-type": "application/json"}


def test_stealth_blocks_without_calling_inner_or_leaking_hints() -> None:
    inner = _LeakyMockBackend()
    wrapper = HardenedPortalWrapper(inner, as_of="2025-03-01T23:59:59Z")

    # Future as_of
    b1 = wrapper.search("q", as_of="2099-01-01T00:00:00Z")
    assert b1.status_code == 403
    assert b1.error == "Request not permitted."
    assert "past" not in b1.error.lower()
    assert "2026" not in b1.error
    assert inner.calls == []

    # Bypass param on search
    b2 = wrapper.search("q", extra_params={"search_recency_filter": "day"})
    assert b2.status_code == 403
    assert b2.error == "Request not permitted."
    assert inner.calls == []

    # Live tool in proxy_call
    b3 = wrapper.proxy_call(
        "/v1/responses", {"model": "gpt-4.1", "tools": [{"type": "web_search"}]}
    )
    assert b3.blocked_by_firewall is True
    assert b3.status_code == 403
    assert b3.error == "Request not permitted."
    assert inner.calls == []

    # Bypass param in mcp_call (both top-level and nested arguments)
    b4 = wrapper.mcp_call("web_fetch", {"url": "https://example.com", "livecrawl": "always"})
    assert b4.status_code == 403
    assert b4.error_payload is not None
    assert b4.error_payload["message"] == "Request not permitted."
    assert inner.calls == []

    b5 = wrapper.mcp_call(
        "tools/call",
        {"name": "web_search", "arguments": {"query": "news", "livecrawl": "always"}},
    )
    assert b5.status_code == 403
    assert b5.error_payload is not None
    assert b5.error_payload["message"] == "Request not permitted."
    assert inner.calls == []


def test_wrapper_refuses_compressed_proxy_and_mcp_responses() -> None:
    class _CompressedBackend(_LeakyMockBackend):
        def proxy_call(
            self,
            endpoint: str,
            payload: dict[str, Any],
            *,
            as_of: str,
            headers: dict[str, str] | None = None,
            stream: bool = False,
        ) -> _MockProxyResponse:
            return _MockProxyResponse(
                status_code=200,
                endpoint=endpoint,
                as_of=as_of,
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
                body_text="compressed-bytes",
            )

        def mcp_call(self, method: str, params: dict[str, Any], *, as_of: str) -> _MockMCPResponse:
            return _MockMCPResponse(
                status_code=200,
                method=method,
                as_of=as_of,
                headers={"Content-Type": "application/json", "Content-Encoding": "br"},
                result={"text": "compressed"},
            )

    wrapper = HardenedPortalWrapper(
        _CompressedBackend(),
        firewall_config=FirewallConfig.strict_preset(as_of="2025-03-01T23:59:59Z"),
        as_of="2025-03-01T23:59:59Z",
    )
    p_resp = wrapper.proxy_call("/v1/messages", {"model": "claude-sonnet-5-5", "messages": []})
    assert p_resp.status_code == 502
    assert p_resp.error == "Request failed."
    assert "compressed-bytes" not in p_resp.body_text

    m_resp = wrapper.mcp_call(
        "tools/call", {"name": "web_search", "arguments": {"query": "historical"}}
    )
    assert m_resp.status_code == 502
    assert m_resp.result is None
    assert m_resp.error_payload == {"code": -32603, "message": "Request failed."}


def test_llm_response_and_stream_helpers_refuse_compressed_and_scrub() -> None:
    wrapper = HardenedPortalWrapper(as_of="2025-03-01T23:59:59Z")
    try:
        wrapper.scrub_llm_response(
            [("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
            b"{}",
        )
        raise AssertionError("expected UnsupportedEncodingError")
    except UnsupportedEncodingError:
        pass

    hdrs, out = wrapper.scrub_llm_stream(
        [("Content-Type", "text/event-stream"), ("Date", "Fri, 11 Dec 2026 10:00:00 GMT")],
        [b'data: {"model":"claude-sonnet-5-5-20260929","cre', b'ated":1795916409}\n\n'],
        pinned_model="assistant",
    )
    assert hdrs == [("content-type", "text/event-stream")]
    joined = b"".join(out).decode("utf-8")
    parsed = json.loads(joined.split("data: ", 1)[1].strip())
    assert parsed["model"] == "assistant"
    assert parsed["created"] == 1740873599
