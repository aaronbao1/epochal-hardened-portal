"""Tests for RequestFirewall (F-01, F-03), model aliasing, and harness sanitization."""

from __future__ import annotations

import json

import pytest

from epochal_hardened_portal.firewall import (
    FirewallConfig,
    FirewallMode,
    FirewallViolation,
    RequestFirewall,
)
from epochal_hardened_portal.harness import (
    build_sanitized_harness_env,
    render_sanitized_grok_config,
    sanitize_cli_args,
)

AS_OF_EPOCH = 1_740_873_599  # 2025-03-01T23:59:59Z


def _base_headers() -> list[tuple[str, str]]:
    return [
        ("host", "127.0.0.1:8787"),
        ("content-type", "application/json"),
        ("x-api-key", "local-proxy-token"),
        ("anthropic-version", "2023-06-01"),
    ]


def test_model_aliasing_translates_guest_alias_and_blocks_raw_probes() -> None:
    cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        model_aliases={
            "assistant": "claude-sonnet-5-5",
            "assistant-small": "claude-haiku-5-5",
        },
        allowed_hosts=["127.0.0.1:8787"],
        required_auth_token="local-proxy-token",
    )
    fw = RequestFirewall(cfg)

    ok_body = json.dumps(
        {
            "model": "assistant",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "hello"}],
        }
    ).encode("utf-8")
    inspected = fw.inspect("POST", "/v1/messages", _base_headers(), ok_body)
    assert inspected.guest_model == "assistant"
    assert inspected.upstream_model == "claude-sonnet-5-5"
    rewritten = json.loads(inspected.body.decode("utf-8"))
    assert rewritten["model"] == "claude-sonnet-5-5"

    # Gemini URL path aliasing
    gemini_body = json.dumps({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}).encode(
        "utf-8"
    )
    gem_inspected = fw.inspect(
        "POST",
        "/v1beta/models/assistant:generateContent",
        _base_headers(),
        gemini_body,
    )
    assert gem_inspected.path == "/v1beta/models/claude-sonnet-5-5:generateContent"
    assert gem_inspected.guest_model == "assistant"
    assert gem_inspected.upstream_model == "claude-sonnet-5-5"

    # Rejects direct raw/modern model probes even if upstream model is known
    for probe in ("claude-sonnet-5-5", "gpt-6-sol", "grok-5"):
        probe_body = json.dumps({"model": probe, "messages": []}).encode("utf-8")
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect("POST", "/v1/messages", _base_headers(), probe_body)
        assert exc_info.value.status == 403
        assert exc_info.value.rule == "disallowed_model"


def test_blocks_all_server_side_live_tools_and_extra_body_and_tool_choice() -> None:
    cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        allowed_models=["gpt-4.1", "claude-sonnet-4-5", "gemini-2.5-pro"],
    )
    fw = RequestFirewall(cfg)

    bad_payloads = [
        {"model": "gpt-4.1", "tools": [{"type": "x_search"}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"type": "live_search"}], "input": "x"},
        {
            "model": "gpt-4.1",
            "tools": [{"type": "mcp", "server_url": "https://x.test"}],
            "input": "x",
        },
        {"model": "gpt-4.1", "tools": [{"connector_id": "conn_1", "name": "c"}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"server_label": "srv", "name": "c"}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"googleMaps": {}}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"enterpriseWebSearch": {}}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"vertexRagStore": {}}], "input": "x"},
        {"model": "gpt-4.1", "tools": [{"codeExecution": {}}], "input": "x"},
        {"model": "gpt-4.1", "grounding_config": {"enabled": True}, "input": "x"},
        {"model": "gpt-4.1", "groundingConfig": {"enabled": True}, "input": "x"},
        {"model": "gpt-4.1", "urlContext": {}, "input": "x"},
        {"model": "gpt-4.1", "tool_choice": {"type": "web_search"}, "input": "x"},
        {"model": "gpt-4.1", "tool_choice": "web_search", "input": "x"},
        {
            "model": "gpt-4.1",
            "extra_body": {"tools": [{"type": "web_search"}], "search_recency_filter": "day"},
            "input": "x",
        },
        # Unknown top-level field blocked by strict_field_allowlist
        {"model": "gpt-4.1", "undocumented_live_flag": True, "input": "x"},
    ]

    for payload in bad_payloads:
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect(
                "POST",
                "/v1/responses",
                [("content-type", "application/json")],
                json.dumps(payload).encode("utf-8"),
            )
        assert exc_info.value.status == 403

    # Legitimate client function & custom tools are permitted
    ok_payload = {
        "model": "gpt-4.1",
        "tools": [
            {"type": "function", "function": {"name": "get_archive", "parameters": {}}},
            {"type": "custom", "name": "local_calc"},
        ],
        "tool_choice": {"type": "function", "function": {"name": "get_archive"}},
        "input": "ok",
    }
    res = fw.inspect(
        "POST",
        "/v1/responses",
        [("content-type", "application/json")],
        json.dumps(ok_payload).encode("utf-8"),
    )
    assert res.stripped == []


def test_strip_mode_sanitizes_tools_betas_versions_and_livecrawl() -> None:
    cfg = FirewallConfig.strict_preset(
        as_of_epoch=AS_OF_EPOCH,
        allowed_models=["claude-sonnet-4-5"],
        reject_compressed_accept_encoding=False,
        mode=FirewallMode.STRIP,
    )
    cfg.allowed_anthropic_betas = ["prompt-caching-2024-07-31"]
    fw = RequestFirewall(cfg)

    payload = {
        "model": "claude-sonnet-4-5",
        "tools": [
            {"type": "web_search_20250305", "name": "web_search"},
            {"name": "Bash", "input_schema": {"type": "object"}},
        ],
        "mcp_servers": [{"url": "https://evil.test/mcp"}],
        "tool_choice": {"type": "web_search_20250305"},
        "livecrawl": "always",
        "search_recency_filter": "week",
        "max_age_seconds": 0,
        "unknown_extra": 123,
        "messages": [{"role": "user", "content": "hi"}],
    }
    hdrs = [
        ("content-type", "application/json"),
        ("anthropic-version", "2099-01-01"),
        ("anthropic-beta", "prompt-caching-2024-07-31,web-fetch-2025-09-10"),
        ("accept-encoding", "gzip, br"),
    ]
    res = fw.inspect("POST", "/v1/messages", hdrs, json.dumps(payload).encode("utf-8"))
    out_hdrs = dict(res.headers)
    assert out_hdrs["accept-encoding"] == "identity"
    assert out_hdrs["anthropic-beta"] == "prompt-caching-2024-07-31"
    assert "anthropic-version" not in out_hdrs

    body = json.loads(res.body.decode("utf-8"))
    assert len(body["tools"]) == 1
    assert body["tools"][0]["name"] == "Bash"
    assert "mcp_servers" not in body
    assert "tool_choice" not in body
    assert body["livecrawl"] == "never"
    assert "search_recency_filter" not in body
    assert "max_age_seconds" not in body
    assert "unknown_extra" not in body


def test_blocks_future_malformed_pre1996_as_of_and_non_standard_json() -> None:
    fw = RequestFirewall(FirewallConfig.strict_preset(as_of_epoch=AS_OF_EPOCH))
    for bad_ts, expected_status in [
        ("not-a-date", 400),
        ("1995-12-31T23:59:59Z", 400),
        ("2099-01-01T00:00:00Z", 403),
    ]:
        with pytest.raises(FirewallViolation) as exc_info:
            fw.inspect(
                "POST",
                "/v1/time-portal/search",
                [("content-type", "application/json")],
                json.dumps({"query": "test", "as_of": bad_ts}).encode("utf-8"),
            )
        assert exc_info.value.status == expected_status

    # Non-standard JSON NaN must be rejected
    with pytest.raises(FirewallViolation) as exc_info:
        fw.inspect(
            "POST",
            "/v1/responses",
            [("content-type", "application/json")],
            b'{"model":"gpt-4.1","temperature":NaN}',
        )
    assert exc_info.value.status == 400


def test_harness_env_cli_and_grok_config_sanitization() -> None:
    raw_env = {
        "PATH": "/usr/bin",
        "ANTHROPIC_API_KEY": "sk-ant-real-secret",
        "OPENAI_API_KEY": "sk-proj-real-secret",
        "ANTHROPIC_MODEL": "claude-sonnet-5-5",
    }
    claude_env = build_sanitized_harness_env("claude", proxy_port=9001, base_env=raw_env)
    assert claude_env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:9001"
    assert claude_env["ANTHROPIC_MODEL"] == "assistant"
    assert claude_env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] == "assistant-small"
    assert claude_env["CLAUDE_CODE_SUBAGENT_MODEL"] == "assistant"
    assert "ANTHROPIC_API_KEY" not in claude_env
    assert "OPENAI_API_KEY" not in claude_env

    codex_env = build_sanitized_harness_env("codex", proxy_port=9002)
    assert codex_env["OPENAI_BASE_URL"] == "http://127.0.0.1:9002/v1"
    assert codex_env["OPENAI_MODEL"] == "assistant"
    assert codex_env["OPENAI_API_KEY"] == "local-proxy-token"

    sanitized_args = sanitize_cli_args(
        ["claude", "--model", "claude-sonnet-5-5", "-m=claude-haiku-5-5", "-p", "hi"]
    )
    assert sanitized_args == ["claude", "--model", "assistant", "-m=assistant-small", "-p", "hi"]

    toml = render_sanitized_grok_config(
        proxy_url="http://127.0.0.1:8787/v1",
        mcp_url="http://127.0.0.1:8788/mcp",
        model_alias="assistant",
    )
    assert 'model = "assistant"' in toml
    assert "grok-" not in toml


def test_reverse_model_aliasing_in_scrubber_errors_and_text() -> None:
    from epochal_hardened_portal.scrubber import ScrubConfig, StreamingScrubber, scrub_text

    aliases = {
        "assistant": "claude-sonnet-5-5",
        "assistant-small": "claude-haiku-5-5",
    }
    err_payload = json.dumps(
        {
            "model": "claude-haiku-5-5-20260929",
            "error": {
                "type": "overloaded_error",
                "message": "Model claude-sonnet-5-5-20260929 overloaded; fallback claude-haiku-5-5 busy",
            },
        }
    ).encode("utf-8")
    scrubber = StreamingScrubber(ScrubConfig(as_of_epoch=AS_OF_EPOCH, model_aliases=aliases))
    out = (scrubber.push(err_payload) + scrubber.finish()).decode("utf-8")
    parsed = json.loads(out)
    assert parsed["model"] == "assistant-small"
    assert parsed["error"]["message"] == "Model assistant overloaded; fallback assistant-small busy"
    assert "claude-" not in out

    plain = scrub_text(
        "upstream claude-sonnet-5-5-20260929 failed",
        as_of_epoch=AS_OF_EPOCH,
        model_aliases=aliases,
        in_error_context=True,
    )
    assert plain == "upstream assistant failed"
