"""Era-neutral harness environment, CLI argument, and config sanitizers (F-03)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

DEFAULT_MODEL_ALIAS = "assistant"
DEFAULT_SMALL_MODEL_ALIAS = "assistant-small"
DEFAULT_PROXY_TOKEN = "local-proxy-token"

_SENSITIVE_REAL_KEY_VARS: frozenset[str] = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "XAI_API_KEY",
        "PERPLEXITY_API_KEY",
        "EXA_API_KEY",
        "EPOCHAL_API_KEY",
    }
)

_MODEL_ENV_KEYS_PRIMARY: tuple[str, ...] = (
    "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "OPENAI_MODEL",
    "CODEX_MODEL",
    "GROK_MODEL",
)
_MODEL_ENV_KEYS_SMALL: tuple[str, ...] = (
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "OPENAI_SMALL_MODEL",
)


def build_sanitized_harness_env(
    harness: str = "generic",
    *,
    proxy_port: int = 8787,
    proxy_host: str = "127.0.0.1",
    model_alias: str = DEFAULT_MODEL_ALIAS,
    small_model_alias: str = DEFAULT_SMALL_MODEL_ALIAS,
    proxy_token: str = DEFAULT_PROXY_TOKEN,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Builds a sanitized environment mapping with era-neutral model aliases (F-03).

    Replaces model identifiers (``ANTHROPIC_MODEL``, ``ANTHROPIC_DEFAULT_*_MODEL``,
    ``CLAUDE_CODE_SUBAGENT_MODEL``, ``OPENAI_MODEL``, etc.) with era-neutral aliases,
    routes API base URLs to the local proxy, and strips real upstream API credentials.
    """
    env: dict[str, str] = {}
    if base_env is not None:
        for k, v in base_env.items():
            if k in _SENSITIVE_REAL_KEY_VARS:
                continue
            env[k] = v

    proxy_base = f"http://{proxy_host}:{proxy_port}"
    h = harness.strip().lower()

    if h in ("claude", "claude-code", "anthropic"):
        env["ANTHROPIC_BASE_URL"] = proxy_base
        env["ANTHROPIC_AUTH_TOKEN"] = proxy_token
        env["ANTHROPIC_MODEL"] = model_alias
        env["ANTHROPIC_DEFAULT_OPUS_MODEL"] = model_alias
        env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = model_alias
        env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = small_model_alias
        env["CLAUDE_CODE_SUBAGENT_MODEL"] = model_alias
        env["DISABLE_AUTOUPDATER"] = "1"
        env["DISABLE_TELEMETRY"] = "1"
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    elif h in ("codex", "openai"):
        env["OPENAI_API_KEY"] = proxy_token
        env["OPENAI_BASE_URL"] = f"{proxy_base}/v1"
        env["OPENAI_API_BASE"] = f"{proxy_base}/v1"
        env["OPENAI_MODEL"] = model_alias
        env["OPENAI_SMALL_MODEL"] = small_model_alias
        env["CODEX_MODEL"] = model_alias
    elif h in ("grok", "xai"):
        env["OPENAI_API_KEY"] = proxy_token
        env["OPENAI_BASE_URL"] = f"{proxy_base}/v1"
        env["GROK_MODEL"] = model_alias
    else:
        env["ANTHROPIC_BASE_URL"] = proxy_base
        env["ANTHROPIC_AUTH_TOKEN"] = proxy_token
        env["OPENAI_API_KEY"] = proxy_token
        env["OPENAI_BASE_URL"] = f"{proxy_base}/v1"
        for key in _MODEL_ENV_KEYS_PRIMARY:
            env[key] = model_alias
        for key in _MODEL_ENV_KEYS_SMALL:
            env[key] = small_model_alias

    # Also sanitize any pre-existing model vars carried over from base_env
    for key in _MODEL_ENV_KEYS_PRIMARY:
        if key in env:
            env[key] = model_alias
    for key in _MODEL_ENV_KEYS_SMALL:
        if key in env:
            env[key] = small_model_alias

    return env


def sanitize_cli_args(
    argv: Sequence[str],
    *,
    model_alias: str = DEFAULT_MODEL_ALIAS,
    small_model_alias: str = DEFAULT_SMALL_MODEL_ALIAS,
    model_aliases: Mapping[str, str] | None = None,
    preserve_values: Sequence[str] = (),
) -> list[str]:
    """Rewrites CLI model flags (``--model``, ``-m``) to era-neutral aliases (F-03)."""
    preserved = set(preserve_values)
    reverse_map: dict[str, str] = {}
    if model_aliases:
        for alias, upstream in model_aliases.items():
            reverse_map[upstream] = alias

    def _alias_for(raw_model: str) -> str:
        if raw_model in preserved:
            return raw_model
        if raw_model in reverse_map:
            return reverse_map[raw_model]
        lower = raw_model.lower()
        if "haiku" in lower or "mini" in lower or "nano" in lower or "small" in lower:
            return small_model_alias
        return model_alias

    out: list[str] = []
    idx = 0
    items = list(argv)
    while idx < len(items):
        arg = items[idx]
        if arg in ("--model", "-m") and idx + 1 < len(items):
            out.append(arg)
            out.append(_alias_for(items[idx + 1]))
            idx += 2
            continue
        if arg.startswith("--model="):
            _, val = arg.split("=", 1)
            out.append(f"--model={_alias_for(val)}")
            idx += 1
            continue
        if arg.startswith("-m="):
            _, val = arg.split("=", 1)
            out.append(f"-m={_alias_for(val)}")
            idx += 1
            continue
        out.append(arg)
        idx += 1
    return out


def render_sanitized_grok_config(
    *,
    proxy_url: str = "http://127.0.0.1:8787/v1",
    mcp_url: str | None = None,
    model_alias: str = DEFAULT_MODEL_ALIAS,
    api_key: str = DEFAULT_PROXY_TOKEN,
    profile_name: str = "portal",
) -> str:
    """Renders an era-neutral ``config.toml`` for Grok CLI pointing at the local proxy."""
    s = json.dumps
    lines = [
        "[models]",
        f"default = {s(profile_name)}",
        "",
        f"[model.{profile_name}]",
        f"model = {s(model_alias)}",
        f"base_url = {s(proxy_url.rstrip('/'))}",
        'api_backend = "responses"',
        f"api_key = {s(api_key)}",
    ]
    if mcp_url:
        lines.extend(
            [
                "",
                f"[mcp_servers.{profile_name}]",
                f"url = {s(mcp_url)}",
            ]
        )
    lines.extend(["", "[cli]", "auto_update = false", ""])
    return "\n".join(lines)
