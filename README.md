# epochal-hardened-portal

Temporal isolation hardening for **Epochal Time Portal** sandboxes and agent harnesses.

This repository closes the non-VM temporal leakage paths across the local LLM proxy, response scrubber, harness environment, and Python SDK port forwarder. It ships as a **zero-dependency Python `>= 3.11` package** (stdlib only), a **matching Rust crate**, and **8 surgical git patches** for [`epochal-org/epochal`](https://github.com/epochal-org/epochal).

---

## How It Works

```text
Sandbox Agent (model: "assistant")
   │
   ▼  POST /v1/messages, /v1/responses, or /v1/time-portal/*
┌──────────────────────────────────────────────────────────┐
│ RequestFirewall                                          │
│ • Blocks server-side live web/search/grounding tools     │
│ • Rejects duplicate JSON keys, query/header smuggling    │
│ • Validates beta headers & forces Accept-Encoding: id    │
│ • Translates guest alias ("assistant") -> real model     │
└──────────────────────────────────────────────────────────┘
   │
   ▼  Upstream LLM / Time Portal API
┌──────────────────────────────────────────────────────────┐
│ StreamingScrubber + HardenedPortalWrapper                │
│ • Refuses compressed responses (HTTP 502)                │
│ • Strips Date, CF-Ray, RateLimit, and server headers     │
│ • Rewrites > as_of timestamps, errors & naive ISO dates  │
│ • Pseudonymizes UUIDv7, ULID, KSUID, ObjectId, Snowflake,│
│   JWTs, and _01... IDs via session-keyed HMAC-SHA256     │
│ • Maps real model names back to "assistant" (stealth)    │
└──────────────────────────────────────────────────────────┘
   │
   ▼  Pre-cutoff response (zero diagnostic tells)
Sandbox Agent
```

---

## What This Fixes

| Finding | Component | Summary |
| --- | --- | --- |
| **F-01** Live Web Escape | `RequestFirewall` | Blocks/strips provider live-internet tools (OpenAI, Anthropic, Gemini, xAI), recursive `extra_body` bypasses, duplicate JSON keys, query/header smuggling, and temporal overrides (`livecrawl`, `search_recency_filter`, `max_age_seconds=0`, future `as_of`). |
| **F-02 & F-05** Leaky & Multiline Scrubber | `StreamingScrubber` | Streaming JSON/SSE redactor (`1 MiB` bounded buffer, 1-byte chunk equivalence) that decodes `\uXXXX` escapes, scrubs 44 temporal keys and naive/ISO/RFC-2822 dates, pseudonymizes timestamp-bearing IDs, and cuts fuzz bypasses from `70/70` to `0/70`. |
| **F-03** Model Name & Beta Leakage | `RequestFirewall`, `harness.py` | Maps era-neutral guest aliases (e.g. `assistant`) bidirectionally across env vars, CLI flags, Grok configs, request bodies, and error strings while filtering `*-beta` and `anthropic-version` headers. |
| **F-04** Python `Sandbox.forward()` `Date` Leak | `HttpForwardingProxy`, `hardened_forward` | HTTP/1.1-aware port forwarder that strips host `Date` and server headers (or pins `Date` to `as_of`) across `Content-Length`, keep-alive, and chunked trailers. |
| **Stealth** Instrumentation Tells | `HardenedPortalWrapper` | Defaults to `stealth=True`: omits wrapper headers/flags, emits neutral `req_<12-hex>` IDs and generic 400/403/502 errors, and strips `?oldid=` / `direction` / `diff` params from `url` and `final_url`. |

---

## Repository Layout

```text
├── src/epochal_hardened_portal/   # Zero-dependency Python >= 3.11 package
├── rust/epochal-hardened-scrub/   # Zero-unsafe Rust firewall, scrubber, and 70-vector fuzz bench
├── patches/epochal-upstream/      # 8 surgical git patches (0001–0008) for epochal-org/epochal
└── tests/                         # Python unit, 70-vector fuzz, stealth, and live E2E tests
```

---

## Install

Install directly from GitHub:

```bash
pip install git+https://github.com/aaronbao1/epochal-hardened-portal.git
```

Or clone for local development:

```bash
git clone https://github.com/aaronbao1/epochal-hardened-portal.git
cd epochal-hardened-portal
uv sync --group dev
```

---

## Usage

### 1. Local Hardened LLM & Portal Proxy (`F-01`, `F-02`, `F-03`, `F-05`)

Run via CLI in front of Anthropic, OpenAI, or Gemini:

```bash
epochal-hardened-proxy \
  --port 8787 \
  --as-of 2025-03-01T23:59:59Z \
  --upstream-url https://api.anthropic.com \
  --upstream-key-env ANTHROPIC_API_KEY \
  --model-alias assistant=claude-sonnet-5-5 \
  --strict-fields
```

Or embed directly in Python:

```python
import os
from epochal_hardened_portal import FirewallConfig, HardenedLLMProxyServer

fw_cfg = FirewallConfig.strict_preset(
    as_of="2025-03-01T23:59:59Z",
    model_aliases={"assistant": "claude-sonnet-5-5"},
    required_auth_token="local-proxy-token",
)

with HardenedLLMProxyServer(
    upstream_base_url="https://api.anthropic.com",
    as_of="2025-03-01T23:59:59Z",
    anthropic_api_key=os.environ["ANTHROPIC_API_KEY"],
    port=8787,
    firewall_config=fw_cfg,
) as proxy:
    print("Proxy listening at", proxy.base_url)
```

### 2. Stealth Portal Wrapper (`HardenedPortalWrapper`)

Drop-in wrapper around search, fetch, world-entity, MCP, and LLM proxy backends (`stealth=True` by default):

```python
from epochal_hardened_portal import HardenedPortalWrapper

with HardenedPortalWrapper(backend, as_of="2025-03-01T23:59:59Z") as portal:
    results = portal.search("historical release notes")
    page = portal.fetch("https://example.org/archive")
```

### 3. HTTP-Aware Port Forwarding (`F-04`)

Wraps `sandbox.forward()` (or `await sandbox.forward()`) so host servers (FastAPI, uvicorn, Flask, `http.server`) cannot leak the host's live UTC `Date` header:

```python
from epochal_hardened_portal import hardened_forward

with hardened_forward(
    sandbox,
    9000,
    to=("127.0.0.1", 8080),
    as_of="2025-03-01T23:59:59Z",
    mode="strip",      # or mode="pin" to emit Date pinned to as_of
    scrub_body=True,   # optionally scrub JSON/text bodies too
) as tunnel:
    ...
```

### 4. Sanitized Harness Environment (`F-03`)

Replaces real model names in guest environment variables, CLI flags, and Grok `config.toml` with era-neutral aliases:

```python
from epochal_hardened_portal import build_sanitized_harness_env, sanitize_cli_args

env = build_sanitized_harness_env("claude", proxy_port=8787)
argv = sanitize_cli_args(["claude", "--model", "claude-sonnet-5-5", "-p", "hi"])
```

---

## Rust Crate & Upstream Patches

- **Rust crate (`rust/epochal-hardened-scrub/`)** — High-throughput Rust implementation of `RequestFirewall` and `HardenedScrubber` (`0/70` fuzz bypasses vs. `70/70` on the baseline):

  ```bash
  cd rust/epochal-hardened-scrub
  cargo test
  cargo run --release --bin fuzz_bench
  ```

- **Upstream patches (`patches/epochal-upstream/`)** — 8 independent surgical patches (`0001`–`0008`) for [`epochal-org/epochal`](https://github.com/epochal-org/epochal) covering `epochal-cli`, `epochal-mcp`, `epochal-api`, `epochal-sandbox` (including `forward_http()`), and `examples/forecast_backtest`. See [`patches/epochal-upstream/README.md`](patches/epochal-upstream/README.md) for instructions.

---

## Running Verification

```bash
# Python tests, lint, formatting, and strict type checking
uv run pytest -v
uv run ruff check src/ tests/
uv run ruff format --check src/ tests/
uv run mypy --strict src/

# Rust tests, clippy, formatting, and 70-vector differential fuzzer
cd rust/epochal-hardened-scrub
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo run --release --bin fuzz_bench
```
