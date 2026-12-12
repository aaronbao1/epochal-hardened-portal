# Surgical Upstream Hardening Patches for `epochal-org/epochal`

These zero-new-dependency git patches target [`epochal-org/epochal`](https://github.com/epochal-org/epochal) to close temporal side-channel and isolation bypass findings across the LLM proxy, MCP server, harness launcher, Python SDK, and benchmark scripts.

## `v0.1.2` (`feb75f1`) Patch Stack (`0001`–`0004`, `0008`)

### 1. `0001-harden-llm-proxy-firewall-and-scrubber.patch` (`epochal-cli`)
- **Files**: `cli/src/session/proxy.rs`, `cli/src/session/scrub.rs`, `cli/src/session/mod.rs`, `cli/src/session/proxy_tests.rs`
- **Fixes (`F-01`, `F-02`, `F-03`, `F-05`)**:
  - **Request-Side Temporal Firewall (`proxy.rs`)**: Inspects bounded (`<= 32 MiB`) JSON request bodies before forwarding upstream:
    - Enforces pinned `model` allowlist (`[job.model, small_model]`).
    - Blocks provider server-side live-internet tools (`web_search`, `web_search_preview`, `web_search_20250305`, `web_fetch_20250910`, `code_execution*`, remote `mcp` connectors, top-level `mcp_servers`, `web_search_options`, `search_parameters`, and `tool_choice` targeting server tools).
    - Enforces `anthropic-version: 2023-06-01`, blocks `anthropic-beta` / `openai-beta` probing headers, and forces `Accept-Encoding: identity`.
    - Rejects upstream responses with non-identity `Content-Encoding` (`502`).
  - **Hardened Streaming Response Scrubber (`scrub.rs`)**:
    - Coalesces SSE events and multiline JSON objects with a strictly bounded `pending` buffer (`1 MiB`).
    - Decodes RFC 8259 JSON unicode escapes (`\u0063reated` -> scrubbed) via structural `serde_json::Value` scrubbing + bounded fallback text scrubber.
    - Rewrites expanded temporal keys (ints, floats, scientific notation, ms/us epochs, ISO strings) to `as_of`, clamps ISO-8601 / RFC-3339 / RFC-2822 / bare error dates `> as_of`, masks `model` snapshot suffixes and `system_fingerprint`, and deterministically pseudonymizes post-cutoff UUIDv7, ULID, and `_01...` IDs.

### 2. `0002-harden-mcp-temporal-guards.patch` (`epochal-mcp`)
- **Files**: `mcp/src/lib.rs`, `mcp/src/text.rs`, `mcp/tests/tools.rs`
- **Fixes**:
  - Drops search results and refuses fetched pages whose `published_at` parses strictly after `as_of` from the agent view while preserving unfiltered responses for `with_observer`.
  - Clamps future ISO-8601, RFC-2822, and bare `YYYY-MM-DD` dates in `ApiError::Api` and `PageError.message`.
  - Sets neutral MCP `ServerHandler::get_info` identity (`"web-tools" / "1.0.0"`) and pins HTTP `Date` response header to `as_of` on `Tools::http_router()`.

### 3. `0003-harden-python-sandbox-scrubber.patch` (`python/sandbox`)
- **Files**: `python/sandbox/examples/agent.py`, `python/sandbox/tests/test_agent_example.py`
- **Fixes (`F-01`, `F-02`, `F-05`)**:
  - Replaces the line-splitting scrubber in `examples/agent.py` with a streaming chunk-safe `Scrub` class and `check_request()` request-side temporal firewall.

### 4. `0004-extend-proxy-firewall-and-scrubber-v2.patch` (`epochal-cli`)
- **Files**: `cli/src/session/proxy.rs`, `cli/src/session/scrub.rs`, `cli/src/session/proxy_tests.rs`
- **Fixes (`F-01`, `F-02`)**:
  - Blocks Gemini grounding tools (`googleSearch`, `google_search`, `google_search_retrieval`, `urlContext`, `url_context`, `codeExecution`, `googleMaps`, `enterpriseWebSearch`, `vertexRagStore`), Perplexity/Exa freshness overrides (`search_recency_filter`, `recency_filter`, `search_after_date_filter`, `last_updated_after_filter`, `livecrawl`), and nested `extra_body` wrappers.
  - Adds deterministic pseudonymization of post-cutoff KSUID, MongoDB ObjectId, and 64-bit Twitter/Discord Snowflake IDs, JWT claim clamping (`iat`/`exp`/`nbf`/`auth_time`), compact ISO-8601, fractional RFC-3339 with non-UTC offsets, and nested escaped JSON scrubbing while preserving pre-cutoff timestamps and IDs.

### 5. `0008-add-model-aliasing-and-http-aware-python-forward.patch` (`epochal-cli`, `epochal-sandbox`)
- **Files**: `cli/src/session/harness.rs`, `cli/src/session/mod.rs`, `cli/src/session/proxy.rs`, `cli/src/session/scrub.rs`, `cli/src/session/proxy_tests.rs`, `python/sandbox/src/epochal/sandbox/_async.py`, `python/sandbox/src/epochal/sandbox/_sync.py`, `python/sandbox/src/epochal/sandbox/_tunnel.py`, `python/sandbox/tests/test_tunnel.py`, `python/sandbox/tests/test_sandbox.py`
- **Fixes (`F-03`, `F-04`)**:
  - **Era-Neutral Model Aliasing (`F-03`)**: Exposes only generic aliases (`assistant`, `assistant-small`) inside guest VM environment variables, CLI flags, and `grok` config (`harness.rs`, `mod.rs`), translates guest alias -> real upstream model in `proxy.rs` (rejecting raw/unaliased model probes with HTTP 403), and reverse-maps upstream model names and error mentions back to the guest alias in `scrub.rs`.
  - **HTTP-Aware `forward_http()` / `Date`-Stripping (`F-04`)**: Adds `strip_date: bool = False` to `forward()` / `serve()` / `start_tunnel()` and adds `forward_http(..., *, strip_date: bool = True)` on `Sandbox` and `AsyncSandbox` (`_async.py`, `_sync.py`, `_tunnel.py`) with a streaming HTTP/1.x response header filter that strips host wall-clock `Date` headers across keep-alive and chunked responses.

---

## `v0.2.0` (`0dc93a4`) Patch Stack (`0005`–`0007`)

### 6. `0005-enforce-web-trait-as-of-guard-close-F-09-fail-open-l.patch` (`epochal-api`)
- **Files**: `api/src/web.rs`
- **Fixes**: Adds fail-closed `Web::require_time_portal()`, `SearchRequest::validate_temporal_bounds(as_of)` rejecting post-cutoff `published_before` / `published_after`, and `FetchRequest::validate_time_portal()` rejecting `max_age` directives.

### 7. `0006-scrub-edge-date-and-memento-headers-close-F-10-edge-.patch` (`epochal-mcp`, `epochal-api`)
- **Files**: `mcp/src/lib.rs`, `api/src/live/web.rs`
- **Fixes**: Adds an `axum::middleware::map_response` layer to `Tools::http_router()` stripping edge/archive headers (`date`, `age`, `cf-ray`, `cf-cache-status`, `memento-datetime`, `x-fetch-status-*`, `x-request-id`, `x-ratelimit-reset`, `server`, `via`) and pinning `Date` to `as_of`, neutralizes `ServerHandler::get_info()`, and sets `Cache-Control: no-store` on live query-string fetches.

### 8. `0007-fix-backtest-close-leak-and-judge-truncation-close-F.patch` (`examples/forecast_backtest`)
- **Files**: `examples/forecast_backtest/backtest.py`
- **Fixes**: Removes early-resolution `"The market closes {close}."` leakage and eliminates the 3,000-character judge truncation blind spot.

## Applying & Verifying Against `epochal-org/epochal` v0.1.2

```sh
git clone https://github.com/epochal-org/epochal /tmp/epochal-test
cd /tmp/epochal-test
git checkout v0.1.2
git am /path/to/patches/epochal-upstream/0001-*.patch \
       /path/to/patches/epochal-upstream/0002-*.patch \
       /path/to/patches/epochal-upstream/0003-*.patch \
       /path/to/patches/epochal-upstream/0004-*.patch \
       /path/to/patches/epochal-upstream/0008-*.patch

# Rust verification (Rust 1.88+)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check

# Python verification (uv)
cd python
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy
```
