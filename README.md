# epochal-hardened-portal

Zero-dependency Python (`>= 3.11`, stdlib only) temporal isolation hardening library and proxy for Epochal Time Portal sandboxes.

Addresses findings **F-01**, **F-02**, **F-03**, **F-04**, **F-05**, and stealth instrumentation hygiene with zero runtime dependencies.

## Finding Coverage

| Finding | Component | Mitigation |
| --- | --- | --- |
| **F-01** | `RequestFirewall` (`firewall.py`) | Inspects outbound LLM & portal tool HTTP calls; enforces strict path/method/JSON validation, optional strict top-level field allowlisting, recursive `extra_body` inspection, and blocks/strips server-side live tools (`web_search*`, `web_fetch*`, `file_search`, `computer_use*`, `code_interpreter`, `code_execution*`, `mcp*`, `googleSearch*`, `urlContext*`, `codeExecution`, `googleMaps`, `enterpriseWebSearch`, `vertexRagStore`, `x_search`, `live_search`) and temporal escape parameters (`search_recency_filter`, `livecrawl`, `max_age_seconds=0`, `maxAgeHours=0`, future/pre-1996 `as_of`, post-cutoff `published_after`/`published_before`/`snapshot_as_of`). |
| **F-02** | `StreamingScrubber` (`scrubber.py`) | Streaming JSON & SSE scrubber with bounded `max_pending_bytes` (1 MiB) and 256-byte overlap, RFC 8259 `\uXXXX` escape decoding, homoglyph/fullwidth/base64 normalization, nested JSON-in-string scrubbing, 44 temporal keys (s/ms/us/float/sci/ISO/RFC-2822), model snapshot masking, `system_fingerprint` neutralization, deterministic HMAC-SHA256 pseudonymization (UUIDv7->UUIDv4, ULID, KSUID, ObjectId, Snowflakes, JWT, `_01...` IDs), and strict header / `Content-Encoding` refusal (`scrub_headers_strict`). |
| **F-03** | `RequestFirewall`, `harness.py` | Era-neutral model aliasing (`model_aliases`, rejecting raw modern model probes with HTTP 403), `anthropic-beta` / `openai-beta` / `anthropic-version` filtering, `Accept-Encoding: identity` enforcement, and `build_sanitized_harness_env` / `sanitize_cli_args` / `render_sanitized_grok_config` for Claude Code, Codex, and Grok. |
| **F-04** | `HttpForwardingProxy`, `hardened_forward` (`forward.py`) | HTTP/1.1-aware forwarding proxy for `sandbox.forward()` / `await sandbox.forward()` that strips live `Date`, `Server`, `Last-Modified`, `Age`, `ETag`, `CF-Ray`, and `X-Request-Id` headers (or pins `Date` to `as_of`), handles `Content-Length`, `Transfer-Encoding: chunked`, and keep-alive, and optionally scrubs HTTP bodies. |
| **F-05** | `StreamingScrubber`, `HardenedLLMProxyServer` (`proxy.py`) | Arbitrary chunk-boundary SSE & multiline JSON coalescing with bit-for-bit 1-byte streaming equivalence, avoiding newline-split regex bypasses. |
| **Stealth** | `HardenedPortalWrapper` (`wrapper.py`) | Defaults to `stealth=True`: omits diagnostic wrapper headers and body flags, uses neutral `req_<12-hex>` IDs, returns neutral 400/403 errors, and strips `?oldid=` / `direction` / `diff` archive query parameters from both `url` and `final_url`. |

## Quickstarts

### 1. Local Hardened LLM & Time Portal Proxy (`F-01`, `F-02`, `F-03`, `F-05`)

```python
from epochal_hardened_portal import FirewallConfig, HardenedLLMProxyServer

fw_cfg = FirewallConfig.strict_preset(
    as_of="2025-03-01T23:59:59Z",
    model_aliases={"assistant": "claude-sonnet-5-5"},
    required_auth_token="local-proxy-token",
)

with HardenedLLMProxyServer(
    upstream_base_url="https://api.anthropic.com",
    as_of="2025-03-01T23:59:59Z",
    anthropic_api_key="sk-ant-...",
    port=8787,
    firewall_config=fw_cfg,
) as proxy:
    print("Proxy listening at", proxy.base_url)
```

Or run via CLI:

```bash
epochal-hardened-proxy \
  --port 8787 \
  --as-of 2025-03-01T23:59:59Z \
  --upstream-url https://api.anthropic.com \
  --upstream-key-env ANTHROPIC_API_KEY \
  --model-alias assistant=claude-sonnet-5-5 \
  --strict-fields
```

### 2. Stealth Portal Wrapper (`HardenedPortalWrapper`)

```python
from epochal_hardened_portal import HardenedPortalWrapper

with HardenedPortalWrapper(backend, as_of="2025-03-01T23:59:59Z") as portal:
    results = portal.search("historical release notes")
    page = portal.fetch("https://example.org/archive")
```

### 3. Hardened HTTP Port Forwarding (`F-04`)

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

### 4. Sanitized Agent Harness Environment (`F-03`)

```python
from epochal_hardened_portal import build_sanitized_harness_env, sanitize_cli_args

env = build_sanitized_harness_env("claude", proxy_port=8787)
argv = sanitize_cli_args(["claude", "--model", "claude-sonnet-5-5", "-p", "hi"])
```

## Rust Crate & Upstream Patches

- **Rust crate (`rust/epochal-hardened-scrub/`)**: Mirrors the hardened request firewall and streaming response scrubber in zero-`unsafe` Rust (`0/70` fuzz bypasses vs. the unhardened baseline).
  ```bash
  cd rust/epochal-hardened-scrub
  cargo test
  cargo run --release --bin fuzz_bench
  ```
- **Surgical upstream patches (`patches/epochal-upstream/`)**: 8 git patches (`0001`–`0008`) targeting [`epochal-org/epochal`](https://github.com/epochal-org/epochal) across `epochal-cli`, `epochal-mcp`, `epochal-api`, `epochal-sandbox`, and `examples/forecast_backtest` (see [`patches/epochal-upstream/README.md`](patches/epochal-upstream/README.md) for apply/test instructions).

## Development

```bash
uv sync --group dev
uv run pytest -v
uv run ruff check src/ tests/
uv run ruff format --check src/ tests/
uv run mypy --strict src/
```
