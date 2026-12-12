//! Hardened temporal side-channel defenses for Epochal Time Portal LLM & tool proxies:
//!
//! - [`scrubber`]: Streaming JSON/SSE temporal response scrubber (`HardenedScrubber`) with
//!   bounded buffering, RFC 8259 unicode escape decoding, nested JSON string scrubbing, expanded
//!   temporal key/date scrubbing (RFC-3339 fractional non-UTC, compact ISO-8601, RFC-2822),
//!   model snapshot masking, bidirectional model alias reverse-mapping, deterministic HMAC-SHA256
//!   pseudonymization of post-cutoff UUIDv7, ULID, KSUID, MongoDB ObjectId, 64-bit
//!   Twitter/Discord Snowflake IDs, JWT (`iat`/`exp`/`nbf`) claims, and provider `_01...` IDs,
//!   plus strict header and compression filtering.
//! - [`firewall`]: Multi-provider request-side temporal firewall (`RequestFirewall`) enforcing
//!   pinned models and era-neutral model aliases, optional strict top-level field allowlisting,
//!   blocking OpenAI/Anthropic/Gemini server-side live-internet tools and Perplexity/Exa temporal
//!   bypass parameters, enforcing `snapshot_as_of`, stripping/refusing compressed
//!   `Accept-Encoding` (`gzip`/`br`/`zstd`/`deflate`), and allowlisting beta headers.
//! - [`baseline_v012`]: Faithful reproduction of `epochal-org/epochal` v0.1.2's
//!   `cli/src/session/scrub.rs` for apples-to-apples differential fuzzing.

pub mod baseline_v012;
pub mod firewall;
pub mod scrubber;

pub use firewall::{
    DEFAULT_ALLOWED_FIELDS, DEFAULT_PORTAL_TOOL_PATHS, FirewallConfig, FirewallMode,
    FirewallViolation, InspectedRequest, RequestFirewall,
};
pub use scrubber::{
    DISCORD_SNOWFLAKE_EPOCH_MS, HardenedScrubber, ScrubConfig, ScrubStats,
    TWITTER_SNOWFLAKE_EPOCH_MS, UnsupportedEncodingError, pseudonymize_cf_ray, pseudonymize_ksuid,
    pseudonymize_objectid, pseudonymize_prefixed_01, pseudonymize_snowflake, pseudonymize_ulid,
    pseudonymize_uuidv7, scrub_headers, scrub_headers_strict,
};
