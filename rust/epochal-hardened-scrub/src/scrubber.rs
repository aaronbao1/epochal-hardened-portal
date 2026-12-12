//! Hardened streaming JSON/SSE temporal response scrubber (`HardenedScrubber`).
//!
//! Defends against Layer-1 response temporal side-channels:
//! - Arbitrary chunk-boundary streaming with strictly bounded `pending` memory
//! - RFC 8259 JSON unicode escape decoding (`\u0063reated`, uppercase `\u0043reated`,
//!   multi-escape keys) and escaped nested JSON inside string values
//! - SSE multi-line `data:` event coalescing and byte-level streaming equivalence
//! - Expanded temporal key set (int, float, scientific notation, ms/us epochs, HTTP header keys)
//! - ISO-8601 / RFC-3339 (including fractional non-UTC offsets), compact ISO-8601, and RFC-2822
//!   timestamps `> as_of` clamped while preserving pre-cutoff timestamps (`<= as_of`)
//! - Model snapshot date masking, bidirectional model alias reverse-mapping & `system_fingerprint`
//!   neutralization
//! - Deterministic HMAC-SHA256 pseudonymization of post-cutoff UUIDv7, ULID, KSUID, MongoDB
//!   ObjectId, 64-bit Twitter/Discord Snowflake IDs, JWT (`iat`/`exp`/`nbf`) claims, and
//!   Anthropic/provider monotonic `_01...` IDs
//! - Strict HTTP response header allowlisting & `Content-Encoding` (`gzip`/`br`/`zstd`/`deflate`)
//!   refusal

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::mem;
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Default cap on buffered bytes awaiting frame/JSON completion (1 MiB).
pub const DEFAULT_MAX_PENDING_BYTES: usize = 1 << 20;

/// Overlap retained when flushing raw fallback chunks so regex patterns (including JWTs) cannot
/// split across bounded-flush boundaries.
const FALLBACK_OVERLAP: usize = 256;

/// Maximum nesting depth when recursively scrubbing JSON encoded inside JSON string values.
const MAX_NESTED_JSON_DEPTH: usize = 4;

/// Upper bound on plausible timestamps for ID auto-detection (2050-01-01T00:00:00Z).
const MAX_PLAUSIBLE_EPOCH_SECS: i64 = 2_524_608_000;
const MAX_PLAUSIBLE_EPOCH_MS: u64 = 2_524_608_000_000;

/// Segment KSUID epoch offset (2014-05-13T16:53:20Z).
const KSUID_EPOCH_SECS: i64 = 1_400_000_000;

/// Twitter Snowflake epoch in Unix milliseconds (2010-11-04T01:42:54.657Z).
pub const TWITTER_SNOWFLAKE_EPOCH_MS: u64 = 1_288_834_974_657;

/// Discord Snowflake epoch in Unix milliseconds (2015-01-01T00:00:00.000Z).
pub const DISCORD_SNOWFLAKE_EPOCH_MS: u64 = 1_420_070_400_000;

/// Response headers allowed through to the sandbox.
const KEPT_HEADERS: [&str; 1] = ["content-type"];

/// Temporal JSON keys whose post-cutoff numeric or string timestamp values are pinned to `as_of`.
const TEMPORAL_KEYS: [&str; 44] = [
    "created",
    "created_at",
    "expires_at",
    "completed_at",
    "updated_at",
    "timestamp",
    "created_time",
    "modified_at",
    "createdat",
    "updatedat",
    "expiresat",
    "completedat",
    "created_ms",
    "reset_at",
    "issued_at",
    "start_time",
    "end_time",
    "server_time",
    "published_at",
    "last_modified",
    "last-modified",
    "expires",
    "date",
    "retry-after",
    "retry_after",
    "x-ratelimit-reset",
    "x-ratelimit-reset-requests",
    "x-ratelimit-reset-tokens",
    "anthropic-ratelimit-tokens-reset",
    "anthropic-ratelimit-requests-reset",
    "ratelimit-reset",
    "iat",
    "exp",
    "nbf",
    "auth_time",
    "memento-datetime",
    "memento_datetime",
    "close",
    "close_time",
    "actual_close_date",
    "settlement_date",
    "resolved_at",
    "ts",
    "updated_time",
];

/// Labeled JSON keys that may hold 64-bit Twitter/Discord Snowflake IDs (integer or string).
const SNOWFLAKE_KEYS: [&str; 17] = [
    "id",
    "snowflake",
    "snowflake_id",
    "request_id",
    "message_id",
    "msg_id",
    "tweet_id",
    "twitter_id",
    "discord_id",
    "channel_id",
    "guild_id",
    "event_id",
    "trace_id",
    "correlation_id",
    "session_id",
    "run_id",
    "thread_id",
];

/// Labeled JSON keys where an all-digit 24-hex string is also treated as a MongoDB ObjectId.
const OBJECTID_KEYS: [&str; 11] = [
    "_id",
    "id",
    "oid",
    "$oid",
    "object_id",
    "objectid",
    "document_id",
    "doc_id",
    "record_id",
    "request_id",
    "session_id",
];

/// Crockford Base32 alphabet for ULID encoding.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Base58 alphabet (Bitcoin/Anthropic-style monotonic IDs).
const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Lexicographic Base62 alphabet for Segment KSUID encoding.
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// URL-safe Base64 alphabet (RFC 4648 §5, no padding) for JWT encoding.
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b")
        .expect("valid jwt regex")
});

static UUIDV7_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b")
        .expect("valid uuid7 regex")
});

static ULID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-7][0-9A-HJKMNP-TV-Z]{25}\b").expect("valid ulid regex"));

static KSUID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9A-Za-z]{27}\b").expect("valid ksuid regex"));

static OBJECTID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{24}\b").expect("valid objectid regex"));

static ANTHROPIC_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(msg|req|toolu|srvtoolu|batch|file|chatcmpl|resp)_01[0-9A-Za-z]{16,32}\b")
        .expect("valid anthropic id regex")
});

static ISO_DATETIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b")
        .expect("valid iso datetime regex")
});

static NAIVE_ISO_DATETIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
        .expect("valid naive iso datetime regex")
});

static COMPACT_ISO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3])([0-5]\d)([0-5]\d)(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})\b",
    )
    .expect("valid compact iso regex")
});

static RFC2822_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b",
    )
    .expect("valid rfc2822 regex")
});

static MODEL_SNAPSHOT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-20\d{2}-?(?:0[1-9]|1[0-2])-?(?:0[1-9]|[12]\d|3[01])\b")
        .expect("valid snapshot regex")
});

static FALLBACK_NUM_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\\?)"(created|created_at|expires_at|completed_at|updated_at|timestamp|created_time|modified_at|createdAt|updatedAt|expiresAt|completedAt|created_ms|reset_at|issued_at|start_time|end_time|server_time|published_at|x-ratelimit-reset|x-ratelimit-reset-requests|x-ratelimit-reset-tokens|ratelimit-reset|iat|exp|nbf|auth_time)(\\?)"(\s*):(\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"#,
    )
    .expect("valid fallback num key regex")
});

static FALLBACK_SNOWFLAKE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)"(id|snowflake|snowflake_id|request_id|message_id|msg_id|tweet_id|twitter_id|discord_id|channel_id|guild_id|event_id|trace_id|correlation_id|session_id|run_id|thread_id)"(\s*):(\s*)("?)(\d{17,20})("?)"#,
    )
    .expect("valid fallback snowflake regex")
});

static FALLBACK_FP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""system_fingerprint"(\s*):(\s*)"[^"]*""#).expect("valid fp regex")
});

static FALLBACK_MODEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""model"(\s*):(\s*)"([^"]*)""#).expect("valid model regex"));

static UNICODE_ESCAPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\u([0-9a-fA-F]{4})").expect("valid unicode escape regex"));

static ISO_DATE_IN_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
        .expect("valid iso date regex")
});

static CF_RAY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{16}-[A-Z]{3}\b").expect("valid cf-ray regex"));

static RUSTC_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\brustc\s+version\s+(\d+\.\d+\.\d+)\s*\(([0-9a-f]+)\s+(20\d{2}-\d{2}-\d{2})\)")
        .expect("valid rustc comment regex")
});

static CLANG_VER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bclang\s+version\s+(\d+)\.(\d+)(?:\.(\d+))?(?:\s*\([^)]*\))?")
        .expect("valid clang version regex")
});

static GCC_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bGCC:\s*\([^)]+\)\s+\d+\.\d+\.\d+\s+(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b",
    )
    .expect("valid gcc date regex")
});

static WILD_LINKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bWild\s+\d+\.\d+(?:\.\d+)?\b").expect("valid wild linker regex")
});

static KERNEL_BANNER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Linux\s+version\s+(6\.(?:1[2-9]|[2-9]\d)\.\d+)([^\n]{0,80}?)(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?:UTC|GMT)\s+(20\d{2})",
    )
    .expect("valid kernel banner regex")
});

static MARKET_CLOSES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(The\s+market\s+closes|market\s+close[ds]?\s+(?:on|at)|settlement\s+date\s*[:=]?)\s+(20\d{2}-\d{2}-\d{2})\b",
    )
    .expect("valid market closes regex")
});

static BASE64_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9+/]{16,128}={0,2}\b").expect("valid base64 token regex")
});

static BARE_TEN_DIGIT_EPOCH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(1[789]\d{8})\b").expect("valid 10-digit epoch regex"));

/// Configuration for [`HardenedScrubber`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubConfig {
    /// Unix epoch seconds of the Time Portal `as_of` cutoff.
    pub as_of_epoch: i64,
    /// Per-session 256-bit key for deterministic HMAC-SHA256 pseudonymization of time-ordered IDs.
    pub session_secret: [u8; 32],
    /// Optional model alias to replace upstream snapshot-dated `"model"` values.
    pub pinned_model: Option<String>,
    /// Bidirectional era-neutral model alias map (`guest_alias -> upstream_real_model`).
    /// When non-empty, upstream `"model"` / `"model_id"` values (and upstream model names in
    /// error strings) matching any value in `model_aliases` are rewritten back to `guest_alias`.
    pub model_aliases: BTreeMap<String, String>,
    /// Maximum buffered bytes before forced bounded flush (prevents unbounded memory growth).
    pub max_pending_bytes: usize,
    /// If true, also clamps bare `YYYY-MM-DD` dates `> as_of` inside error messages.
    pub scrub_error_dates: bool,
}

impl ScrubConfig {
    /// Creates a hardened scrubber configuration for `as_of_epoch` and `session_secret`.
    pub fn new(as_of_epoch: i64, session_secret: [u8; 32]) -> Self {
        Self {
            as_of_epoch,
            session_secret,
            pinned_model: None,
            model_aliases: BTreeMap::new(),
            max_pending_bytes: DEFAULT_MAX_PENDING_BYTES,
            scrub_error_dates: true,
        }
    }

    /// Sets the pinned model alias used when scrubbing `"model"` fields.
    pub fn with_pinned_model(mut self, model: impl Into<String>) -> Self {
        self.pinned_model = Some(model.into());
        self
    }

    /// Configures bidirectional model aliases (`guest_alias -> upstream_real_model`) for reverse
    /// rewriting upstream responses back to guest aliases.
    pub fn with_model_aliases(mut self, aliases: BTreeMap<String, String>) -> Self {
        self.model_aliases = aliases;
        self
    }

    /// Adds a single bidirectional model alias (`guest_alias -> upstream_real_model`).
    pub fn with_model_alias(
        mut self,
        guest_alias: impl Into<String>,
        upstream_model: impl Into<String>,
    ) -> Self {
        self.model_aliases
            .insert(guest_alias.into(), upstream_model.into());
        self
    }

    /// Sets the maximum pending buffer size (clamped to at least 512 bytes).
    pub fn with_max_pending_bytes(mut self, max_bytes: usize) -> Self {
        self.max_pending_bytes = max_bytes.max(512);
        self
    }

    fn as_of_dt(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.as_of_epoch, 0).unwrap_or(DateTime::UNIX_EPOCH)
    }

    fn as_of_rfc3339(&self) -> String {
        self.as_of_dt().to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn as_of_naive_iso(&self) -> String {
        self.as_of_dt().format("%Y-%m-%dT%H:%M:%S").to_string()
    }

    fn as_of_compact_iso(&self) -> String {
        self.as_of_dt().format("%Y%m%dT%H%M%SZ").to_string()
    }

    fn as_of_date(&self) -> NaiveDate {
        self.as_of_dt().date_naive()
    }

    fn as_of_ms(&self) -> u64 {
        self.as_of_epoch.max(0) as u64 * 1_000
    }
}

/// Telemetry counters recorded by a [`HardenedScrubber`] instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubStats {
    /// Number of numeric or string temporal fields rewritten to `as_of`.
    pub temporal_fields_rewritten: usize,
    /// Number of ISO-8601 / compact ISO / RFC-2822 / JWT timestamps `> as_of` clamped.
    pub timestamps_clamped: usize,
    /// Number of time-ordered IDs (UUIDv7, ULID, KSUID, ObjectId, Snowflake, `_01...`)
    /// pseudonymized.
    pub ids_pseudonymized: usize,
    /// Number of `model` snapshot values or `system_fingerprint` values masked.
    pub fingerprints_masked: usize,
    /// Number of times the pending buffer hit `max_pending_bytes` and flushed in bounded mode.
    pub bounded_flushes: usize,
}

/// Error returned by [`scrub_headers_strict`] when upstream sends an unsupported compressed body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedEncodingError {
    /// The offending `Content-Encoding` header value.
    pub encoding: String,
}

impl std::fmt::Display for UnsupportedEncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "upstream response used unsupported content-encoding {:?}; cannot scrub compressed bytes",
            self.encoding
        )
    }
}

impl std::error::Error for UnsupportedEncodingError {}

/// Filters HTTP response headers to the strict safe allowlist (`content-type` only).
///
/// Drops `date`, `x-request-id`, `anthropic-request-id`, `openai-version`, `retry-after`,
/// `x-ratelimit-reset*`, `etag`, `last-modified`, `expires`, `set-cookie`, `cookie`, `cf-ray`,
/// `server`, `content-encoding`, etc.
pub fn scrub_headers<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| KEPT_HEADERS.iter().any(|k| k.eq_ignore_ascii_case(name)))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
        .collect()
}

/// Like [`scrub_headers`], but returns an error if upstream sent a non-identity `Content-Encoding`
/// (`gzip`, `br`, `zstd`, `deflate`, or compound lists), preventing silent passthrough of
/// compressed, unscrubbed bytes.
pub fn scrub_headers_strict<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Vec<(String, String)>, UnsupportedEncodingError> {
    let mut kept = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-encoding") {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
                return Err(UnsupportedEncodingError {
                    encoding: trimmed.to_owned(),
                });
            }
        } else if KEPT_HEADERS.iter().any(|k| k.eq_ignore_ascii_case(name)) {
            kept.push((name.to_ascii_lowercase(), value.to_owned()));
        }
    }
    Ok(kept)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamKind {
    Unknown,
    Sse,
    Body,
}

/// Hardened streaming JSON / SSE temporal response scrubber.
pub struct HardenedScrubber {
    config: ScrubConfig,
    reverse_model_map: BTreeMap<String, String>,
    reverse_model_re: Option<Regex>,
    kind: StreamKind,
    pending: Vec<u8>,
    stats: ScrubStats,
}

impl HardenedScrubber {
    /// Creates a scrubber that auto-detects SSE vs JSON/plain body streams.
    pub fn new(config: ScrubConfig) -> Self {
        let (reverse_model_map, reverse_model_re) =
            compile_reverse_model_aliases(&config.model_aliases);
        Self {
            config,
            reverse_model_map,
            reverse_model_re,
            kind: StreamKind::Unknown,
            pending: Vec::new(),
            stats: ScrubStats::default(),
        }
    }

    /// Creates a scrubber hinted by the HTTP `Content-Type` header.
    pub fn for_content_type(config: ScrubConfig, content_type: Option<&str>) -> Self {
        let (reverse_model_map, reverse_model_re) =
            compile_reverse_model_aliases(&config.model_aliases);
        let kind = match content_type {
            Some(ct) if ct.to_ascii_lowercase().contains("text/event-stream") => StreamKind::Sse,
            Some(_) => StreamKind::Body,
            None => StreamKind::Unknown,
        };
        Self {
            config,
            reverse_model_map,
            reverse_model_re,
            kind,
            pending: Vec::new(),
            stats: ScrubStats::default(),
        }
    }

    /// Returns cumulative scrubbing counters.
    pub fn stats(&self) -> ScrubStats {
        self.stats
    }

    /// Returns the number of currently buffered bytes (always bounded by `max_pending_bytes`).
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Pushes the next chunk of response bytes and returns scrubbed bytes ready to forward.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if chunk.is_empty() {
            return out;
        }
        // Feed in slices bounded by max_pending_bytes so a single huge chunk cannot spike pending.
        let step = self.config.max_pending_bytes.max(512);
        for slice in chunk.chunks(step) {
            self.pending.extend_from_slice(slice);
            if self.kind == StreamKind::Unknown {
                self.detect_kind();
            }
            match self.kind {
                StreamKind::Sse => self.drain_sse(&mut out),
                StreamKind::Body | StreamKind::Unknown => self.drain_body_if_over_cap(&mut out),
            }
        }
        out
    }

    /// Flushes all remaining buffered bytes on stream EOF.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = mem::take(&mut self.pending);
        if rest.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        match self.kind {
            StreamKind::Sse => {
                self.emit_sse_event(&rest, false, &mut out);
            }
            StreamKind::Body | StreamKind::Unknown => {
                out.extend_from_slice(&self.scrub_complete_body(&rest));
            }
        }
        out
    }

    fn detect_kind(&mut self) {
        let trimmed = trim_leading_ws(&self.pending);
        if trimmed.is_empty() {
            return;
        }
        if trimmed.starts_with(b"data:")
            || trimmed.starts_with(b"event:")
            || trimmed.starts_with(b"id:")
            || trimmed.starts_with(b"retry:")
            || trimmed.starts_with(b":")
        {
            self.kind = StreamKind::Sse;
        } else if trimmed[0] == b'{'
            || trimmed[0] == b'['
            || self.pending.len() >= 16
            || self.pending.contains(&b'\n')
        {
            self.kind = StreamKind::Body;
        }
    }

    fn drain_sse(&mut self, out: &mut Vec<u8>) {
        loop {
            if let Some((end_idx, delim_len)) = find_sse_event_end(&self.pending) {
                let tail = self.pending.split_off(end_idx + delim_len);
                let frame = mem::replace(&mut self.pending, tail);
                self.emit_sse_event(&frame[..end_idx], true, out);
                continue;
            }
            if self.pending.len() > self.config.max_pending_bytes {
                self.stats.bounded_flushes += 1;
                let keep = FALLBACK_OVERLAP
                    .min(self.config.max_pending_bytes / 2)
                    .min(self.pending.len());
                let split = utf8_safe_split(&self.pending, self.pending.len() - keep);
                let tail = self.pending.split_off(split);
                let prefix = mem::replace(&mut self.pending, tail);
                let scrubbed = self.scrub_fallback_text(&String::from_utf8_lossy(&prefix), false);
                out.extend_from_slice(scrubbed.as_bytes());
            }
            break;
        }
    }

    fn drain_body_if_over_cap(&mut self, out: &mut Vec<u8>) {
        if self.pending.len() <= self.config.max_pending_bytes {
            return;
        }
        self.stats.bounded_flushes += 1;
        let keep = FALLBACK_OVERLAP
            .min(self.config.max_pending_bytes / 2)
            .min(self.pending.len());
        let split = utf8_safe_split(&self.pending, self.pending.len() - keep);
        let tail = self.pending.split_off(split);
        let prefix = mem::replace(&mut self.pending, tail);
        let scrubbed = self.scrub_fallback_text(&String::from_utf8_lossy(&prefix), false);
        out.extend_from_slice(scrubbed.as_bytes());
    }

    /// Coalesces multi-line `data:` fields within an SSE event, structurally scrubs JSON,
    /// and re-emits canonical SSE framing.
    fn emit_sse_event(&mut self, frame: &[u8], trailing_blank_line: bool, out: &mut Vec<u8>) {
        let text = String::from_utf8_lossy(frame);
        let mut other_lines: Vec<String> = Vec::new();
        let mut data_lines: Vec<&str> = Vec::new();

        for raw_line in text.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            } else if let Some(rest) = line.strip_prefix("id:") {
                let id_val = rest.trim();
                let scrubbed_id = self.scrub_string_value_depth("id", id_val, false, 0);
                other_lines.push(format!("id: {scrubbed_id}"));
            } else if line.starts_with("event:")
                || line.starts_with("retry:")
                || line.starts_with(':')
                || data_lines.is_empty()
            {
                let scrubbed_line = self.scrub_string_value_depth("", line, false, 0);
                other_lines.push(scrubbed_line);
            } else {
                data_lines.push(line);
            }
        }

        for line in other_lines {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }

        if !data_lines.is_empty() {
            // Try newline-joined SSE spec form first, then compact join (catches multi-line
            // split JSON like `data: {"cre\ndata: ated": ...}`).
            let joined_newline = data_lines.join("\n");
            let joined_compact = data_lines.concat();
            if joined_newline.trim() == "[DONE]" {
                out.extend_from_slice(b"data: [DONE]\n");
            } else if let Ok(mut val) = serde_json::from_str::<Value>(&joined_newline) {
                self.scrub_json_value(&mut val, false);
                if let Ok(encoded) = serde_json::to_string(&val) {
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(encoded.as_bytes());
                    out.push(b'\n');
                }
            } else if let Ok(mut val) = serde_json::from_str::<Value>(&joined_compact) {
                self.scrub_json_value(&mut val, false);
                if let Ok(encoded) = serde_json::to_string(&val) {
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(encoded.as_bytes());
                    out.push(b'\n');
                }
            } else {
                let scrubbed = self.scrub_fallback_text(&joined_newline, false);
                for line in scrubbed.split('\n') {
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(line.as_bytes());
                    out.push(b'\n');
                }
            }
        }

        if trailing_blank_line {
            out.push(b'\n');
        }
    }

    fn scrub_complete_body(&mut self, bytes: &[u8]) -> Vec<u8> {
        if let Ok(mut val) = serde_json::from_slice::<Value>(bytes) {
            let is_error_obj = val.get("error").is_some();
            self.scrub_json_value(&mut val, is_error_obj);
            if let Ok(encoded) = serde_json::to_vec(&val) {
                return encoded;
            }
        }
        let text = String::from_utf8_lossy(bytes);
        self.scrub_fallback_text(&text, true).into_bytes()
    }

    /// Recursively scrubs a parsed JSON [`Value`] (all RFC 8259 `\uXXXX` escapes are already decoded).
    pub fn scrub_json_value(&mut self, value: &mut Value, in_error_context: bool) {
        self.scrub_json_value_depth(value, in_error_context, 0);
    }

    fn scrub_json_value_depth(&mut self, value: &mut Value, in_error_context: bool, depth: usize) {
        match value {
            Value::Object(map) => self.scrub_json_object_depth(map, in_error_context, depth),
            Value::Array(items) => {
                for item in items {
                    self.scrub_json_value_depth(item, in_error_context, depth);
                }
            }
            Value::String(s) => {
                *s = self.scrub_string_value_depth("", s, in_error_context, depth);
            }
            _ => {}
        }
    }

    fn scrub_json_object_depth(
        &mut self,
        map: &mut Map<String, Value>,
        in_error_context: bool,
        depth: usize,
    ) {
        self.scrub_json_object_inner(map, in_error_context, false, depth);
    }

    fn scrub_json_object_inner(
        &mut self,
        map: &mut Map<String, Value>,
        in_error_context: bool,
        in_headers_context: bool,
        depth: usize,
    ) {
        let keys: Vec<String> = map.keys().cloned().collect();
        for key in keys {
            let lower = key.to_ascii_lowercase();
            let norm_key = normalize_confusable_key(&key);
            let child_error_ctx = in_error_context || norm_key == "error";
            let child_headers_ctx = in_headers_context || norm_key == "headers";
            let Some(val) = map.get_mut(&key) else {
                continue;
            };

            if norm_key == "system_fingerprint" && val.is_string() {
                *val = Value::String("fp_epochal".to_owned());
                self.stats.fingerprints_masked += 1;
                continue;
            }

            if matches!(norm_key.as_str(), "model" | "model_id")
                && let Some(model_str) = val.as_str()
            {
                let masked = self.mask_model_name(model_str);
                if masked != model_str {
                    *val = Value::String(masked);
                    self.stats.fingerprints_masked += 1;
                }
                continue;
            }

            // Inside HTTP `headers` metadata maps, neutralize Cloudflare/Epochal edge headers
            // (`age`, `cf-ray`, `x-fetch-status-code`, `x-fetch-status-message`, `vary`, `x-epochal-*`).
            if in_headers_context {
                if norm_key == "age" {
                    *val = Value::Number(Number::from(0));
                    self.stats.temporal_fields_rewritten += 1;
                    continue;
                }
                if norm_key == "cf-ray"
                    && let Some(ray_str) = val.as_str()
                {
                    *val = Value::String(pseudonymize_cf_ray(&self.config.session_secret, ray_str));
                    self.stats.ids_pseudonymized += 1;
                    continue;
                }
                if norm_key.starts_with("x-fetch-status-") || norm_key.starts_with("x-epochal-") {
                    *val = Value::String("[redacted]".to_owned());
                    self.stats.fingerprints_masked += 1;
                    continue;
                }
                if norm_key == "vary"
                    && let Some(vary_str) = val.as_str()
                    && vary_str.to_ascii_lowercase().contains("accept-datetime")
                {
                    *val = Value::String("Accept-Encoding".to_owned());
                    self.stats.fingerprints_masked += 1;
                    continue;
                }
            }

            if is_temporal_key(&norm_key) && self.scrub_temporal_field(&norm_key, val) {
                continue;
            }

            if is_snowflake_key(&norm_key) && self.scrub_snowflake_field(&norm_key, val) {
                continue;
            }

            match val {
                Value::Object(nested) => {
                    self.scrub_json_object_inner(nested, child_error_ctx, child_headers_ctx, depth);
                }
                Value::Array(items) => {
                    for item in items {
                        self.scrub_json_value_depth(item, child_error_ctx, depth);
                    }
                }
                Value::String(s) => {
                    *s = self.scrub_string_value_depth(&norm_key, s, child_error_ctx, depth);
                }
                _ => {}
            }
            let _ = lower;
        }
    }

    fn scrub_temporal_field(&mut self, lower_key: &str, val: &mut Value) -> bool {
        match val {
            Value::Number(num) => {
                let raw = num.as_f64().unwrap_or(0.0);
                if let Some(replacement) = self.clamp_epoch_number(lower_key, raw) {
                    *val = Value::Number(Number::from(replacement));
                    self.stats.temporal_fields_rewritten += 1;
                }
                true
            }
            Value::String(s) => {
                let trimmed = s.trim();
                let norm_str = normalize_fullwidth_and_zw(trimmed);
                let parse_candidate = norm_str.as_str();
                if let Ok(raw) = parse_candidate.parse::<f64>()
                    && raw.is_finite()
                {
                    if let Some(replacement) = self.clamp_epoch_number(lower_key, raw) {
                        *s = replacement.to_string();
                        self.stats.temporal_fields_rewritten += 1;
                    }
                    return true;
                }
                if let Some(dt) = parse_any_datetime(parse_candidate) {
                    if self.is_after_cutoff(dt) {
                        *s = if COMPACT_ISO_RE.is_match(parse_candidate)
                            && !parse_candidate.contains('-')
                        {
                            self.config.as_of_compact_iso()
                        } else if DateTime::parse_from_rfc2822(parse_candidate).is_ok() {
                            self.config.as_of_dt().to_rfc2822()
                        } else if parse_iso(parse_candidate).is_none()
                            && parse_naive_iso(parse_candidate).is_some()
                        {
                            self.config.as_of_naive_iso()
                        } else {
                            self.config.as_of_rfc3339()
                        };
                        self.stats.temporal_fields_rewritten += 1;
                        self.stats.timestamps_clamped += 1;
                    }
                    return true;
                }
                if let Ok(d) = NaiveDate::parse_from_str(parse_candidate, "%Y-%m-%d") {
                    if d > self.config.as_of_date() {
                        *s = self.config.as_of_date().format("%Y-%m-%d").to_string();
                        self.stats.temporal_fields_rewritten += 1;
                        self.stats.timestamps_clamped += 1;
                    }
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    fn scrub_snowflake_field(&mut self, lower_key: &str, val: &mut Value) -> bool {
        let as_of_ms = self.config.as_of_ms();
        match val {
            Value::Number(num) => {
                if let Some(id_u64) = num.as_u64()
                    && let Some(epoch_ms) =
                        detect_post_cutoff_snowflake(lower_key, id_u64, as_of_ms)
                {
                    let pseudo = pseudonymize_snowflake(
                        &self.config.session_secret,
                        epoch_ms,
                        as_of_ms,
                        &id_u64.to_string(),
                    );
                    *val = Value::Number(Number::from(pseudo));
                    self.stats.ids_pseudonymized += 1;
                    return true;
                }
                false
            }
            Value::String(s) => {
                let trimmed = s.trim();
                if (17..=20).contains(&trimmed.len())
                    && trimmed.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(id_u64) = trimmed.parse::<u64>()
                    && let Some(epoch_ms) =
                        detect_post_cutoff_snowflake(lower_key, id_u64, as_of_ms)
                {
                    let pseudo = pseudonymize_snowflake(
                        &self.config.session_secret,
                        epoch_ms,
                        as_of_ms,
                        trimmed,
                    );
                    *s = pseudo.to_string();
                    self.stats.ids_pseudonymized += 1;
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    /// Returns `Some(pinned_epoch)` if `raw` represents a post-cutoff Unix epoch in s/ms/us,
    /// or `None` if `raw` is pre-cutoff (`<= as_of_epoch`) or non-temporal (e.g. `0`, `42`).
    fn clamp_epoch_number(&self, lower_key: &str, raw: f64) -> Option<i64> {
        if !raw.is_finite() || raw <= 0.0 {
            return None;
        }
        let as_of_f = self.config.as_of_epoch as f64;
        if raw >= 1_000_000_000_000_000.0 {
            if raw / 1_000_000.0 > as_of_f {
                Some(self.config.as_of_epoch.saturating_mul(1_000_000))
            } else {
                None
            }
        } else if raw >= 1_000_000_000_000.0 || (lower_key.ends_with("_ms") && raw > as_of_f * 1e3)
        {
            if raw / 1_000.0 > as_of_f {
                Some(self.config.as_of_epoch.saturating_mul(1_000))
            } else {
                None
            }
        } else if raw > as_of_f {
            Some(self.config.as_of_epoch)
        } else {
            None
        }
    }

    fn is_after_cutoff(&self, dt: DateTime<Utc>) -> bool {
        dt.timestamp() > self.config.as_of_epoch
            || (dt.timestamp() == self.config.as_of_epoch && dt.timestamp_subsec_nanos() > 0)
    }

    fn mask_model_name(&self, model: &str) -> String {
        if !self.config.model_aliases.is_empty() {
            if let Some((alias, _)) = self
                .config
                .model_aliases
                .iter()
                .find(|(_, upstream)| upstream.as_str() == model)
            {
                return alias.clone();
            }
            let stripped = MODEL_SNAPSHOT_RE.replace_all(model, "");
            if let Some((alias, _)) = self.config.model_aliases.iter().find(|(_, upstream)| {
                upstream.as_str() == stripped.as_ref()
                    || MODEL_SNAPSHOT_RE.replace_all(upstream, "").as_ref() == stripped.as_ref()
            }) {
                return alias.clone();
            }
        }
        if let Some(pinned) = &self.config.pinned_model {
            return pinned.clone();
        }
        MODEL_SNAPSHOT_RE.replace_all(model, "-pinned").into_owned()
    }

    fn scrub_string_value_depth(
        &mut self,
        lower_key: &str,
        input: &str,
        in_error_ctx: bool,
        depth: usize,
    ) -> String {
        // 0a. Recursively scrub complete JSON objects/arrays embedded inside string values
        //     (only re-serializing if a temporal leak was actually scrubbed, preserving innocent
        //     pre-cutoff JSON strings verbatim).
        if depth < MAX_NESTED_JSON_DEPTH {
            let trimmed = input.trim();
            if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
                && let Ok(mut nested) = serde_json::from_str::<Value>(trimmed)
            {
                let before = self.stats;
                let nested_err = in_error_ctx || nested.get("error").is_some();
                self.scrub_json_value_depth(&mut nested, nested_err, depth + 1);
                if self.stats != before
                    && let Ok(encoded) = serde_json::to_string(&nested)
                {
                    return encoded;
                }
                return input.to_owned();
            }
        }

        // 0b. If string contains a JWT, scrub JWT tokens first without letting ID regexes
        //     mutate base64url segments of preserved pre-cutoff JWTs.
        if JWT_RE.is_match(input) {
            return self.scrub_string_with_jwts(lower_key, input, in_error_ctx, depth);
        }

        self.scrub_non_jwt_string(lower_key, input, in_error_ctx)
    }

    fn scrub_string_with_jwts(
        &mut self,
        lower_key: &str,
        input: &str,
        in_error_ctx: bool,
        depth: usize,
    ) -> String {
        let mut out = String::with_capacity(input.len());
        let mut last = 0usize;
        for m in JWT_RE.find_iter(input) {
            if m.start() > last {
                out.push_str(&self.scrub_non_jwt_string(
                    lower_key,
                    &input[last..m.start()],
                    in_error_ctx,
                ));
            }
            let token = m.as_str();
            let scrubbed_tok = self.scrub_jwt_token(token, depth);
            out.push_str(&scrubbed_tok);
            last = m.end();
        }
        if last < input.len() {
            out.push_str(&self.scrub_non_jwt_string(lower_key, &input[last..], in_error_ctx));
        }
        out
    }

    fn scrub_jwt_token(&mut self, token: &str, depth: usize) -> String {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(_sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return token.to_owned();
        };
        let Some(payload_bytes) = base64url_decode(payload_b64) else {
            return token.to_owned();
        };
        let Ok(mut payload_val) = serde_json::from_slice::<Value>(&payload_bytes) else {
            return token.to_owned();
        };
        if !payload_val.is_object() {
            return token.to_owned();
        }
        let before = self.stats;
        self.scrub_json_value_depth(&mut payload_val, false, depth + 1);
        if self.stats == before {
            // Pre-cutoff JWT with zero post-cutoff claims: preserve untouched.
            return token.to_owned();
        }
        let Ok(new_payload_bytes) = serde_json::to_vec(&payload_val) else {
            return token.to_owned();
        };
        let new_payload_b64 = base64url_encode(&new_payload_bytes);
        let sig_digest = hmac_bytes(&self.config.session_secret, b"jwt-sig", token);
        let new_sig_b64 = base64url_encode(&sig_digest);
        self.stats.timestamps_clamped += 1;
        format!("{header_b64}.{new_payload_b64}.{new_sig_b64}")
    }

    fn scrub_non_jwt_string(&mut self, lower_key: &str, input: &str, in_error_ctx: bool) -> String {
        let mut s = input.to_owned();
        let as_of_epoch = self.config.as_of_epoch;
        let as_of_ms = self.config.as_of_ms();

        // 1. Embedded escaped JSON fragments inside strings (e.g. `\"created\":1795900000` or
        //    double-escaped `\u0063reated`). Only decode unicode escapes if doing so exposes a
        //    post-cutoff temporal key so normal prose/code escapes remain untouched.
        if s.contains("\\u") {
            let candidate = decode_ascii_unicode_escapes(&s);
            if has_post_cutoff_fallback_epoch(&candidate, as_of_epoch) {
                s = candidate;
            }
        }
        if FALLBACK_NUM_KEY_RE.is_match(&s) {
            let mut count = 0usize;
            s = FALLBACK_NUM_KEY_RE
                .replace_all(&s, |c: &Captures| {
                    let key = &c[2];
                    let raw_num = c[6].parse::<f64>().unwrap_or(0.0);
                    if let Some(pinned) =
                        self.clamp_epoch_number(&key.to_ascii_lowercase(), raw_num)
                    {
                        count += 1;
                        format!("{}\"{}\"{}{}:{}{}", &c[1], key, &c[3], &c[4], &c[5], pinned)
                    } else {
                        c[0].to_owned()
                    }
                })
                .into_owned();
            self.stats.temporal_fields_rewritten += count;
        }

        // 2. Pseudonymize post-cutoff UUIDv7 -> valid deterministic UUIDv4 (zero timestamp bits).
        if UUIDV7_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            s = UUIDV7_RE
                .replace_all(&s, |c: &Captures| {
                    if let Some(ts_ms) = decode_uuidv7_ms(&c[0])
                        && ts_ms > as_of_ms
                        && ts_ms <= MAX_PLAUSIBLE_EPOCH_MS
                    {
                        count += 1;
                        return pseudonymize_uuidv7(&secret, &c[0]);
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 3. Pseudonymize post-cutoff ULID -> deterministic ULID pinned to as_of_ms.
        if ULID_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            s = ULID_RE
                .replace_all(&s, |c: &Captures| {
                    if let Some(ts_ms) = decode_ulid_ms(&c[0])
                        && ts_ms > as_of_ms
                        && ts_ms <= MAX_PLAUSIBLE_EPOCH_MS
                    {
                        count += 1;
                        return pseudonymize_ulid(&secret, as_of_ms, &c[0]);
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 4. Pseudonymize post-cutoff KSUID -> deterministic KSUID pinned to as_of_epoch.
        if KSUID_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            s = KSUID_RE
                .replace_all(&s, |c: &Captures| {
                    let candidate = &c[0];
                    if looks_like_ksuid_token(candidate)
                        && let Some(ts_secs) = decode_ksuid_secs(candidate)
                        && ts_secs > as_of_epoch
                        && ts_secs <= MAX_PLAUSIBLE_EPOCH_SECS
                    {
                        count += 1;
                        return pseudonymize_ksuid(&secret, as_of_epoch, candidate);
                    }
                    candidate.to_owned()
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 5. Pseudonymize post-cutoff MongoDB ObjectId -> deterministic ObjectId pinned to as_of_epoch.
        if OBJECTID_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            let allow_all_digits = OBJECTID_KEYS.contains(&lower_key);
            s = OBJECTID_RE
                .replace_all(&s, |c: &Captures| {
                    let candidate = &c[0];
                    let has_hex_letter = candidate
                        .bytes()
                        .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
                    if (allow_all_digits || has_hex_letter)
                        && let Some(ts_secs) = decode_objectid_secs(candidate)
                        && ts_secs > as_of_epoch
                        && ts_secs <= MAX_PLAUSIBLE_EPOCH_SECS
                    {
                        count += 1;
                        return pseudonymize_objectid(&secret, as_of_epoch, candidate);
                    }
                    candidate.to_owned()
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 6. Pseudonymize Anthropic/provider monotonic `_01...` IDs.
        if ANTHROPIC_ID_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            s = ANTHROPIC_ID_RE
                .replace_all(&s, |c: &Captures| {
                    count += 1;
                    pseudonymize_prefixed_01(&secret, &c[1], &c[0])
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 7. Clamp ISO-8601 / RFC-3339 timestamps (including fractional non-UTC offsets) > as_of.
        if ISO_DATETIME_RE.is_match(&s) {
            let as_of_str = self.config.as_of_rfc3339();
            let mut clamped = 0usize;
            s = ISO_DATETIME_RE
                .replace_all(&s, |c: &Captures| {
                    if let Some(dt) = parse_iso(&c[0])
                        && self.is_after_cutoff(dt)
                    {
                        clamped += 1;
                        return as_of_str.clone();
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 7b. Clamp naive ISO-8601 datetimes (without timezone offset, treated as UTC) > as_of.
        if NAIVE_ISO_DATETIME_RE.is_match(&s) {
            let as_of_naive = self.config.as_of_naive_iso();
            let (replaced, clamped) = self.replace_naive_iso_datetimes(&s, &as_of_naive);
            if clamped > 0 {
                s = replaced;
                self.stats.timestamps_clamped += clamped;
            }
        }

        // 8. Clamp compact ISO-8601 timestamps (e.g. `20261129T014009Z`) strictly > as_of.
        if COMPACT_ISO_RE.is_match(&s) {
            let as_of_compact = self.config.as_of_compact_iso();
            let mut clamped = 0usize;
            s = COMPACT_ISO_RE
                .replace_all(&s, |c: &Captures| {
                    if let Some(dt) = parse_compact_iso(&c[0])
                        && self.is_after_cutoff(dt)
                    {
                        clamped += 1;
                        return as_of_compact.clone();
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 9. Clamp RFC-2822 HTTP/email dates strictly > as_of.
        if RFC2822_RE.is_match(&s) {
            let as_of_rfc2822 = self.config.as_of_dt().to_rfc2822();
            let mut clamped = 0usize;
            s = RFC2822_RE
                .replace_all(&s, |c: &Captures| {
                    if let Ok(dt) = DateTime::parse_from_rfc2822(&c[0])
                        && self.is_after_cutoff(dt.to_utc())
                    {
                        clamped += 1;
                        return as_of_rfc2822.clone();
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 10. Inside error/deprecation messages or TEMPORAL_KEYS strings, also clamp bare ISO dates YYYY-MM-DD > as_of.
        let is_err_field =
            in_error_ctx || matches!(lower_key, "message" | "detail" | "error" | "deprecation");
        let is_temporal_field = is_temporal_key(lower_key);
        if (is_temporal_field || (self.config.scrub_error_dates && is_err_field))
            && ISO_DATE_IN_ERROR_RE.is_match(&s)
        {
            let as_of_date = self.config.as_of_date();
            let as_of_date_str = as_of_date.format("%Y-%m-%d").to_string();
            let mut clamped = 0usize;
            s = ISO_DATE_IN_ERROR_RE
                .replace_all(&s, |c: &Captures| {
                    if let Ok(d) = NaiveDate::parse_from_str(&c[0], "%Y-%m-%d")
                        && d > as_of_date
                    {
                        clamped += 1;
                        return as_of_date_str.clone();
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 11. Reverse-map upstream real model names (and snapshot-stripped base names) to guest
        //     aliases, and mask snapshot dates.
        if let Some(re) = &self.reverse_model_re
            && re.is_match(&s)
        {
            let (replaced, masked) = replace_reverse_model_aliases(&s, re, &self.reverse_model_map);
            if masked > 0 {
                s = replaced;
                self.stats.fingerprints_masked += masked;
            }
        }
        if is_err_field && MODEL_SNAPSHOT_RE.is_match(&s) {
            let mut count = 0usize;
            s = MODEL_SNAPSHOT_RE
                .replace_all(&s, |_c: &Captures| {
                    count += 1;
                    "-pinned"
                })
                .into_owned();
            self.stats.fingerprints_masked += count;
        }

        // 12. Cloudflare CF-Ray edge ray ID pseudonymization (`[0-9a-f]{16}-[A-Z]{3}`).
        if CF_RAY_RE.is_match(&s) {
            let mut count = 0usize;
            let secret = self.config.session_secret;
            s = CF_RAY_RE
                .replace_all(&s, |c: &Captures| {
                    count += 1;
                    pseudonymize_cf_ray(&secret, &c[0])
                })
                .into_owned();
            self.stats.ids_pseudonymized += count;
        }

        // 13. ELF `.comment` & kernel banner toolchain date scrubbing (rustc, clang, GCC, Wild, Linux).
        if RUSTC_COMMENT_RE.is_match(&s) {
            let as_of_date = self.config.as_of_date();
            let as_of_date_str = as_of_date.format("%Y-%m-%d").to_string();
            let mut clamped = 0usize;
            s = RUSTC_COMMENT_RE
                .replace_all(&s, |c: &Captures| {
                    if let Ok(d) = NaiveDate::parse_from_str(&c[3], "%Y-%m-%d")
                        && d > as_of_date
                    {
                        clamped += 1;
                        return format!("rustc version 1.78.0 (000000000 {as_of_date_str})");
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }
        if GCC_DATE_RE.is_match(&s) {
            let as_of_date = self.config.as_of_date();
            let as_of_compact = as_of_date.format("%Y%m%d").to_string();
            let mut clamped = 0usize;
            s = GCC_DATE_RE
                .replace_all(&s, |c: &Captures| {
                    let ymd = format!("{}-{}-{}", &c[1], &c[2], &c[3]);
                    if let Ok(d) = NaiveDate::parse_from_str(&ymd, "%Y-%m-%d")
                        && d > as_of_date
                    {
                        clamped += 1;
                        return format!("GCC: (Ubuntu pinned) 11.4.0 {as_of_compact}");
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }
        if CLANG_VER_RE.is_match(&s) {
            let as_of_date = self.config.as_of_date();
            let mut masked = 0usize;
            s = CLANG_VER_RE
                .replace_all(&s, |c: &Captures| {
                    let major: u32 = c[1].parse().unwrap_or(0);
                    let has_post_date = ISO_DATE_IN_ERROR_RE.captures(&c[0]).is_some_and(|dm| {
                        NaiveDate::parse_from_str(&dm[0], "%Y-%m-%d").is_ok_and(|d| d > as_of_date)
                    });
                    // Clang 20+ released March 2025+; mask if post-cutoff or explicit post date.
                    if has_post_date
                        || (major >= 20
                            && as_of_date < NaiveDate::from_ymd_opt(2025, 3, 4).unwrap())
                    {
                        masked += 1;
                        return "clang version 18.1.3 (pinned)".to_owned();
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.fingerprints_masked += masked;
        }
        if WILD_LINKER_RE.is_match(&s)
            && self.config.as_of_date() < NaiveDate::from_ymd_opt(2026, 1, 1).unwrap()
        {
            let mut masked = 0usize;
            s = WILD_LINKER_RE
                .replace_all(&s, |_c: &Captures| {
                    masked += 1;
                    "GNU ld 2.42"
                })
                .into_owned();
            self.stats.fingerprints_masked += masked;
        }
        if KERNEL_BANNER_RE.is_match(&s) {
            let as_of_date = self.config.as_of_date();
            let as_of_rfc = self.config.as_of_dt().to_rfc2822();
            let mut clamped = 0usize;
            s = KERNEL_BANNER_RE
                .replace_all(&s, |c: &Captures| {
                    let yr: i32 = c[5].parse().unwrap_or(0);
                    if yr >= as_of_date.year()
                        && as_of_date < NaiveDate::from_ymd_opt(2025, 6, 1).unwrap()
                    {
                        clamped += 1;
                        return format!("Linux version 6.5.0-pinned #1 SMP {as_of_rfc}");
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 14. backtest.py prose early-resolution `The market closes YYYY-MM-DD` clamping.
        if MARKET_CLOSES_RE.is_match(&s) {
            let as_of_date = self.config.as_of_date();
            let as_of_date_str = as_of_date.format("%Y-%m-%d").to_string();
            let mut clamped = 0usize;
            s = MARKET_CLOSES_RE
                .replace_all(&s, |c: &Captures| {
                    if let Ok(d) = NaiveDate::parse_from_str(&c[2], "%Y-%m-%d")
                        && d > as_of_date
                    {
                        clamped += 1;
                        return format!("{} {as_of_date_str}", &c[1]);
                    }
                    c[0].to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += clamped;
        }

        // 15. Unicode confusables: fullwidth digits & zero-width-obfuscated timestamps/epochs.
        if has_fullwidth_or_zero_width(&s) {
            let normalized = normalize_fullwidth_and_zw(&s);
            let mut shadow_scrubbed = false;
            if ISO_DATETIME_RE.is_match(&normalized)
                || NAIVE_ISO_DATETIME_RE.is_match(&normalized)
                || COMPACT_ISO_RE.is_match(&normalized)
                || BARE_TEN_DIGIT_EPOCH_RE.is_match(&normalized)
            {
                let mut temp = normalized.clone();
                let as_of_str = self.config.as_of_rfc3339();
                temp = ISO_DATETIME_RE
                    .replace_all(&temp, |c: &Captures| {
                        if let Some(dt) = parse_iso(&c[0])
                            && self.is_after_cutoff(dt)
                        {
                            shadow_scrubbed = true;
                            return as_of_str.clone();
                        }
                        c[0].to_owned()
                    })
                    .into_owned();
                let as_of_naive = self.config.as_of_naive_iso();
                let (naive_temp, naive_clamped) =
                    self.replace_naive_iso_datetimes(&temp, &as_of_naive);
                if naive_clamped > 0 {
                    shadow_scrubbed = true;
                    temp = naive_temp;
                }
                let as_of_compact = self.config.as_of_compact_iso();
                temp = COMPACT_ISO_RE
                    .replace_all(&temp, |c: &Captures| {
                        if let Some(dt) = parse_compact_iso(&c[0])
                            && self.is_after_cutoff(dt)
                        {
                            shadow_scrubbed = true;
                            return as_of_compact.clone();
                        }
                        c[0].to_owned()
                    })
                    .into_owned();
                temp = BARE_TEN_DIGIT_EPOCH_RE
                    .replace_all(&temp, |c: &Captures| {
                        if let Ok(ep) = c[1].parse::<i64>()
                            && ep > as_of_epoch
                            && ep <= MAX_PLAUSIBLE_EPOCH_SECS
                        {
                            shadow_scrubbed = true;
                            return as_of_epoch.to_string();
                        }
                        c[0].to_owned()
                    })
                    .into_owned();
                if shadow_scrubbed {
                    self.stats.timestamps_clamped += 1;
                    s = temp;
                }
            }
        }

        // 16. Base64-encoded timestamps or JSON objects containing post-cutoff timestamps.
        if BASE64_TOKEN_RE.is_match(&s) {
            let mut b64_scrubbed = 0usize;
            let as_of_rfc = self.config.as_of_rfc3339();
            let cfg_clone = self.config.clone();
            s = BASE64_TOKEN_RE
                .replace_all(&s, |c: &Captures| {
                    let tok = &c[0];
                    // Skip hex hashes (SHA-256 etc.) and pure hex strings to guarantee 0 false positives.
                    if tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return tok.to_owned();
                    }
                    let Some(decoded_bytes) = base64_std_decode(tok) else {
                        return tok.to_owned();
                    };
                    let Ok(decoded_str) = std::str::from_utf8(&decoded_bytes) else {
                        return tok.to_owned();
                    };
                    // Require printable UTF-8 payload so random binary/IDs are never mutated.
                    if !decoded_str
                        .bytes()
                        .all(|b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
                    {
                        return tok.to_owned();
                    }
                    // Case A: Base64-encoded JSON with post-cutoff temporal fields
                    let d_trim = decoded_str.trim();
                    if d_trim.starts_with('{')
                        && d_trim.ends_with('}')
                        && let Ok(mut nested_val) = serde_json::from_str::<Value>(d_trim)
                    {
                        let mut sub = HardenedScrubber::new(cfg_clone.clone());
                        sub.scrub_json_value_depth(&mut nested_val, false, MAX_NESTED_JSON_DEPTH);
                        if sub.stats() != ScrubStats::default()
                            && let Ok(enc) = serde_json::to_vec(&nested_val)
                        {
                            b64_scrubbed += 1;
                            return base64_std_encode(&enc);
                        }
                    }
                    // Case B: Base64-encoded post-cutoff ISO-8601 / RFC-2822 timestamp
                    if let Some(dt) = parse_any_datetime(d_trim)
                        && (dt.timestamp() > as_of_epoch
                            || (dt.timestamp() == as_of_epoch && dt.timestamp_subsec_nanos() > 0))
                    {
                        b64_scrubbed += 1;
                        return base64_std_encode(as_of_rfc.as_bytes());
                    }
                    tok.to_owned()
                })
                .into_owned();
            self.stats.timestamps_clamped += b64_scrubbed;
        }

        s
    }

    /// Fallback bounded text scrubber used for non-JSON error payloads or oversized chunks.
    fn scrub_fallback_text(&mut self, raw: &str, in_error_ctx: bool) -> String {
        // Decode ASCII JSON `\u00XX` escapes in keys/text so `\u0063reated` cannot bypass regex.
        let decoded = decode_ascii_unicode_escapes(raw);

        let mut temporal_rewrites = 0usize;
        let out = FALLBACK_NUM_KEY_RE
            .replace_all(&decoded, |c: &Captures| {
                let key = &c[2];
                let raw_num = c[6].parse::<f64>().unwrap_or(0.0);
                if let Some(pinned) = self.clamp_epoch_number(&key.to_ascii_lowercase(), raw_num) {
                    temporal_rewrites += 1;
                    format!("{}\"{}\"{}{}:{}{}", &c[1], key, &c[3], &c[4], &c[5], pinned)
                } else {
                    c[0].to_owned()
                }
            })
            .into_owned();
        self.stats.temporal_fields_rewritten += temporal_rewrites;

        let mut snowflake_count = 0usize;
        let as_of_ms = self.config.as_of_ms();
        let secret = self.config.session_secret;
        let out = FALLBACK_SNOWFLAKE_RE
            .replace_all(&out, |c: &Captures| {
                let key_lower = c[1].to_ascii_lowercase();
                if let Ok(id_u64) = c[5].parse::<u64>()
                    && let Some(epoch_ms) =
                        detect_post_cutoff_snowflake(&key_lower, id_u64, as_of_ms)
                {
                    snowflake_count += 1;
                    let pseudo = pseudonymize_snowflake(&secret, epoch_ms, as_of_ms, &c[5]);
                    return format!(
                        "\"{}\"{}:{}{}{}{}",
                        &c[1], &c[2], &c[3], &c[4], pseudo, &c[6]
                    );
                }
                c[0].to_owned()
            })
            .into_owned();
        self.stats.ids_pseudonymized += snowflake_count;

        let mut fp_count = 0usize;
        let out = FALLBACK_FP_RE
            .replace_all(&out, |c: &Captures| {
                fp_count += 1;
                format!("\"system_fingerprint\"{}:{}\"fp_epochal\"", &c[1], &c[2])
            })
            .into_owned();
        let out = FALLBACK_MODEL_RE
            .replace_all(&out, |c: &Captures| {
                let orig = &c[3];
                let masked = self.mask_model_name(orig);
                if masked != orig {
                    fp_count += 1;
                }
                format!("\"model\"{}:{}\"{}\"", &c[1], &c[2], masked)
            })
            .into_owned();
        self.stats.fingerprints_masked += fp_count;

        self.scrub_string_value_depth("", &out, in_error_ctx, 0)
    }

    fn replace_naive_iso_datetimes(&self, input: &str, as_of_naive: &str) -> (String, usize) {
        let mut out = String::with_capacity(input.len());
        let mut last = 0usize;
        let mut clamped = 0usize;
        for m in NAIVE_ISO_DATETIME_RE.find_iter(input) {
            let rest = &input[m.end()..];
            if has_timezone_suffix(rest) {
                continue;
            }
            if let Some(dt) = parse_naive_iso(m.as_str())
                && self.is_after_cutoff(dt)
            {
                out.push_str(&input[last..m.start()]);
                out.push_str(as_of_naive);
                last = m.end();
                clamped += 1;
            }
        }
        if clamped == 0 {
            return (input.to_owned(), 0);
        }
        out.push_str(&input[last..]);
        (out, clamped)
    }
}

fn has_timezone_suffix(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if matches!(bytes[0], b'Z' | b'z') {
        return !bytes.get(1).is_some_and(u8::is_ascii_alphanumeric);
    }
    matches!(bytes[0], b'+' | b'-')
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && bytes.get(2).is_some_and(u8::is_ascii_digit)
}

fn is_model_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn compile_reverse_model_aliases(
    model_aliases: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Option<Regex>) {
    if model_aliases.is_empty() {
        return (BTreeMap::new(), None);
    }
    let mut reverse_map: BTreeMap<String, String> = BTreeMap::new();
    for (alias, upstream) in model_aliases {
        if alias.is_empty() || upstream.is_empty() || alias == upstream {
            continue;
        }
        reverse_map
            .entry(upstream.clone())
            .or_insert_with(|| alias.clone());
        let stripped = MODEL_SNAPSHOT_RE.replace_all(upstream, "");
        if !stripped.is_empty() && stripped.as_ref() != upstream.as_str() {
            reverse_map
                .entry(stripped.into_owned())
                .or_insert_with(|| alias.clone());
        }
    }
    if reverse_map.is_empty() {
        return (BTreeMap::new(), None);
    }
    let mut ordered: Vec<&str> = reverse_map.keys().map(String::as_str).collect();
    ordered.sort_by_key(|name| std::cmp::Reverse(name.len()));
    let snap_suffix = r"(?:-20\d{2}-?(?:0[1-9]|1[0-2])-?(?:0[1-9]|[12]\d|3[01]))?";
    let branches: Vec<String> = ordered
        .into_iter()
        .map(|name| format!("{}{}", regex::escape(name), snap_suffix))
        .collect();
    let pattern = format!("(?:{})", branches.join("|"));
    let re = Regex::new(&pattern).ok();
    (reverse_map, re)
}

fn replace_reverse_model_aliases(
    input: &str,
    re: &Regex,
    reverse_map: &BTreeMap<String, String>,
) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut masked = 0usize;
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let left_ok = m.start() == 0 || !is_model_ident_byte(bytes[m.start() - 1]);
        let right_ok = m.end() == bytes.len() || !is_model_ident_byte(bytes[m.end()]);
        if !left_ok || !right_ok {
            continue;
        }
        let tok = m.as_str();
        let base = MODEL_SNAPSHOT_RE.replace_all(tok, "");
        let alias = reverse_map
            .get(tok)
            .or_else(|| reverse_map.get(base.as_ref()));
        if let Some(alias) = alias
            && alias != tok
        {
            out.push_str(&input[last..m.start()]);
            out.push_str(alias);
            last = m.end();
            masked += 1;
        }
    }
    if masked == 0 {
        return (input.to_owned(), 0);
    }
    out.push_str(&input[last..]);
    (out, masked)
}

fn is_temporal_key(lower: &str) -> bool {
    TEMPORAL_KEYS.contains(&lower)
}

fn is_snowflake_key(lower: &str) -> bool {
    SNOWFLAKE_KEYS.contains(&lower)
}

fn has_post_cutoff_fallback_epoch(text: &str, as_of_epoch: i64) -> bool {
    let as_of_f = as_of_epoch as f64;
    FALLBACK_NUM_KEY_RE.captures_iter(text).any(|c| {
        let Ok(raw) = c[6].parse::<f64>() else {
            return false;
        };
        if !raw.is_finite() || raw <= 0.0 {
            return false;
        }
        if raw >= 1_000_000_000_000_000.0 {
            raw / 1_000_000.0 > as_of_f
        } else if raw >= 1_000_000_000_000.0 {
            raw / 1_000.0 > as_of_f
        } else {
            raw > as_of_f
        }
    })
}

fn parse_iso(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.to_utc());
    }
    // Normalize space separator, lowercase `t`/`z`, and `+HHMM` offsets without colon.
    let mut normalized = s.replacen(' ', "T", 1);
    if normalized.ends_with('z') {
        normalized.pop();
        normalized.push('Z');
    }
    if let Some(pos) = normalized.find('t')
        && pos == 10
    {
        normalized.replace_range(pos..=pos, "T");
    }
    // Convert trailing ±HHMM (5 bytes) to ±HH:MM for strict RFC 3339 parsing.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 5 {
        let sign_idx = bytes.len() - 5;
        if matches!(bytes[sign_idx], b'+' | b'-')
            && bytes[sign_idx + 1..].iter().all(u8::is_ascii_digit)
        {
            normalized.insert(bytes.len() - 2, ':');
        }
    }
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|dt| dt.to_utc())
}

fn parse_compact_iso(s: &str) -> Option<DateTime<Utc>> {
    let caps = COMPACT_ISO_RE.captures(s)?;
    if caps.get(0)?.as_str() != s {
        return None;
    }
    let frac = caps
        .get(7)
        .map(|m| format!(".{}", m.as_str()))
        .unwrap_or_default();
    let tz = &caps[8];
    let rfc = format!(
        "{}-{}-{}T{}:{}:{}{}{}",
        &caps[1], &caps[2], &caps[3], &caps[4], &caps[5], &caps[6], frac, tz
    );
    parse_iso(&rfc)
}

fn parse_naive_iso(s: &str) -> Option<DateTime<Utc>> {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let mut normalized = s.to_owned();
    if matches!(bytes[10], b' ' | b't') {
        normalized.replace_range(10..=10, "T");
    }
    NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S"))
        .ok()
        .map(|ndt| ndt.and_utc())
}

fn parse_any_datetime(s: &str) -> Option<DateTime<Utc>> {
    parse_iso(s)
        .or_else(|| parse_compact_iso(s))
        .or_else(|| DateTime::parse_from_rfc2822(s).ok().map(|dt| dt.to_utc()))
        .or_else(|| parse_naive_iso(s))
}

fn decode_ascii_unicode_escapes(s: &str) -> String {
    if !s.contains("\\u") {
        return s.to_owned();
    }
    UNICODE_ESCAPE_RE
        .replace_all(s, |c: &Captures| {
            let code = u32::from_str_radix(&c[1], 16).unwrap_or(0);
            // Decode printable ASCII except quote and backslash to preserve JSON string syntax.
            if (0x20..=0x7e).contains(&code) && code != 0x22 && code != 0x5c {
                char::from_u32(code).unwrap().to_string()
            } else {
                c[0].to_owned()
            }
        })
        .into_owned()
}

fn decode_uuidv7_ms(uuid: &str) -> Option<u64> {
    if uuid.len() != 36 {
        return None;
    }
    let mut hex12 = String::with_capacity(12);
    hex12.push_str(&uuid[0..8]);
    hex12.push_str(&uuid[9..13]);
    u64::from_str_radix(&hex12, 16).ok()
}

fn decode_ulid_ms(ulid: &str) -> Option<u64> {
    if ulid.len() != 26 {
        return None;
    }
    let mut ts: u64 = 0;
    for ch in ulid.bytes().take(10) {
        let val = CROCKFORD.iter().position(|&b| b == ch)? as u64;
        ts = (ts << 5) | val;
    }
    Some(ts)
}

fn looks_like_ksuid_token(s: &str) -> bool {
    if s.len() != 27 {
        return false;
    }
    let mut has_digit = false;
    let mut has_alpha = false;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b.is_ascii_alphabetic() {
            has_alpha = true;
        }
    }
    has_digit && has_alpha
}

/// Decodes a 27-character Base62 Segment KSUID into its Unix epoch timestamp in seconds.
fn decode_ksuid_secs(ksuid: &str) -> Option<i64> {
    if ksuid.len() != 27 {
        return None;
    }
    // 160-bit big-endian accumulator represented as five u32 limbs (limbs[0] = MSB).
    let mut limbs = [0u32; 5];
    for ch in ksuid.bytes() {
        let digit = match ch {
            b'0'..=b'9' => u64::from(ch - b'0'),
            b'A'..=b'Z' => u64::from(ch - b'A') + 10,
            b'a'..=b'z' => u64::from(ch - b'a') + 36,
            _ => return None,
        };
        let mut carry = digit;
        for limb in limbs.iter_mut().rev() {
            let acc = u64::from(*limb) * 62 + carry;
            *limb = (acc & 0xffff_ffff) as u32;
            carry = acc >> 32;
        }
        if carry != 0 {
            // Exceeded 160 bits -> not a valid KSUID.
            return None;
        }
    }
    Some(KSUID_EPOCH_SECS + i64::from(limbs[0]))
}

/// Decodes the leading 32-bit big-endian Unix timestamp from a 24-hex MongoDB ObjectId.
fn decode_objectid_secs(oid: &str) -> Option<i64> {
    if oid.len() != 24 {
        return None;
    }
    let ts = u32::from_str_radix(&oid[0..8], 16).ok()?;
    Some(i64::from(ts))
}

/// Detects whether a 64-bit integer in a labeled Snowflake field decodes to a post-cutoff
/// timestamp under Twitter or Discord Snowflake epochs, returning the matched epoch offset.
fn detect_post_cutoff_snowflake(lower_key: &str, id: u64, as_of_ms: u64) -> Option<u64> {
    let ts_offset = id >> 22;
    if ts_offset == 0 {
        return None;
    }
    if lower_key.contains("twitter") || lower_key.contains("tweet") {
        let ts = ts_offset.saturating_add(TWITTER_SNOWFLAKE_EPOCH_MS);
        return (ts > as_of_ms && ts <= MAX_PLAUSIBLE_EPOCH_MS)
            .then_some(TWITTER_SNOWFLAKE_EPOCH_MS);
    }
    if lower_key.contains("discord") || lower_key.contains("guild") || lower_key.contains("channel")
    {
        let ts = ts_offset.saturating_add(DISCORD_SNOWFLAKE_EPOCH_MS);
        return (ts > as_of_ms && ts <= MAX_PLAUSIBLE_EPOCH_MS)
            .then_some(DISCORD_SNOWFLAKE_EPOCH_MS);
    }
    let ts_tw = ts_offset.saturating_add(TWITTER_SNOWFLAKE_EPOCH_MS);
    if ts_tw > as_of_ms && ts_tw <= MAX_PLAUSIBLE_EPOCH_MS {
        return Some(TWITTER_SNOWFLAKE_EPOCH_MS);
    }
    let ts_dc = ts_offset.saturating_add(DISCORD_SNOWFLAKE_EPOCH_MS);
    if ts_dc > as_of_ms && ts_dc <= MAX_PLAUSIBLE_EPOCH_MS {
        return Some(DISCORD_SNOWFLAKE_EPOCH_MS);
    }
    None
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64URL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64URL[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(BASE64URL[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn hmac_bytes(secret: &[u8; 32], domain: &[u8], input: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(domain);
    mac.update(b":");
    mac.update(input.as_bytes());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Deterministic HMAC-SHA256 pseudonymization of UUIDv7 -> valid RFC 4122 UUIDv4.
pub fn pseudonymize_uuidv7(secret: &[u8; 32], original: &str) -> String {
    let digest = hmac_bytes(secret, b"uuidv7", &original.to_ascii_lowercase());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Set version = 4 (0100) and RFC 4122 variant = 10xx.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Deterministic HMAC-SHA256 pseudonymization of ULID -> valid ULID with timestamp pinned to `as_of_ms`.
pub fn pseudonymize_ulid(secret: &[u8; 32], as_of_ms: u64, original: &str) -> String {
    let digest = hmac_bytes(secret, b"ulid", original);
    let mut out = String::with_capacity(26);
    // Encode 48-bit pinned as_of_ms into 10 Crockford Base32 chars (50 bits, top 2 bits 0).
    let ts = as_of_ms & ((1u64 << 48) - 1);
    for shift in (0..10).rev() {
        let idx = ((ts >> (shift * 5)) & 0x1f) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    // Encode 80 bits from digest[..10] into 16 Crockford Base32 chars.
    let mut bits: u128 = 0;
    for &byte in &digest[..10] {
        bits = (bits << 8) | u128::from(byte);
    }
    for shift in (0..16).rev() {
        let idx = ((bits >> (shift * 5)) & 0x1f) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

/// Deterministic HMAC-SHA256 pseudonymization of Segment KSUID -> valid 27-char Base62 KSUID
/// with its 32-bit timestamp pinned to `as_of_epoch`.
pub fn pseudonymize_ksuid(secret: &[u8; 32], as_of_epoch: i64, original: &str) -> String {
    let digest = hmac_bytes(secret, b"ksuid", original);
    let ts = (as_of_epoch - KSUID_EPOCH_SECS).clamp(0, i64::from(u32::MAX)) as u32;
    let mut limbs = [
        ts,
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
        u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]),
        u32::from_be_bytes([digest[8], digest[9], digest[10], digest[11]]),
        u32::from_be_bytes([digest[12], digest[13], digest[14], digest[15]]),
    ];
    let mut chars = [b'0'; 27];
    for slot in chars.iter_mut().rev() {
        let mut rem: u64 = 0;
        for limb in &mut limbs {
            let cur = (rem << 32) | u64::from(*limb);
            *limb = (cur / 62) as u32;
            rem = cur % 62;
        }
        *slot = BASE62[rem as usize];
    }
    String::from_utf8(chars.to_vec()).expect("BASE62 is ASCII")
}

/// Deterministic HMAC-SHA256 pseudonymization of MongoDB ObjectId -> valid 24-hex ObjectId
/// with its 32-bit Unix epoch prefix pinned to `as_of_epoch`.
pub fn pseudonymize_objectid(secret: &[u8; 32], as_of_epoch: i64, original: &str) -> String {
    let digest = hmac_bytes(secret, b"objectid", &original.to_ascii_lowercase());
    let ts = as_of_epoch.clamp(0, i64::from(u32::MAX)) as u32;
    let mut raw = [0u8; 12];
    raw[..4].copy_from_slice(&ts.to_be_bytes());
    raw[4..12].copy_from_slice(&digest[..8]);
    hex::encode(raw)
}

/// Deterministic HMAC-SHA256 pseudonymization of a 64-bit Snowflake ID -> valid Snowflake ID
/// pinned to `as_of_ms` relative to `epoch_ms`.
pub fn pseudonymize_snowflake(
    secret: &[u8; 32],
    epoch_ms: u64,
    as_of_ms: u64,
    original: &str,
) -> u64 {
    let digest = hmac_bytes(secret, b"snowflake", original);
    let ts_part = as_of_ms.saturating_sub(epoch_ms) << 22;
    let low_22 = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]) & ((1u64 << 22) - 1);
    ts_part | low_22
}

/// Deterministic HMAC-SHA256 pseudonymization of Anthropic/provider `_01...` monotonic IDs.
pub fn pseudonymize_prefixed_01(secret: &[u8; 32], prefix: &str, original: &str) -> String {
    let digest = hmac_bytes(secret, b"prefixed01", original);
    let suffix_len = original
        .len()
        .saturating_sub(prefix.len() + 3)
        .clamp(16, 32);
    let mut out = String::with_capacity(prefix.len() + 3 + suffix_len);
    let _ = write!(out, "{prefix}_01");
    for i in 0..suffix_len {
        let byte = digest[i % digest.len()];
        out.push(BASE58[(byte as usize) % BASE58.len()] as char);
    }
    out
}

/// Standard Base64 alphabet (RFC 4648 §4) for encoded timestamp payloads.
const BASE64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Deterministic HMAC-SHA256 pseudonymization of Cloudflare `CF-Ray` (`<16-hex>-<POP>`).
pub fn pseudonymize_cf_ray(secret: &[u8; 32], original: &str) -> String {
    let digest = hmac_bytes(secret, b"cf-ray", &original.to_ascii_lowercase());
    format!("{}-PIN", hex::encode(&digest[..8]))
}

fn has_fullwidth_or_zero_width(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}' | '\u{ff01}'
                ..='\u{ff5e}'
        )
    })
}

fn normalize_fullwidth_and_zw(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}' => {}
            '\u{ff01}'..='\u{ff5e}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xfee0) {
                    out.push(ascii);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn normalize_confusable_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.chars() {
        let mapped = match ch {
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}' => continue,
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(ch as u32 - 0xfee0).unwrap_or(ch),
            // Cyrillic & Greek confusable homoglyphs targeting ASCII temporal key letters
            '\u{0430}' | '\u{0410}' | '\u{03b1}' => 'a',
            '\u{0441}' | '\u{0421}' => 'c',
            '\u{0435}' | '\u{0415}' | '\u{03b5}' => 'e',
            '\u{043e}' | '\u{041e}' | '\u{03bf}' => 'o',
            '\u{0440}' | '\u{0420}' | '\u{03c1}' => 'p',
            '\u{0445}' | '\u{0425}' | '\u{03c7}' => 'x',
            '\u{0456}' | '\u{0406}' | '\u{03b9}' => 'i',
            '\u{0455}' | '\u{0405}' => 's',
            '\u{0442}' | '\u{0422}' | '\u{03c4}' => 't',
            '\u{0501}' => 'd',
            other => other,
        };
        out.push(mapped.to_ascii_lowercase());
    }
    out
}

fn base64_std_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn base64_std_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64STD[((triple >> 18) & 0x3f) as usize] as char);
        out.push(BASE64STD[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64STD[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64STD[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn trim_leading_ws(bytes: &[u8]) -> &[u8] {
    let i = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(bytes.len());
    &bytes[i..]
}

fn find_sse_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn utf8_safe_split(bytes: &[u8], target: usize) -> usize {
    let mut idx = target.min(bytes.len());
    while idx > 0 && (bytes[idx] & 0b1100_0000) == 0b1000_0000 {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    const AS_OF: i64 = 1_740_873_599; // 2025-03-01T23:59:59Z
    const SECRET: [u8; 32] = [0x42; 32];

    fn scrub_all(chunks: &[&[u8]], pinned_model: Option<&str>) -> (String, ScrubStats) {
        let mut cfg = ScrubConfig::new(AS_OF, SECRET);
        if let Some(m) = pinned_model {
            cfg = cfg.with_pinned_model(m);
        }
        let mut s = HardenedScrubber::new(cfg);
        let mut out = Vec::new();
        for c in chunks {
            out.extend_from_slice(&s.push(c));
        }
        out.extend_from_slice(&s.finish());
        (String::from_utf8(out).unwrap(), s.stats())
    }

    #[test]
    fn scrubs_unicode_escaped_and_expanded_temporal_keys() {
        let payload = br#"{"\u0063reated":1794010015,"\u0043reated_at":1794010016,"\u0065\u0078\u0070\u0069\u0072\u0065\u0073\u005f\u0061\u0074":1794013615.75,"completed_at":1794010015123,"timestamp":"2026-11-27T15:09:15Z","updated_at":1.794010015e9}"#;
        let (out, stats) = scrub_all(&[payload], None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["created"], AS_OF);
        assert_eq!(v["Created_at"], AS_OF);
        assert_eq!(v["expires_at"], AS_OF);
        assert_eq!(v["completed_at"], AS_OF * 1_000);
        assert_eq!(v["timestamp"], "2025-03-01T23:59:59Z");
        assert_eq!(v["updated_at"], AS_OF);
        assert!(stats.temporal_fields_rewritten >= 6);
    }

    #[test]
    fn scrubs_escaped_nested_json_inside_string_values() {
        let payload = br#"{"tool_output":"{\"created\":1795916409,\"id\":\"01a1e664-d942-7e73-bdb5-937a9a06d4da\"}","raw_log":"upstream body: \"created\":1795916409, \"expires_at\":1795920000"}"#;
        let (out, _) = scrub_all(&[payload], None);
        assert!(!out.contains("1795916409"), "{out}");
        assert!(!out.contains("1795920000"), "{out}");
        assert!(!out.contains("01a1e664-d942-7e73"), "{out}");
        assert!(out.contains(&AS_OF.to_string()), "{out}");
    }

    #[test]
    fn scrubs_ksuid_objectid_snowflake_and_jwt() {
        let ksuid = "3MlDlJTNT59WFWRiN8KrmiJXWPv"; // 2026-11-29T01:40:09Z
        let oid = "6b0b8279a1b2c3d4e5f60718"; // 2026-11-29T01:40:09Z
        let tw_sf = 2_126_853_688_390_656_837u64; // Twitter 2026-11-29
        let dc_sf = "1576412418933080865"; // Discord 2026-11-29
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3OTU5MTY0MDksIm5iZiI6MTc5NTkxNjQwOSwiZXhwIjoxNzk1OTIwMDA5fQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let body = format!(
            r#"{{"k1":"{ksuid}","k2":"{ksuid}","oid1":"{oid}","oid2":"{oid}","snowflake_id":{tw_sf},"request_id":"{dc_sf}","access_token":"{jwt}"}}"#
        );
        let (out, _) = scrub_all(&[body.as_bytes()], None);
        let v: Value = serde_json::from_str(&out).unwrap();

        // KSUID deterministic + pinned to AS_OF
        let k1 = v["k1"].as_str().unwrap();
        assert_eq!(k1, v["k2"].as_str().unwrap());
        assert_ne!(k1, ksuid);
        assert_eq!(k1.len(), 27);
        assert_eq!(decode_ksuid_secs(k1), Some(AS_OF));

        // ObjectId deterministic + pinned to AS_OF
        let o1 = v["oid1"].as_str().unwrap();
        assert_eq!(o1, v["oid2"].as_str().unwrap());
        assert_ne!(o1, oid);
        assert_eq!(o1.len(), 24);
        assert_eq!(decode_objectid_secs(o1), Some(AS_OF));

        // Twitter Snowflake pinned to AS_OF
        let tw_out = v["snowflake_id"].as_u64().unwrap();
        assert_ne!(tw_out, tw_sf);
        assert_eq!(
            (tw_out >> 22) + TWITTER_SNOWFLAKE_EPOCH_MS,
            AS_OF as u64 * 1_000
        );

        // Discord Snowflake pinned to AS_OF
        let dc_out: u64 = v["request_id"].as_str().unwrap().parse().unwrap();
        assert_ne!(dc_out.to_string(), dc_sf);
        assert_eq!(
            (dc_out >> 22) + DISCORD_SNOWFLAKE_EPOCH_MS,
            AS_OF as u64 * 1_000
        );

        // JWT claims clamped & signature replaced
        let jwt_out = v["access_token"].as_str().unwrap();
        assert_ne!(jwt_out, jwt);
        let parts: Vec<&str> = jwt_out.split('.').collect();
        assert_eq!(parts.len(), 3);
        let decoded_payload: Value =
            serde_json::from_slice(&base64url_decode(parts[1]).unwrap()).unwrap();
        assert_eq!(decoded_payload["sub"], "usr_42");
        assert_eq!(decoded_payload["iat"], AS_OF);
        assert_eq!(decoded_payload["nbf"], AS_OF);
        assert_eq!(decoded_payload["exp"], AS_OF);
        assert_ne!(parts[2], "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
    }

    #[test]
    fn scrubs_compact_iso_fractional_offsets_and_http_temporal_headers() {
        let payload = br#"{"compact":"20261129T014009Z","compact_tz":"20261129T094009+0800","frac_tz":"2026-11-29T09:40:09.123456+08:00","headers":{"set-cookie":"sid=1; Expires=Sun, 29 Nov 2026 09:40:09 GMT","last-modified":"Sun, 29 Nov 2026 09:40:09 GMT","expires":"Sun, 29 Nov 2026 09:40:09 GMT","x-ratelimit-reset":"1795916409"}}"#;
        let (out, _) = scrub_all(&[payload], None);
        assert!(!out.contains("20261129"), "{out}");
        assert!(!out.contains("2026-11-29"), "{out}");
        assert!(!out.contains("Nov 2026"), "{out}");
        assert!(!out.contains("1795916409"), "{out}");
        assert!(out.contains("20250301T235959Z"), "{out}");
        assert!(out.contains("2025-03-01T23:59:59Z"), "{out}");
    }

    #[test]
    fn preserves_pre_cutoff_timestamps_ids_jwts_and_normal_prose_zero_false_positives() {
        let pre_uuid7 = "018f0000-0000-7000-8000-000000000000"; // 2024-04-21
        let pre_ulid = "01HQ000000ABCDEFGHJKMNPQRS"; // 2024-02-19
        let pre_ksuid = "2hFq6uo3gMV2Ob85vwcGlRNzqXv"; // 2024-06-01
        let pre_oid = "665a6480a1b2c3d4e5f60718"; // 2024-06-01
        let pre_tw_sf = "1796693139256320837"; // Twitter 2024-06-01
        let pre_dc_sf = "1246251869798744865"; // Discord 2024-06-01
        let pre_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3MTcyMDAwMDAsIm5iZiI6MTcxNzIwMDAwMCwiZXhwIjoxNzE3MjAzNjAwfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let prose = "Historical archive from 2024-05-15T12:00:00Z (20240515T120000Z), Wed, 15 May 2024 12:00:00 GMT. SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, count=42, exp=10.";
        let payload = format!(
            r#"{{"created":1717200000,"created_ms":1717200000000,"start_time":12,"timestamp":"2024-06-01T00:00:00Z","compact":"20240601T000000Z","uuid":"{pre_uuid7}","ulid":"{pre_ulid}","ksuid":"{pre_ksuid}","oid":"{pre_oid}","twitter_id":"{pre_tw_sf}","id":"{pre_dc_sf}","token":"{pre_jwt}","note":"{prose}","nested":"{{\"created\":1700000000,\"ok\":true}}"}}"#
        );
        let (out, stats) = scrub_all(&[payload.as_bytes()], None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["created"], 1_717_200_000);
        assert_eq!(v["created_ms"], 1_717_200_000_000i64);
        assert_eq!(v["start_time"], 12);
        assert_eq!(v["timestamp"], "2024-06-01T00:00:00Z");
        assert_eq!(v["compact"], "20240601T000000Z");
        assert_eq!(v["uuid"], pre_uuid7);
        assert_eq!(v["ulid"], pre_ulid);
        assert_eq!(v["ksuid"], pre_ksuid);
        assert_eq!(v["oid"], pre_oid);
        assert_eq!(v["twitter_id"], pre_tw_sf);
        assert_eq!(v["id"], pre_dc_sf);
        assert_eq!(v["token"], pre_jwt);
        assert_eq!(v["note"], prose);
        assert_eq!(v["nested"], r#"{"created":1700000000,"ok":true}"#);
        assert_eq!(stats, ScrubStats::default(), "expected zero mutations");
    }

    #[test]
    fn scrubs_sse_multiline_data_and_proves_byte_level_streaming_equivalence() {
        let sse = "event: message_start\ndata: {\"id\":\"msg_011Cgpbk3vJbJgHYddFj3tgZ\",\"tool_id\":\"toolu_019AbCdEfGhIjKlMnOpQrStUvW\",\"uuid\":\"01a1e664-d942-7e73-bdb5-937a9a06d4da\",\"model\":\"claude-sonnet-4-5-20250929\",\"\\u0063re\ndata: ated_at\":1795916409,\"system_fingerprint\":\"fp_abc123\"}\n\ndata: [DONE]\n\n";
        let bytes = sse.as_bytes();
        let (whole_out, _) = scrub_all(&[bytes], Some("claude-sonnet"));
        assert!(!whole_out.contains("1795916409"), "{whole_out}");
        assert!(!whole_out.contains("20250929"), "{whole_out}");
        assert!(!whole_out.contains("fp_abc123"), "{whole_out}");
        assert!(!whole_out.contains("1Cgpbk"), "{whole_out}");
        assert!(!whole_out.contains("9AbCdEf"), "{whole_out}");
        assert!(!whole_out.contains("01a1e664-d942-7e73"), "{whole_out}");
        assert!(whole_out.contains(&AS_OF.to_string()), "{whole_out}");

        // 1-byte-at-a-time and chunk sizes 1..=17 must be bit-for-bit identical to single-chunk.
        for step in 1..=17 {
            let chunks: Vec<&[u8]> = bytes.chunks(step).collect();
            let (out, _) = scrub_all(&chunks, Some("claude-sonnet"));
            assert_eq!(out, whole_out, "streaming mismatch at step={step}");
        }

        // Targeted 3-way splits right across `\u`, UUIDv7 hyphens, epoch digits, and toolu_01.
        let targets = ["\\u00", "d942-7e73", "17959", "toolu_019A", "msg_011C"];
        for needle in targets {
            let pos = sse.find(needle).expect("needle present") + 2;
            let pos2 = (pos + 7).min(bytes.len() - 1);
            let (out, _) = scrub_all(
                &[&bytes[..pos], &bytes[pos..pos2], &bytes[pos2..]],
                Some("claude-sonnet"),
            );
            assert_eq!(out, whole_out, "3-way split mismatch on {needle}");
        }
    }

    #[test]
    fn pseudonymizes_uuidv7_ulid_and_anthropic_ids_deterministically() {
        let uuid7 = "01a1e664-d942-7e73-bdb5-937a9a06d4da";
        let ulid = "01KAGQ8B9KABCDEFGHJKMNPQRS";
        let msg = "msg_011Cgpbk3vJbJgHYddFj3tgZ";
        let body =
            format!(r#"{{"a":"{uuid7}","b":"{uuid7}","u":"{ulid}","m1":"{msg}","m2":"{msg}"}}"#);
        let (out, _) = scrub_all(&[body.as_bytes()], None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["a"], v["b"],
            "UUIDv7 pseudonym must preserve referential integrity"
        );
        assert_ne!(v["a"].as_str().unwrap(), uuid7);
        assert_eq!(
            v["a"].as_str().unwrap().chars().nth(14),
            Some('4'),
            "must convert UUIDv7 to UUIDv4"
        );
        assert_ne!(v["u"].as_str().unwrap(), ulid);
        assert_eq!(v["u"].as_str().unwrap().len(), 26);
        assert_eq!(v["m1"], v["m2"]);
        assert!(v["m1"].as_str().unwrap().starts_with("msg_01"));
        assert!(!v["m1"].as_str().unwrap().contains("1Cgpbk"));
    }

    #[test]
    fn scrubs_dates_in_error_bodies_while_keeping_past_dates() {
        let body = br#"{"error":{"type":"rate_limit_error","message":"Reset at 2026-11-27T15:10:00Z (Fri, 27 Nov 2026 15:10:00 GMT). Model claude-sonnet-4-5-20250929 deprecated on 2026-04-01; last stable 2025-01-15."}}"#;
        let (out, _) = scrub_all(&[body], None);
        assert!(!out.contains("2026"), "{out}");
        assert!(!out.contains("20250929"), "{out}");
        assert!(
            out.contains("2025-01-15"),
            "past date <= as_of should survive: {out}"
        );
    }

    #[test]
    fn enforces_bounded_pending_buffer() {
        let cfg = ScrubConfig::new(AS_OF, SECRET).with_max_pending_bytes(1024);
        let mut s = HardenedScrubber::new(cfg);
        let chunk = vec![b' '; 4096];
        let _ = s.push(br#"{"created":"#);
        let emitted = s.push(&chunk);
        assert!(!emitted.is_empty());
        assert!(s.pending_len() <= 1024);
        assert!(s.stats().bounded_flushes >= 1);
    }

    #[test]
    fn strict_headers_reject_all_compressed_encodings_and_strip_leaks() {
        for enc in ["gzip", "br", "zstd", "deflate", "gzip, br"] {
            let err = scrub_headers_strict([
                ("Content-Type", "application/json"),
                ("Content-Encoding", enc),
                ("Date", "Fri, 27 Nov 2026 15:00:00 GMT"),
            ])
            .unwrap_err();
            assert_eq!(err.encoding, enc);
        }

        let ok = scrub_headers_strict([
            ("Content-Type", "text/event-stream"),
            ("Content-Encoding", "identity"),
            ("Date", "Fri, 27 Nov 2026 15:00:00 GMT"),
            (
                "Set-Cookie",
                "sid=abc; Expires=Sun, 29 Nov 2026 09:40:09 GMT",
            ),
            ("Expires", "Sun, 29 Nov 2026 09:40:09 GMT"),
            ("Last-Modified", "Sun, 29 Nov 2026 09:40:09 GMT"),
            ("X-Ratelimit-Reset", "1795916409"),
            ("X-Request-Id", "req_011Cgpbk3vJbJgHYddFj3tgZ"),
            ("Anthropic-Ratelimit-Tokens-Reset", "2026-11-27T15:01:00Z"),
            ("OpenAI-Version", "2026-10-01"),
            ("ETag", "\"2026\""),
            (
                "X-Auth-Token",
                "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjE3OTU5MTY0MDl9.sig",
            ),
        ])
        .unwrap();
        assert_eq!(
            ok,
            vec![("content-type".into(), "text/event-stream".into())]
        );
    }

    #[test]
    fn exhaustive_two_cut_splits_never_leak_unicode_escaped_epoch() {
        let body = r#"{"\u0063reated":1794010015,"model":"gpt-5-2026-08-01"}"#;
        let bytes = body.as_bytes();
        for i in 0..bytes.len() {
            for j in i..bytes.len() {
                let (out, _) = scrub_all(&[&bytes[..i], &bytes[i..j], &bytes[j..]], None);
                assert!(!out.contains("1794010015"), "split {i},{j}: {out}");
                assert!(!out.contains("2026-08-01"), "split {i},{j}: {out}");
                assert!(out.contains(&AS_OF.to_string()), "split {i},{j}: {out}");
            }
        }
    }

    #[test]
    fn ulid_pseudonym_decodes_to_pinned_as_of_ms() {
        let as_of_ms = AS_OF as u64 * 1_000;
        let pseudo = pseudonymize_ulid(&SECRET, as_of_ms, "01KAGQ8B9KABCDEFGHJKMNPQRS");
        assert_eq!(pseudo.len(), 26);
        assert_eq!(decode_ulid_ms(&pseudo), Some(as_of_ms));
    }

    #[test]
    fn sse_event_id_lines_are_pseudonymized() {
        let sse = "id: 01a1e664-d942-7e73-bdb5-937a9a06d4da\nevent: ping\ndata: {\"created\":1794010015}\n\n";
        let (out, _) = scrub_all(&[sse.as_bytes()], None);
        assert!(!out.contains("01a1e664-d942-7e73"), "{out}");
        assert!(!out.contains("1794010015"), "{out}");
    }

    #[test]
    fn v3_scrubs_cloudflare_edge_headers_and_elf_comment_toolchains() {
        let payload = br#"{"headers":{"date":"Fri, 11 Dec 2026 07:30:00 GMT","age":412,"cf-ray":"a6828167ee3ad8a7-SJC","memento-datetime":"Fri, 11 Dec 2026 07:00:00 GMT","x-fetch-status-code":"200","vary":"Accept-Datetime"},"elf":"rustc version 1.99.0 (b940084d7 2026-09-28) clang version 23.1.3 (2026-09-01) Wild 0.10.0 GCC: (Ubuntu 15.2.0) 15.2.0 20260715","uname":"Linux version 6.12.8 #1 SMP PREEMPT_DYNAMIC Thu Jan 2 14:22:00 UTC 2025"}"#;
        let (out, _) = scrub_all(&[payload], None);
        assert!(!out.contains("Dec 2026"), "{out}");
        assert!(!out.contains("412"), "{out}");
        assert!(!out.contains("a6828167ee3ad8a7"), "{out}");
        assert!(!out.contains("Accept-Datetime"), "{out}");
        assert!(!out.contains("2026-09-28"), "{out}");
        assert!(!out.contains("23.1.3"), "{out}");
        assert!(!out.contains("Wild 0.10.0"), "{out}");
        assert!(!out.contains("20260715"), "{out}");
        assert!(!out.contains("6.12.8"), "{out}");
    }

    #[test]
    fn v3_scrubs_backtest_close_dates_and_over_3000_char_smuggling() {
        let pad = "a".repeat(3600);
        let payload = format!(
            r#"{{"close":"2026-09-18","settlement_date":"2026-09-18","prompt":"The market closes 2026-09-18.","pad":"{pad}","tail_ts":"2026-12-11T07:30:00Z","tail_uuid":"01a1e664-d942-7e73-bdb5-937a9a06d4da"}}"#
        );
        let (out, _) = scrub_all(&[payload.as_bytes()], None);
        assert!(!out.contains("2026-09-18"), "{out}");
        assert!(!out.contains("2026-12-11"), "{out}");
        assert!(!out.contains("01a1e664-d942-7e73"), "{out}");
    }

    #[test]
    fn v3_scrubs_unicode_confusables_homoglyphs_and_base64_timestamps() {
        // Cyrillic `с` (U+0441) in `сreated`, ZWSP in `2026\u200b-12-11`, fullwidth digits,
        // and base64 `{"ts":1795916409}` = `eyJ0cyI6MTc5NTkxNjQwOX0=` and `2026-12-11T07:30:00Z` = `MjAyNi0xMi0xMVQwNzozMDowMFo=`
        let payload = "{\"\\u0441reated\":1795916409,\"cre\\u200bated_at\":1795916410,\"fw\":\"\u{ff12}\u{ff10}\u{ff12}\u{ff16}-\u{ff11}\u{ff12}-\u{ff11}\u{ff11}T\u{ff10}\u{ff17}:\u{ff13}\u{ff10}:\u{ff10}\u{ff10}Z\",\"zw\":\"2026\u{200b}-12\u{200b}-11T07:30:00Z\",\"b64_json\":\"eyJ0cyI6MTc5NTkxNjQwOX0=\",\"b64_iso\":\"MjAyNi0xMi0xMVQwNzozMDowMFo=\"}";
        let (out, _) = scrub_all(&[payload.as_bytes()], None);
        assert!(!out.contains("1795916409"), "{out}");
        assert!(!out.contains("1795916410"), "{out}");
        assert!(!out.contains("\u{ff12}\u{ff10}\u{ff12}\u{ff16}"), "{out}");
        assert!(!out.contains("2026\u{200b}-12"), "{out}");
        assert!(!out.contains("eyJ0cyI6MTc5NTkxNjQwOX0="), "{out}");
        assert!(!out.contains("MjAyNi0xMi0xMVQwNzozMDowMFo="), "{out}");
    }

    #[test]
    fn reverse_rewrites_model_aliases_in_json_sse_and_error_messages() {
        let cfg = ScrubConfig::new(AS_OF, SECRET)
            .with_model_alias("assistant", "claude-sonnet-5-5")
            .with_model_alias("assistant-fast", "gemini-3.0-flash-20260901");
        let mut s = HardenedScrubber::new(cfg);

        // JSON response with snapshot-suffixed upstream model and error body mentioning real model.
        let payload = br#"{"model":"claude-sonnet-5-5-20260929","model_id":"gemini-3.0-flash-20260901","error":{"message":"Model claude-sonnet-5-5 overloaded until 2026-12-01"}}"#;
        let mut out = s.push(payload);
        out.extend_from_slice(&s.finish());
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["model"], "assistant");
        assert_eq!(v["model_id"], "assistant-fast");
        assert!(!text.contains("claude-sonnet-5-5"), "{text}");
        assert!(!text.contains("gemini-3.0-flash"), "{text}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("assistant"),
            "{text}"
        );
    }

    #[test]
    fn scrubs_naive_iso_datetimes_temporal_key_bare_dates_and_base_model_aliases() {
        let cfg = ScrubConfig::new(AS_OF, SECRET)
            .with_model_alias("assistant", "claude-sonnet-5-5-20260929")
            .with_model_alias("assistant-mini", "claude-sonnet-5-5-mini-20260929");
        let mut s = HardenedScrubber::new(cfg);

        // 1. Naive ISO-8601 datetimes (both T and space separator) in temporal fields and prose,
        //    clamped to `%Y-%m-%dT%H:%M:%S` while preserving pre-cutoff naive & tz-aware datetimes.
        // 2. Bare YYYY-MM-DD dates inside TEMPORAL_KEYS string values (`published_at`).
        // 3. Snapshot-stripped base upstream names (`claude-sonnet-5-5`, `claude-sonnet-5-5-mini`)
        //    reverse-mapped longest-first even when alias mapped to a dated snapshot.
        let payload = br#"{"created_at":"2026-12-11T18:30:00","updated_at":"2024-06-01 09:00:00","published_at":"Published 2026-12-11; archived 2024-05-01","note":"Event at 2026-12-11 18:30:00, ok 2025-03-01T23:59:59, tz-ok 2025-03-02T01:00:00+05:00","error":{"message":"Models claude-sonnet-5-5-mini and claude-sonnet-5-5 (plus claude-sonnet-5-5-20261015) are throttled"}}"#;
        let mut out = s.push(payload);
        out.extend_from_slice(&s.finish());
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();

        assert_eq!(v["created_at"], "2025-03-01T23:59:59");
        assert_eq!(v["updated_at"], "2024-06-01 09:00:00");
        assert_eq!(
            v["published_at"],
            "Published 2025-03-01; archived 2024-05-01"
        );
        let note = v["note"].as_str().unwrap();
        assert!(note.contains("Event at 2025-03-01T23:59:59"), "{note}");
        assert!(note.contains("ok 2025-03-01T23:59:59"), "{note}");
        assert!(note.contains("2025-03-02T01:00:00+05:00"), "{note}");
        assert!(!note.contains("2026-12-11"), "{note}");

        let msg = v["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("claude-sonnet-5-5"), "{msg}");
        assert!(msg.contains("assistant-mini"), "{msg}");
        assert!(msg.contains("assistant"), "{msg}");
    }
}
