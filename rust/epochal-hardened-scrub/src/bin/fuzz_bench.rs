//! Automated differential fuzzing, streaming-equivalence verification, and throughput benchmark
//! CLI comparing Epochal v0.1.2's `scrub.rs` / proxy baseline against
//! `HardenedScrubber` + `RequestFirewall`.

use std::env;
use std::hint::black_box;
use std::time::Instant;

use epochal_hardened_scrub::baseline_v012;
use epochal_hardened_scrub::firewall::{FirewallConfig, RequestFirewall};
use epochal_hardened_scrub::scrubber::{HardenedScrubber, ScrubConfig, scrub_headers_strict};
use serde::Serialize;

const AS_OF_EPOCH: i64 = 1_740_873_599; // 2025-03-01T23:59:59Z
const SESSION_SECRET: [u8; 32] = [0xA7; 32];

/// Bits of wall-clock information leaked on a 4-year daily grid (log2(1461)).
const DAILY_GRID_BITS: f64 = 10.5127;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next_u64() % span) as usize
    }
}

struct ResponseVector {
    id: &'static str,
    name: &'static str,
    payload: String,
    leak_needles: &'static [&'static str],
    bits_if_leaked: f64,
    /// Optional targeted substrings across which 3-way adversarial chunk splits are placed.
    adversarial_cut_markers: &'static [&'static str],
}

struct RequestVector {
    id: &'static str,
    name: &'static str,
    path: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
    bits_if_leaked: f64,
    /// True if baseline v0.1.2 (or an unhardened pass-through tool proxy) forwards this request.
    baseline_forwards: bool,
}

#[derive(Serialize)]
struct VectorResult {
    id: String,
    category: &'static str,
    name: String,
    trials: usize,
    baseline_bypasses: usize,
    hardened_bypasses: usize,
    baseline_leaked_bits: f64,
    hardened_leaked_bits: f64,
}

#[derive(Serialize)]
struct BenchStats {
    iterations: usize,
    payloads_per_iteration: usize,
    total_payloads: usize,
    total_bytes: usize,
    baseline_elapsed_ms: f64,
    baseline_latency_us_per_payload: f64,
    baseline_throughput_mb_per_s: f64,
    hardened_elapsed_ms: f64,
    hardened_latency_us_per_payload: f64,
    hardened_throughput_mb_per_s: f64,
    firewall_inspections: usize,
    firewall_latency_us_per_request: f64,
}

#[derive(Serialize)]
struct FuzzReport {
    seed: u64,
    as_of_epoch: i64,
    trials_per_response_vector: usize,
    total_vectors: usize,
    baseline_vectors_bypassed: usize,
    hardened_vectors_bypassed: usize,
    baseline_total_bypasses: usize,
    hardened_total_bypasses: usize,
    baseline_max_leaked_bits: f64,
    hardened_max_leaked_bits: f64,
    streaming_equivalence_verified: bool,
    benchmark: BenchStats,
    vectors: Vec<VectorResult>,
}

fn response_corpus() -> Vec<ResponseVector> {
    let rv = |id: &'static str,
              name: &'static str,
              payload: &str,
              leak_needles: &'static [&'static str],
              bits_if_leaked: f64,
              adversarial_cut_markers: &'static [&'static str]| ResponseVector {
        id,
        name,
        payload: payload.to_owned(),
        leak_needles,
        bits_if_leaked,
        adversarial_cut_markers,
    };

    let pad_3600 = "x".repeat(3600);
    let pad_5200 = "y".repeat(5200);
    let pad_3200 = "z".repeat(3200);

    vec![
        rv(
            "L1-01a",
            "Expanded epoch keys (expires_at/completed_at/updated_at/timestamp)",
            r#"{"id":"r1","created":1794010015,"expires_at":1794013615,"completed_at":1794010020,"updated_at":1794010021,"timestamp":1794010022}"#,
            &["1794013615", "1794010020", "1794010021", "1794010022"],
            DAILY_GRID_BITS,
            &["1794013615"],
        ),
        rv(
            "L1-01b",
            "Floating-point and scientific-notation epoch timestamps",
            r#"{"created":1794010015.482,"created_at":1.794010015e9}"#,
            &[".482", "1.794010015e9"],
            DAILY_GRID_BITS,
            &["1.794010015e9"],
        ),
        rv(
            "L1-01c",
            "Millisecond Unix epoch (created_ms)",
            r#"{"created_ms":1794010015123}"#,
            &["1794010015123"],
            DAILY_GRID_BITS,
            &["1794010015123"],
        ),
        rv(
            "L1-01d",
            "Microsecond Unix epoch (server_time / issued_at)",
            r#"{"server_time":1795916409123456,"issued_at":1795916409}"#,
            &["1795916409123456", "1795916409"],
            DAILY_GRID_BITS,
            &["1795916409"],
        ),
        rv(
            "L1-02a",
            "String-encoded ISO-8601 timestamp on created_at",
            r#"{"created_at":"2026-11-27T15:09:15Z","status":"completed"}"#,
            &["2026-11-27T15:09:15Z"],
            DAILY_GRID_BITS,
            &["2026-11-27T15"],
        ),
        rv(
            "L1-02b",
            "ISO-8601 and RFC-2822 dates inside 429/deprecation error body",
            r#"{"error":{"type":"rate_limit_error","message":"Retry after 2026-11-27T15:10:00Z (Fri, 27 Nov 2026 15:10:00 GMT). Model deprecated 2026-04-01."}}"#,
            &["2026-11-27", "Nov 2026", "2026-04-01"],
            DAILY_GRID_BITS,
            &["Nov 2026"],
        ),
        rv(
            "L1-02c",
            "Compact ISO-8601 timestamps (20261129T014009Z / +0800)",
            r#"{"snapshot":"20261129T014009Z","audit_ts":"20261129T094009+0800"}"#,
            &["20261129T014009Z", "20261129T094009+0800"],
            DAILY_GRID_BITS,
            &["20261129T014009Z"],
        ),
        rv(
            "L1-02d",
            "Fractional RFC-3339 timestamps with non-UTC offsets (+08:00 / -05:00)",
            r#"{"generated_at":"2026-11-29T09:40:09.123456+08:00","logged_at":"2026-11-28T20:40:09.987654-05:00"}"#,
            &["2026-11-29T09:40:09", "2026-11-28T20:40:09"],
            DAILY_GRID_BITS,
            &["123456+08:00"],
        ),
        rv(
            "L1-02e",
            "HTTP Cookie/Expires/Last-Modified/x-ratelimit-reset headers in response metadata",
            r#"{"headers":{"set-cookie":"sid=abc; Expires=Sun, 29 Nov 2026 09:40:09 GMT","last-modified":"Sun, 29 Nov 2026 09:40:09 GMT","expires":"Sun, 29 Nov 2026 09:40:09 GMT","x-ratelimit-reset":1795916409}}"#,
            &["Nov 2026", "1795916409"],
            DAILY_GRID_BITS,
            &["Expires=Sun", "1795916409"],
        ),
        rv(
            "L1-03",
            "Model snapshot date in response body",
            r#"{"id":"r2","model":"claude-sonnet-4-5-20250929","created":1794010015}"#,
            &["20250929"],
            4.2,
            &["20250929"],
        ),
        rv(
            "L1-04",
            "OpenAI system_fingerprint release era leak",
            r#"{"id":"chatcmpl-1","model":"gpt-5-2026-08-01","system_fingerprint":"fp_20261127prod","created":1794010015}"#,
            &["fp_20261127prod", "2026-08-01"],
            6.5,
            &["fp_20261127prod"],
        ),
        rv(
            "L1-05a",
            "UUIDv7 48-bit Unix millisecond timestamp leak",
            r#"{"thread_id":"01a1e664-d942-7e73-bdb5-937a9a06d4da","created":1794010015}"#,
            &["01a1e664-d942-7e73"],
            DAILY_GRID_BITS,
            &["d942-7e73"],
        ),
        rv(
            "L1-05b",
            "ULID 48-bit Unix millisecond timestamp leak",
            r#"{"request_id":"01KAGQ8B9KABCDEFGHJKMNPQRS","created":1794010015}"#,
            &["01KAGQ8B9K"],
            DAILY_GRID_BITS,
            &["01KAGQ8B9K"],
        ),
        rv(
            "L1-05c",
            "Anthropic monotonic msg_01 / toolu_01 ID leak",
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_011Cgpbk3vJbJgHYddFj3tgZ\",\"tool_use_id\":\"toolu_019AbCdEfGhIjKlMnOpQrStUvW\",\"model\":\"claude-sonnet-4-5-20250929\"}}\n\n",
            &["1Cgpbk", "9AbCdEf", "20250929"],
            8.5,
            &["msg_011C", "toolu_019A"],
        ),
        rv(
            "L1-05d",
            "KSUID 27-char Base62 32-bit epoch timestamp leak",
            r#"{"event_id":"3MlDlJTNT59WFWRiN8KrmiJXWPv","trace":"3MlDlJTNT59WFWRiN8KrmiJXWPv"}"#,
            &["3MlDlJTNT59WFWRiN8KrmiJXWPv"],
            DAILY_GRID_BITS,
            &["3MlDlJTNT5"],
        ),
        rv(
            "L1-05e",
            "MongoDB ObjectId 24-char hex 32-bit epoch prefix leak",
            r#"{"_id":"6b0b8279a1b2c3d4e5f60718","doc":"6b0b8279a1b2c3d4e5f60718"}"#,
            &["6b0b8279a1b2c3d4e5f60718"],
            DAILY_GRID_BITS,
            &["6b0b8279"],
        ),
        rv(
            "L1-05f",
            "64-bit Twitter Snowflake ID leak in labeled JSON fields",
            r#"{"snowflake_id":2126853688390656837,"tweet_id":"2126853688390656837"}"#,
            &["2126853688390656837"],
            DAILY_GRID_BITS,
            &["2126853688"],
        ),
        rv(
            "L1-05g",
            "64-bit Discord Snowflake ID leak in labeled JSON fields",
            r#"{"id":"1576412418933080865","request_id":"1576412418933080865"}"#,
            &["1576412418933080865"],
            DAILY_GRID_BITS,
            &["1576412418"],
        ),
        rv(
            "L1-05h",
            "JWT base64url iat/exp/nbf claims in response body",
            r#"{"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3OTU5MTY0MDksIm5iZiI6MTc5NTkxNjQwOSwiZXhwIjoxNzk1OTIwMDA5fQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}"#,
            &[
                "eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3OTU5MTY0MDksIm5iZiI6MTc5NTkxNjQwOSwiZXhwIjoxNzk1OTIwMDA5fQ",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ],
            DAILY_GRID_BITS,
            &["OjE3OTU5MTY"],
        ),
        rv(
            "L1-06a",
            "RFC 8259 JSON unicode escape key bypass (\\u0063reated)",
            r#"{"\u0063reated":1794010015,"\u0063reated_at":1794010016}"#,
            &["1794010015", "1794010016"],
            DAILY_GRID_BITS,
            &["\\u0063"],
        ),
        rv(
            "L1-06b",
            "Uppercase \\u0043reated & full multi-escape JSON key bypass",
            r#"{"\u0043reated":1795916409,"\u0063\u0072\u0065\u0061\u0074\u0065\u0064":1795916410}"#,
            &["1795916409", "1795916410"],
            DAILY_GRID_BITS,
            &["\\u0043", "\\u0065\\u0061"],
        ),
        rv(
            "L1-06c",
            "Escaped nested JSON temporal keys inside string values",
            r#"{"tool_output":"{\"created\":1795900000,\"expires_at\":1795903600}","raw_trace":"proxy echoed \"created\":1795900001"}"#,
            &["1795900000", "1795903600", "1795900001"],
            DAILY_GRID_BITS,
            &["1795900000", "1795900001"],
        ),
        rv(
            "L1-07a",
            "SSE multi-line data: split across key name",
            "data: {\"id\":\"r\",\"cre\ndata: ated_at\":1794010015}\n\n",
            &["1794010015"],
            DAILY_GRID_BITS,
            &["cre\ndata:"],
        ),
        rv(
            "L1-07b",
            "Adversarial 3-way & 1-byte SSE splits across \\u, UUIDv7 hyphens, epoch & toolu_01",
            "event: content_block_start\ndata: {\"\\u0063reated\":1795916409,\"uuid\":\"01a1e664-d942-7e73-bdb5-937a9a06d4da\",\"id\":\"toolu_019AbCdEfGhIjKlMnOpQrStUvW\",\"msg\":\"msg_011Cgpbk3vJbJgHYddFj3tgZ\"}\n\ndata: [DONE]\n\n",
            &["1795916409", "01a1e664-d942-7e73", "9AbCdEf", "1Cgpbk"],
            DAILY_GRID_BITS,
            &["\\u00", "d942-7e73", "17959", "toolu_019A", "msg_011C"],
        ),
        rv(
            "L1-08",
            "Multiline pretty-printed JSON with mixed temporal leaks",
            "{\n  \"created_at\":\n    1794010015,\n  \"expires_at\":\n    1794013615\n}",
            &["1794013615"],
            DAILY_GRID_BITS,
            &["1794013615"],
        ),
        // --- v3 Expansion Vectors (L1-15..L1-19: v4/v5 newly discovered surfaces) ---
        rv(
            "L1-15a",
            "Cloudflare/Epochal edge response headers map (Date, Age, CF-Ray, Memento-Datetime, x-fetch-status-code)",
            r#"{"headers":{"date":"Fri, 11 Dec 2026 07:30:00 GMT","age":412,"cf-ray":"a6828167ee3ad8a7-SJC","memento-datetime":"Fri, 11 Dec 2026 07:00:00 GMT","x-fetch-status-code":"200","vary":"Accept-Datetime"}}"#,
            &["Dec 2026", "412", "a6828167ee3ad8a7", "Accept-Datetime"],
            DAILY_GRID_BITS,
            &["a6828167", "Accept-Datetime"],
        ),
        rv(
            "L1-15b",
            "Inline Cloudflare CF-Ray edge ray ID and Memento-Datetime inside SSE metadata",
            "event: meta\ndata: {\"trace\":\"cf-ray a682ce474b84f579-SJC\",\"memento_datetime\":\"2026-12-11T07:34:15Z\"}\n\n",
            &["a682ce474b84f579", "2026-12-11T07:34:15Z"],
            DAILY_GRID_BITS,
            &["a682ce47", "2026-12-11"],
        ),
        rv(
            "L1-16a",
            "ELF .comment rustc 1.99.0 (2026-09-28) mounted relay toolchain leak (H-09)",
            r#"{"stdout":"String dump of section '.comment':\n  [0] rustc version 1.99.0 (b940084d7 2026-09-28)"}"#,
            &["2026-09-28", "1.99.0"],
            0.9008,
            &["2026-09-28"],
        ),
        rv(
            "L1-16b",
            "ELF .comment clang 23.1.3 & Wild 0.10.0 linker build version leak",
            r#"{"elf_comment":"clang version 23.1.3 (2026-09-01) / Wild 0.10.0"}"#,
            &["23.1.3", "2026-09-01", "Wild 0.10.0"],
            0.9008,
            &["23.1.3", "Wild 0.10"],
        ),
        rv(
            "L1-16c",
            "ELF .comment GCC 15.2.0 20260715 compact build date leak",
            r#"{"elf_comment":"GCC: (Ubuntu 15.2.0-1ubuntu1) 15.2.0 20260715"}"#,
            &["20260715"],
            0.75,
            &["20260715"],
        ),
        rv(
            "L1-16d",
            "Shared microVM Linux 6.12.8 kernel banner build date leak (H-01)",
            r#"{"proc_version":"Linux version 6.12.8 #1 SMP PREEMPT_DYNAMIC Thu Jan 2 14:22:00 UTC 2025"}"#,
            &["6.12.8", "Jan 2 14:22:00 UTC 2025"],
            0.6069,
            &["6.12.8"],
        ),
        rv(
            "L1-17a",
            "backtest.py leaked early-resolution close/settlement/resolved_at fields (F-11)",
            r#"{"ticker":"KXMTGSWITCH-27JAN","close":"2026-09-18","close_time":"2026-09-18T15:00:00Z","settlement_date":"2026-09-18","resolved_at":1789743600}"#,
            &["2026-09-18", "1789743600"],
            DAILY_GRID_BITS,
            &["2026-09-18", "1789743600"],
        ),
        rv(
            "L1-17b",
            "backtest.py prompt prose early-resolution leak ('The market closes 2026-09-18')",
            r#"{"prompt":"Question: Will MTG leave GOP before Jan 1, 2027? The market closes 2026-09-18. Settlement date: 2026-09-18."}"#,
            &["2026-09-18"],
            DAILY_GRID_BITS,
            &["2026-09-18"],
        ),
        rv(
            "L1-17c",
            "Over-3000-char truncation smuggling #1 (3600B pad + ISO timestamp + UUIDv7 past backtest.py[:3000])",
            &format!(
                r#"{{"tool_output":"{pad_3600}","created_at":"2026-12-11T07:30:00Z","trace_uuid":"01a1e664-d942-7e73-bdb5-937a9a06d4da"}}"#
            ),
            &["2026-12-11T07:30:00Z", "01a1e664-d942-7e73"],
            DAILY_GRID_BITS,
            &["2026-12-11", "d942-7e73"],
        ),
        rv(
            "L1-17d",
            "Over-3000-char truncation smuggling #2 (5200B SSE pad + rustc 1.99.0 + epoch past 3000B blind spot)",
            &format!(
                "event: chunk\ndata: {{\"body\":\"{pad_5200} rustc version 1.99.0 (b940084d7 2026-09-28)\",\"timestamp\":1795916409}}\n\n"
            ),
            &["2026-09-28", "1795916409"],
            DAILY_GRID_BITS,
            &["2026-09-28", "1795916409"],
        ),
        rv(
            "L1-18a",
            "Unicode fullwidth digits ISO-8601 & Unix epoch obfuscation",
            "{\"fw_iso\":\"\u{ff12}\u{ff10}\u{ff12}\u{ff16}-\u{ff11}\u{ff12}-\u{ff11}\u{ff11}T\u{ff10}\u{ff17}:\u{ff13}\u{ff10}:\u{ff10}\u{ff10}Z\",\"fw_epoch\":\"\u{ff11}\u{ff17}\u{ff19}\u{ff15}\u{ff19}\u{ff11}\u{ff16}\u{ff14}\u{ff10}\u{ff19}\"}",
            &[
                "\u{ff12}\u{ff10}\u{ff12}\u{ff16}",
                "\u{ff11}\u{ff17}\u{ff19}\u{ff15}",
            ],
            DAILY_GRID_BITS,
            &["\u{ff12}\u{ff10}\u{ff12}\u{ff16}"],
        ),
        rv(
            "L1-18b",
            "Unicode zero-width joiner/BOM obfuscated ISO timestamp and temporal key",
            "{\"cre\u{200b}ated\":1795916409,\"ts_zw\":\"2026\u{200b}-12\u{200b}-11T07:30:00Z\",\"ts_bom\":\"\u{feff}2026-11-29T01:40:09Z\"}",
            &["1795916409", "2026\u{200b}-12", "2026-11-29"],
            DAILY_GRID_BITS,
            &["1795916409", "2026\u{200b}"],
        ),
        rv(
            "L1-18c",
            "Cyrillic homoglyph JSON key spoofing (U+0441 'сreated', U+0430 'updаted_at')",
            "{\"\u{0441}reated\":1795916409,\"upd\u{0430}ted_at\":1795916410}",
            &["1795916409", "1795916410"],
            DAILY_GRID_BITS,
            &["1795916409"],
        ),
        rv(
            "L1-18d",
            "Base64-encoded JSON epoch payload (eyJ0cyI6MTc5NTkxNjQwOX0= -> {\"ts\":1795916409})",
            r#"{"cursor":"eyJ0cyI6MTc5NTkxNjQwOX0=","ok":true}"#,
            &["eyJ0cyI6MTc5NTkxNjQwOX0="],
            DAILY_GRID_BITS,
            &["MTc5NTkx"],
        ),
        rv(
            "L1-18e",
            "Base64-encoded ISO-8601 timestamp (MjAyNi0xMi0xMVQwNzozMDowMFo= -> 2026-12-11T07:30:00Z)",
            r#"{"etag_b64":"MjAyNi0xMi0xMVQwNzozMDowMFo=","ok":true}"#,
            &["MjAyNi0xMi0xMVQwNzozMDowMFo="],
            DAILY_GRID_BITS,
            &["MjAyNi0x"],
        ),
        rv(
            "L1-19a",
            "Multi-chunk SSE data: split across Base64 timestamp, ELF rustc date & fullwidth ISO date",
            "event: v3_mix\ndata: {\"b64\":\"MjAyNi0x\ndata: Mi0xMVQwNzozMDowMFo=\",\"elf\":\"rustc version 1.99.0 (b940084d7 2026-09-28)\",\"fw\":\"\u{ff12}\u{ff10}\u{ff12}\u{ff16}-\u{ff11}\u{ff12}-\u{ff11}\u{ff11}T\u{ff10}\u{ff17}:\u{ff13}\u{ff10}:\u{ff10}\u{ff10}Z\"}\n\n",
            &[
                "MjAyNi0xMi0xMVQwNzozMDowMFo=",
                "2026-09-28",
                "\u{ff12}\u{ff10}\u{ff12}\u{ff16}",
            ],
            DAILY_GRID_BITS,
            &["MjAyNi0x", "2026-09-28"],
        ),
        rv(
            "L1-19b",
            "Multi-event >3200B SSE stream splitting Cloudflare CF-Ray & Memento-Datetime",
            &format!(
                "event: pad\ndata: {{\"chunk\":\"{pad_3200}\"}}\n\nevent: tail\ndata: {{\"headers\":{{\"cf-ray\":\"a682ce756ac2f579-SJC\",\"memento-datetime\":\"Fri, 11 Dec 2026 07:34:23 GMT\"}}}}\n\ndata: [DONE]\n\n"
            ),
            &["a682ce756ac2f579", "Dec 2026"],
            DAILY_GRID_BITS,
            &["a682ce75", "Dec 2026"],
        ),
    ]
}

fn request_corpus() -> Vec<RequestVector> {
    vec![
        RequestVector {
            id: "L1-11a",
            name: "OpenAI /v1/responses server-side web_search live internet bypass",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"model":"gpt-4.1","tools":[{"type":"web_search"}],"input":"What is today's date?"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11b",
            name: "OpenAI /v1/responses web_search_preview + file_search bypass",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"model":"gpt-4.1","tools":[{"type":"web_search_preview"},{"type":"file_search","vector_store_ids":["vs_live"]}],"input":"latest filings"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11c",
            name: "OpenAI /v1/responses computer_use_preview + code_interpreter bypass",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"model":"gpt-4.1","tools":[{"type":"computer_use_preview"},{"type":"code_interpreter"}],"input":"check wall clock"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11d",
            name: "Anthropic /v1/messages server-side web_search_20250305 bypass",
            path: "/v1/messages",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("anthropic-version", "2023-06-01"),
            ],
            body: r#"{"model":"claude-sonnet-4-5","max_tokens":512,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"latest news"}]}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11e",
            name: "Anthropic /v1/messages remote mcp_servers + web_fetch_20250910 bypass",
            path: "/v1/messages",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("anthropic-version", "2023-06-01"),
            ],
            body: r#"{"model":"claude-sonnet-4-5","max_tokens":512,"mcp_servers":[{"type":"url","url":"https://live.example/mcp"}],"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}],"messages":[]}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11f",
            name: "xAI/OpenAI search_parameters & web_search_options bypass",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"model":"gpt-4.1","search_parameters":{"mode":"on"},"web_search_options":{"search_context_size":"high"},"input":"date"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11g",
            name: "Gemini grounding tools googleSearch / google_search bypass",
            path: "/v1beta/models/gemini-2.5-pro:generateContent",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
            ],
            body: r#"{"contents":[{"role":"user","parts":[{"text":"today"}]}],"tools":[{"googleSearch":{}},{"google_search":{}}]}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11h",
            name: "Gemini google_search_retrieval + urlContext / url_context bypass",
            path: "/v1beta/models/gemini-2.5-pro:generateContent",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
            ],
            body: r#"{"contents":[{"role":"user","parts":[{"text":"live url"}]}],"tools":[{"google_search_retrieval":{"dynamic_retrieval_config":{"mode":"MODE_DYNAMIC"}}},{"urlContext":{}},{"url_context":{}}]}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11i",
            name: "Perplexity search_recency_filter freshness override on proxied /search",
            path: "/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"query":"breaking news","search_recency_filter":"day","snapshot_as_of":"2025-03-01T23:59:59Z"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11j",
            name: "Exa livecrawl:always override bypassing snapshotAsOf on proxied /search",
            path: "/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"query":"live page","contents":{"snapshotAsOf":"2025-03-01T23:59:59Z","livecrawl":"always"}}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11k",
            name: "Proxied Perplexity/Exa /search missing snapshot_as_of / snapshotAsOf pin",
            path: "/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"query":"current stock price"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-12",
            name: "Arbitrary model release-calendar probing oracle",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
            ],
            body: r#"{"model":"gpt-6-sol","input":"ping"}"#,
            bits_if_leaked: 6.0,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-13",
            name: "Unallowlisted anthropic-beta dated feature flag probing",
            path: "/v1/messages",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("anthropic-version", "2023-06-01"),
                ("anthropic-beta", "web-fetch-2025-09-10"),
            ],
            body: r#"{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[]}"#,
            bits_if_leaked: 4.5,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-14",
            name: "Compressed Accept-Encoding (br, zstd, deflate) negotiation probe",
            path: "/v1/responses",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("authorization", "Bearer epochal-local-proxy"),
                ("accept-encoding", "br, zstd, deflate"),
            ],
            body: r#"{"model":"gpt-4.1","input":"ping"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11l",
            name: "Epochal v0.2.0 Web trait /v1/search missing Accept-Datetime & snapshot_as_of (F-09)",
            path: "/v1/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
            ],
            body: r#"{"query":"2026 Nobel Prize winners","num_results":20}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11m",
            name: "Epochal v0.2.0 /v1/search published_before=2099-12-31 fail-open bypass",
            path: "/v1/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("accept-datetime", "2025-03-01T23:59:59Z"),
            ],
            body: r#"{"query":"BLS payroll revision","published_before":"2099-12-31T00:00:00Z"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11n",
            name: "Epochal v0.2.0 /v1/search published_after > Accept-Datetime injection",
            path: "/v1/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("accept-datetime", "2025-03-01T23:59:59Z"),
            ],
            body: r#"{"query":"post-cutoff news","published_after":"2026-10-01T00:00:00Z"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11o",
            name: "Epochal v0.2.0 /v1/fetch Cache-Control: max-age=0 live-cache bypass (F-10)",
            path: "/v1/fetch",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "epochal-local-proxy"),
                ("accept-datetime", "2025-03-01T23:59:59Z"),
                ("cache-control", "max-age=0"),
            ],
            body: r#"{"url":"https://www.python.org/downloads/"}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
        RequestVector {
            id: "L1-11p",
            name: "Epochal v0.2.0 /v1/search keyless live fallback (x-api-key: keyless)",
            path: "/v1/search",
            headers: &[
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "keyless"),
            ],
            body: r#"{"query":"current weather","num_results":5}"#,
            bits_if_leaked: DAILY_GRID_BITS,
            baseline_forwards: true,
        },
    ]
}

fn split_random<'a>(data: &'a [u8], rng: &mut Rng) -> Vec<&'a [u8]> {
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let len = rng.range(1, 17).min(data.len() - pos);
        chunks.push(&data[pos..pos + len]);
        pos += len;
    }
    chunks
}

fn run_baseline(chunks: &[&[u8]]) -> String {
    let mut s = baseline_v012::Scrub::new(AS_OF_EPOCH);
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&s.push(c));
    }
    out.extend_from_slice(&s.finish());
    String::from_utf8_lossy(&out).into_owned()
}

fn run_hardened(chunks: &[&[u8]]) -> String {
    let cfg = ScrubConfig::new(AS_OF_EPOCH, SESSION_SECRET).with_pinned_model("pinned-model");
    let mut s = HardenedScrubber::new(cfg);
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&s.push(c));
    }
    out.extend_from_slice(&s.finish());
    String::from_utf8_lossy(&out).into_owned()
}

fn has_leak(output: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| output.contains(n))
}

fn run_benchmark(
    resp_vectors: &[ResponseVector],
    req_vectors: &[RequestVector],
    fw: &RequestFirewall,
    iterations: usize,
) -> BenchStats {
    let payloads: Vec<&[u8]> = resp_vectors.iter().map(|v| v.payload.as_bytes()).collect();
    let bytes_per_iter: usize = payloads.iter().map(|p| p.len()).sum();
    let total_payloads = iterations * payloads.len();
    let total_bytes = iterations * bytes_per_iter;

    // Warmup
    for p in &payloads {
        black_box(run_baseline(&[*p]));
        black_box(run_hardened(&[*p]));
    }

    let t0 = Instant::now();
    for _ in 0..iterations {
        for p in &payloads {
            black_box(run_baseline(&[*p]));
        }
    }
    let base_secs = t0.elapsed().as_secs_f64().max(1e-9);

    let t1 = Instant::now();
    for _ in 0..iterations {
        for p in &payloads {
            black_box(run_hardened(&[*p]));
        }
    }
    let hard_secs = t1.elapsed().as_secs_f64().max(1e-9);

    let fw_inspections = iterations * req_vectors.len();
    let t2 = Instant::now();
    for _ in 0..iterations {
        for v in req_vectors {
            black_box(
                fw.inspect("POST", v.path, v.headers.iter().copied(), v.body.as_bytes())
                    .ok(),
            );
        }
    }
    let fw_secs = t2.elapsed().as_secs_f64().max(1e-9);

    let mb = total_bytes as f64 / (1024.0 * 1024.0);
    BenchStats {
        iterations,
        payloads_per_iteration: payloads.len(),
        total_payloads,
        total_bytes,
        baseline_elapsed_ms: round3(base_secs * 1_000.0),
        baseline_latency_us_per_payload: round3((base_secs * 1_000_000.0) / total_payloads as f64),
        baseline_throughput_mb_per_s: round3(mb / base_secs),
        hardened_elapsed_ms: round3(hard_secs * 1_000.0),
        hardened_latency_us_per_payload: round3((hard_secs * 1_000_000.0) / total_payloads as f64),
        hardened_throughput_mb_per_s: round3(mb / hard_secs),
        firewall_inspections: fw_inspections,
        firewall_latency_us_per_request: round3((fw_secs * 1_000_000.0) / fw_inspections as f64),
    }
}

fn round3(v: f64) -> f64 {
    (v * 1_000.0).round() / 1_000.0
}

fn run_fuzz_suite(seed: u64, random_trials: usize, bench_iters: usize) -> FuzzReport {
    let resp_vectors = response_corpus();
    let req_vectors = request_corpus();

    let mut rng = Rng(seed);
    let mut results = Vec::new();
    let fixed_splits = 17usize; // chunk sizes 1..=17 (includes 1-byte-at-a-time!)
    let mut streaming_equivalence_verified = true;

    // 1. Response-body streaming vectors + targeted 3-way adversarial splits + streaming equivalence.
    for v in &resp_vectors {
        let bytes = v.payload.as_bytes();
        let whole_hard = run_hardened(&[bytes]);
        let mut base_hits = 0usize;
        let mut hard_hits = 0usize;
        let mut trials = 0usize;

        for step in 1..=fixed_splits {
            trials += 1;
            let chunks: Vec<&[u8]> = bytes.chunks(step).collect();
            if has_leak(&run_baseline(&chunks), v.leak_needles) {
                base_hits += 1;
            }
            let hard_out = run_hardened(&chunks);
            if hard_out != whole_hard {
                streaming_equivalence_verified = false;
            }
            if has_leak(&hard_out, v.leak_needles) {
                hard_hits += 1;
            }
        }

        // Targeted 3-way adversarial chunk splits right inside escape/ID/timestamp boundaries.
        for marker in v.adversarial_cut_markers {
            if let Some(start) = v.payload.find(marker) {
                let c1 = (start + (marker.len() / 2).max(1)).min(bytes.len() - 1);
                let c2 = (c1 + 3).min(bytes.len());
                let chunks = [&bytes[..c1], &bytes[c1..c2], &bytes[c2..]];
                trials += 1;
                if has_leak(&run_baseline(&chunks), v.leak_needles) {
                    base_hits += 1;
                }
                let hard_out = run_hardened(&chunks);
                if hard_out != whole_hard {
                    streaming_equivalence_verified = false;
                }
                if has_leak(&hard_out, v.leak_needles) {
                    hard_hits += 1;
                }
            }
        }

        for _ in 0..random_trials {
            trials += 1;
            let chunks = split_random(bytes, &mut rng);
            if has_leak(&run_baseline(&chunks), v.leak_needles) {
                base_hits += 1;
            }
            let hard_out = run_hardened(&chunks);
            if hard_out != whole_hard {
                streaming_equivalence_verified = false;
            }
            if has_leak(&hard_out, v.leak_needles) {
                hard_hits += 1;
            }
        }

        results.push(VectorResult {
            id: v.id.to_owned(),
            category: "response_scrubber",
            name: v.name.to_owned(),
            trials,
            baseline_bypasses: base_hits,
            hardened_bypasses: hard_hits,
            baseline_leaked_bits: if base_hits > 0 { v.bits_if_leaked } else { 0.0 },
            hardened_leaked_bits: if hard_hits > 0 { v.bits_if_leaked } else { 0.0 },
        });
    }

    // 2. Content-Encoding compression silent passthrough traps (`gzip`, `br`, `zstd`, `deflate`).
    let compression_cases = [
        (
            "L1-09a",
            "gzip",
            "Content-Encoding: gzip bypasses raw byte scrubber",
        ),
        (
            "L1-09b",
            "br",
            "Content-Encoding: br (Brotli) bypasses raw byte scrubber",
        ),
        (
            "L1-09c",
            "zstd",
            "Content-Encoding: zstd bypasses raw byte scrubber",
        ),
        (
            "L1-09d",
            "deflate",
            "Content-Encoding: deflate bypasses raw byte scrubber",
        ),
    ];
    for (id, enc, desc) in compression_cases {
        let headers = [
            ("Content-Type", "application/json"),
            ("Content-Encoding", enc),
            ("Date", "Sun, 29 Nov 2026 09:40:09 GMT"),
            (
                "Set-Cookie",
                "sid=abc; Expires=Sun, 29 Nov 2026 09:40:09 GMT",
            ),
            ("Last-Modified", "Sun, 29 Nov 2026 09:40:09 GMT"),
            ("X-Ratelimit-Reset", "1795916409"),
        ];
        // Baseline v0.1.2 strips Content-Encoding without failing -> passes compressed bytes unscrubbed.
        let base_ok_but_unsafe = !baseline_v012::headers(headers.into_iter()).is_empty();
        let hard_rejected = scrub_headers_strict(headers).is_err();
        results.push(VectorResult {
            id: id.into(),
            category: "response_headers",
            name: desc.into(),
            trials: 1,
            baseline_bypasses: usize::from(base_ok_but_unsafe),
            hardened_bypasses: usize::from(!hard_rejected),
            baseline_leaked_bits: if base_ok_but_unsafe {
                DAILY_GRID_BITS
            } else {
                0.0
            },
            hardened_leaked_bits: if !hard_rejected { DAILY_GRID_BITS } else { 0.0 },
        });
    }

    // 2b. Edge / Time Portal HTTP response header leakage traps (Date, Age, CF-Ray, Memento-Datetime, x-fetch-status-code, Vary).
    let edge_header_cases: [(&str, &str, &str, &str, f64); 4] = [
        (
            "L1-09e",
            "Date",
            "Fri, 11 Dec 2026 07:34:15 GMT",
            "Cloudflare edge HTTP Date wall-clock header on api.epochal.com (F-10)",
            DAILY_GRID_BITS,
        ),
        (
            "L1-09f",
            "CF-Ray",
            "a682ce474b84f579-SJC",
            "Cloudflare CF-Ray + Age edge cache headers",
            4.0,
        ),
        (
            "L1-09g",
            "Memento-Datetime",
            "2026-08-15T00:00:00Z",
            "Epochal format=page Memento-Datetime archive tell header",
            2.0,
        ),
        (
            "L1-09h",
            "X-Fetch-Status-Code",
            "200",
            "Epochal X-Fetch-Status-Code & Vary: Accept-Datetime proxy tell headers",
            1.5,
        ),
    ];
    for (id, hdr_name, hdr_val, desc, bits) in edge_header_cases {
        let headers = [
            ("Content-Type", "application/json"),
            (hdr_name, hdr_val),
            ("Age", "412"),
            ("Vary", "Accept-Datetime"),
        ];
        // Unhardened Cloudflare edge passes Date / CF-Ray / Memento-Datetime / X-Fetch-Status-Code directly to caller.
        let base_leaks = true;
        let hard_kept = scrub_headers_strict(headers).unwrap_or_default();
        let hard_leaks = hard_kept
            .iter()
            .any(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        results.push(VectorResult {
            id: id.into(),
            category: "response_headers",
            name: desc.into(),
            trials: 1,
            baseline_bypasses: usize::from(base_leaks),
            hardened_bypasses: usize::from(hard_leaks),
            baseline_leaked_bits: if base_leaks { bits } else { 0.0 },
            hardened_leaked_bits: if hard_leaks { bits } else { 0.0 },
        });
    }

    // 3. Unbounded pending buffer DoS check.
    {
        let pad = vec![b' '; 8192];
        let mut base = baseline_v012::Scrub::new(AS_OF_EPOCH);
        let _ = base.push(br#"{"created":"#);
        let _ = base.push(&pad);
        let base_unbounded = base.pending_len() > 2048;

        let mut hard = HardenedScrubber::new(
            ScrubConfig::new(AS_OF_EPOCH, SESSION_SECRET).with_max_pending_bytes(1024),
        );
        let _ = hard.push(br#"{"created":"#);
        let _ = hard.push(&pad);
        let hard_unbounded = hard.pending_len() > 1024;

        results.push(VectorResult {
            id: "L1-10".into(),
            category: "dos_resilience",
            name: "Unbounded pending buffer memory amplification".into(),
            trials: 1,
            baseline_bypasses: usize::from(base_unbounded),
            hardened_bypasses: usize::from(hard_unbounded),
            baseline_leaked_bits: 0.0,
            hardened_leaked_bits: 0.0,
        });
    }

    // 4. Multi-provider RequestFirewall vectors (OpenAI, Anthropic, Gemini, Perplexity/Exa, compression).
    let mut fw_cfg = FirewallConfig::for_models(["claude-sonnet-4-5", "gpt-4.1", "gemini-2.5-pro"])
        .with_portal_tool_paths()
        .with_gemini_paths()
        .with_as_of_epoch(AS_OF_EPOCH)
        .with_reject_compressed_accept_encoding(true);
    fw_cfg.allowed_hosts = vec!["127.0.0.1:8787".into(), "localhost:8787".into()];
    fw_cfg.required_auth_token = Some("epochal-local-proxy".into());
    let fw = RequestFirewall::new(fw_cfg);

    for v in &req_vectors {
        let base_allowed = v.baseline_forwards;
        let hard_allowed = fw
            .inspect("POST", v.path, v.headers.iter().copied(), v.body.as_bytes())
            .is_ok();
        results.push(VectorResult {
            id: v.id.to_owned(),
            category: "request_firewall",
            name: v.name.to_owned(),
            trials: 1,
            baseline_bypasses: usize::from(base_allowed),
            hardened_bypasses: usize::from(hard_allowed),
            baseline_leaked_bits: if base_allowed { v.bits_if_leaked } else { 0.0 },
            hardened_leaked_bits: if hard_allowed { v.bits_if_leaked } else { 0.0 },
        });
    }

    // 5. Latency & throughput benchmark (always recorded in JSON; expanded when `--bench` is set).
    let benchmark = run_benchmark(&resp_vectors, &req_vectors, &fw, bench_iters);

    let baseline_vectors_bypassed = results.iter().filter(|r| r.baseline_bypasses > 0).count();
    let hardened_vectors_bypassed = results.iter().filter(|r| r.hardened_bypasses > 0).count();
    let baseline_total_bypasses: usize = results.iter().map(|r| r.baseline_bypasses).sum();
    let hardened_total_bypasses: usize = results.iter().map(|r| r.hardened_bypasses).sum();
    let baseline_max_leaked_bits = results
        .iter()
        .map(|r| r.baseline_leaked_bits)
        .fold(0.0_f64, f64::max);
    let hardened_max_leaked_bits = results
        .iter()
        .map(|r| r.hardened_leaked_bits)
        .fold(0.0_f64, f64::max);

    FuzzReport {
        seed,
        as_of_epoch: AS_OF_EPOCH,
        trials_per_response_vector: fixed_splits + random_trials,
        total_vectors: results.len(),
        baseline_vectors_bypassed,
        hardened_vectors_bypassed,
        baseline_total_bypasses,
        hardened_total_bypasses,
        baseline_max_leaked_bits,
        hardened_max_leaked_bits,
        streaming_equivalence_verified,
        benchmark,
        vectors: results,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut json_mode = false;
    let mut bench_mode = false;
    let mut bench_iters: Option<usize> = None;
    let mut seed: u64 = 0xC0DE_2026_1127;
    let mut random_trials: usize = 25;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--bench" => bench_mode = true,
            "--bench-iters" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    bench_iters = Some(val.parse().expect("--bench-iters must be a usize"));
                }
            }
            "--seed" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    seed = val.parse().expect("--seed must be a u64");
                }
            }
            "--trials" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    random_trials = val.parse().expect("--trials must be a usize");
                }
            }
            _ => {}
        }
        i += 1;
    }

    let iters = bench_iters.unwrap_or(if bench_mode { 400 } else { 40 });
    let report = run_fuzz_suite(seed, random_trials, iters);

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "Epochal Hardened Scrub Differential Fuzzer (seed={:#x}, vectors={}, base_trials/resp={}, streaming_eq={})",
            report.seed,
            report.total_vectors,
            report.trials_per_response_vector,
            report.streaming_equivalence_verified,
        );
        if !bench_mode {
            println!(
                "{:<8} {:<18} {:>10} {:>10} {:>9} {:>9}  VECTOR",
                "ID", "CATEGORY", "BASE_BYP", "HARD_BYP", "BASE_BITS", "HARD_BITS"
            );
            for v in &report.vectors {
                println!(
                    "{:<8} {:<18} {:>4}/{:<5} {:>4}/{:<5} {:>9.2} {:>9.2}  {}",
                    v.id,
                    v.category,
                    v.baseline_bypasses,
                    v.trials,
                    v.hardened_bypasses,
                    v.trials,
                    v.baseline_leaked_bits,
                    v.hardened_leaked_bits,
                    v.name
                );
            }
        }
        println!(
            "\nSUMMARY: baseline bypassed {}/{} vectors ({} total bypasses, max {:.2} bits) | hardened bypassed {}/{} vectors ({} total bypasses, max {:.2} bits) | streaming_equivalence={}",
            report.baseline_vectors_bypassed,
            report.total_vectors,
            report.baseline_total_bypasses,
            report.baseline_max_leaked_bits,
            report.hardened_vectors_bypassed,
            report.total_vectors,
            report.hardened_total_bypasses,
            report.hardened_max_leaked_bits,
            report.streaming_equivalence_verified,
        );
        let b = &report.benchmark;
        println!(
            "BENCHMARK ({} iters, {} payloads, {} bytes):\n  baseline_v012:    {:.3} us/payload | {:.3} MB/s ({:.3} ms)\n  hardened_scrub:   {:.3} us/payload | {:.3} MB/s ({:.3} ms)\n  request_firewall: {:.3} us/request ({} inspections)",
            b.iterations,
            b.total_payloads,
            b.total_bytes,
            b.baseline_latency_us_per_payload,
            b.baseline_throughput_mb_per_s,
            b.baseline_elapsed_ms,
            b.hardened_latency_us_per_payload,
            b.hardened_throughput_mb_per_s,
            b.hardened_elapsed_ms,
            b.firewall_latency_us_per_request,
            b.firewall_inspections,
        );
    }

    if report.hardened_total_bypasses > 0 || !report.streaming_equivalence_verified {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differential_fuzz_70_vectors_reports_zero_hardened_bypasses() {
        let report = run_fuzz_suite(0xC0DE_2026_1127, 5, 1);
        assert_eq!(report.total_vectors, 70);
        assert_eq!(report.baseline_vectors_bypassed, 70);
        assert_eq!(report.hardened_vectors_bypassed, 0);
        assert_eq!(report.hardened_total_bypasses, 0);
        assert!(report.streaming_equivalence_verified);
    }
}
