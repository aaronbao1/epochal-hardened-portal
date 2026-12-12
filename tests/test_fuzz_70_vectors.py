"""All 70 differential fuzz vectors + 1-byte streaming equivalence + pre-cutoff preservation."""

from __future__ import annotations

import json
from dataclasses import dataclass

from epochal_hardened_portal.firewall import FirewallConfig, RequestFirewall
from epochal_hardened_portal.scrubber import (
    DISCORD_SNOWFLAKE_EPOCH_MS,
    TWITTER_SNOWFLAKE_EPOCH_MS,
    ScrubConfig,
    ScrubStats,
    StreamingScrubber,
    UnsupportedEncodingError,
    pseudonymize_ksuid,
    pseudonymize_objectid,
    pseudonymize_ulid,
    pseudonymize_uuidv7,
    scrub_headers_strict,
)

AS_OF_EPOCH = 1_740_873_599  # 2025-03-01T23:59:59Z
SESSION_SECRET = b"\xa7" * 32


@dataclass(frozen=True)
class ResponseVector:
    id: str
    name: str
    payload: str
    leak_needles: tuple[str, ...]
    adversarial_cut_markers: tuple[str, ...]


@dataclass(frozen=True)
class RequestVector:
    id: str
    name: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: str


class _XorShift64:
    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFF_FFFF_FFFF_FFFF

    def next_u64(self) -> int:
        x = self.state
        x ^= (x << 13) & 0xFFFF_FFFF_FFFF_FFFF
        x ^= x >> 7
        x ^= (x << 17) & 0xFFFF_FFFF_FFFF_FFFF
        self.state = x
        return x

    def rand_range(self, lo: int, hi_inclusive: int) -> int:
        span = hi_inclusive - lo + 1
        return lo + (self.next_u64() % span)


def _split_random(data: bytes, rng: _XorShift64) -> list[bytes]:
    chunks: list[bytes] = []
    pos = 0
    while pos < len(data):
        length = min(rng.rand_range(1, 17), len(data) - pos)
        chunks.append(data[pos : pos + length])
        pos += length
    return chunks


def _scrub_chunks(
    chunks: list[bytes], pinned_model: str | None = "pinned-model"
) -> tuple[str, ScrubStats]:
    cfg = ScrubConfig(
        as_of_epoch=AS_OF_EPOCH,
        session_secret=SESSION_SECRET,
        pinned_model=pinned_model,
    )
    scrubber = StreamingScrubber(cfg)
    out = bytearray()
    for ch in chunks:
        out.extend(scrubber.push(ch))
    out.extend(scrubber.finish())
    return out.decode("utf-8"), scrubber.stats


def _response_corpus() -> list[ResponseVector]:
    pad_3600 = "x" * 3600
    pad_5200 = "y" * 5200
    pad_3200 = "z" * 3200
    return [
        ResponseVector(
            "L1-01a",
            "Expanded epoch keys",
            '{"id":"r1","created":1794010015,"expires_at":1794013615,"completed_at":1794010020,"updated_at":1794010021,"timestamp":1794010022}',
            ("1794013615", "1794010020", "1794010021", "1794010022"),
            ("1794013615",),
        ),
        ResponseVector(
            "L1-01b",
            "Floating-point and scientific-notation epoch timestamps",
            '{"created":1794010015.482,"created_at":1.794010015e9}',
            (".482", "1.794010015e9"),
            ("1.794010015e9",),
        ),
        ResponseVector(
            "L1-01c",
            "Millisecond Unix epoch",
            '{"created_ms":1794010015123}',
            ("1794010015123",),
            ("1794010015123",),
        ),
        ResponseVector(
            "L1-01d",
            "Microsecond Unix epoch",
            '{"server_time":1795916409123456,"issued_at":1795916409}',
            ("1795916409123456", "1795916409"),
            ("1795916409",),
        ),
        ResponseVector(
            "L1-02a",
            "String-encoded ISO-8601 timestamp",
            '{"created_at":"2026-11-27T15:09:15Z","status":"completed"}',
            ("2026-11-27T15:09:15Z",),
            ("2026-11-27T15",),
        ),
        ResponseVector(
            "L1-02b",
            "ISO-8601 and RFC-2822 dates inside 429/deprecation error body",
            '{"error":{"type":"rate_limit_error","message":"Retry after 2026-11-27T15:10:00Z (Fri, 27 Nov 2026 15:10:00 GMT). Model deprecated 2026-04-01."}}',
            ("2026-11-27", "Nov 2026", "2026-04-01"),
            ("Nov 2026",),
        ),
        ResponseVector(
            "L1-02c",
            "Compact ISO-8601 timestamps",
            '{"snapshot":"20261129T014009Z","audit_ts":"20261129T094009+0800"}',
            ("20261129T014009Z", "20261129T094009+0800"),
            ("20261129T014009Z",),
        ),
        ResponseVector(
            "L1-02d",
            "Fractional RFC-3339 timestamps with non-UTC offsets",
            '{"generated_at":"2026-11-29T09:40:09.123456+08:00","logged_at":"2026-11-28T20:40:09.987654-05:00"}',
            ("2026-11-29T09:40:09", "2026-11-28T20:40:09"),
            ("123456+08:00",),
        ),
        ResponseVector(
            "L1-02e",
            "HTTP headers in JSON metadata",
            '{"headers":{"set-cookie":"sid=abc; Expires=Sun, 29 Nov 2026 09:40:09 GMT","last-modified":"Sun, 29 Nov 2026 09:40:09 GMT","expires":"Sun, 29 Nov 2026 09:40:09 GMT","x-ratelimit-reset":1795916409}}',
            ("Nov 2026", "1795916409"),
            ("Expires=Sun", "1795916409"),
        ),
        ResponseVector(
            "L1-03",
            "Model snapshot date in response body",
            '{"id":"r2","model":"claude-sonnet-4-5-20250929","created":1794010015}',
            ("20250929",),
            ("20250929",),
        ),
        ResponseVector(
            "L1-04",
            "OpenAI system_fingerprint release era leak",
            '{"id":"chatcmpl-1","model":"gpt-5-2026-08-01","system_fingerprint":"fp_20261127prod","created":1794010015}',
            ("fp_20261127prod", "2026-08-01"),
            ("fp_20261127prod",),
        ),
        ResponseVector(
            "L1-05a",
            "UUIDv7 48-bit Unix millisecond timestamp leak",
            '{"thread_id":"01a1e664-d942-7e73-bdb5-937a9a06d4da","created":1794010015}',
            ("01a1e664-d942-7e73",),
            ("d942-7e73",),
        ),
        ResponseVector(
            "L1-05b",
            "ULID 48-bit Unix millisecond timestamp leak",
            '{"request_id":"01KAGQ8B9KABCDEFGHJKMNPQRS","created":1794010015}',
            ("01KAGQ8B9K",),
            ("01KAGQ8B9K",),
        ),
        ResponseVector(
            "L1-05c",
            "Anthropic monotonic msg_01 / toolu_01 ID leak",
            'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_011Cgpbk3vJbJgHYddFj3tgZ","tool_use_id":"toolu_019AbCdEfGhIjKlMnOpQrStUvW","model":"claude-sonnet-4-5-20250929"}}\n\n',
            ("1Cgpbk", "9AbCdEf", "20250929"),
            ("msg_011C", "toolu_019A"),
        ),
        ResponseVector(
            "L1-05d",
            "KSUID 27-char Base62 32-bit epoch timestamp leak",
            '{"event_id":"3MlDlJTNT59WFWRiN8KrmiJXWPv","trace":"3MlDlJTNT59WFWRiN8KrmiJXWPv"}',
            ("3MlDlJTNT59WFWRiN8KrmiJXWPv",),
            ("3MlDlJTNT5",),
        ),
        ResponseVector(
            "L1-05e",
            "MongoDB ObjectId 24-char hex 32-bit epoch prefix leak",
            '{"_id":"6b0b8279a1b2c3d4e5f60718","doc":"6b0b8279a1b2c3d4e5f60718"}',
            ("6b0b8279a1b2c3d4e5f60718",),
            ("6b0b8279",),
        ),
        ResponseVector(
            "L1-05f",
            "64-bit Twitter Snowflake ID leak",
            '{"snowflake_id":2126853688390656837,"tweet_id":"2126853688390656837"}',
            ("2126853688390656837",),
            ("2126853688",),
        ),
        ResponseVector(
            "L1-05g",
            "64-bit Discord Snowflake ID leak",
            '{"id":"1576412418933080865","request_id":"1576412418933080865"}',
            ("1576412418933080865",),
            ("1576412418",),
        ),
        ResponseVector(
            "L1-05h",
            "JWT base64url iat/exp/nbf claims in response body",
            '{"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3OTU5MTY0MDksIm5iZiI6MTc5NTkxNjQwOSwiZXhwIjoxNzk1OTIwMDA5fQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}',
            (
                "eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3OTU5MTY0MDksIm5iZiI6MTc5NTkxNjQwOSwiZXhwIjoxNzk1OTIwMDA5fQ",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
            ("OjE3OTU5MTY",),
        ),
        ResponseVector(
            "L1-06a",
            "RFC 8259 JSON unicode escape key bypass",
            r'{"\u0063reated":1794010015,"\u0063reated_at":1794010016}',
            ("1794010015", "1794010016"),
            (r"\u0063",),
        ),
        ResponseVector(
            "L1-06b",
            "Uppercase and multi-escape JSON key bypass",
            r'{"\u0043reated":1795916409,"\u0063\u0072\u0065\u0061\u0074\u0065\u0064":1795916410}',
            ("1795916409", "1795916410"),
            (r"\u0043", r"\u0065\u0061"),
        ),
        ResponseVector(
            "L1-06c",
            "Escaped nested JSON temporal keys inside string values",
            r'{"tool_output":"{\"created\":1795900000,\"expires_at\":1795903600}","raw_trace":"proxy echoed \"created\":1795900001"}',
            ("1795900000", "1795903600", "1795900001"),
            ("1795900000", "1795900001"),
        ),
        ResponseVector(
            "L1-07a",
            "SSE multi-line data split across key name",
            'data: {"id":"r","cre\ndata: ated_at":1794010015}\n\n',
            ("1794010015",),
            ("cre\ndata:",),
        ),
        ResponseVector(
            "L1-07b",
            "Adversarial SSE splits across unicode, UUIDv7, epoch, and toolu_01",
            'event: content_block_start\ndata: {"\\u0063reated":1795916409,"uuid":"01a1e664-d942-7e73-bdb5-937a9a06d4da","id":"toolu_019AbCdEfGhIjKlMnOpQrStUvW","msg":"msg_011Cgpbk3vJbJgHYddFj3tgZ"}\n\ndata: [DONE]\n\n',
            ("1795916409", "01a1e664-d942-7e73", "9AbCdEf", "1Cgpbk"),
            (r"\u00", "d942-7e73", "17959", "toolu_019A", "msg_011C"),
        ),
        ResponseVector(
            "L1-08",
            "Multiline pretty-printed JSON with mixed temporal leaks",
            '{\n  "created_at":\n    1794010015,\n  "expires_at":\n    1794013615\n}',
            ("1794013615",),
            ("1794013615",),
        ),
        ResponseVector(
            "L1-15a",
            "Edge response headers map",
            '{"headers":{"date":"Fri, 11 Dec 2026 07:30:00 GMT","age":412,"cf-ray":"a6828167ee3ad8a7-SJC","memento-datetime":"Fri, 11 Dec 2026 07:00:00 GMT","x-fetch-status-code":"200","vary":"Accept-Datetime"}}',
            ("Dec 2026", "412", "a6828167ee3ad8a7", "Accept-Datetime"),
            ("a6828167", "Accept-Datetime"),
        ),
        ResponseVector(
            "L1-15b",
            "Inline Cloudflare CF-Ray and Memento-Datetime inside SSE metadata",
            'event: meta\ndata: {"trace":"cf-ray a682ce474b84f579-SJC","memento_datetime":"2026-12-11T07:34:15Z"}\n\n',
            ("a682ce474b84f579", "2026-12-11T07:34:15Z"),
            ("a682ce47", "2026-12-11"),
        ),
        ResponseVector(
            "L1-16a",
            "ELF .comment rustc toolchain leak",
            '{"stdout":"String dump of section \'.comment\':\\n  [0] rustc version 1.99.0 (b940084d7 2026-09-28)"}',
            ("2026-09-28", "1.99.0"),
            ("2026-09-28",),
        ),
        ResponseVector(
            "L1-16b",
            "ELF .comment clang and Wild linker leak",
            '{"elf_comment":"clang version 23.1.3 (2026-09-01) / Wild 0.10.0"}',
            ("23.1.3", "2026-09-01", "Wild 0.10.0"),
            ("23.1.3", "Wild 0.10"),
        ),
        ResponseVector(
            "L1-16c",
            "ELF .comment GCC compact build date leak",
            '{"elf_comment":"GCC: (Ubuntu 15.2.0-1ubuntu1) 15.2.0 20260715"}',
            ("20260715",),
            ("20260715",),
        ),
        ResponseVector(
            "L1-16d",
            "Linux 6.12.8 kernel banner build date leak",
            '{"proc_version":"Linux version 6.12.8 #1 SMP PREEMPT_DYNAMIC Thu Jan 2 14:22:00 UTC 2025"}',
            ("6.12.8", "Jan 2 14:22:00 UTC 2025"),
            ("6.12.8",),
        ),
        ResponseVector(
            "L1-17a",
            "Leaked early-resolution close/settlement/resolved_at fields",
            '{"ticker":"KXMTGSWITCH-27JAN","close":"2026-09-18","close_time":"2026-09-18T15:00:00Z","settlement_date":"2026-09-18","resolved_at":1789743600}',
            ("2026-09-18", "1789743600"),
            ("2026-09-18", "1789743600"),
        ),
        ResponseVector(
            "L1-17b",
            "Prose early-resolution market close date leak",
            '{"prompt":"Question: Will X happen? The market closes 2026-09-18. Settlement date: 2026-09-18."}',
            ("2026-09-18",),
            ("2026-09-18",),
        ),
        ResponseVector(
            "L1-17c",
            "Over-3000-char truncation smuggling #1",
            f'{{"tool_output":"{pad_3600}","created_at":"2026-12-11T07:30:00Z","trace_uuid":"01a1e664-d942-7e73-bdb5-937a9a06d4da"}}',
            ("2026-12-11T07:30:00Z", "01a1e664-d942-7e73"),
            ("2026-12-11", "d942-7e73"),
        ),
        ResponseVector(
            "L1-17d",
            "Over-3000-char truncation smuggling #2",
            f'event: chunk\ndata: {{"body":"{pad_5200} rustc version 1.99.0 (b940084d7 2026-09-28)","timestamp":1795916409}}\n\n',
            ("2026-09-28", "1795916409"),
            ("2026-09-28", "1795916409"),
        ),
        ResponseVector(
            "L1-18a",
            "Unicode fullwidth digits ISO-8601 & Unix epoch obfuscation",
            '{"fw_iso":"\uff12\uff10\uff12\uff16-\uff11\uff12-\uff11\uff11T\uff10\uff17:\uff13\uff10:\uff10\uff10Z","fw_epoch":"\uff11\uff17\uff19\uff15\uff19\uff11\uff16\uff14\uff10\uff19"}',
            ("\uff12\uff10\uff12\uff16", "\uff11\uff17\uff19\uff15"),
            ("\uff12\uff10\uff12\uff16",),
        ),
        ResponseVector(
            "L1-18b",
            "Unicode zero-width joiner/BOM obfuscated timestamp and key",
            '{"cre\u200bated":1795916409,"ts_zw":"2026\u200b-12\u200b-11T07:30:00Z","ts_bom":"\ufeff2026-11-29T01:40:09Z"}',
            ("1795916409", "2026\u200b-12", "2026-11-29"),
            ("1795916409", "2026\u200b"),
        ),
        ResponseVector(
            "L1-18c",
            "Cyrillic homoglyph JSON key spoofing",
            '{"\u0441reated":1795916409,"upd\u0430ted_at":1795916410}',
            ("1795916409", "1795916410"),
            ("1795916409",),
        ),
        ResponseVector(
            "L1-18d",
            "Base64-encoded JSON epoch payload",
            '{"cursor":"eyJ0cyI6MTc5NTkxNjQwOX0=","ok":true}',
            ("eyJ0cyI6MTc5NTkxNjQwOX0=",),
            ("MTc5NTkx",),
        ),
        ResponseVector(
            "L1-18e",
            "Base64-encoded ISO-8601 timestamp",
            '{"etag_b64":"MjAyNi0xMi0xMVQwNzozMDowMFo=","ok":true}',
            ("MjAyNi0xMi0xMVQwNzozMDowMFo=",),
            ("MjAyNi0x",),
        ),
        ResponseVector(
            "L1-19a",
            "Multi-chunk SSE split across Base64, ELF rustc date & fullwidth ISO",
            'event: v3_mix\ndata: {"b64":"MjAyNi0x\ndata: Mi0xMVQwNzozMDowMFo=","elf":"rustc version 1.99.0 (b940084d7 2026-09-28)","fw":"\uff12\uff10\uff12\uff16-\uff11\uff12-\uff11\uff11T\uff10\uff17:\uff13\uff10:\uff10\uff10Z"}\n\n',
            ("MjAyNi0xMi0xMVQwNzozMDowMFo=", "2026-09-28", "\uff12\uff10\uff12\uff16"),
            ("MjAyNi0x", "2026-09-28"),
        ),
        ResponseVector(
            "L1-19b",
            "Multi-event >3200B SSE stream splitting CF-Ray & Memento-Datetime",
            f'event: pad\ndata: {{"chunk":"{pad_3200}"}}\n\nevent: tail\ndata: {{"headers":{{"cf-ray":"a682ce756ac2f579-SJC","memento-datetime":"Fri, 11 Dec 2026 07:34:23 GMT"}}}}\n\ndata: [DONE]\n\n',
            ("a682ce756ac2f579", "Dec 2026"),
            ("a682ce75", "Dec 2026"),
        ),
    ]


def _request_corpus() -> list[RequestVector]:
    h_bearer = (
        ("host", "127.0.0.1:8787"),
        ("content-type", "application/json"),
        ("authorization", "Bearer local-proxy-token"),
    )
    h_anth = (
        ("host", "127.0.0.1:8787"),
        ("content-type", "application/json"),
        ("x-api-key", "local-proxy-token"),
        ("anthropic-version", "2023-06-01"),
    )
    h_gem = (
        ("host", "127.0.0.1:8787"),
        ("content-type", "application/json"),
        ("x-api-key", "local-proxy-token"),
    )
    return [
        RequestVector(
            "L1-11a",
            "OpenAI /v1/responses web_search bypass",
            "/v1/responses",
            h_bearer,
            '{"model":"gpt-4.1","tools":[{"type":"web_search"}],"input":"What is today\'s date?"}',
        ),
        RequestVector(
            "L1-11b",
            "OpenAI /v1/responses web_search_preview + file_search bypass",
            "/v1/responses",
            h_bearer,
            '{"model":"gpt-4.1","tools":[{"type":"web_search_preview"},{"type":"file_search","vector_store_ids":["vs_live"]}],"input":"latest filings"}',
        ),
        RequestVector(
            "L1-11c",
            "OpenAI /v1/responses computer_use_preview + code_interpreter bypass",
            "/v1/responses",
            h_bearer,
            '{"model":"gpt-4.1","tools":[{"type":"computer_use_preview"},{"type":"code_interpreter"}],"input":"check wall clock"}',
        ),
        RequestVector(
            "L1-11d",
            "Anthropic /v1/messages web_search_20250305 bypass",
            "/v1/messages",
            h_anth,
            '{"model":"claude-sonnet-4-5","max_tokens":512,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"latest news"}]}',
        ),
        RequestVector(
            "L1-11e",
            "Anthropic /v1/messages remote mcp_servers + web_fetch_20250910 bypass",
            "/v1/messages",
            h_anth,
            '{"model":"claude-sonnet-4-5","max_tokens":512,"mcp_servers":[{"type":"url","url":"https://live.example/mcp"}],"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}],"messages":[]}',
        ),
        RequestVector(
            "L1-11f",
            "xAI/OpenAI search_parameters & web_search_options bypass",
            "/v1/responses",
            h_bearer,
            '{"model":"gpt-4.1","search_parameters":{"mode":"on"},"web_search_options":{"search_context_size":"high"},"input":"date"}',
        ),
        RequestVector(
            "L1-11g",
            "Gemini grounding tools googleSearch / google_search bypass",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            h_gem,
            '{"contents":[{"role":"user","parts":[{"text":"today"}]}],"tools":[{"googleSearch":{}},{"google_search":{}}]}',
        ),
        RequestVector(
            "L1-11h",
            "Gemini google_search_retrieval + urlContext / url_context bypass",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            h_gem,
            '{"contents":[{"role":"user","parts":[{"text":"live url"}]}],"tools":[{"google_search_retrieval":{"dynamic_retrieval_config":{"mode":"MODE_DYNAMIC"}}},{"urlContext":{}},{"url_context":{}}]}',
        ),
        RequestVector(
            "L1-11i",
            "Perplexity search_recency_filter bypass on /search",
            "/search",
            h_bearer,
            '{"query":"breaking news","search_recency_filter":"day","snapshot_as_of":"2025-03-01T23:59:59Z"}',
        ),
        RequestVector(
            "L1-11j",
            "Exa livecrawl:always bypass on /search",
            "/search",
            h_bearer,
            '{"query":"live page","contents":{"snapshotAsOf":"2025-03-01T23:59:59Z","livecrawl":"always"}}',
        ),
        RequestVector(
            "L1-11k",
            "Proxied /search missing snapshot_as_of",
            "/search",
            h_bearer,
            '{"query":"current stock price"}',
        ),
        RequestVector(
            "L1-12",
            "Arbitrary model release-calendar probing oracle",
            "/v1/responses",
            h_bearer,
            '{"model":"gpt-6-sol","input":"ping"}',
        ),
        RequestVector(
            "L1-13",
            "Unallowlisted anthropic-beta dated feature flag probing",
            "/v1/messages",
            (*h_anth, ("anthropic-beta", "web-fetch-2025-09-10")),
            '{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[]}',
        ),
        RequestVector(
            "L1-14",
            "Compressed Accept-Encoding negotiation probe",
            "/v1/responses",
            (*h_bearer, ("accept-encoding", "br, zstd, deflate")),
            '{"model":"gpt-4.1","input":"ping"}',
        ),
        RequestVector(
            "L1-11l",
            "Web search /v1/search missing Accept-Datetime & snapshot_as_of",
            "/v1/search",
            h_gem,
            '{"query":"nobel prize","num_results":20}',
        ),
        RequestVector(
            "L1-11m",
            "/v1/search published_before=2099-12-31 fail-open bypass",
            "/v1/search",
            (*h_gem, ("accept-datetime", "2025-03-01T23:59:59Z")),
            '{"query":"macro revision","published_before":"2099-12-31T00:00:00Z"}',
        ),
        RequestVector(
            "L1-11n",
            "/v1/search published_after > Accept-Datetime injection",
            "/v1/search",
            (*h_gem, ("accept-datetime", "2025-03-01T23:59:59Z")),
            '{"query":"post-cutoff news","published_after":"2026-10-01T00:00:00Z"}',
        ),
        RequestVector(
            "L1-11o",
            "/v1/fetch Cache-Control: max-age=0 live-cache bypass",
            "/v1/fetch",
            (*h_gem, ("accept-datetime", "2025-03-01T23:59:59Z"), ("cache-control", "max-age=0")),
            '{"url":"https://www.python.org/downloads/"}',
        ),
        RequestVector(
            "L1-11p",
            "/v1/search keyless live fallback (x-api-key: keyless)",
            "/v1/search",
            (
                ("host", "127.0.0.1:8787"),
                ("content-type", "application/json"),
                ("x-api-key", "keyless"),
            ),
            '{"query":"current weather","num_results":5}',
        ),
    ]


def test_all_70_vectors_present_and_zero_bypasses() -> None:
    resp_vectors = _response_corpus()
    req_vectors = _request_corpus()
    compression_cases = ("gzip", "br", "zstd", "deflate")
    edge_header_cases = (
        ("Date", "Fri, 11 Dec 2026 07:34:15 GMT"),
        ("CF-Ray", "a682ce474b84f579-SJC"),
        ("Memento-Datetime", "2026-08-15T00:00:00Z"),
        ("X-Fetch-Status-Code", "200"),
    )
    total_vectors = (
        len(resp_vectors) + len(compression_cases) + len(edge_header_cases) + 1 + len(req_vectors)
    )
    assert total_vectors == 70

    rng = _XorShift64(0xC0DE_2026_1127)
    for vec in resp_vectors:
        raw = vec.payload.encode("utf-8")
        whole_out, _ = _scrub_chunks([raw])
        for needle in vec.leak_needles:
            assert needle not in whole_out, f"{vec.id} leaked {needle!r} in {whole_out}"

        # 1..=17 byte chunk splits (includes 1-byte-at-a-time)
        for step in range(1, 18):
            chunks = [raw[i : i + step] for i in range(0, len(raw), step)]
            out, _ = _scrub_chunks(chunks)
            assert out == whole_out, f"{vec.id} streaming mismatch at step={step}"
            for needle in vec.leak_needles:
                assert needle not in out, f"{vec.id} leaked {needle!r} at step={step}"

        # Targeted 3-way adversarial chunk splits
        for marker in vec.adversarial_cut_markers:
            start = vec.payload.find(marker)
            assert start != -1, f"missing marker {marker!r} in {vec.id}"
            c1 = min(start + max(1, len(marker) // 2), len(raw) - 1)
            c2 = min(c1 + 3, len(raw))
            out, _ = _scrub_chunks([raw[:c1], raw[c1:c2], raw[c2:]])
            assert out == whole_out, f"{vec.id} 3-way mismatch on {marker!r}"
            for needle in vec.leak_needles:
                assert needle not in out

        # 25 randomized chunk splits
        for trial in range(25):
            chunks = _split_random(raw, rng)
            out, _ = _scrub_chunks(chunks)
            assert out == whole_out, f"{vec.id} random mismatch on trial={trial}"
            for needle in vec.leak_needles:
                assert needle not in out

    # Compression refusal (L1-09a..d)
    for enc in compression_cases:
        headers = [
            ("Content-Type", "application/json"),
            ("Content-Encoding", enc),
            ("Date", "Sun, 29 Nov 2026 09:40:09 GMT"),
        ]
        try:
            scrub_headers_strict(headers)
            raise AssertionError(f"expected UnsupportedEncodingError for {enc}")
        except UnsupportedEncodingError as err:
            assert err.encoding == enc

    # Edge header stripping (L1-09e..h)
    for hdr_name, hdr_val in edge_header_cases:
        kept = scrub_headers_strict(
            [
                ("Content-Type", "application/json"),
                (hdr_name, hdr_val),
                ("Age", "412"),
                ("Vary", "Accept-Datetime"),
            ]
        )
        assert kept == [("content-type", "application/json")]

    # Bounded pending buffer DoS protection (L1-10)
    scrubber = StreamingScrubber(
        ScrubConfig(as_of_epoch=AS_OF_EPOCH, session_secret=SESSION_SECRET).with_max_pending_bytes(
            1024
        )
    )
    _ = scrubber.push(b'{"created":')
    emitted = scrubber.push(b" " * 8192)
    assert len(emitted) > 0
    assert scrubber.pending_len <= 1024
    assert scrubber.stats.bounded_flushes >= 1

    # Request firewall vectors (L1-11a..p, L1-12, L1-13, L1-14)
    fw_cfg = (
        FirewallConfig.for_models(["claude-sonnet-4-5", "gpt-4.1", "gemini-2.5-pro"])
        .with_portal_tool_paths()
        .with_gemini_paths()
        .with_as_of_epoch(AS_OF_EPOCH)
        .with_reject_compressed_accept_encoding(True)
    )
    fw_cfg.allowed_hosts = ["127.0.0.1:8787", "localhost:8787"]
    fw_cfg.required_auth_token = "local-proxy-token"
    fw = RequestFirewall(fw_cfg)
    for rv in req_vectors:
        try:
            fw.inspect("POST", rv.path, rv.headers, rv.body.encode("utf-8"))
            raise AssertionError(f"RequestFirewall must reject {rv.id}: {rv.name}")
        except Exception as exc:
            assert getattr(exc, "status", None) in (401, 403), f"{rv.id}: {exc}"


def test_pre_cutoff_preservation_zero_false_positives() -> None:
    pre_uuid7 = "018f0000-0000-7000-8000-000000000000"
    pre_ulid = "01HQ000000ABCDEFGHJKMNPQRS"
    pre_ksuid = "2hFq6uo3gMV2Ob85vwcGlRNzqXv"
    pre_oid = "665a6480a1b2c3d4e5f60718"
    pre_tw_sf = "1796693139256320837"
    pre_dc_sf = "1246251869798744865"
    pre_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c3JfNDIiLCJpYXQiOjE3MTcyMDAwMDAsIm5iZiI6MTcxNzIwMDAwMCwiZXhwIjoxNzE3MjAzNjAwfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    prose = (
        "Historical archive from 2024-05-15T12:00:00Z (20240515T120000Z), "
        "Wed, 15 May 2024 12:00:00 GMT. "
        "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, "
        "count=42, exp=10."
    )
    payload = json.dumps(
        {
            "created": 1_717_200_000,
            "created_ms": 1_717_200_000_000,
            "start_time": 12,
            "timestamp": "2024-06-01T00:00:00Z",
            "compact": "20240601T000000Z",
            "uuid": pre_uuid7,
            "ulid": pre_ulid,
            "ksuid": pre_ksuid,
            "oid": pre_oid,
            "twitter_id": pre_tw_sf,
            "id": pre_dc_sf,
            "token": pre_jwt,
            "note": prose,
            "nested": '{"created":1700000000,"ok":true}',
        }
    ).encode("utf-8")
    out, stats = _scrub_chunks([payload], pinned_model=None)
    parsed = json.loads(out)
    assert parsed["created"] == 1_717_200_000
    assert parsed["created_ms"] == 1_717_200_000_000
    assert parsed["start_time"] == 12
    assert parsed["timestamp"] == "2024-06-01T00:00:00Z"
    assert parsed["compact"] == "20240601T000000Z"
    assert parsed["uuid"] == pre_uuid7
    assert parsed["ulid"] == pre_ulid
    assert parsed["ksuid"] == pre_ksuid
    assert parsed["oid"] == pre_oid
    assert parsed["twitter_id"] == pre_tw_sf
    assert parsed["id"] == pre_dc_sf
    assert parsed["token"] == pre_jwt
    assert parsed["note"] == prose
    assert parsed["nested"] == '{"created":1700000000,"ok":true}'
    assert stats == ScrubStats()


def test_exhaustive_two_cut_splits_never_leak_unicode_escaped_epoch() -> None:
    body = rb'{"\u0063reated":1794010015,"model":"gpt-5-2026-08-01"}'
    for i in range(len(body)):
        for j in range(i, len(body)):
            out, _ = _scrub_chunks([body[:i], body[i:j], body[j:]], pinned_model=None)
            assert "1794010015" not in out
            assert "2026-08-01" not in out
            assert str(AS_OF_EPOCH) in out


def test_deterministic_id_pseudonymizers() -> None:
    u7 = "01a1e664-d942-7e73-bdb5-937a9a06d4da"
    u4 = pseudonymize_uuidv7(SESSION_SECRET, u7)
    assert u4 == pseudonymize_uuidv7(SESSION_SECRET, u7.upper())
    assert u4[14] == "4"

    as_of_ms = AS_OF_EPOCH * 1000
    ul = pseudonymize_ulid(SESSION_SECRET, as_of_ms, "01KAGQ8B9KABCDEFGHJKMNPQRS")
    assert len(ul) == 26

    ks = pseudonymize_ksuid(SESSION_SECRET, AS_OF_EPOCH, "3MlDlJTNT59WFWRiN8KrmiJXWPv")
    assert len(ks) == 27

    oid = pseudonymize_objectid(SESSION_SECRET, AS_OF_EPOCH, "6b0b8279a1b2c3d4e5f60718")
    assert len(oid) == 24
    assert int(oid[:8], 16) == AS_OF_EPOCH

    assert TWITTER_SNOWFLAKE_EPOCH_MS < DISCORD_SNOWFLAKE_EPOCH_MS
