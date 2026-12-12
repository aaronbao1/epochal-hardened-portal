"""Hardened streaming JSON/SSE temporal response scrubber (F-02, F-05)."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import email.utils
import hashlib
import hmac
import json
import math
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_MAX_PENDING_BYTES: int = 1 << 20
_FALLBACK_OVERLAP: int = 256
_MAX_NESTED_JSON_DEPTH: int = 4

_MAX_PLAUSIBLE_EPOCH_SECS: int = 2_524_608_000
_MAX_PLAUSIBLE_EPOCH_MS: int = 2_524_608_000_000

_KSUID_EPOCH_SECS: int = 1_400_000_000
TWITTER_SNOWFLAKE_EPOCH_MS: int = 1_288_834_974_657
DISCORD_SNOWFLAKE_EPOCH_MS: int = 1_420_070_400_000

_SAFE_RESPONSE_HEADERS: frozenset[str] = frozenset({"content-type", "content-language"})

TEMPORAL_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

SNOWFLAKE_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

OBJECTID_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_MAP: dict[str, int] = {ch: idx for idx, ch in enumerate(_CROCKFORD)}
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BASE62_MAP: dict[str, int] = {ch: idx for idx, ch in enumerate(_BASE62)}

_CONFUSABLE_CHAR_MAP: dict[str, str] = {
    "\u0430": "a",
    "\u0410": "a",
    "\u03b1": "a",
    "\u0441": "c",
    "\u0421": "c",
    "\u0435": "e",
    "\u0415": "e",
    "\u03b5": "e",
    "\u043e": "o",
    "\u041e": "o",
    "\u03bf": "o",
    "\u0440": "p",
    "\u0420": "p",
    "\u03c1": "p",
    "\u0445": "x",
    "\u0425": "x",
    "\u03c7": "x",
    "\u0456": "i",
    "\u0406": "i",
    "\u03b9": "i",
    "\u0455": "s",
    "\u0405": "s",
    "\u0442": "t",
    "\u0422": "t",
    "\u03c4": "t",
    "\u0501": "d",
}
_ZERO_WIDTH_CHARS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"})

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b")
_UUIDV7_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ULID_RE = re.compile(r"\b[0-7][0-9A-HJKMNP-TV-Z]{25}\b")
_KSUID_RE = re.compile(r"\b[0-9A-Za-z]{27}\b")
_OBJECTID_RE = re.compile(r"\b[0-9a-fA-F]{24}\b")
_ANTHROPIC_ID_RE = re.compile(
    r"\b(msg|req|toolu|srvtoolu|batch|file|chatcmpl|resp)_01[0-9A-Za-z]{16,32}\b"
)
_ISO_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b",
    re.IGNORECASE,
)
_NAIVE_ISO_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?!\.\d|[0-9Zz]|[+-]\d{2})\b",
    re.IGNORECASE,
)
_COMPACT_ISO_RE = re.compile(
    r"\b(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])T"
    r"([01]\d|2[0-3])([0-5]\d)([0-5]\d)(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})\b"
)
_RFC2822_RE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b"
)
_MODEL_SNAPSHOT_RE = re.compile(r"-20\d{2}-?(?:0[1-9]|1[0-2])-?(?:0[1-9]|[12]\d|3[01])\b")
_FALLBACK_NUM_KEY_RE = re.compile(
    r'(\\*)"(created|created_at|expires_at|completed_at|updated_at|timestamp|created_time|'
    r"modified_at|createdAt|updatedAt|expiresAt|completedAt|created_ms|reset_at|"
    r"issued_at|start_time|end_time|server_time|published_at|x-ratelimit-reset|"
    r"x-ratelimit-reset-requests|x-ratelimit-reset-tokens|ratelimit-reset|iat|exp|nbf|auth_time)"
    r'(\\*)"(\s*):(\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)',
    re.IGNORECASE,
)
_FALLBACK_SNOWFLAKE_RE = re.compile(
    r'"(id|snowflake|snowflake_id|request_id|message_id|msg_id|tweet_id|twitter_id|'
    r"discord_id|channel_id|guild_id|event_id|trace_id|correlation_id|session_id|"
    r'run_id|thread_id)"(\s*):(\s*)("?)(\d{17,20})("?)',
    re.IGNORECASE,
)
_FALLBACK_FP_RE = re.compile(r'"system_fingerprint"(\s*):(\s*)"[^"]*"')
_FALLBACK_MODEL_RE = re.compile(r'"model"(\s*):(\s*)"([^"]*)"')
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_ISO_DATE_IN_ERROR_RE = re.compile(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
_CF_RAY_RE = re.compile(r"\b[0-9a-fA-F]{16}-[A-Z]{3}\b")
_RUSTC_COMMENT_RE = re.compile(
    r"\brustc\s+version\s+(\d+\.\d+\.\d+)\s*\(([0-9a-f]+)\s+(20\d{2}-\d{2}-\d{2})\)",
    re.IGNORECASE,
)
_CLANG_VER_RE = re.compile(
    r"\bclang\s+version\s+(\d+)\.(\d+)(?:\.(\d+))?(?:\s*\([^)]*\))?",
    re.IGNORECASE,
)
_GCC_DATE_RE = re.compile(
    r"\bGCC:\s*\([^)]+\)\s+\d+\.\d+\.\d+\s+(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b"
)
_WILD_LINKER_RE = re.compile(r"\bWild\s+\d+\.\d+(?:\.\d+)?\b")
_KERNEL_BANNER_RE = re.compile(
    r"Linux\s+version\s+(6\.(?:1[2-9]|[2-9]\d)\.\d+)([^\n]{0,80}?)"
    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?:UTC|GMT)\s+(20\d{2})"
)
_MARKET_CLOSES_RE = re.compile(
    r"\b(The\s+market\s+closes|market\s+close[ds]?\s+(?:on|at)|settlement\s+date\s*[:=]?)"
    r"\s+(20\d{2}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,128}={0,2}(?![A-Za-z0-9+/=])")
_BARE_TEN_DIGIT_EPOCH_RE = re.compile(r"\b(1[789]\d{8})\b")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


@dataclass
class ScrubConfig:
    """Configuration for :class:`StreamingScrubber`."""

    as_of_epoch: int
    session_secret: bytes = b""
    pinned_model: str | None = None
    model_alias: str | None = None
    model_aliases: dict[str, str] = field(default_factory=dict)
    max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES
    scrub_error_dates: bool = True
    neutral_fingerprint: str = "fp_neutral"

    def __post_init__(self) -> None:
        if not self.session_secret:
            self.session_secret = secrets.token_bytes(32)
        if self.pinned_model is None and self.model_alias is not None:
            self.pinned_model = self.model_alias
        self.max_pending_bytes = max(int(self.max_pending_bytes), 512)

    @classmethod
    def new(
        cls,
        as_of_epoch: int,
        session_secret: bytes | None = None,
        *,
        pinned_model: str | None = None,
        model_alias: str | None = None,
        model_aliases: Mapping[str, str] | None = None,
    ) -> ScrubConfig:
        """Creates a scrubber config for ``as_of_epoch`` and ``session_secret``."""
        return cls(
            as_of_epoch=as_of_epoch,
            session_secret=session_secret or secrets.token_bytes(32),
            pinned_model=pinned_model,
            model_alias=model_alias,
            model_aliases=dict(model_aliases or {}),
        )

    def with_pinned_model(self, model: str) -> ScrubConfig:
        """Returns a copy configured with ``pinned_model``."""
        self.pinned_model = model
        self.model_alias = model
        return self

    def with_max_pending_bytes(self, max_bytes: int) -> ScrubConfig:
        """Updates the pending buffer limit (clamped to >= 512 bytes)."""
        self.max_pending_bytes = max(int(max_bytes), 512)
        return self

    @property
    def as_of_dt(self) -> dt.datetime:
        return dt.datetime.fromtimestamp(self.as_of_epoch, tz=dt.UTC)

    @property
    def as_of_rfc3339(self) -> str:
        return self.as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def as_of_compact_iso(self) -> str:
        return self.as_of_dt.strftime("%Y%m%dT%H%M%SZ")

    @property
    def as_of_rfc2822(self) -> str:
        return email.utils.format_datetime(self.as_of_dt, usegmt=True)

    @property
    def as_of_date(self) -> dt.date:
        return self.as_of_dt.date()

    @property
    def as_of_ms(self) -> int:
        return max(self.as_of_epoch, 0) * 1_000


@dataclass
class ScrubStats:
    """Telemetry counters recorded by :class:`StreamingScrubber`."""

    temporal_fields_rewritten: int = 0
    timestamps_clamped: int = 0
    ids_pseudonymized: int = 0
    fingerprints_masked: int = 0
    bounded_flushes: int = 0

    def snapshot(self) -> tuple[int, int, int, int, int]:
        return (
            self.temporal_fields_rewritten,
            self.timestamps_clamped,
            self.ids_pseudonymized,
            self.fingerprints_masked,
            self.bounded_flushes,
        )


class UnsupportedEncodingError(ValueError):
    """Raised when upstream returns compressed bytes that cannot be safely scrubbed."""

    def __init__(self, encoding: str) -> None:
        self.encoding = encoding
        super().__init__(
            f"upstream response used unsupported content-encoding {encoding!r}; "
            "cannot scrub compressed bytes"
        )


def _iter_headers(
    headers: Iterable[tuple[str, str]] | Mapping[str, str],
) -> list[tuple[str, str]]:
    if isinstance(headers, Mapping):
        return list(headers.items())
    return list(headers)


def _format_http_date(epoch: int) -> str:
    return email.utils.format_datetime(dt.datetime.fromtimestamp(epoch, tz=dt.UTC), usegmt=True)


def scrub_headers(
    headers: Iterable[tuple[str, str]] | Mapping[str, str],
    *,
    as_of_epoch: int | None = None,
    pin_date: bool = False,
    allow_memento_datetime: bool = False,
) -> list[tuple[str, str]]:
    """Filters HTTP response headers to the strict safe allowlist."""
    kept: list[tuple[str, str]] = []
    as_of_dt = (
        dt.datetime.fromtimestamp(as_of_epoch, tz=dt.UTC) if as_of_epoch is not None else None
    )
    for name, value in _iter_headers(headers):
        lower = name.strip().lower()
        if lower in _SAFE_RESPONSE_HEADERS:
            kept.append((lower, value))
        elif allow_memento_datetime and lower == "memento-datetime" and as_of_dt is not None:
            parsed = _parse_any_datetime(value.strip())
            if parsed is not None and parsed <= as_of_dt:
                kept.append((lower, value))
    if pin_date and as_of_epoch is not None:
        kept.append(("date", _format_http_date(as_of_epoch)))
    return kept


def scrub_headers_strict(
    headers: Iterable[tuple[str, str]] | Mapping[str, str],
    *,
    as_of_epoch: int | None = None,
    pin_date: bool = False,
    allow_memento_datetime: bool = False,
) -> list[tuple[str, str]]:
    """Like :func:`scrub_headers`, but refuses non-identity ``Content-Encoding``."""
    raw_list = _iter_headers(headers)
    for name, value in raw_list:
        if name.strip().lower() == "content-encoding":
            trimmed = value.strip()
            if trimmed and trimmed.lower() != "identity":
                raise UnsupportedEncodingError(trimmed)
    return scrub_headers(
        raw_list,
        as_of_epoch=as_of_epoch,
        pin_date=pin_date,
        allow_memento_datetime=allow_memento_datetime,
    )


def _hmac_bytes(secret: bytes, domain: bytes, text: str) -> bytes:
    return hmac.new(secret, domain + b":" + text.encode("utf-8"), hashlib.sha256).digest()


def pseudonymize_uuidv7(secret: bytes, original: str) -> str:
    """Deterministically pseudonymizes a UUIDv7 into a valid RFC 4122 UUIDv4."""
    digest = _hmac_bytes(secret, b"uuidv7", original.lower())
    buf = bytearray(digest[:16])
    buf[6] = (buf[6] & 0x0F) | 0x40
    buf[8] = (buf[8] & 0x3F) | 0x80
    h = buf.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def pseudonymize_ulid(secret: bytes, as_of_ms: int, original: str) -> str:
    """Deterministically pseudonymizes a ULID while pinning its timestamp to ``as_of_ms``."""
    digest = _hmac_bytes(secret, b"ulid", original)
    ts = max(as_of_ms, 0) & ((1 << 48) - 1)
    head = "".join(_CROCKFORD[(ts >> (shift * 5)) & 0x1F] for shift in range(9, -1, -1))
    bits = int.from_bytes(digest[:10], "big")
    tail = "".join(_CROCKFORD[(bits >> (shift * 5)) & 0x1F] for shift in range(15, -1, -1))
    return head + tail


def pseudonymize_ksuid(secret: bytes, as_of_epoch: int, original: str) -> str:
    """Deterministically pseudonymizes a 27-char Base62 KSUID pinned to ``as_of_epoch``."""
    digest = _hmac_bytes(secret, b"ksuid", original)
    ts = max(0, min(as_of_epoch - _KSUID_EPOCH_SECS, 0xFFFF_FFFF))
    val = (ts << 128) | int.from_bytes(digest[:16], "big")
    chars = ["0"] * 27
    for idx in range(26, -1, -1):
        val, rem = divmod(val, 62)
        chars[idx] = _BASE62[rem]
    return "".join(chars)


def pseudonymize_objectid(secret: bytes, as_of_epoch: int, original: str) -> str:
    """Deterministically pseudonymizes a 24-hex MongoDB ObjectId pinned to ``as_of_epoch``."""
    digest = _hmac_bytes(secret, b"objectid", original.lower())
    ts = max(0, min(as_of_epoch, 0xFFFF_FFFF))
    raw = ts.to_bytes(4, "big") + digest[:8]
    return raw.hex()


def pseudonymize_snowflake(secret: bytes, epoch_ms: int, as_of_ms: int, original: str) -> int:
    """Deterministically pseudonymizes a 64-bit Snowflake ID pinned to ``as_of_ms``."""
    digest = _hmac_bytes(secret, b"snowflake", original)
    ts_part = max(0, as_of_ms - epoch_ms) << 22
    low_22 = int.from_bytes(digest[:8], "big") & ((1 << 22) - 1)
    return ts_part | low_22


def pseudonymize_prefixed_01(secret: bytes, prefix: str, original: str) -> str:
    """Deterministically pseudonymizes provider monotonic ``_01...`` IDs."""
    digest = _hmac_bytes(secret, b"prefixed01", original)
    suffix_len = max(16, min(32, len(original) - len(prefix) - 3))
    suffix = "".join(_BASE58[digest[i % len(digest)] % 58] for i in range(suffix_len))
    return f"{prefix}_01{suffix}"


def pseudonymize_cf_ray(secret: bytes, original: str) -> str:
    """Deterministically pseudonymizes a Cloudflare ``CF-Ray`` identifier."""
    digest = _hmac_bytes(secret, b"cf-ray", original.lower())
    return f"{digest[:8].hex()}-PIN"


def _decode_uuidv7_ms(uuid_str: str) -> int | None:
    if len(uuid_str) != 36:
        return None
    try:
        return int(uuid_str[0:8] + uuid_str[9:13], 16)
    except ValueError:
        return None


def _decode_ulid_ms(ulid_str: str) -> int | None:
    if len(ulid_str) != 26:
        return None
    ts = 0
    for ch in ulid_str[:10]:
        val = _CROCKFORD_MAP.get(ch)
        if val is None:
            return None
        ts = (ts << 5) | val
    return ts


def _looks_like_ksuid_token(token: str) -> bool:
    if len(token) != 27:
        return False
    has_digit = any(ch.isdigit() for ch in token)
    has_alpha = any(ch.isalpha() for ch in token)
    return has_digit and has_alpha


def _decode_ksuid_secs(ksuid: str) -> int | None:
    if len(ksuid) != 27:
        return None
    acc = 0
    for ch in ksuid:
        digit = _BASE62_MAP.get(ch)
        if digit is None:
            return None
        acc = acc * 62 + digit
    if acc >= (1 << 160):
        return None
    return _KSUID_EPOCH_SECS + (acc >> 128)


def _decode_objectid_secs(oid: str) -> int | None:
    if len(oid) != 24:
        return None
    try:
        return int(oid[0:8], 16)
    except ValueError:
        return None


def _detect_post_cutoff_snowflake(lower_key: str, id_u64: int, as_of_ms: int) -> int | None:
    ts_offset = id_u64 >> 22
    if ts_offset == 0:
        return None
    if "twitter" in lower_key or "tweet" in lower_key:
        ts = ts_offset + TWITTER_SNOWFLAKE_EPOCH_MS
        return TWITTER_SNOWFLAKE_EPOCH_MS if as_of_ms < ts <= _MAX_PLAUSIBLE_EPOCH_MS else None
    if "discord" in lower_key or "guild" in lower_key or "channel" in lower_key:
        ts = ts_offset + DISCORD_SNOWFLAKE_EPOCH_MS
        return DISCORD_SNOWFLAKE_EPOCH_MS if as_of_ms < ts <= _MAX_PLAUSIBLE_EPOCH_MS else None
    ts_tw = ts_offset + TWITTER_SNOWFLAKE_EPOCH_MS
    if as_of_ms < ts_tw <= _MAX_PLAUSIBLE_EPOCH_MS:
        return TWITTER_SNOWFLAKE_EPOCH_MS
    ts_dc = ts_offset + DISCORD_SNOWFLAKE_EPOCH_MS
    if as_of_ms < ts_dc <= _MAX_PLAUSIBLE_EPOCH_MS:
        return DISCORD_SNOWFLAKE_EPOCH_MS
    return None


def _base64url_decode(raw: str) -> bytes | None:
    if not raw or any(
        ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=" for ch in raw
    ):
        return None
    stripped = raw.rstrip("=")
    pad = (-len(stripped)) % 4
    try:
        return base64.urlsafe_b64decode(stripped + ("=" * pad))
    except ValueError:
        return None


def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _has_fullwidth_or_zero_width(text: str) -> bool:
    return any(ch in _ZERO_WIDTH_CHARS or (0xFF01 <= ord(ch) <= 0xFF5E) for ch in text)


def _normalize_fullwidth_and_zw(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch in _ZERO_WIDTH_CHARS:
            continue
        code = ord(ch)
        if 0xFF01 <= code <= 0xFF5E:
            out.append(chr(code - 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


def _normalize_confusable_key(key: str) -> str:
    out: list[str] = []
    for ch in key:
        if ch in _ZERO_WIDTH_CHARS:
            continue
        code = ord(ch)
        mapped = (
            chr(code - 0xFEE0) if 0xFF01 <= code <= 0xFF5E else _CONFUSABLE_CHAR_MAP.get(ch, ch)
        )
        out.append(mapped.lower())
    return "".join(out)


def _decode_ascii_unicode_escapes(text: str) -> str:
    if "\\u" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0x20 <= code <= 0x7E and code not in (0x22, 0x5C):
            return chr(code)
        return match.group(0)

    return _UNICODE_ESCAPE_RE.sub(_repl, text)


def _parse_iso(raw: str) -> dt.datetime | None:
    candidate = raw
    if candidate.endswith(("z", "Z")):
        candidate = candidate[:-1] + "+00:00"
    if len(candidate) > 10 and candidate[10] in (" ", "t"):
        candidate = candidate[:10] + "T" + candidate[11:]
    try:
        parsed = dt.datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.UTC)


def _parse_naive_iso(raw: str) -> dt.datetime | None:
    if _NAIVE_ISO_DATETIME_RE.fullmatch(raw) is None:
        return None
    candidate = raw
    if len(candidate) > 10 and candidate[10] in (" ", "t"):
        candidate = candidate[:10] + "T" + candidate[11:]
    try:
        parsed = dt.datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return None
    return parsed.replace(tzinfo=dt.UTC)


def _parse_compact_iso(raw: str) -> dt.datetime | None:
    match = _COMPACT_ISO_RE.fullmatch(raw)
    if match is None:
        return None
    frac = f".{match.group(7)}" if match.group(7) else ""
    tz = match.group(8)
    rfc = (
        f"{match.group(1)}-{match.group(2)}-{match.group(3)}T"
        f"{match.group(4)}:{match.group(5)}:{match.group(6)}{frac}{tz}"
    )
    return _parse_iso(rfc)


def _parse_rfc2822(raw: str) -> dt.datetime | None:
    try:
        parsed = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.UTC)


def _parse_any_datetime(raw: str) -> dt.datetime | None:
    return _parse_iso(raw) or _parse_compact_iso(raw) or _parse_rfc2822(raw)


def _find_sse_event_end(buf: bytearray) -> tuple[int | None, int]:
    lf = buf.find(b"\n\n")
    crlf = buf.find(b"\r\n\r\n")
    if lf == -1 and crlf == -1:
        return None, 0
    if lf != -1 and (crlf == -1 or lf < crlf):
        return lf, 2
    return crlf, 4


def _utf8_safe_split(buf: bytearray | bytes, target: int) -> int:
    idx = min(target, len(buf))
    while idx > 0 and (buf[idx] & 0b1100_0000) == 0b1000_0000:
        idx -= 1
    return idx


class StreamingScrubber:
    """Hardened streaming JSON / SSE temporal response scrubber."""

    def __init__(
        self,
        config: ScrubConfig,
        *,
        content_type: str | None = None,
    ) -> None:
        self.config = config
        if content_type is not None:
            self._kind = "sse" if "text/event-stream" in content_type.lower() else "body"
        else:
            self._kind = "unknown"
        self._pending = bytearray()
        self.stats = ScrubStats()
        self._reverse_model_map, self._reverse_model_re = _compile_reverse_model_aliases(
            config.model_aliases
        )

    @classmethod
    def for_content_type(cls, config: ScrubConfig, content_type: str | None) -> StreamingScrubber:
        """Creates a scrubber hinted by the HTTP ``Content-Type`` header."""
        return cls(config, content_type=content_type)

    @property
    def pending_len(self) -> int:
        """Returns the number of currently buffered bytes."""
        return len(self._pending)

    def push(self, chunk: bytes) -> bytes:
        """Pushes the next chunk of response bytes and returns scrubbed bytes."""
        if not chunk:
            return b""
        out = bytearray()
        step = max(self.config.max_pending_bytes, 512)
        for start in range(0, len(chunk), step):
            self._pending.extend(chunk[start : start + step])
            if self._kind == "unknown":
                self._detect_kind()
            if self._kind == "sse":
                self._drain_sse(out)
            else:
                self._drain_body_if_over_cap(out)
        return bytes(out)

    def finish(self) -> bytes:
        """Flushes all remaining buffered bytes on stream EOF."""
        if not self._pending:
            return b""
        rest = bytes(self._pending)
        self._pending.clear()
        out = bytearray()
        if self._kind == "sse":
            self._emit_sse_event(rest, trailing_blank_line=False, out=out)
        else:
            out.extend(self._scrub_complete_body(rest))
        return bytes(out)

    def _detect_kind(self) -> None:
        trimmed = bytes(self._pending).lstrip(b" \t\r\n")
        if not trimmed:
            return
        if trimmed.startswith((b"data:", b"event:", b"id:", b"retry:", b":")):
            self._kind = "sse"
        elif trimmed[:1] in (b"{", b"[") or len(self._pending) >= 16 or b"\n" in self._pending:
            self._kind = "body"

    def _drain_sse(self, out: bytearray) -> None:
        while True:
            idx, delim = _find_sse_event_end(self._pending)
            if idx is not None:
                frame = bytes(self._pending[:idx])
                del self._pending[: idx + delim]
                self._emit_sse_event(frame, trailing_blank_line=True, out=out)
                continue
            if len(self._pending) > self.config.max_pending_bytes:
                self.stats.bounded_flushes += 1
                keep = min(
                    _FALLBACK_OVERLAP, self.config.max_pending_bytes // 2, len(self._pending)
                )
                split = _utf8_safe_split(self._pending, len(self._pending) - keep)
                prefix = bytes(self._pending[:split])
                del self._pending[:split]
                scrubbed = self._scrub_fallback_text(
                    prefix.decode("utf-8", errors="replace"), False
                )
                out.extend(scrubbed.encode("utf-8"))
            break

    def _drain_body_if_over_cap(self, out: bytearray) -> None:
        if len(self._pending) <= self.config.max_pending_bytes:
            return
        self.stats.bounded_flushes += 1
        keep = min(_FALLBACK_OVERLAP, self.config.max_pending_bytes // 2, len(self._pending))
        split = _utf8_safe_split(self._pending, len(self._pending) - keep)
        prefix = bytes(self._pending[:split])
        del self._pending[:split]
        scrubbed = self._scrub_fallback_text(prefix.decode("utf-8", errors="replace"), False)
        out.extend(scrubbed.encode("utf-8"))

    def _emit_sse_event(self, frame: bytes, *, trailing_blank_line: bool, out: bytearray) -> None:
        text = frame.decode("utf-8", errors="replace")
        other_lines: list[str] = []
        data_lines: list[str] = []

        for raw_line in text.split("\n"):
            line = raw_line.removesuffix("\r")
            if not line:
                continue
            if line.startswith("data:"):
                rest = line[5:]
                data_lines.append(rest[1:] if rest.startswith(" ") else rest)
            elif line.startswith("id:"):
                id_val = line[3:].strip()
                scrubbed_id = self._scrub_string_value_depth("id", id_val, False, 0)
                other_lines.append(f"id: {scrubbed_id}")
            elif line.startswith(("event:", "retry:", ":")) or not data_lines:
                scrubbed_line = self._scrub_string_value_depth("", line, False, 0)
                other_lines.append(scrubbed_line)
            else:
                data_lines.append(line)

        for line in other_lines:
            out.extend(line.encode("utf-8"))
            out.append(10)

        if data_lines:
            joined_newline = "\n".join(data_lines)
            joined_compact = "".join(data_lines)
            if joined_newline.strip() == "[DONE]":
                out.extend(b"data: [DONE]\n")
            else:
                parsed: Any = None
                parsed_ok = False
                for candidate in (joined_newline, joined_compact):
                    try:
                        parsed = json.loads(candidate)
                        parsed_ok = True
                        break
                    except ValueError:
                        continue
                if parsed_ok:
                    scrubbed_val = self.scrub_json_value(parsed, in_error_context=False)
                    encoded = json.dumps(scrubbed_val, separators=(",", ":"), ensure_ascii=False)
                    out.extend(b"data: ")
                    out.extend(encoded.encode("utf-8"))
                    out.append(10)
                else:
                    scrubbed_text = self._scrub_fallback_text(joined_newline, False)
                    for subline in scrubbed_text.split("\n"):
                        out.extend(b"data: ")
                        out.extend(subline.encode("utf-8"))
                        out.append(10)

        if trailing_blank_line:
            out.append(10)

    def _scrub_complete_body(self, raw_bytes: bytes) -> bytes:
        try:
            text = raw_bytes.decode("utf-8")
            parsed = json.loads(text)
        except (UnicodeDecodeError, ValueError):
            return self._scrub_fallback_text(
                raw_bytes.decode("utf-8", errors="replace"), True
            ).encode("utf-8")
        in_error = isinstance(parsed, dict) and "error" in parsed
        scrubbed = self.scrub_json_value(parsed, in_error_context=in_error)
        return json.dumps(scrubbed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def scrub_json_value(self, value: Any, *, in_error_context: bool = False) -> Any:
        """Recursively scrubs a parsed JSON value in-place or returning the scrubbed copy."""
        return self._scrub_json_value_depth(copy.deepcopy(value), in_error_context, 0)

    def _scrub_json_value_depth(self, value: Any, in_error_ctx: bool, depth: int) -> Any:
        if isinstance(value, dict):
            return self._scrub_json_object_inner(value, in_error_ctx, False, depth)
        if isinstance(value, list):
            return [self._scrub_json_value_depth(item, in_error_ctx, depth) for item in value]
        if isinstance(value, str):
            return self._scrub_string_value_depth("", value, in_error_ctx, depth)
        return value

    def _scrub_json_object_inner(
        self,
        mapping: dict[str, Any],
        in_error_ctx: bool,
        in_headers_ctx: bool,
        depth: int,
    ) -> dict[str, Any]:
        for key in list(mapping.keys()):
            norm_key = _normalize_confusable_key(str(key))
            child_error_ctx = in_error_ctx or norm_key == "error"
            child_headers_ctx = in_headers_ctx or norm_key == "headers"
            val = mapping[key]

            if norm_key == "system_fingerprint" and isinstance(val, str):
                mapping[key] = self.config.neutral_fingerprint
                self.stats.fingerprints_masked += 1
                continue

            if norm_key in ("model", "model_id") and isinstance(val, str):
                masked = self._mask_model_name(val)
                if masked != val:
                    mapping[key] = masked
                    self.stats.fingerprints_masked += 1
                continue

            if in_headers_ctx:
                if norm_key == "age":
                    mapping[key] = 0
                    self.stats.temporal_fields_rewritten += 1
                    continue
                if norm_key == "cf-ray" and isinstance(val, str):
                    mapping[key] = pseudonymize_cf_ray(self.config.session_secret, val)
                    self.stats.ids_pseudonymized += 1
                    continue
                if norm_key.startswith(("x-fetch-status-", "x-epochal-")):
                    mapping[key] = "[redacted]"
                    self.stats.fingerprints_masked += 1
                    continue
                if norm_key == "vary" and isinstance(val, str) and "accept-datetime" in val.lower():
                    mapping[key] = "Accept-Encoding"
                    self.stats.fingerprints_masked += 1
                    continue

            if norm_key in TEMPORAL_KEYS:
                handled, new_val = self._scrub_temporal_field(norm_key, val)
                if handled:
                    mapping[key] = new_val
                    continue

            if norm_key in SNOWFLAKE_KEYS:
                handled, new_val = self._scrub_snowflake_field(norm_key, val)
                if handled:
                    mapping[key] = new_val
                    continue

            if isinstance(val, dict):
                mapping[key] = self._scrub_json_object_inner(
                    val, child_error_ctx, child_headers_ctx, depth
                )
            elif isinstance(val, list):
                mapping[key] = [
                    self._scrub_json_value_depth(item, child_error_ctx, depth) for item in val
                ]
            elif isinstance(val, str):
                mapping[key] = self._scrub_string_value_depth(norm_key, val, child_error_ctx, depth)

        return mapping

    def _scrub_temporal_field(self, lower_key: str, val: Any) -> tuple[bool, Any]:
        if isinstance(val, bool):
            return False, val
        if isinstance(val, int | float):
            replacement = self._clamp_epoch_number(lower_key, float(val))
            if replacement is not None:
                self.stats.temporal_fields_rewritten += 1
                return True, replacement
            return True, val
        if isinstance(val, str):
            trimmed = val.strip()
            norm_str = _normalize_fullwidth_and_zw(trimmed)
            try:
                raw_num = float(norm_str)
            except ValueError:
                raw_num = math.nan
            if math.isfinite(raw_num):
                replacement = self._clamp_epoch_number(lower_key, raw_num)
                if replacement is not None:
                    self.stats.temporal_fields_rewritten += 1
                    return True, str(replacement)
                return True, val

            parsed_dt = _parse_any_datetime(norm_str)
            if parsed_dt is not None:
                if self._is_after_cutoff(parsed_dt):
                    self.stats.temporal_fields_rewritten += 1
                    self.stats.timestamps_clamped += 1
                    if _COMPACT_ISO_RE.fullmatch(norm_str) and "-" not in norm_str:
                        return True, self.config.as_of_compact_iso
                    if _parse_rfc2822(norm_str) is not None:
                        return True, self.config.as_of_rfc2822
                    return True, self.config.as_of_rfc3339
                return True, val

            naive_dt = _parse_naive_iso(norm_str)
            if naive_dt is not None:
                if self._is_after_cutoff(naive_dt):
                    self.stats.temporal_fields_rewritten += 1
                    self.stats.timestamps_clamped += 1
                    return True, self.config.as_of_dt.strftime("%Y-%m-%dT%H:%M:%S")
                return True, val

            try:
                parsed_date = dt.date.fromisoformat(norm_str)
            except ValueError:
                return False, val
            if parsed_date > self.config.as_of_date:
                self.stats.temporal_fields_rewritten += 1
                self.stats.timestamps_clamped += 1
                return True, self.config.as_of_date.isoformat()
            return True, val
        return False, val

    def _scrub_snowflake_field(self, lower_key: str, val: Any) -> tuple[bool, Any]:
        if isinstance(val, bool):
            return False, val
        as_of_ms = self.config.as_of_ms
        if isinstance(val, int) and val >= 0:
            epoch_ms = _detect_post_cutoff_snowflake(lower_key, val, as_of_ms)
            if epoch_ms is not None:
                pseudo = pseudonymize_snowflake(
                    self.config.session_secret, epoch_ms, as_of_ms, str(val)
                )
                self.stats.ids_pseudonymized += 1
                return True, pseudo
            return False, val
        if isinstance(val, str):
            trimmed = val.strip()
            if 17 <= len(trimmed) <= 20 and trimmed.isascii() and trimmed.isdigit():
                id_u64 = int(trimmed)
                epoch_ms = _detect_post_cutoff_snowflake(lower_key, id_u64, as_of_ms)
                if epoch_ms is not None:
                    pseudo = pseudonymize_snowflake(
                        self.config.session_secret, epoch_ms, as_of_ms, trimmed
                    )
                    self.stats.ids_pseudonymized += 1
                    return True, str(pseudo)
        return False, val

    def _clamp_epoch_number(self, lower_key: str, raw: float) -> int | None:
        if not math.isfinite(raw) or raw <= 0.0:
            return None
        as_of_f = float(self.config.as_of_epoch)
        if raw >= 1_000_000_000_000_000.0:
            return self.config.as_of_epoch * 1_000_000 if raw / 1_000_000.0 > as_of_f else None
        if raw >= 1_000_000_000_000.0 or (lower_key.endswith("_ms") and raw > as_of_f * 1e3):
            return self.config.as_of_epoch * 1_000 if raw / 1_000.0 > as_of_f else None
        if raw > as_of_f:
            return self.config.as_of_epoch
        return None

    def _is_after_cutoff(self, parsed_dt: dt.datetime) -> bool:
        return parsed_dt > self.config.as_of_dt

    def _mask_model_name(self, model: str) -> str:
        if model in self._reverse_model_map:
            return self._reverse_model_map[model]
        stripped = _MODEL_SNAPSHOT_RE.sub("", model)
        if stripped in self._reverse_model_map:
            return self._reverse_model_map[stripped]
        if self.config.pinned_model is not None:
            return self.config.pinned_model
        return _MODEL_SNAPSHOT_RE.sub("-pinned", model)

    def _scrub_string_value_depth(
        self, lower_key: str, text: str, in_error_ctx: bool, depth: int
    ) -> str:
        if depth < _MAX_NESTED_JSON_DEPTH:
            trimmed = text.strip()
            if (trimmed.startswith("{") and trimmed.endswith("}")) or (
                trimmed.startswith("[") and trimmed.endswith("]")
            ):
                try:
                    nested = json.loads(trimmed)
                except ValueError:
                    nested = None
                if nested is not None:
                    before = self.stats.snapshot()
                    nested_err = in_error_ctx or (isinstance(nested, dict) and "error" in nested)
                    scrubbed_nested = self._scrub_json_value_depth(nested, nested_err, depth + 1)
                    if self.stats.snapshot() != before:
                        return json.dumps(
                            scrubbed_nested, separators=(",", ":"), ensure_ascii=False
                        )
                    return text

        if _JWT_RE.search(text):
            return self._scrub_string_with_jwts(lower_key, text, in_error_ctx, depth)

        return self._scrub_non_jwt_string(lower_key, text, in_error_ctx)

    def _scrub_string_with_jwts(
        self, lower_key: str, text: str, in_error_ctx: bool, depth: int
    ) -> str:
        parts: list[str] = []
        last = 0
        for match in _JWT_RE.finditer(text):
            if match.start() > last:
                parts.append(
                    self._scrub_non_jwt_string(lower_key, text[last : match.start()], in_error_ctx)
                )
            parts.append(self._scrub_jwt_token(match.group(0), depth))
            last = match.end()
        if last < len(text):
            parts.append(self._scrub_non_jwt_string(lower_key, text[last:], in_error_ctx))
        return "".join(parts)

    def _scrub_jwt_token(self, token: str, depth: int) -> str:
        pieces = token.split(".")
        if len(pieces) != 3:
            return token
        header_b64, payload_b64, _sig_b64 = pieces
        payload_bytes = _base64url_decode(payload_b64)
        if payload_bytes is None:
            return token
        try:
            payload_val = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return token
        if not isinstance(payload_val, dict):
            return token
        before = self.stats.snapshot()
        scrubbed_payload = self._scrub_json_value_depth(payload_val, False, depth + 1)
        if self.stats.snapshot() == before:
            return token
        new_payload_bytes = json.dumps(
            scrubbed_payload, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        new_payload_b64 = _base64url_encode(new_payload_bytes)
        sig_digest = _hmac_bytes(self.config.session_secret, b"jwt-sig", token)
        new_sig_b64 = _base64url_encode(sig_digest)
        self.stats.timestamps_clamped += 1
        return f"{header_b64}.{new_payload_b64}.{new_sig_b64}"

    def _scrub_non_jwt_string(self, lower_key: str, text: str, in_error_ctx: bool) -> str:
        s = text
        as_of_epoch = self.config.as_of_epoch
        as_of_ms = self.config.as_of_ms

        if "\\u" in s:
            candidate = _decode_ascii_unicode_escapes(s)
            if self._has_post_cutoff_fallback_epoch(candidate):
                s = candidate

        if _FALLBACK_NUM_KEY_RE.search(s):
            count = 0

            def _repl_num(match: re.Match[str]) -> str:
                nonlocal count
                key = match.group(2)
                try:
                    raw_num = float(match.group(6))
                except ValueError:
                    return match.group(0)
                pinned = self._clamp_epoch_number(key.lower(), raw_num)
                if pinned is not None:
                    count += 1
                    return (
                        f'{match.group(1)}"{key}"{match.group(3)}'
                        f"{match.group(4)}:{match.group(5)}{pinned}"
                    )
                return match.group(0)

            s = _FALLBACK_NUM_KEY_RE.sub(_repl_num, s)
            self.stats.temporal_fields_rewritten += count

        if _UUIDV7_RE.search(s):
            count = 0

            def _repl_uuid7(match: re.Match[str]) -> str:
                nonlocal count
                tok = match.group(0)
                ts_ms = _decode_uuidv7_ms(tok)
                if ts_ms is not None and as_of_ms < ts_ms <= _MAX_PLAUSIBLE_EPOCH_MS:
                    count += 1
                    return pseudonymize_uuidv7(self.config.session_secret, tok)
                return tok

            s = _UUIDV7_RE.sub(_repl_uuid7, s)
            self.stats.ids_pseudonymized += count

        if _ULID_RE.search(s):
            count = 0

            def _repl_ulid(match: re.Match[str]) -> str:
                nonlocal count
                tok = match.group(0)
                ts_ms = _decode_ulid_ms(tok)
                if ts_ms is not None and as_of_ms < ts_ms <= _MAX_PLAUSIBLE_EPOCH_MS:
                    count += 1
                    return pseudonymize_ulid(self.config.session_secret, as_of_ms, tok)
                return tok

            s = _ULID_RE.sub(_repl_ulid, s)
            self.stats.ids_pseudonymized += count

        if _KSUID_RE.search(s):
            count = 0

            def _repl_ksuid(match: re.Match[str]) -> str:
                nonlocal count
                tok = match.group(0)
                if _looks_like_ksuid_token(tok):
                    ts_secs = _decode_ksuid_secs(tok)
                    if ts_secs is not None and as_of_epoch < ts_secs <= _MAX_PLAUSIBLE_EPOCH_SECS:
                        count += 1
                        return pseudonymize_ksuid(self.config.session_secret, as_of_epoch, tok)
                return tok

            s = _KSUID_RE.sub(_repl_ksuid, s)
            self.stats.ids_pseudonymized += count

        if _OBJECTID_RE.search(s):
            count = 0
            allow_all_digits = lower_key in OBJECTID_KEYS

            def _repl_oid(match: re.Match[str]) -> str:
                nonlocal count
                tok = match.group(0)
                has_hex_letter = any(ch in "abcdefABCDEF" for ch in tok)
                if allow_all_digits or has_hex_letter:
                    ts_secs = _decode_objectid_secs(tok)
                    if ts_secs is not None and as_of_epoch < ts_secs <= _MAX_PLAUSIBLE_EPOCH_SECS:
                        count += 1
                        return pseudonymize_objectid(self.config.session_secret, as_of_epoch, tok)
                return tok

            s = _OBJECTID_RE.sub(_repl_oid, s)
            self.stats.ids_pseudonymized += count

        if _ANTHROPIC_ID_RE.search(s):
            count = 0

            def _repl_p01(match: re.Match[str]) -> str:
                nonlocal count
                count += 1
                return pseudonymize_prefixed_01(
                    self.config.session_secret, match.group(1), match.group(0)
                )

            s = _ANTHROPIC_ID_RE.sub(_repl_p01, s)
            self.stats.ids_pseudonymized += count

        if _ISO_DATETIME_RE.search(s):
            as_of_str = self.config.as_of_rfc3339
            clamped = 0

            def _repl_iso(match: re.Match[str]) -> str:
                nonlocal clamped
                parsed = _parse_iso(match.group(0))
                if parsed is not None and self._is_after_cutoff(parsed):
                    clamped += 1
                    return as_of_str
                return match.group(0)

            s = _ISO_DATETIME_RE.sub(_repl_iso, s)
            self.stats.timestamps_clamped += clamped

        if _NAIVE_ISO_DATETIME_RE.search(s):
            as_of_naive = self.config.as_of_dt.strftime("%Y-%m-%dT%H:%M:%S")
            clamped = 0

            def _repl_naive_iso(match: re.Match[str]) -> str:
                nonlocal clamped
                parsed = _parse_naive_iso(match.group(0))
                if parsed is not None and self._is_after_cutoff(parsed):
                    clamped += 1
                    return as_of_naive
                return match.group(0)

            s = _NAIVE_ISO_DATETIME_RE.sub(_repl_naive_iso, s)
            self.stats.timestamps_clamped += clamped

        if _COMPACT_ISO_RE.search(s):
            as_of_compact = self.config.as_of_compact_iso
            clamped = 0

            def _repl_ciso(match: re.Match[str]) -> str:
                nonlocal clamped
                parsed = _parse_compact_iso(match.group(0))
                if parsed is not None and self._is_after_cutoff(parsed):
                    clamped += 1
                    return as_of_compact
                return match.group(0)

            s = _COMPACT_ISO_RE.sub(_repl_ciso, s)
            self.stats.timestamps_clamped += clamped

        if _RFC2822_RE.search(s):
            as_of_rfc = self.config.as_of_rfc2822
            clamped = 0

            def _repl_rfc(match: re.Match[str]) -> str:
                nonlocal clamped
                parsed = _parse_rfc2822(match.group(0))
                if parsed is not None and self._is_after_cutoff(parsed):
                    clamped += 1
                    return as_of_rfc
                return match.group(0)

            s = _RFC2822_RE.sub(_repl_rfc, s)
            self.stats.timestamps_clamped += clamped

        is_err_field = in_error_ctx or lower_key in ("message", "detail", "error", "deprecation")
        is_temporal_field = lower_key in TEMPORAL_KEYS
        if (
            (self.config.scrub_error_dates and is_err_field) or is_temporal_field
        ) and _ISO_DATE_IN_ERROR_RE.search(s):
            as_of_date = self.config.as_of_date
            as_of_date_str = as_of_date.isoformat()
            clamped = 0

            def _repl_day(match: re.Match[str]) -> str:
                nonlocal clamped
                try:
                    d = dt.date.fromisoformat(match.group(0))
                except ValueError:
                    return match.group(0)
                if d > as_of_date:
                    clamped += 1
                    return as_of_date_str
                return match.group(0)

            s = _ISO_DATE_IN_ERROR_RE.sub(_repl_day, s)
            self.stats.timestamps_clamped += clamped

        if self._reverse_model_re is not None and self._reverse_model_re.search(s):
            alias_count = 0

            def _repl_model_alias(match: re.Match[str]) -> str:
                nonlocal alias_count
                tok = match.group(0)
                base = _MODEL_SNAPSHOT_RE.sub("", tok)
                alias = self._reverse_model_map.get(tok) or self._reverse_model_map.get(base)
                if alias is not None and alias != tok:
                    alias_count += 1
                    return alias
                return tok

            s = self._reverse_model_re.sub(_repl_model_alias, s)
            self.stats.fingerprints_masked += alias_count

        if is_err_field and _MODEL_SNAPSHOT_RE.search(s):
            count = 0

            def _repl_snap(_match: re.Match[str]) -> str:
                nonlocal count
                count += 1
                return "-pinned"

            s = _MODEL_SNAPSHOT_RE.sub(_repl_snap, s)
            self.stats.fingerprints_masked += count

        if _CF_RAY_RE.search(s):
            count = 0

            def _repl_cfray(match: re.Match[str]) -> str:
                nonlocal count
                count += 1
                return pseudonymize_cf_ray(self.config.session_secret, match.group(0))

            s = _CF_RAY_RE.sub(_repl_cfray, s)
            self.stats.ids_pseudonymized += count

        # ELF .comment & kernel banner toolchain date scrubbing
        if _RUSTC_COMMENT_RE.search(s):
            as_of_date = self.config.as_of_date
            as_of_date_str = as_of_date.isoformat()
            clamped = 0

            def _repl_rustc(match: re.Match[str]) -> str:
                nonlocal clamped
                try:
                    d = dt.date.fromisoformat(match.group(3))
                except ValueError:
                    return match.group(0)
                if d > as_of_date:
                    clamped += 1
                    return f"rustc version 1.78.0 (000000000 {as_of_date_str})"
                return match.group(0)

            s = _RUSTC_COMMENT_RE.sub(_repl_rustc, s)
            self.stats.timestamps_clamped += clamped

        if _GCC_DATE_RE.search(s):
            as_of_date = self.config.as_of_date
            as_of_compact = as_of_date.strftime("%Y%m%d")
            clamped = 0

            def _repl_gcc(match: re.Match[str]) -> str:
                nonlocal clamped
                ymd = f"{match.group(1)}-{match.group(2)}-{match.group(3)}"
                try:
                    d = dt.date.fromisoformat(ymd)
                except ValueError:
                    return match.group(0)
                if d > as_of_date:
                    clamped += 1
                    return f"GCC: (Ubuntu pinned) 11.4.0 {as_of_compact}"
                return match.group(0)

            s = _GCC_DATE_RE.sub(_repl_gcc, s)
            self.stats.timestamps_clamped += clamped

        if _CLANG_VER_RE.search(s):
            as_of_date = self.config.as_of_date
            masked = 0

            def _repl_clang(match: re.Match[str]) -> str:
                nonlocal masked
                major = int(match.group(1))
                date_match = _ISO_DATE_IN_ERROR_RE.search(match.group(0))
                has_post_date = False
                if date_match is not None:
                    try:
                        has_post_date = dt.date.fromisoformat(date_match.group(0)) > as_of_date
                    except ValueError:
                        has_post_date = False
                if has_post_date or (major >= 20 and as_of_date < dt.date(2025, 3, 4)):
                    masked += 1
                    return "clang version 18.1.3 (pinned)"
                return match.group(0)

            s = _CLANG_VER_RE.sub(_repl_clang, s)
            self.stats.fingerprints_masked += masked

        if _WILD_LINKER_RE.search(s) and self.config.as_of_date < dt.date(2026, 1, 1):
            masked = 0

            def _repl_wild(_match: re.Match[str]) -> str:
                nonlocal masked
                masked += 1
                return "GNU ld 2.42"

            s = _WILD_LINKER_RE.sub(_repl_wild, s)
            self.stats.fingerprints_masked += masked

        if _KERNEL_BANNER_RE.search(s):
            as_of_date = self.config.as_of_date
            as_of_rfc = self.config.as_of_rfc2822
            clamped = 0

            def _repl_kernel(match: re.Match[str]) -> str:
                nonlocal clamped
                yr = int(match.group(5))
                if yr >= as_of_date.year and as_of_date < dt.date(2025, 6, 1):
                    clamped += 1
                    return f"Linux version 6.5.0-pinned #1 SMP {as_of_rfc}"
                return match.group(0)

            s = _KERNEL_BANNER_RE.sub(_repl_kernel, s)
            self.stats.timestamps_clamped += clamped

        if _MARKET_CLOSES_RE.search(s):
            as_of_date = self.config.as_of_date
            as_of_date_str = as_of_date.isoformat()
            clamped = 0

            def _repl_market(match: re.Match[str]) -> str:
                nonlocal clamped
                try:
                    d = dt.date.fromisoformat(match.group(2))
                except ValueError:
                    return match.group(0)
                if d > as_of_date:
                    clamped += 1
                    return f"{match.group(1)} {as_of_date_str}"
                return match.group(0)

            s = _MARKET_CLOSES_RE.sub(_repl_market, s)
            self.stats.timestamps_clamped += clamped

        if _has_fullwidth_or_zero_width(s):
            normalized = _normalize_fullwidth_and_zw(s)
            shadow_scrubbed = False
            if (
                _ISO_DATETIME_RE.search(normalized)
                or _NAIVE_ISO_DATETIME_RE.search(normalized)
                or _COMPACT_ISO_RE.search(normalized)
                or _BARE_TEN_DIGIT_EPOCH_RE.search(normalized)
            ):
                temp = normalized
                as_of_str = self.config.as_of_rfc3339

                def _repl_fw_iso(match: re.Match[str]) -> str:
                    nonlocal shadow_scrubbed
                    parsed = _parse_iso(match.group(0))
                    if parsed is not None and self._is_after_cutoff(parsed):
                        shadow_scrubbed = True
                        return as_of_str
                    return match.group(0)

                temp = _ISO_DATETIME_RE.sub(_repl_fw_iso, temp)

                as_of_naive = self.config.as_of_dt.strftime("%Y-%m-%dT%H:%M:%S")

                def _repl_fw_naive_iso(match: re.Match[str]) -> str:
                    nonlocal shadow_scrubbed
                    parsed = _parse_naive_iso(match.group(0))
                    if parsed is not None and self._is_after_cutoff(parsed):
                        shadow_scrubbed = True
                        return as_of_naive
                    return match.group(0)

                temp = _NAIVE_ISO_DATETIME_RE.sub(_repl_fw_naive_iso, temp)

                as_of_compact = self.config.as_of_compact_iso

                def _repl_fw_ciso(match: re.Match[str]) -> str:
                    nonlocal shadow_scrubbed
                    parsed = _parse_compact_iso(match.group(0))
                    if parsed is not None and self._is_after_cutoff(parsed):
                        shadow_scrubbed = True
                        return as_of_compact
                    return match.group(0)

                temp = _COMPACT_ISO_RE.sub(_repl_fw_ciso, temp)

                def _repl_fw_ep(match: re.Match[str]) -> str:
                    nonlocal shadow_scrubbed
                    ep = int(match.group(1))
                    if as_of_epoch < ep <= _MAX_PLAUSIBLE_EPOCH_SECS:
                        shadow_scrubbed = True
                        return str(as_of_epoch)
                    return match.group(0)

                temp = _BARE_TEN_DIGIT_EPOCH_RE.sub(_repl_fw_ep, temp)
                if shadow_scrubbed:
                    self.stats.timestamps_clamped += 1
                    s = temp

        if _BASE64_TOKEN_RE.search(s):
            b64_scrubbed = 0
            as_of_rfc = self.config.as_of_rfc3339

            def _repl_b64(match: re.Match[str]) -> str:
                nonlocal b64_scrubbed
                tok = match.group(0)
                if all(ch in _HEX_CHARS for ch in tok):
                    return tok
                try:
                    stripped = tok.rstrip("=")
                    pad = (-len(stripped)) % 4
                    decoded_bytes = base64.b64decode(stripped + ("=" * pad), validate=True)
                    decoded_str = decoded_bytes.decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    return tok
                if not all(0x20 <= ord(ch) <= 0x7E or ch in "\n\r\t" for ch in decoded_str):
                    return tok
                d_trim = decoded_str.strip()
                if d_trim.startswith("{") and d_trim.endswith("}"):
                    try:
                        nested_val = json.loads(d_trim)
                    except ValueError:
                        nested_val = None
                    if isinstance(nested_val, dict):
                        sub = StreamingScrubber(
                            ScrubConfig(
                                as_of_epoch=self.config.as_of_epoch,
                                session_secret=self.config.session_secret,
                                pinned_model=self.config.pinned_model,
                                model_aliases=dict(self.config.model_aliases),
                                max_pending_bytes=self.config.max_pending_bytes,
                                scrub_error_dates=self.config.scrub_error_dates,
                                neutral_fingerprint=self.config.neutral_fingerprint,
                            )
                        )
                        scrubbed_sub = sub._scrub_json_value_depth(
                            nested_val, False, _MAX_NESTED_JSON_DEPTH
                        )
                        if sub.stats.snapshot() != (0, 0, 0, 0, 0):
                            b64_scrubbed += 1
                            enc = json.dumps(
                                scrubbed_sub, separators=(",", ":"), ensure_ascii=False
                            ).encode("utf-8")
                            return base64.b64encode(enc).decode("ascii")
                dt_val = _parse_any_datetime(d_trim)
                if dt_val is not None and self._is_after_cutoff(dt_val):
                    b64_scrubbed += 1
                    return base64.b64encode(as_of_rfc.encode("utf-8")).decode("ascii")
                return tok

            s = _BASE64_TOKEN_RE.sub(_repl_b64, s)
            self.stats.timestamps_clamped += b64_scrubbed

        return s

    def _has_post_cutoff_fallback_epoch(self, text: str) -> bool:
        as_of_f = float(self.config.as_of_epoch)
        for match in _FALLBACK_NUM_KEY_RE.finditer(text):
            try:
                raw = float(match.group(6))
            except ValueError:
                continue
            if not math.isfinite(raw) or raw <= 0.0:
                continue
            if raw >= 1_000_000_000_000_000.0:
                if raw / 1_000_000.0 > as_of_f:
                    return True
            elif raw >= 1_000_000_000_000.0:
                if raw / 1_000.0 > as_of_f:
                    return True
            elif raw > as_of_f:
                return True
        return False

    def scrub_text(self, text: str, *, in_error_context: bool = False) -> str:
        """Scrubs a complete text string using this scrubber's configuration and stats."""
        return self._scrub_fallback_text(text, in_error_context)

    def _scrub_fallback_text(self, raw: str, in_error_ctx: bool) -> str:
        decoded = _decode_ascii_unicode_escapes(raw)

        temporal_rewrites = 0

        def _repl_num(match: re.Match[str]) -> str:
            nonlocal temporal_rewrites
            key = match.group(2)
            try:
                raw_num = float(match.group(6))
            except ValueError:
                return match.group(0)
            pinned = self._clamp_epoch_number(key.lower(), raw_num)
            if pinned is not None:
                temporal_rewrites += 1
                return (
                    f'{match.group(1)}"{key}"{match.group(3)}'
                    f"{match.group(4)}:{match.group(5)}{pinned}"
                )
            return match.group(0)

        out = _FALLBACK_NUM_KEY_RE.sub(_repl_num, decoded)
        self.stats.temporal_fields_rewritten += temporal_rewrites

        snowflake_count = 0
        as_of_ms = self.config.as_of_ms

        def _repl_sf(match: re.Match[str]) -> str:
            nonlocal snowflake_count
            key_lower = match.group(1).lower()
            id_u64 = int(match.group(5))
            epoch_ms = _detect_post_cutoff_snowflake(key_lower, id_u64, as_of_ms)
            if epoch_ms is not None:
                snowflake_count += 1
                pseudo = pseudonymize_snowflake(
                    self.config.session_secret, epoch_ms, as_of_ms, match.group(5)
                )
                return (
                    f'"{match.group(1)}"{match.group(2)}:{match.group(3)}'
                    f"{match.group(4)}{pseudo}{match.group(6)}"
                )
            return match.group(0)

        out = _FALLBACK_SNOWFLAKE_RE.sub(_repl_sf, out)
        self.stats.ids_pseudonymized += snowflake_count

        fp_count = 0
        neutral_fp = self.config.neutral_fingerprint

        def _repl_fp(match: re.Match[str]) -> str:
            nonlocal fp_count
            fp_count += 1
            return f'"system_fingerprint"{match.group(1)}:{match.group(2)}"{neutral_fp}"'

        out = _FALLBACK_FP_RE.sub(_repl_fp, out)

        def _repl_model(match: re.Match[str]) -> str:
            nonlocal fp_count
            orig = match.group(3)
            masked = self._mask_model_name(orig)
            if masked != orig:
                fp_count += 1
            return f'"model"{match.group(1)}:{match.group(2)}"{masked}"'

        out = _FALLBACK_MODEL_RE.sub(_repl_model, out)
        self.stats.fingerprints_masked += fp_count

        return self._scrub_string_value_depth("", out, in_error_ctx, 0)


def _compile_reverse_model_aliases(
    model_aliases: Mapping[str, str],
) -> tuple[dict[str, str], re.Pattern[str] | None]:
    if not model_aliases:
        return {}, None
    reverse_map: dict[str, str] = {}
    for alias, upstream in model_aliases.items():
        if not alias or not upstream:
            continue
        reverse_map.setdefault(upstream, alias)
        stripped = _MODEL_SNAPSHOT_RE.sub("", upstream)
        if stripped and stripped != upstream:
            reverse_map.setdefault(stripped, alias)
    if not reverse_map:
        return {}, None
    ordered = sorted(reverse_map.keys(), key=len, reverse=True)
    snap_suffix = r"(?:-20\d{2}-?(?:0[1-9]|1[0-2])-?(?:0[1-9]|[12]\d|3[01]))?"
    branches = "|".join(f"{re.escape(name)}{snap_suffix}" for name in ordered)
    pattern = re.compile(rf"(?<![A-Za-z0-9_.-])(?:{branches})(?![A-Za-z0-9_.-])")
    return reverse_map, pattern


HardenedScrubber = StreamingScrubber


def scrub_text(
    text: str,
    *,
    as_of_epoch: int,
    session_secret: bytes | None = None,
    pinned_model: str | None = None,
    model_aliases: Mapping[str, str] | None = None,
    in_error_context: bool = False,
    scrub_error_dates: bool = True,
    config: ScrubConfig | None = None,
) -> str:
    """Scrubs a complete text string against ``as_of_epoch``."""
    cfg = config or ScrubConfig(
        as_of_epoch=as_of_epoch,
        session_secret=session_secret or secrets.token_bytes(32),
        pinned_model=pinned_model,
        model_aliases=dict(model_aliases or {}),
        scrub_error_dates=scrub_error_dates,
    )
    scrubber = StreamingScrubber(cfg)
    return scrubber.scrub_text(text, in_error_context=in_error_context)


def scrub_json_value(
    value: Any,
    *,
    as_of_epoch: int,
    session_secret: bytes | None = None,
    pinned_model: str | None = None,
    model_aliases: Mapping[str, str] | None = None,
    in_error_context: bool = False,
    scrub_error_dates: bool = True,
    config: ScrubConfig | None = None,
) -> Any:
    """Recursively scrubs a parsed JSON value against ``as_of_epoch``."""
    cfg = config or ScrubConfig(
        as_of_epoch=as_of_epoch,
        session_secret=session_secret or secrets.token_bytes(32),
        pinned_model=pinned_model,
        model_aliases=dict(model_aliases or {}),
        scrub_error_dates=scrub_error_dates,
    )
    scrubber = StreamingScrubber(cfg)
    return scrubber.scrub_json_value(value, in_error_context=in_error_context)
