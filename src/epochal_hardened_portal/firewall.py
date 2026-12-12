"""Request-side temporal firewall for Time Portal LLM and tool proxies (F-01, F-03)."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

DEFAULT_MAX_BODY_BYTES: int = 32 << 20

DEFAULT_PATHS: tuple[str, ...] = (
    "/v1/messages",
    "/v1/messages/count_tokens",
    "/v1/responses",
    "/v1/chat/completions",
)

DEFAULT_PORTAL_TOOL_PATHS: tuple[str, ...] = (
    "/v1/time-portal/search",
    "/v1/time-portal/fetch",
    "/search",
    "/contents",
    "/v1/context",
    "/v1/search",
    "/v1/fetch",
)

ALWAYS_FORWARDED_HEADERS: frozenset[str] = frozenset({"content-type", "accept"})

FORBIDDEN_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "mcp_servers",
    "web_search_options",
    "search_parameters",
    "grounding_config",
    "groundingConfig",
    "google_search_retrieval",
    "url_context",
    "urlContext",
)

FORBIDDEN_TEMPORAL_OVERRIDE_KEYS: tuple[str, ...] = (
    "search_recency_filter",
    "recency_filter",
    "search_after_date_filter",
    "last_updated_after_filter",
)

FORBIDDEN_TOOL_KEYS: tuple[str, ...] = (
    "server_url",
    "connector_id",
    "server_label",
    "googleSearch",
    "google_search",
    "googleSearchRetrieval",
    "google_search_retrieval",
    "urlContext",
    "url_context",
    "codeExecution",
    "code_execution",
    "googleMaps",
    "google_maps",
    "enterpriseWebSearch",
    "enterprise_web_search",
    "vertexRagStore",
    "vertex_rag_store",
)

_FORBIDDEN_TOP_LEVEL_KEYS_LOWER: frozenset[str] = frozenset(
    k.lower() for k in FORBIDDEN_TOP_LEVEL_KEYS
)
_FORBIDDEN_TEMPORAL_OVERRIDE_KEYS_LOWER: frozenset[str] = frozenset(
    k.lower() for k in FORBIDDEN_TEMPORAL_OVERRIDE_KEYS
)
_FORBIDDEN_TOOL_KEYS_LOWER: frozenset[str] = frozenset(k.lower() for k in FORBIDDEN_TOOL_KEYS)

_DANGEROUS_BETA_SUBSTRINGS: tuple[str, ...] = (
    "web-search",
    "web_search",
    "web-fetch",
    "web_fetch",
    "mcp-client",
    "mcp_client",
    "code-execution",
    "code_execution",
    "computer-use",
    "computer_use",
)

_ALLOWED_TOOL_TYPES: frozenset[str] = frozenset({"function", "custom"})
_ALLOWED_TOOL_CHOICE_TYPES: frozenset[str] = frozenset(
    {"auto", "any", "none", "required", "tool", "function"}
)

DEFAULT_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        # OpenAI / Anthropic / Responses API fields
        "model",
        "messages",
        "input",
        "instructions",
        "system",
        "max_tokens",
        "max_completion_tokens",
        "max_output_tokens",
        "temperature",
        "top_p",
        "top_k",
        "stop",
        "stop_sequences",
        "stream",
        "stream_options",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "metadata",
        "user",
        "seed",
        "n",
        "presence_penalty",
        "frequency_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "response_format",
        "text",
        "reasoning",
        "thinking",
        "service_tier",
        "store",
        "truncation",
        "previous_response_id",
        "conversation",
        "background",
        "include",
        "extra_body",
        "betas",
        "anthropic_version",
        "modalities",
        "audio",
        "prediction",
        # Gemini generateContent fields
        "contents",
        "systemInstruction",
        "system_instruction",
        "generationConfig",
        "generation_config",
        "safetySettings",
        "safety_settings",
        "toolConfig",
        "tool_config",
        "cachedContent",
        "cached_content",
        "labels",
        # Portal search / fetch tool fields
        "query",
        "q",
        "url",
        "urls",
        "num_results",
        "numResults",
        "max_results",
        "limit",
        "format",
        "fmt",
        "highlights",
        "summary",
        "as_of",
        "snapshot_as_of",
        "snapshotAsOf",
        "published_before",
        "published_after",
        "publishedBefore",
        "publishedAfter",
        "include_domains",
        "exclude_domains",
        "includeDomains",
        "excludeDomains",
        "category",
        "type",
        "livecrawl",
        "max_age_seconds",
        "maxAgeHours",
        "max_characters",
        "maxCharacters",
    }
)

_ARCHIVE_MIN_YEAR = 1996
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class FirewallMode(StrEnum):
    """Action taken when a request contains disallowed tools, temporal params, or beta headers."""

    REJECT = "reject"
    STRIP = "strip"


@dataclass
class FirewallConfig:
    """Configuration for :class:`RequestFirewall`."""

    allowed_models: list[str] = field(default_factory=list)
    model_aliases: dict[str, str] = field(default_factory=dict)
    allowed_paths: list[str] = field(default_factory=lambda: list(DEFAULT_PATHS))
    portal_tool_paths: list[str] = field(default_factory=list)
    allow_gemini_paths: bool = False
    as_of_epoch: int | None = None
    allowed_anthropic_betas: list[str] = field(default_factory=list)
    allowed_openai_betas: list[str] = field(default_factory=list)
    allowed_anthropic_versions: list[str] = field(default_factory=lambda: ["2023-06-01"])
    allowed_hosts: list[str] = field(default_factory=list)
    required_auth_token: str | None = None
    reject_compressed_accept_encoding: bool = False
    strict_field_allowlist: bool = False
    allowed_fields: frozenset[str] = DEFAULT_ALLOWED_FIELDS
    mode: FirewallMode = FirewallMode.REJECT
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

    @classmethod
    def for_models(cls, allowed_models: Iterable[str]) -> FirewallConfig:
        """Creates a firewall configuration pinned to ``allowed_models``."""
        return cls(allowed_models=list(allowed_models))

    @classmethod
    def strict_preset(
        cls,
        *,
        as_of_epoch: int | None = None,
        as_of: str | None = None,
        allowed_models: Sequence[str] = (),
        model_aliases: Mapping[str, str] | None = None,
        allowed_hosts: Sequence[str] = (),
        required_auth_token: str | None = None,
        allow_gemini_paths: bool = True,
        reject_compressed_accept_encoding: bool = True,
        mode: FirewallMode = FirewallMode.REJECT,
    ) -> FirewallConfig:
        """Creates a strict production preset with portal paths and field allowlisting enabled."""
        resolved_epoch = as_of_epoch
        if resolved_epoch is None and as_of is not None:
            parsed = parse_temporal_instant(as_of)
            if parsed is None:
                raise ValueError(f"invalid as_of instant: {as_of!r}")
            resolved_epoch = int(parsed.timestamp())
        return cls(
            allowed_models=list(allowed_models),
            model_aliases=dict(model_aliases or {}),
            allowed_paths=list(DEFAULT_PATHS),
            portal_tool_paths=list(DEFAULT_PORTAL_TOOL_PATHS),
            allow_gemini_paths=allow_gemini_paths,
            as_of_epoch=resolved_epoch,
            allowed_anthropic_betas=[],
            allowed_openai_betas=[],
            allowed_anthropic_versions=["2023-06-01"],
            allowed_hosts=list(allowed_hosts),
            required_auth_token=required_auth_token,
            reject_compressed_accept_encoding=reject_compressed_accept_encoding,
            strict_field_allowlist=True,
            allowed_fields=DEFAULT_ALLOWED_FIELDS,
            mode=mode,
        )

    def with_portal_tool_paths(self) -> FirewallConfig:
        """Enables proxied portal search/fetch paths with temporal pinning."""
        self.portal_tool_paths = list(DEFAULT_PORTAL_TOOL_PATHS)
        return self

    def with_gemini_paths(self) -> FirewallConfig:
        """Enables Gemini ``:generateContent`` and ``:streamGenerateContent`` paths."""
        self.allow_gemini_paths = True
        return self

    def with_as_of_epoch(self, as_of_epoch: int) -> FirewallConfig:
        """Pins the maximum permitted cutoff epoch in Unix seconds."""
        self.as_of_epoch = as_of_epoch
        return self

    def with_reject_compressed_accept_encoding(self, reject: bool) -> FirewallConfig:
        """Controls whether compressed ``Accept-Encoding`` headers are rejected vs stripped."""
        self.reject_compressed_accept_encoding = reject
        return self


@dataclass(frozen=True)
class FirewallViolation(Exception):
    """A blocked request and the firewall rule it violated."""

    status: int
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.rule} (HTTP {self.status}): {self.detail}"

    def to_json_body(self) -> str:
        """Serializes the violation as an API-compatible JSON error envelope."""
        return json.dumps(
            {
                "error": {
                    "type": self.rule,
                    "message": self.detail,
                }
            },
            separators=(",", ":"),
        )


@dataclass(frozen=True)
class InspectedRequest:
    """A validated (and optionally stripped/aliased) request ready to forward upstream."""

    path: str
    headers: list[tuple[str, str]]
    body: bytes
    stripped: list[str] = field(default_factory=list)
    guest_model: str | None = None
    upstream_model: str | None = None


def parse_temporal_instant(raw: str) -> dt.datetime | None:
    """Parses RFC-3339 / ISO-8601 dates or datetimes into a UTC-aware ``datetime``."""
    trimmed = raw.strip()
    if not trimmed:
        return None
    if _ISO_DATE_ONLY_RE.match(trimmed):
        try:
            d = dt.date.fromisoformat(trimmed)
        except ValueError:
            return None
        return dt.datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=dt.UTC)
    candidate = trimmed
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


def _extract_gemini_path_model(path: str) -> tuple[str, str, str] | None:
    for prefix in ("/v1beta/models/", "/v1/models/"):
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            if ":" not in rest:
                return None
            model, action = rest.split(":", 1)
            if not model or "/" in model:
                return None
            if action in ("generateContent", "streamGenerateContent"):
                return prefix, model, action
            return None
    return None


def _has_non_identity_encoding(raw: str) -> bool:
    for part in raw.split(","):
        token = part.split(";", 1)[0].strip()
        if token and token.lower() != "identity":
            return True
    return False


def _is_dangerous_beta(flag: str) -> bool:
    lower = flag.lower()
    return any(sub in lower for sub in _DANGEROUS_BETA_SUBSTRINGS)


def _is_active_livecrawl(val: Any) -> bool:
    if val is None or val is False:
        return False
    return not (isinstance(val, str) and val.strip().lower() == "never")


def _is_zero_age(val: Any) -> bool:
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, int | float):
        return val == 0
    if isinstance(val, str):
        try:
            return float(val.strip()) == 0.0
        except ValueError:
            return False
    return False


def _find_snapshot_as_of(obj: Mapping[str, Any]) -> str | None:
    for key in ("snapshot_as_of", "snapshotAsOf", "as_of"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    contents = obj.get("contents")
    if isinstance(contents, Mapping):
        for key in ("snapshotAsOf", "snapshot_as_of"):
            val = contents.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _blocked_tool_reason(tool: Any) -> str | None:
    if not isinstance(tool, Mapping):
        return "invalid_tool_entry"
    for key in tool:
        if key in FORBIDDEN_TOOL_KEYS or (
            isinstance(key, str) and key.lower() in _FORBIDDEN_TOOL_KEYS_LOWER
        ):
            return f"hosted_or_grounding({key})"
    kind = tool.get("type")
    if kind is None:
        # Allow Anthropic {name, input_schema} and Gemini {functionDeclarations: [...]}
        if "functionDeclarations" in tool:
            return None
        if "name" in tool and "input_schema" in tool:
            return None
        # Reject untyped server-tool shorthands without schema/declarations
        name = tool.get("name")
        if isinstance(name, str) and name.strip():
            return name
        return "untyped_tool"
    if not isinstance(kind, str):
        return "non_string_tool_type"
    if kind.lower() in _ALLOWED_TOOL_TYPES:
        return None
    return kind


def _blocked_tool_choice_reason(choice: Any) -> str | None:
    if isinstance(choice, str):
        if choice.lower() in ("auto", "any", "none", "required"):
            return None
        return choice
    if not isinstance(choice, Mapping):
        return None
    for key in choice:
        if key in FORBIDDEN_TOOL_KEYS or (
            isinstance(key, str) and key.lower() in _FORBIDDEN_TOOL_KEYS_LOWER
        ):
            return str(key)
    kind = choice.get("type")
    if kind is None:
        return None
    if not isinstance(kind, str):
        return "non_string_tool_choice"
    if kind.lower() in _ALLOWED_TOOL_CHOICE_TYPES:
        return None
    return kind


def _reject_json_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {constant!r}")


class _DuplicateJsonKeyError(ValueError):
    """Raised when an input JSON object contains duplicate keys."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateJsonKeyError("duplicate JSON keys are forbidden")
        obj[key] = value
    return obj


class RequestFirewall:
    """Inspects outgoing LLM and portal tool requests to prevent temporal bypasses."""

    def __init__(self, config: FirewallConfig | None = None) -> None:
        self.config = config or FirewallConfig()

    def inspect(
        self,
        method: str,
        path_and_query: str,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        body: bytes,
    ) -> InspectedRequest:
        """Inspects a request's method, path, headers, and body."""
        if method.upper() != "POST":
            raise FirewallViolation(
                status=404,
                rule="method_not_allowed",
                detail="only POST model calls are forwarded",
            )

        if "?" in path_and_query:
            path, query = path_and_query.split("?", 1)
        else:
            path, query = path_and_query, ""

        path_lower = path.lower()
        if (
            ".." in path
            or "//" in path
            or "%2e" in path_lower
            or "%2f" in path_lower
            or any(ch.isspace() for ch in path)
        ):
            raise FirewallViolation(
                status=400,
                rule="invalid_path",
                detail="request path contains disallowed traversal or whitespace",
            )

        is_portal_tool_path = path in self.config.portal_tool_paths
        gemini_info = _extract_gemini_path_model(path) if self.config.allow_gemini_paths else None
        is_standard_path = path in self.config.allowed_paths

        if not is_standard_path and not is_portal_tool_path and gemini_info is None:
            raise FirewallViolation(
                status=404,
                rule="path_not_allowed",
                detail="only model calls are forwarded",
            )

        if query:
            is_gemini_stream_sse = (
                gemini_info is not None
                and gemini_info[2] == "streamGenerateContent"
                and query == "alt=sse"
            )
            if not is_gemini_stream_sse:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_query_param",
                    detail="arbitrary query parameters are forbidden in time-portal mode",
                )

        raw_headers: list[tuple[str, str]] = (
            list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        )
        self._validate_headers_syntax_and_duplicates(raw_headers)
        self._check_host(raw_headers)
        self._check_auth(raw_headers)

        stripped: list[str] = []
        out_headers = self._filter_headers(raw_headers, stripped)

        if len(body) > self.config.max_body_bytes:
            raise FirewallViolation(
                status=413,
                rule="body_too_large",
                detail="request body exceeds maximum allowed size",
            )

        try:
            decoded_body = body.decode("utf-8")
            parsed = json.loads(
                decoded_body,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except _DuplicateJsonKeyError as exc:
            raise FirewallViolation(
                status=400,
                rule="duplicate_json_key",
                detail="duplicate JSON keys are forbidden",
            ) from exc
        except (UnicodeDecodeError, ValueError) as exc:
            raise FirewallViolation(
                status=400,
                rule="invalid_json",
                detail="request body must be a valid JSON object",
            ) from exc

        if not isinstance(parsed, dict):
            raise FirewallViolation(
                status=400,
                rule="invalid_json",
                detail="request body must be a JSON object",
            )

        obj: dict[str, Any] = dict(parsed)
        rewritten_path = path
        guest_model: str | None = None
        upstream_model: str | None = None

        if gemini_info is not None:
            prefix, g_model, action = gemini_info
            guest_model, upstream_model = self._resolve_model_name(g_model)
            if upstream_model != g_model:
                rewritten_path = f"{prefix}{upstream_model}:{action}"
        elif is_portal_tool_path:
            if "model" in obj:
                guest_model, upstream_model, _ = self._resolve_body_model(obj)
        else:
            guest_model, upstream_model, _ = self._resolve_body_model(obj)

        self._inspect_tools_and_fields(obj, stripped, is_top_level=True)
        self._inspect_temporal_tool_params(obj, raw_headers, is_portal_tool_path, stripped)

        out_path = f"{rewritten_path}?{query}" if query else rewritten_path
        out_body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        return InspectedRequest(
            path=out_path,
            headers=out_headers,
            body=out_body,
            stripped=stripped,
            guest_model=guest_model,
            upstream_model=upstream_model,
        )

    def _validate_headers_syntax_and_duplicates(self, headers: list[tuple[str, str]]) -> None:
        seen_singletons: set[str] = set()
        for name, value in headers:
            if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
                raise FirewallViolation(
                    status=400,
                    rule="invalid_header",
                    detail="HTTP header contains illegal CR/LF characters",
                )
            lower = name.strip().lower()
            if lower in ("host", "accept-datetime", "anthropic-version"):
                if lower in seen_singletons:
                    raise FirewallViolation(
                        status=400,
                        rule="duplicate_header",
                        detail=f"duplicate {name!r} header is forbidden",
                    )
                seen_singletons.add(lower)

    def _check_host(self, headers: list[tuple[str, str]]) -> None:
        if not self.config.allowed_hosts:
            return
        host = next((v.strip() for k, v in headers if k.lower() == "host"), None)
        if host is None or not any(host.lower() == a.lower() for a in self.config.allowed_hosts):
            raise FirewallViolation(
                status=403,
                rule="disallowed_host",
                detail="request Host header is not allowed",
            )

    def _check_auth(self, headers: list[tuple[str, str]]) -> None:
        expected = self.config.required_auth_token
        if expected is None:
            return
        x_api_key = next((v.strip() for k, v in headers if k.lower() == "x-api-key"), None)
        bearer: str | None = None
        for k, v in headers:
            if k.lower() == "authorization":
                trimmed = v.strip()
                if trimmed[:7].lower() == "bearer ":
                    bearer = trimmed[7:].strip()
                    break
        if x_api_key == expected or bearer == expected:
            return
        raise FirewallViolation(
            status=401,
            rule="invalid_proxy_token",
            detail="missing or invalid local proxy token",
        )

    def _filter_headers(
        self, headers: list[tuple[str, str]], stripped: list[str]
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        anthropic_betas: list[str] = []
        openai_betas: list[str] = []
        for name, value in headers:
            lower = name.strip().lower()
            if lower in ALWAYS_FORWARDED_HEADERS:
                out.append((lower, value))
            elif lower == "accept-encoding":
                if _has_non_identity_encoding(value):
                    if self.config.reject_compressed_accept_encoding:
                        raise FirewallViolation(
                            status=403,
                            rule="disallowed_accept_encoding",
                            detail="compressed Accept-Encoding is forbidden in time-portal mode",
                        )
                    stripped.append(f"header:accept-encoding={value.strip()}")
            elif lower == "anthropic-version":
                trimmed = value.strip()
                if trimmed in self.config.allowed_anthropic_versions:
                    out.append(("anthropic-version", trimmed))
                elif self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_anthropic_version",
                        detail=f"anthropic-version {trimmed!r} is not allowlisted",
                    )
                else:
                    stripped.append(f"header:anthropic-version={trimmed}")
            elif lower == "anthropic-beta":
                kept = self._filter_beta_list(
                    "anthropic-beta",
                    value,
                    self.config.allowed_anthropic_betas,
                    stripped,
                )
                if kept is not None:
                    anthropic_betas.extend(kept.split(","))
            elif lower == "openai-beta":
                kept = self._filter_beta_list(
                    "openai-beta",
                    value,
                    self.config.allowed_openai_betas,
                    stripped,
                )
                if kept is not None:
                    openai_betas.extend(kept.split(","))
            elif lower == "accept-datetime":
                out.append(("accept-datetime", value.strip()))

        if anthropic_betas:
            out.append(("anthropic-beta", ",".join(anthropic_betas)))
        if openai_betas:
            out.append(("openai-beta", ",".join(openai_betas)))
        out.append(("accept-encoding", "identity"))
        return out

    def _filter_beta_list(
        self,
        header_name: str,
        raw: str,
        allowlist: list[str],
        stripped: list[str],
    ) -> str | None:
        kept: list[str] = []
        allow_lower = {a.lower() for a in allowlist}
        for token in (part.strip() for part in raw.split(",")):
            if not token:
                continue
            if token.lower() in allow_lower and not _is_dangerous_beta(token):
                kept.append(token)
            elif self.config.mode == FirewallMode.REJECT:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_beta_header",
                    detail=f"{header_name} flag {token!r} is not allowed",
                )
            else:
                stripped.append(f"header:{header_name}={token}")
        return ",".join(kept) if kept else None

    def _resolve_body_model(self, obj: dict[str, Any]) -> tuple[str, str, bool]:
        model = obj.get("model")
        if not isinstance(model, str) or not model.strip():
            raise FirewallViolation(
                status=400,
                rule="missing_model",
                detail="request must specify a pinned model",
            )
        guest_model, upstream_model = self._resolve_model_name(model)
        if upstream_model != model:
            obj["model"] = upstream_model
            return guest_model, upstream_model, True
        return guest_model, upstream_model, False

    def _resolve_model_name(self, model: str) -> tuple[str, str]:
        aliases = self.config.model_aliases
        allowed = self.config.allowed_models
        if aliases:
            if model not in aliases:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_model",
                    detail=f"model {model!r} is not pinned for this session",
                )
            upstream = aliases[model]
            if allowed and upstream not in allowed:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_model",
                    detail=f"model {model!r} is not pinned for this session",
                )
            return model, upstream
        if allowed and model not in allowed:
            raise FirewallViolation(
                status=403,
                rule="disallowed_model",
                detail=f"model {model!r} is not pinned for this session",
            )
        return model, model

    def _inspect_tools_and_fields(
        self,
        obj: dict[str, Any],
        stripped: list[str],
        *,
        is_top_level: bool,
        depth: int = 0,
    ) -> None:
        if depth > 8:
            raise FirewallViolation(
                status=400,
                rule="max_nesting_exceeded",
                detail="extra_body nesting depth exceeds maximum of 8",
            )

        if not is_top_level:
            for key in list(obj.keys()):
                if key.lower() == "model":
                    if self.config.mode == FirewallMode.REJECT:
                        raise FirewallViolation(
                            status=403,
                            rule="disallowed_field",
                            detail="field 'model' is not allowed inside extra_body",
                        )
                    obj.pop(key, None)
                    stripped.append(f"extra_body:{key}")

        for key in list(obj.keys()):
            if key in FORBIDDEN_TOP_LEVEL_KEYS or key.lower() in _FORBIDDEN_TOP_LEVEL_KEYS_LOWER:
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_server_tool",
                        detail=f"field {key!r} is forbidden in time-portal mode",
                    )
                obj.pop(key, None)
                stripped.append(f"field:{key}")

        if "betas" in obj:
            betas_val = obj["betas"]
            if isinstance(betas_val, str):
                raw_betas = betas_val
                was_list = False
            elif isinstance(betas_val, list) and all(isinstance(item, str) for item in betas_val):
                raw_betas = ",".join(betas_val)
                was_list = True
            else:
                raise FirewallViolation(
                    status=400,
                    rule="invalid_betas",
                    detail="betas must be a string or list of strings",
                )
            combined_betas = [
                *self.config.allowed_anthropic_betas,
                *self.config.allowed_openai_betas,
            ]
            kept_betas = self._filter_beta_list("betas", raw_betas, combined_betas, stripped)
            if kept_betas is not None:
                obj["betas"] = kept_betas.split(",") if was_list else kept_betas
            elif self.config.mode == FirewallMode.STRIP:
                obj.pop("betas", None)

        if "anthropic_version" in obj:
            ver_val = obj["anthropic_version"]
            if not isinstance(ver_val, str) or not ver_val.strip():
                raise FirewallViolation(
                    status=400,
                    rule="invalid_anthropic_version",
                    detail="anthropic_version must be a non-empty string",
                )
            trimmed_ver = ver_val.strip()
            if trimmed_ver in self.config.allowed_anthropic_versions:
                obj["anthropic_version"] = trimmed_ver
            elif self.config.mode == FirewallMode.REJECT:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_anthropic_version",
                    detail=f"anthropic_version {trimmed_ver!r} is not allowlisted",
                )
            else:
                obj.pop("anthropic_version", None)
                stripped.append(f"field:anthropic_version={trimmed_ver}")

        if "tools" in obj:
            tools_val = obj["tools"]
            if not isinstance(tools_val, list):
                raise FirewallViolation(
                    status=400,
                    rule="invalid_tools",
                    detail="tools must be a JSON array",
                )
            kept_tools: list[Any] = []
            for tool in tools_val:
                reason = _blocked_tool_reason(tool)
                if reason is not None:
                    if self.config.mode == FirewallMode.REJECT:
                        raise FirewallViolation(
                            status=403,
                            rule="disallowed_server_tool",
                            detail=f"server-side tool {reason!r} is forbidden in time-portal mode",
                        )
                    stripped.append(f"tool:{reason}")
                else:
                    kept_tools.append(tool)
            obj["tools"] = kept_tools

        if "tool_choice" in obj:
            reason = _blocked_tool_choice_reason(obj["tool_choice"])
            if reason is not None:
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_server_tool",
                        detail=f"tool_choice {reason!r} targets a forbidden server-side tool",
                    )
                obj.pop("tool_choice", None)
                stripped.append(f"tool_choice:{reason}")

        if "extra_body" in obj:
            extra_body = obj["extra_body"]
            if not isinstance(extra_body, dict):
                raise FirewallViolation(
                    status=400,
                    rule="invalid_extra_body",
                    detail="extra_body must be a JSON object",
                )
            self._inspect_tools_and_fields(
                extra_body, stripped, is_top_level=False, depth=depth + 1
            )

        if self.config.strict_field_allowlist:
            unknown = [k for k in list(obj.keys()) if k not in self.config.allowed_fields]
            for key in unknown:
                if (
                    key in FORBIDDEN_TEMPORAL_OVERRIDE_KEYS
                    or key.lower() in _FORBIDDEN_TEMPORAL_OVERRIDE_KEYS_LOWER
                ):
                    continue
                if self.config.mode == FirewallMode.REJECT:
                    scope = "top-level" if is_top_level else "extra_body"
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_field",
                        detail=f"{scope} field {key!r} is not allowlisted",
                    )
                obj.pop(key, None)
                stripped.append(f"allowlist:{key}")

    def _inspect_temporal_tool_params(
        self,
        obj: dict[str, Any],
        raw_headers: list[tuple[str, str]],
        is_portal_tool_path: bool,
        stripped: list[str],
        *,
        depth: int = 0,
    ) -> None:
        for key in list(obj.keys()):
            if (
                key in FORBIDDEN_TEMPORAL_OVERRIDE_KEYS
                or key.lower() in _FORBIDDEN_TEMPORAL_OVERRIDE_KEYS_LOWER
            ):
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_temporal_param",
                        detail=f"temporal bypass parameter {key!r} is forbidden in time-portal mode",
                    )
                obj.pop(key, None)
                stripped.append(f"param:{key}")

        if is_portal_tool_path:
            for hname, hval in raw_headers:
                hlow = hname.lower()
                if hlow == "cache-control":
                    low_val = hval.lower()
                    if "max-age" in low_val or "no-cache" in low_val or "no-store" in low_val:
                        raise FirewallViolation(
                            status=403,
                            rule="disallowed_cache_control",
                            detail="live-fetch Cache-Control override is forbidden in time-portal mode",
                        )
                elif hlow == "x-api-key" and hval.strip().lower() == "keyless":
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_keyless_live",
                        detail="keyless live search bypass is forbidden in time-portal mode",
                    )

        for age_key in ("max_age_seconds", "maxAgeHours"):
            if age_key in obj and _is_zero_age(obj[age_key]):
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_temporal_param",
                        detail=f"zero-age parameter {age_key!r} bypasses archival snapshots",
                    )
                obj.pop(age_key, None)
                stripped.append(f"param:{age_key}=0")

        if "livecrawl" in obj and _is_active_livecrawl(obj["livecrawl"]):
            if self.config.mode == FirewallMode.REJECT:
                raise FirewallViolation(
                    status=403,
                    rule="disallowed_temporal_param",
                    detail="livecrawl bypasses archival snapshots",
                )
            prev = obj["livecrawl"]
            obj["livecrawl"] = "never"
            stripped.append(f"param:livecrawl={prev}")

        contents = obj.get("contents")
        if isinstance(contents, dict):
            if "maxAgeHours" in contents and _is_zero_age(contents["maxAgeHours"]):
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_temporal_param",
                        detail="zero-age contents.maxAgeHours bypasses archival snapshots",
                    )
                contents.pop("maxAgeHours", None)
                stripped.append("param:contents.maxAgeHours=0")
            if "livecrawl" in contents and _is_active_livecrawl(contents["livecrawl"]):
                if self.config.mode == FirewallMode.REJECT:
                    raise FirewallViolation(
                        status=403,
                        rule="disallowed_temporal_param",
                        detail="contents.livecrawl bypasses archival snapshots",
                    )
                prev = contents["livecrawl"]
                contents["livecrawl"] = "never"
                stripped.append(f"param:contents.livecrawl={prev}")

        extra_body = obj.get("extra_body")
        if isinstance(extra_body, dict) and depth < 8:
            self._inspect_temporal_tool_params(
                extra_body, raw_headers, False, stripped, depth=depth + 1
            )

        accept_dt = next(
            (v.strip() for k, v in raw_headers if k.lower() == "accept-datetime" and v.strip()),
            None,
        )
        snapshot_val = _find_snapshot_as_of(obj) or accept_dt
        if is_portal_tool_path and snapshot_val is None:
            raise FirewallViolation(
                status=403,
                rule="missing_snapshot_as_of",
                detail="portal tool call must specify snapshot_as_of, snapshotAsOf, as_of, or Accept-Datetime",
            )

        now_utc = dt.datetime.now(dt.UTC)
        cutoff_dt: dt.datetime | None = (
            dt.datetime.fromtimestamp(self.config.as_of_epoch, tz=dt.UTC)
            if self.config.as_of_epoch is not None
            else None
        )

        # Validate explicit as_of / snapshot_as_of / snapshotAsOf / Accept-Datetime values
        checked_candidates: list[tuple[str, str]] = []
        for field_name in ("as_of", "snapshot_as_of", "snapshotAsOf"):
            val = obj.get(field_name)
            if val is not None:
                if not isinstance(val, str) or not val.strip():
                    raise FirewallViolation(
                        status=400,
                        rule="invalid_snapshot_as_of",
                        detail=f"{field_name} must be a non-empty timestamp string",
                    )
                checked_candidates.append((field_name, val.strip()))
        if isinstance(contents, Mapping):
            for field_name in ("snapshotAsOf", "snapshot_as_of"):
                val = contents.get(field_name)
                if val is not None:
                    if not isinstance(val, str) or not val.strip():
                        raise FirewallViolation(
                            status=400,
                            rule="invalid_snapshot_as_of",
                            detail=f"contents.{field_name} must be a non-empty timestamp string",
                        )
                    checked_candidates.append((f"contents.{field_name}", val.strip()))
        if accept_dt is not None:
            checked_candidates.append(("Accept-Datetime", accept_dt))

        effective_bound_dt = cutoff_dt
        for field_name, raw_ts in checked_candidates:
            parsed_ts = parse_temporal_instant(raw_ts)
            if parsed_ts is None:
                raise FirewallViolation(
                    status=400,
                    rule="invalid_snapshot_as_of",
                    detail=f"{field_name} is not a valid ISO-8601/RFC-3339 timestamp",
                )
            if parsed_ts.year < _ARCHIVE_MIN_YEAR:
                raise FirewallViolation(
                    status=400,
                    rule="pre_archive_as_of",
                    detail=f"{field_name} precedes the archive floor",
                )
            if parsed_ts > now_utc:
                raise FirewallViolation(
                    status=403,
                    rule="future_as_of",
                    detail=f"{field_name} is out of allowed temporal range",
                )
            if cutoff_dt is not None and parsed_ts > cutoff_dt:
                raise FirewallViolation(
                    status=403,
                    rule="post_cutoff_snapshot_as_of",
                    detail=f"{field_name} exceeds session cutoff",
                )
            if effective_bound_dt is None or parsed_ts < effective_bound_dt:
                effective_bound_dt = parsed_ts

        # Validate published_before / published_after against effective cutoff
        bound_limit = effective_bound_dt or now_utc
        for field_name in (
            "published_before",
            "published_after",
            "publishedBefore",
            "publishedAfter",
        ):
            raw_bound = obj.get(field_name)
            if raw_bound is None:
                continue
            if not isinstance(raw_bound, str) or not raw_bound.strip():
                raise FirewallViolation(
                    status=400,
                    rule="invalid_temporal_bound",
                    detail=f"{field_name} must be a valid RFC-3339 timestamp",
                )
            parsed_bound = parse_temporal_instant(raw_bound)
            if parsed_bound is None:
                raise FirewallViolation(
                    status=400,
                    rule="invalid_temporal_bound",
                    detail=f"{field_name} is not valid RFC-3339",
                )
            if parsed_bound > bound_limit:
                raise FirewallViolation(
                    status=403,
                    rule="post_cutoff_temporal_bound",
                    detail=f"{field_name} exceeds allowed temporal cutoff",
                )
