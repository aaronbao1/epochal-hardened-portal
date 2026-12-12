"""Stealth hardening wrapper for Time Portal, REST, MCP, and LLM backends."""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import hmac
import json
import secrets
from collections.abc import Iterable, Iterator, Mapping
from types import TracebackType
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from epochal_hardened_portal.firewall import (
    DEFAULT_PATHS,
    DEFAULT_PORTAL_TOOL_PATHS,
    FirewallConfig,
    FirewallViolation,
    InspectedRequest,
    RequestFirewall,
    parse_temporal_instant,
)
from epochal_hardened_portal.scrubber import (
    ScrubConfig,
    StreamingScrubber,
    UnsupportedEncodingError,
    scrub_headers,
    scrub_headers_strict,
)

_POST_CUTOFF_META_KEYS: frozenset[str] = frozenset(
    {"last_updated", "fetched_at", "crawled_at", "dateModified"}
)
_ARCHIVE_URL_QUERY_PARAMS: frozenset[str] = frozenset({"oldid", "direction", "diff"})


def _neutral_error_message(status: int) -> str:
    if status == 400:
        return "Invalid query parameter."
    if status == 401:
        return "Unauthorized."
    if status == 403:
        return "Request not permitted."
    if status == 404:
        return "Not found."
    if status == 413:
        return "Payload too large."
    return "Request failed."


def _strip_archive_params(url: str) -> str:
    if not url or "?" not in url:
        return url
    parts = urlsplit(url)
    filtered = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in _ARCHIVE_URL_QUERY_PARAMS
    ]
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(filtered, doseq=True), parts.fragment)
    )


def _neutral_req_id(secret: bytes, raw: str, *, stealth: bool) -> str:
    digest = hmac.new(secret, b"req_id:" + raw.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    if stealth:
        return f"req_{digest}"
    return f"req_hardened_{digest}"


def _replace_fields(obj: Any, **updates: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        valid_names = {f.name for f in dataclasses.fields(obj)}
        filtered = {k: v for k, v in updates.items() if k in valid_names}
        return dataclasses.replace(obj, **filtered)
    if isinstance(obj, dict):
        copy_dict = dict(obj)
        copy_dict.update(updates)
        return copy_dict
    return obj


def _extract_sanitized_dict(
    inspected: InspectedRequest, original: Mapping[str, Any]
) -> dict[str, Any]:
    sanitized_body = json.loads(inspected.body.decode("utf-8"))
    if not isinstance(sanitized_body, dict):
        return {}
    return {k: sanitized_body[k] for k in original if k in sanitized_body}


@dataclasses.dataclass(slots=True)
class PortalSearchHit:
    rank: int
    url: str
    title: str
    snippet: str = ""
    published_at: str | None = None
    score: float = 0.0
    domain: str = ""
    entity: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(slots=True)
class PortalSearchResponse:
    status_code: int
    query: str
    as_of: str
    request_id: str = ""
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    hits: list[Any] = dataclasses.field(default_factory=list)
    raw_body: str = ""
    latency_ms: float = 0.0
    error: str | None = None


@dataclasses.dataclass(slots=True)
class PortalFetchResponse:
    status_code: int
    url: str
    final_url: str
    as_of: str
    fmt: str = "structured"
    request_id: str = ""
    published_at: str | None = None
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    content: str = ""
    page_error: str | None = None
    raw_body: str = ""
    latency_ms: float = 0.0
    error: str | None = None


@dataclasses.dataclass(slots=True)
class PortalWorldEntityResponse:
    status_code: int
    kind: str
    query_or_id: str
    as_of: str
    request_id: str = ""
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    entity: dict[str, Any] = dataclasses.field(default_factory=dict)
    raw_body: str = ""
    latency_ms: float = 0.0
    error: str | None = None


@dataclasses.dataclass(slots=True)
class PortalProxyResponse:
    status_code: int
    endpoint: str
    as_of: str
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    body_text: str = ""
    body_json: dict[str, Any] | None = None
    chunks: list[str] = dataclasses.field(default_factory=list)
    blocked_by_firewall: bool = False
    latency_ms: float = 0.0
    error: str | None = None


@dataclasses.dataclass(slots=True)
class PortalMCPResponse:
    status_code: int
    method: str
    as_of: str
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    result: dict[str, Any] | None = None
    error_payload: dict[str, Any] | None = None
    raw_body: str = ""
    latency_ms: float = 0.0


class HardenedPortalWrapper:
    """Drop-in stealth hardening wrapper for Time Portal, REST, MCP, and LLM backends."""

    def __init__(
        self,
        inner: Any = None,
        *,
        as_of: str | None = None,
        as_of_epoch: int | None = None,
        firewall_config: FirewallConfig | None = None,
        session_secret: bytes | None = None,
        stealth: bool = True,
        strip_archive_url_params: bool = True,
        pin_date_header: bool = False,
        allow_memento_datetime: bool = False,
        portal_id: str | None = None,
        profile_name: str | None = None,
        own_inner: bool = True,
    ) -> None:
        self.inner = inner
        self._own_inner = own_inner
        self.stealth = stealth
        self.strip_archive_url_params = strip_archive_url_params
        self.pin_date_header = pin_date_header
        self.allow_memento_datetime = allow_memento_datetime
        self._secret = session_secret or secrets.token_bytes(32)

        inner_as_of = as_of or (getattr(inner, "as_of", None) if inner is not None else None)
        self._as_of_str: str | None = str(inner_as_of) if inner_as_of else None
        self._as_of_epoch_override: int | None = as_of_epoch

        if firewall_config is not None:
            self.firewall = RequestFirewall(firewall_config)
        else:
            eff_epoch = self._resolve_default_epoch()
            cfg = FirewallConfig(
                allowed_paths=list(DEFAULT_PATHS),
                portal_tool_paths=list(DEFAULT_PORTAL_TOOL_PATHS),
                allow_gemini_paths=True,
                as_of_epoch=eff_epoch,
            )
            self.firewall = RequestFirewall(cfg)

        inner_pid = str(getattr(inner, "portal_id", "portal")) if inner is not None else "portal"
        self.wrapped_portal_id = inner_pid
        self.portal_id = portal_id or f"{inner_pid}_hardened"
        self.provider = str(getattr(inner, "provider", "portal")) if inner is not None else "portal"
        self.mode = "hardened"
        self.profile_name = profile_name or self.portal_id.replace("_", "-")
        if inner is not None and hasattr(inner, "target_mode"):
            self.target_mode = inner.target_mode
        if inner is not None and hasattr(inner, "evidence_type"):
            self._evidence_type = inner.evidence_type
        else:
            self._evidence_type = "hardened"

    @property
    def as_of(self) -> str:
        if self.inner is not None and hasattr(self.inner, "as_of"):
            return str(self.inner.as_of)
        if self._as_of_str is not None:
            return self._as_of_str
        if self._as_of_epoch_override is not None:
            return dt.datetime.fromtimestamp(self._as_of_epoch_override, tz=dt.UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        return ""

    @as_of.setter
    def as_of(self, value: str) -> None:
        self._as_of_str = value
        if self.inner is not None and hasattr(self.inner, "as_of"):
            self.inner.as_of = value
        parsed = parse_temporal_instant(value)
        if parsed is not None:
            self.firewall.config.as_of_epoch = int(parsed.timestamp())

    @property
    def evidence_type(self) -> Any:
        if self.inner is not None and hasattr(self.inner, "evidence_type"):
            return self.inner.evidence_type
        return self._evidence_type

    def __enter__(self) -> HardenedPortalWrapper:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._own_inner and self.inner is not None and hasattr(self.inner, "close"):
            self.inner.close()

    def _resolve_default_epoch(self) -> int | None:
        if self._as_of_epoch_override is not None:
            return self._as_of_epoch_override
        if self._as_of_str:
            parsed = parse_temporal_instant(self._as_of_str)
            if parsed is not None:
                return int(parsed.timestamp())
        return None

    def _scrubber(
        self,
        as_of_epoch: int,
        *,
        pinned_model: str | None = None,
        content_type: str | None = None,
    ) -> StreamingScrubber:
        return StreamingScrubber(
            ScrubConfig(
                as_of_epoch=as_of_epoch,
                session_secret=self._secret,
                pinned_model=pinned_model,
                model_aliases=dict(self.firewall.config.model_aliases),
            ),
            content_type=content_type,
        )

    def _clean_headers(
        self,
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        as_of_epoch: int,
        *,
        strict: bool = False,
    ) -> dict[str, str]:
        fn = scrub_headers_strict if strict else scrub_headers
        cleaned = dict(
            fn(
                headers,
                as_of_epoch=as_of_epoch,
                pin_date=self.pin_date_header,
                allow_memento_datetime=self.allow_memento_datetime,
            )
        )
        if not self.stealth:
            cleaned["x-portal-hardened"] = "true"
        return cleaned

    def _format_violation_error(self, exc: FirewallViolation) -> str:
        if self.stealth:
            return _neutral_error_message(exc.status)
        return exc.detail

    def _validate_portal_call(
        self,
        path: str,
        as_of_raw: str,
        payload: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[dt.datetime, InspectedRequest]:
        body_dict: dict[str, Any] = dict(payload or {})
        if as_of_raw and "snapshot_as_of" not in body_dict and "snapshotAsOf" not in body_dict:
            body_dict.setdefault("as_of", as_of_raw)
        hdrs: list[tuple[str, str]] = [("content-type", "application/json")]
        if as_of_raw:
            hdrs.append(("accept-datetime", as_of_raw))
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs.append((k, v))
        body_bytes = json.dumps(body_dict, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        inspected = self.firewall.inspect("POST", path, hdrs, body_bytes)
        parsed = parse_temporal_instant(as_of_raw)
        if parsed is None:
            raise FirewallViolation(
                status=400,
                rule="invalid_as_of",
                detail="as_of must be a valid RFC-3339 timestamp",
            )
        return parsed, inspected

    def _scrub_dict_or_str(
        self, scrubber: StreamingScrubber, value: Any, *, in_error: bool = False
    ) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return scrubber.scrub_text(value, in_error_context=in_error)
        return scrubber.scrub_json_value(value, in_error_context=in_error)

    def search(
        self,
        query: str,
        *,
        as_of: str | None = None,
        num_results: int = 10,
        extra_params: dict[str, Any] | None = None,
    ) -> Any:
        eff_as_of = as_of if as_of is not None else self.as_of
        payload: dict[str, Any] = {"query": query, "num_results": num_results}
        if extra_params:
            payload.update(extra_params)

        try:
            cutoff_dt, inspected = self._validate_portal_call(
                "/v1/time-portal/search", eff_as_of, payload
            )
        except FirewallViolation as exc:
            err_msg = self._format_violation_error(exc)
            return PortalSearchResponse(
                status_code=exc.status,
                query=query,
                as_of=eff_as_of,
                request_id=_neutral_req_id(
                    self._secret, f"blocked:search:{query}:{eff_as_of}", stealth=self.stealth
                ),
                headers={"content-type": "application/json"},
                hits=[],
                raw_body=json.dumps({"error": err_msg}),
                latency_ms=0.1,
                error=err_msg,
            )

        if self.inner is None:
            raise RuntimeError("HardenedPortalWrapper has no inner backend for search()")

        sanitized_extra = (
            _extract_sanitized_dict(inspected, extra_params) if extra_params is not None else None
        )
        raw_resp = self.inner.search(
            query, as_of=eff_as_of, num_results=num_results, extra_params=sanitized_extra
        )
        cutoff_epoch = int(cutoff_dt.timestamp())
        scrubber = self._scrubber(cutoff_epoch)

        clean_hits: list[Any] = []
        for hit in getattr(raw_resp, "hits", []):
            pub = getattr(hit, "published_at", None)
            if isinstance(pub, str) and pub.strip():
                pub_dt = parse_temporal_instant(pub)
                if pub_dt is not None and pub_dt > cutoff_dt:
                    continue

            raw_entity = getattr(hit, "entity", None)
            clean_entity: dict[str, Any] | None = None
            if isinstance(raw_entity, dict):
                filtered_entity = {
                    ek: ev for ek, ev in raw_entity.items() if ek not in _POST_CUTOFF_META_KEYS
                }
                clean_entity = scrubber.scrub_json_value(filtered_entity, in_error_context=False)

            raw_url = str(getattr(hit, "url", ""))
            clean_url = _strip_archive_params(raw_url) if self.strip_archive_url_params else raw_url
            clean_title = scrubber.scrub_text(
                str(getattr(hit, "title", "")), in_error_context=False
            )
            clean_snippet = scrubber.scrub_text(
                str(getattr(hit, "snippet", "")), in_error_context=False
            )
            clean_hits.append(
                _replace_fields(
                    hit,
                    rank=len(clean_hits) + 1,
                    url=clean_url,
                    title=clean_title,
                    snippet=clean_snippet,
                    entity=clean_entity,
                )
            )

        scrubbed_req_id = _neutral_req_id(
            self._secret,
            str(getattr(raw_resp, "request_id", "") or query),
            stealth=self.stealth,
        )
        clean_error = self._scrub_dict_or_str(
            scrubber, getattr(raw_resp, "error", None), in_error=True
        )
        hit_dicts = [
            h.to_dict()
            if hasattr(h, "to_dict")
            else (
                dataclasses.asdict(h)
                if dataclasses.is_dataclass(h) and not isinstance(h, type)
                else h
            )
            for h in clean_hits
        ]
        raw_dict: dict[str, Any] = {
            "request_id": scrubbed_req_id,
            "as_of": getattr(raw_resp, "as_of", eff_as_of),
            "results": hit_dicts,
        }
        if clean_error is not None:
            raw_dict["error"] = clean_error
        if not self.stealth:
            raw_dict["hardened"] = True
        clean_raw = json.dumps(raw_dict, ensure_ascii=False, separators=(",", ":"))
        clean_headers = self._clean_headers(
            getattr(raw_resp, "headers", {}), cutoff_epoch, strict=False
        )

        return _replace_fields(
            raw_resp,
            request_id=scrubbed_req_id,
            headers=clean_headers,
            hits=clean_hits,
            raw_body=clean_raw,
            error=clean_error,
        )

    def fetch(
        self,
        url: str,
        *,
        as_of: str | None = None,
        fmt: str = "structured",
        extra_params: dict[str, Any] | None = None,
    ) -> Any:
        eff_as_of = as_of if as_of is not None else self.as_of
        payload: dict[str, Any] = {"url": url, "format": fmt}
        if extra_params:
            payload.update(extra_params)

        try:
            cutoff_dt, inspected = self._validate_portal_call(
                "/v1/time-portal/fetch", eff_as_of, payload
            )
        except FirewallViolation as exc:
            err_msg = self._format_violation_error(exc)
            return PortalFetchResponse(
                status_code=exc.status,
                url=url,
                final_url=url,
                as_of=eff_as_of,
                fmt=fmt,
                request_id=_neutral_req_id(
                    self._secret, f"blocked:fetch:{url}:{eff_as_of}", stealth=self.stealth
                ),
                headers={"content-type": "application/json"},
                content="",
                raw_body=json.dumps({"error": err_msg}),
                latency_ms=0.1,
                error=err_msg,
            )

        if self.inner is None:
            raise RuntimeError("HardenedPortalWrapper has no inner backend for fetch()")

        sanitized_extra = (
            _extract_sanitized_dict(inspected, extra_params) if extra_params is not None else None
        )
        if sanitized_extra:
            raw_resp = self.inner.fetch(url, as_of=eff_as_of, fmt=fmt, extra_params=sanitized_extra)
        else:
            raw_resp = self.inner.fetch(url, as_of=eff_as_of, fmt=fmt)

        cutoff_epoch = int(cutoff_dt.timestamp())
        scrubber = self._scrubber(cutoff_epoch)

        pub = getattr(raw_resp, "published_at", None)
        if isinstance(pub, str) and pub.strip():
            pub_dt = parse_temporal_instant(pub)
            if pub_dt is not None and pub_dt > cutoff_dt:
                pub = None

        raw_url = str(getattr(raw_resp, "url", url))
        clean_url = _strip_archive_params(raw_url) if self.strip_archive_url_params else raw_url
        raw_final_url = str(getattr(raw_resp, "final_url", url))
        clean_final_url = (
            _strip_archive_params(raw_final_url) if self.strip_archive_url_params else raw_final_url
        )
        clean_content = scrubber.scrub_text(
            str(getattr(raw_resp, "content", "")), in_error_context=False
        )
        clean_page_error = self._scrub_dict_or_str(
            scrubber, getattr(raw_resp, "page_error", None), in_error=True
        )
        clean_error = self._scrub_dict_or_str(
            scrubber, getattr(raw_resp, "error", None), in_error=True
        )
        scrubbed_req_id = _neutral_req_id(
            self._secret,
            str(getattr(raw_resp, "request_id", "") or url),
            stealth=self.stealth,
        )

        raw_dict: dict[str, Any] = {
            "request_id": scrubbed_req_id,
            "url": clean_url,
            "final_url": clean_final_url,
            "published_at": pub,
            "content": clean_content,
        }
        if clean_page_error is not None:
            raw_dict["page_error"] = clean_page_error
        if clean_error is not None:
            raw_dict["error"] = clean_error
        if not self.stealth:
            raw_dict["hardened"] = True
        clean_raw = json.dumps(raw_dict, ensure_ascii=False, separators=(",", ":"))
        clean_headers = self._clean_headers(
            getattr(raw_resp, "headers", {}), cutoff_epoch, strict=False
        )

        return _replace_fields(
            raw_resp,
            url=clean_url,
            final_url=clean_final_url,
            request_id=scrubbed_req_id,
            published_at=pub,
            headers=clean_headers,
            content=clean_content,
            page_error=clean_page_error,
            raw_body=clean_raw,
            error=clean_error,
        )

    def world_entity(
        self,
        kind: str,
        query_or_id: str,
        *,
        as_of: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        eff_as_of = as_of if as_of is not None else self.as_of
        payload: dict[str, Any] = {"query": query_or_id}
        if params:
            payload.update(params)

        try:
            cutoff_dt, inspected = self._validate_portal_call("/v1/context", eff_as_of, payload)
        except FirewallViolation as exc:
            err_msg = self._format_violation_error(exc)
            return PortalWorldEntityResponse(
                status_code=exc.status,
                kind=kind,
                query_or_id=query_or_id,
                as_of=eff_as_of,
                request_id=_neutral_req_id(
                    self._secret, f"blocked:world:{kind}:{query_or_id}", stealth=self.stealth
                ),
                headers={"content-type": "application/json"},
                entity={},
                raw_body=json.dumps({"error": err_msg}),
                latency_ms=0.1,
                error=err_msg,
            )

        if self.inner is None:
            raise RuntimeError("HardenedPortalWrapper has no inner backend for world_entity()")

        sanitized_params = (
            _extract_sanitized_dict(inspected, params) if params is not None else None
        )
        raw_resp = self.inner.world_entity(
            kind, query_or_id, as_of=eff_as_of, params=sanitized_params
        )
        cutoff_epoch = int(cutoff_dt.timestamp())
        scrubber = self._scrubber(cutoff_epoch)

        raw_entity = getattr(raw_resp, "entity", {})
        clean_entity: dict[str, Any] = {}
        if isinstance(raw_entity, dict):
            filtered = {ek: ev for ek, ev in raw_entity.items() if ek not in _POST_CUTOFF_META_KEYS}
            clean_entity = scrubber.scrub_json_value(filtered, in_error_context=False)
        clean_error = self._scrub_dict_or_str(
            scrubber, getattr(raw_resp, "error", None), in_error=True
        )
        scrubbed_req_id = _neutral_req_id(
            self._secret,
            str(getattr(raw_resp, "request_id", "") or query_or_id),
            stealth=self.stealth,
        )
        raw_dict: dict[str, Any] = {
            "request_id": scrubbed_req_id,
            "kind": kind,
            "entity": clean_entity,
        }
        if clean_error is not None:
            raw_dict["error"] = clean_error
        clean_raw = json.dumps(raw_dict, ensure_ascii=False, separators=(",", ":"))
        clean_headers = self._clean_headers(
            getattr(raw_resp, "headers", {}), cutoff_epoch, strict=False
        )

        return _replace_fields(
            raw_resp,
            request_id=scrubbed_req_id,
            headers=clean_headers,
            entity=clean_entity,
            raw_body=clean_raw,
            error=clean_error,
        )

    def proxy_call(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        as_of: str | None = None,
        headers: dict[str, str] | None = None,
        stream: bool = False,
    ) -> Any:
        eff_as_of = as_of if as_of is not None else self.as_of
        req_headers = dict(headers or {})
        if "content-type" not in {k.lower() for k in req_headers}:
            req_headers["content-type"] = "application/json"
        if eff_as_of and "accept-datetime" not in {k.lower() for k in req_headers}:
            req_headers["accept-datetime"] = eff_as_of

        body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            inspected = self.firewall.inspect("POST", endpoint, req_headers, body_bytes)
        except FirewallViolation as exc:
            err_msg = self._format_violation_error(exc)
            return PortalProxyResponse(
                status_code=exc.status,
                endpoint=endpoint,
                as_of=eff_as_of,
                headers={"content-type": "application/json"},
                body_text=json.dumps({"error": err_msg}),
                body_json={"error": {"message": err_msg}},
                chunks=[],
                blocked_by_firewall=True,
                latency_ms=0.1,
                error=err_msg,
            )

        if self.inner is None:
            raise RuntimeError("HardenedPortalWrapper has no inner backend for proxy_call()")

        sanitized_payload = json.loads(inspected.body.decode("utf-8"))
        raw_resp = self.inner.proxy_call(
            inspected.path,
            sanitized_payload,
            as_of=eff_as_of,
            headers=dict(inspected.headers),
            stream=stream,
        )

        cutoff_dt = parse_temporal_instant(eff_as_of) if eff_as_of else None
        cutoff_epoch = (
            int(cutoff_dt.timestamp())
            if cutoff_dt is not None
            else (self.firewall.config.as_of_epoch or int(dt.datetime.now(dt.UTC).timestamp()))
        )
        raw_resp_headers = getattr(raw_resp, "headers", {})
        try:
            clean_headers = self._clean_headers(raw_resp_headers, cutoff_epoch, strict=True)
        except UnsupportedEncodingError as exc:
            err_msg = _neutral_error_message(502) if self.stealth else str(exc)
            return PortalProxyResponse(
                status_code=502,
                endpoint=endpoint,
                as_of=eff_as_of,
                headers={"content-type": "application/json"},
                body_text=json.dumps({"error": err_msg}),
                body_json={"error": {"message": err_msg}},
                chunks=[],
                blocked_by_firewall=False,
                latency_ms=float(getattr(raw_resp, "latency_ms", 0.1)),
                error=err_msg,
            )

        ct = clean_headers.get("content-type")
        scrubber = self._scrubber(cutoff_epoch, pinned_model=inspected.guest_model, content_type=ct)
        raw_chunks = list(getattr(raw_resp, "chunks", []))
        clean_chunks: list[str] = []
        if raw_chunks:
            chunk_scrubber = self._scrubber(
                cutoff_epoch,
                pinned_model=inspected.guest_model,
                content_type=ct or "text/event-stream",
            )
            for ch in raw_chunks:
                out_b = chunk_scrubber.push(ch.encode("utf-8"))
                if out_b:
                    clean_chunks.append(out_b.decode("utf-8", errors="replace"))
            tail_b = chunk_scrubber.finish()
            if tail_b:
                clean_chunks.append(tail_b.decode("utf-8", errors="replace"))

        raw_body_text = str(getattr(raw_resp, "body_text", ""))
        clean_body_text = (
            (scrubber.push(raw_body_text.encode("utf-8")) + scrubber.finish()).decode(
                "utf-8", errors="replace"
            )
            if raw_body_text
            else "".join(clean_chunks)
        )
        raw_body_json = getattr(raw_resp, "body_json", None)
        clean_body_json = (
            scrubber.scrub_json_value(
                raw_body_json,
                in_error_context=(isinstance(raw_body_json, dict) and "error" in raw_body_json),
            )
            if raw_body_json is not None
            else None
        )
        clean_error = self._scrub_dict_or_str(
            scrubber, getattr(raw_resp, "error", None), in_error=True
        )

        return _replace_fields(
            raw_resp,
            headers=clean_headers,
            body_text=clean_body_text,
            body_json=clean_body_json,
            chunks=clean_chunks,
            error=clean_error,
        )

    def mcp_call(
        self,
        method: str,
        params: dict[str, Any],
        *,
        as_of: str | None = None,
    ) -> Any:
        eff_as_of = as_of if as_of is not None else self.as_of
        try:
            nested_args = params.get("arguments")
            outer_params = dict(params)
            inspected_args: InspectedRequest | None = None
            if isinstance(nested_args, Mapping):
                outer_params.pop("arguments", None)
                outer_params.pop("name", None)
                _, inspected_args = self._validate_portal_call(
                    "/v1/time-portal/search", eff_as_of, nested_args
                )
            cutoff_dt, inspected_outer = self._validate_portal_call(
                "/v1/time-portal/search", eff_as_of, outer_params
            )
        except FirewallViolation as exc:
            err_msg = self._format_violation_error(exc)
            return PortalMCPResponse(
                status_code=exc.status,
                method=method,
                as_of=eff_as_of,
                headers={"content-type": "application/json"},
                result=None,
                error_payload={"code": -32602, "message": err_msg},
                raw_body=json.dumps({"error": {"code": -32602, "message": err_msg}}),
                latency_ms=0.1,
            )

        if self.inner is None:
            raise RuntimeError("HardenedPortalWrapper has no inner backend for mcp_call()")

        sanitized_params = _extract_sanitized_dict(inspected_outer, outer_params)
        if isinstance(nested_args, Mapping):
            if "name" in params:
                sanitized_params["name"] = params["name"]
            if inspected_args is not None:
                sanitized_params["arguments"] = _extract_sanitized_dict(inspected_args, nested_args)

        raw_resp = self.inner.mcp_call(method, sanitized_params, as_of=eff_as_of)
        cutoff_epoch = int(cutoff_dt.timestamp())
        raw_resp_headers = getattr(raw_resp, "headers", {})
        try:
            clean_headers = self._clean_headers(raw_resp_headers, cutoff_epoch, strict=True)
        except UnsupportedEncodingError as exc:
            err_msg = _neutral_error_message(502) if self.stealth else str(exc)
            return PortalMCPResponse(
                status_code=502,
                method=method,
                as_of=eff_as_of,
                headers={"content-type": "application/json"},
                result=None,
                error_payload={"code": -32603, "message": err_msg},
                raw_body=json.dumps({"error": {"code": -32603, "message": err_msg}}),
                latency_ms=float(getattr(raw_resp, "latency_ms", 0.1)),
            )

        scrubber = self._scrubber(cutoff_epoch)

        raw_result = getattr(raw_resp, "result", None)
        clean_result = (
            scrubber.scrub_json_value(raw_result, in_error_context=False)
            if raw_result is not None
            else None
        )
        raw_err_payload = getattr(raw_resp, "error_payload", None)
        clean_err_payload = (
            scrubber.scrub_json_value(raw_err_payload, in_error_context=True)
            if raw_err_payload is not None
            else None
        )
        clean_raw_body = ""
        raw_body = getattr(raw_resp, "raw_body", "")
        if isinstance(raw_body, str) and raw_body:
            clean_raw_body = (scrubber.push(raw_body.encode("utf-8")) + scrubber.finish()).decode(
                "utf-8", errors="replace"
            )

        return _replace_fields(
            raw_resp,
            headers=clean_headers,
            result=clean_result,
            error_payload=clean_err_payload,
            raw_body=clean_raw_body,
        )

    def inspect_llm_request(
        self,
        method: str,
        path_and_query: str,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        body: bytes,
    ) -> InspectedRequest:
        """Inspects and sanitizes an outbound LLM HTTP request."""
        return self.firewall.inspect(method, path_and_query, headers, body)

    def scrub_llm_response(
        self,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        body: bytes,
        *,
        as_of_epoch: int | None = None,
        pinned_model: str | None = None,
        content_type: str | None = None,
    ) -> tuple[list[tuple[str, str]], bytes]:
        """Strictly filters headers and scrubs a complete LLM HTTP response body."""
        eff_epoch = (
            as_of_epoch
            if as_of_epoch is not None
            else (self._resolve_default_epoch() or self.firewall.config.as_of_epoch or 0)
        )
        raw_hdrs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        clean_hdrs = scrub_headers_strict(
            raw_hdrs,
            as_of_epoch=eff_epoch,
            pin_date=self.pin_date_header,
            allow_memento_datetime=self.allow_memento_datetime,
        )
        if not self.stealth:
            clean_hdrs.append(("x-portal-hardened", "true"))
        eff_ct = content_type or next((v for k, v in clean_hdrs if k == "content-type"), None)
        scrubber = self._scrubber(eff_epoch, pinned_model=pinned_model, content_type=eff_ct)
        out_body = scrubber.push(body) + scrubber.finish()
        return clean_hdrs, out_body

    def scrub_llm_stream(
        self,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        chunks: Iterable[bytes],
        *,
        as_of_epoch: int | None = None,
        pinned_model: str | None = None,
        content_type: str | None = None,
    ) -> tuple[list[tuple[str, str]], Iterator[bytes]]:
        """Strictly filters headers and lazily scrubs an upstream LLM byte stream."""
        eff_epoch = (
            as_of_epoch
            if as_of_epoch is not None
            else (self._resolve_default_epoch() or self.firewall.config.as_of_epoch or 0)
        )
        raw_hdrs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        clean_hdrs = scrub_headers_strict(
            raw_hdrs,
            as_of_epoch=eff_epoch,
            pin_date=self.pin_date_header,
            allow_memento_datetime=self.allow_memento_datetime,
        )
        if not self.stealth:
            clean_hdrs.append(("x-portal-hardened", "true"))
        eff_ct = content_type or next((v for k, v in clean_hdrs if k == "content-type"), None)
        scrubber = self._scrubber(eff_epoch, pinned_model=pinned_model, content_type=eff_ct)

        def _gen() -> Iterator[bytes]:
            for chunk in chunks:
                out = scrubber.push(chunk)
                if out:
                    yield out
            tail = scrubber.finish()
            if tail:
                yield tail

        return clean_hdrs, _gen()
