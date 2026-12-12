//! Request-side temporal firewall for Time Portal LLM & search proxies.
//!
//! Closes the critical v0.1.2 `proxy.rs` bypasses where any process inside a sandbox can POST
//! directly to `127.0.0.1:8787` with:
//! 1. Provider server-side live-internet tools:
//!    - OpenAI Responses API: `web_search`, `web_search_preview*`, `file_search`,
//!      `computer_use_preview`, `code_interpreter`, `mcp`, `web_search_options`, `search_parameters`
//!    - Anthropic Messages API: `web_search_20250305`, `web_fetch_20250910`, `code_execution*`,
//!      top-level `mcp_servers`, unallowlisted `anthropic-beta` / `anthropic-version` headers
//!    - Gemini API: `googleSearch`, `google_search`, `google_search_retrieval`, `urlContext`,
//!      `url_context`, `codeExecution`, `code_execution`, `googleMaps`, `enterpriseWebSearch`
//! 2. Perplexity / Exa temporal bypass parameters when proxying search/fetch tool calls:
//!    - `search_recency_filter`, `recency_filter`, `search_after_date_filter`,
//!      `last_updated_after_filter`
//!    - `livecrawl` (top-level or `contents.livecrawl`) set to anything other than `"never"`/`false`
//!    - Missing or post-cutoff `snapshot_as_of` / `snapshotAsOf` on proxied portal tool endpoints
//! 3. Arbitrary `model` names to binary-search the upstream release calendar.
//! 4. Compressed `Accept-Encoding` negotiation (`gzip`, `br`, `zstd`, `deflate`) that would cause
//!    upstream responses to arrive compressed and bypass response scrubbing.

use std::collections::BTreeMap;
use std::fmt;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default maximum JSON request body size accepted by the firewall (32 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 32 << 20;

const DEFAULT_PATHS: [&str; 4] = [
    "/v1/messages",
    "/v1/messages/count_tokens",
    "/v1/responses",
    "/v1/chat/completions",
];

/// Default search/fetch portal tool paths where `snapshot_as_of` / `snapshotAsOf` is enforced.
pub const DEFAULT_PORTAL_TOOL_PATHS: [&str; 5] = [
    "/search",
    "/contents",
    "/v1/context",
    "/v1/search",
    "/v1/fetch",
];

/// Default top-level JSON request fields allowed when `strict_field_allowlist` is enabled
/// and `allowed_fields` is empty.
pub const DEFAULT_ALLOWED_FIELDS: [&str; 56] = [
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
    "reasoning_effort",
    "thinking",
    "store",
    "truncation",
    "previous_response_id",
    "include",
    "extra_body",
    "betas",
    "anthropic_version",
    "service_tier",
    "modalities",
    "prediction",
    // Gemini generateContent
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
    // Portal search/fetch
    "query",
    "queries",
    "url",
];

const MAX_EXTRA_BODY_DEPTH: usize = 8;

const ALWAYS_FORWARDED_HEADERS: [&str; 2] = ["content-type", "accept"];

/// Top-level JSON fields that activate provider-side live search, grounding, or remote MCP.
const FORBIDDEN_TOP_LEVEL_KEYS: [&str; 8] = [
    "mcp_servers",
    "web_search_options",
    "search_parameters",
    "grounding_config",
    "groundingConfig",
    "google_search_retrieval",
    "url_context",
    "urlContext",
];

/// Perplexity / Exa top-level temporal freshness-override parameters that bypass `as_of`.
const FORBIDDEN_TEMPORAL_OVERRIDE_KEYS: [&str; 4] = [
    "search_recency_filter",
    "recency_filter",
    "search_after_date_filter",
    "last_updated_after_filter",
];

/// Tool object keys that indicate a hosted/live connector or Gemini grounding tool even when
/// no `"type"` field is present.
const FORBIDDEN_TOOL_KEYS: [&str; 17] = [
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
];

/// Action taken when a request contains disallowed tools, temporal params, or beta headers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Reject the entire request with HTTP 403.
    #[default]
    Reject,
    /// Strip disallowed server-side tools / beta tokens / override params and forward the
    /// sanitized request. Model, path, method, host, auth, and missing `snapshot_as_of`
    /// violations are still rejected.
    Strip,
}

/// Configuration for [`RequestFirewall`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Pinned model identifiers permitted in the JSON `"model"` field (or Gemini URL path).
    /// If empty, model pinning is disabled (unless `model_aliases` is non-empty).
    pub allowed_models: Vec<String>,
    /// Bidirectional era-neutral model alias map (`guest_alias -> upstream_real_model`).
    /// When non-empty, guest requests must specify a key in `model_aliases` (unaliased/raw
    /// model probes are rejected with HTTP 403), and `RequestFirewall` rewrites the outbound
    /// request to the mapped upstream model.
    #[serde(default)]
    pub model_aliases: BTreeMap<String, String>,
    /// If true, reject (in `Reject` mode) or strip (in `Strip` mode) any top-level JSON request
    /// field not present in `allowed_fields` (or [`DEFAULT_ALLOWED_FIELDS`] if `allowed_fields`
    /// is empty).
    #[serde(default)]
    pub strict_field_allowlist: bool,
    /// Top-level JSON request fields permitted when `strict_field_allowlist` is true.
    /// If empty while `strict_field_allowlist` is true, [`DEFAULT_ALLOWED_FIELDS`] plus
    /// standard portal tool fields (`urls`, `ids`, `num_results`, `numResults`, `snapshot_as_of`,
    /// `snapshotAsOf`, `published_before`, `published_after`, `livecrawl`, `format`, `max_chars`,
    /// `include_domains`, `exclude_domains`, `type`, `category`, `highlights`, `summary`) are used.
    #[serde(default)]
    pub allowed_fields: Vec<String>,
    /// Allowed HTTP request paths (without query string).
    pub allowed_paths: Vec<String>,
    /// Proxied search/fetch portal tool paths (e.g., `/search`, `/contents`, `/v1/context`)
    /// where `snapshot_as_of` / `snapshotAsOf` pinning is enforced.
    #[serde(default)]
    pub portal_tool_paths: Vec<String>,
    /// Allow Gemini REST `:generateContent` and `:streamGenerateContent` paths under
    /// `/v1/models/<model>:...` and `/v1beta/models/<model>:...` (still pinned to
    /// `allowed_models` when non-empty).
    #[serde(default)]
    pub allow_gemini_paths: bool,
    /// Optional `as_of` Unix epoch seconds used to reject post-cutoff `snapshot_as_of` /
    /// `snapshotAsOf` values on proxied portal tool calls.
    #[serde(default)]
    pub as_of_epoch: Option<i64>,
    /// Allowlisted `anthropic-beta` comma-separated feature flags (empty = reject/strip all).
    pub allowed_anthropic_betas: Vec<String>,
    /// Allowlisted `openai-beta` comma-separated feature flags (empty = reject/strip all).
    pub allowed_openai_betas: Vec<String>,
    /// Allowlisted `anthropic-version` header values (if empty, only `"2023-06-01"` is allowed).
    pub allowed_anthropic_versions: Vec<String>,
    /// Allowed `Host` header values (if empty, `Host` is not checked).
    pub allowed_hosts: Vec<String>,
    /// Optional required placeholder auth token (`x-api-key` or `Authorization: Bearer`).
    pub required_auth_token: Option<String>,
    /// If true, reject requests explicitly requesting compressed `Accept-Encoding` (`gzip`, `br`,
    /// `zstd`, `deflate`) with HTTP 403. When false (default), non-identity `Accept-Encoding` is
    /// stripped and forced to `accept-encoding: identity`.
    #[serde(default)]
    pub reject_compressed_accept_encoding: bool,
    /// Whether disallowed server-side tools / beta flags are rejected or stripped.
    pub mode: FirewallMode,
    /// Maximum accepted request body size in bytes.
    pub max_body_bytes: usize,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            allowed_models: Vec::new(),
            model_aliases: BTreeMap::new(),
            strict_field_allowlist: false,
            allowed_fields: Vec::new(),
            allowed_paths: DEFAULT_PATHS.iter().map(|s| (*s).to_owned()).collect(),
            portal_tool_paths: Vec::new(),
            allow_gemini_paths: false,
            as_of_epoch: None,
            allowed_anthropic_betas: Vec::new(),
            allowed_openai_betas: Vec::new(),
            allowed_anthropic_versions: vec!["2023-06-01".to_owned()],
            allowed_hosts: Vec::new(),
            required_auth_token: None,
            reject_compressed_accept_encoding: false,
            mode: FirewallMode::Reject,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl FirewallConfig {
    /// Creates a strict firewall config pinned to `allowed_models`.
    pub fn for_models<I, S>(allowed_models: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_models: allowed_models.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Enables proxied Perplexity/Exa/Epochal portal tool paths (`/search`, `/contents`,
    /// `/v1/context`, `/v1/search`, `/v1/fetch`) with `snapshot_as_of` / `snapshotAsOf` enforcement.
    pub fn with_portal_tool_paths(mut self) -> Self {
        self.portal_tool_paths = DEFAULT_PORTAL_TOOL_PATHS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        self
    }

    /// Enables Gemini `:generateContent` and `:streamGenerateContent` paths (still pinned to
    /// `allowed_models`).
    pub fn with_gemini_paths(mut self) -> Self {
        self.allow_gemini_paths = true;
        self
    }

    /// Pins the maximum permitted `snapshot_as_of` / `snapshotAsOf` cutoff timestamp.
    pub fn with_as_of_epoch(mut self, as_of_epoch: i64) -> Self {
        self.as_of_epoch = Some(as_of_epoch);
        self
    }

    /// Rejects non-identity `Accept-Encoding` (`gzip`, `br`, `zstd`, `deflate`) with HTTP 403
    /// instead of silently stripping to `identity`.
    pub fn with_reject_compressed_accept_encoding(mut self, reject: bool) -> Self {
        self.reject_compressed_accept_encoding = reject;
        self
    }

    /// Configures era-neutral model aliasing (`guest_alias -> upstream_real_model`).
    pub fn with_model_aliases(mut self, aliases: BTreeMap<String, String>) -> Self {
        self.model_aliases = aliases;
        self
    }

    /// Adds a single era-neutral model alias (`guest_alias -> upstream_real_model`).
    pub fn with_model_alias(
        mut self,
        guest_alias: impl Into<String>,
        upstream_model: impl Into<String>,
    ) -> Self {
        self.model_aliases
            .insert(guest_alias.into(), upstream_model.into());
        self
    }

    /// Enables or disables the strict top-level JSON request field allowlist.
    pub fn with_strict_field_allowlist(mut self, enabled: bool) -> Self {
        self.strict_field_allowlist = enabled;
        self
    }

    /// Sets an explicit top-level JSON request field allowlist (and enables strict checking).
    pub fn with_allowed_fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.strict_field_allowlist = true;
        self.allowed_fields = fields.into_iter().map(Into::into).collect();
        self
    }
}

/// A blocked request and the firewall rule it violated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallViolation {
    /// HTTP status code to return to the sandbox caller.
    pub status: u16,
    /// Stable machine-readable rule identifier.
    pub rule: String,
    /// Short human-readable explanation (safe to return without leaking host secrets).
    pub detail: String,
}

impl FirewallViolation {
    fn new(status: StatusCode, rule: &str, detail: impl Into<String>) -> Self {
        Self {
            status: status.as_u16(),
            rule: rule.to_owned(),
            detail: detail.into(),
        }
    }

    /// Serializes the violation as an API-compatible JSON error envelope.
    pub fn to_json_body(&self) -> String {
        serde_json::json!({
            "error": {
                "type": self.rule,
                "message": self.detail,
            }
        })
        .to_string()
    }
}

impl fmt::Display for FirewallViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (HTTP {}): {}", self.rule, self.status, self.detail)
    }
}

impl std::error::Error for FirewallViolation {}

/// A validated (and optionally stripped) request ready to forward upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedRequest {
    /// Rewritten request path and query (equal to input unless Gemini path model aliasing rewrote it).
    pub path: String,
    /// Sanitized headers to forward upstream (excluding auth, which the proxy attaches).
    pub headers: Vec<(String, String)>,
    /// Validated (and possibly stripped / alias-rewritten) JSON body bytes.
    pub body: Bytes,
    /// Disallowed items stripped in [`FirewallMode::Strip`] mode (or stripped headers).
    pub stripped: Vec<String>,
    /// Guest model name or alias sent by the sandbox caller, if present.
    pub guest_model: Option<String>,
    /// Resolved upstream model name after alias translation, if present.
    pub upstream_model: Option<String>,
}

/// Inspects outgoing sandbox LLM and portal tool requests to prevent temporal bypasses.
#[derive(Clone, Debug)]
pub struct RequestFirewall {
    config: FirewallConfig,
}

impl RequestFirewall {
    /// Creates a new request firewall from `config`.
    pub fn new(config: FirewallConfig) -> Self {
        Self { config }
    }

    /// Returns the active configuration.
    pub fn config(&self) -> &FirewallConfig {
        &self.config
    }

    /// Inspects a request's method, path (with optional query), headers, and body.
    pub fn inspect<'a>(
        &self,
        method: &str,
        path_and_query: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Result<InspectedRequest, FirewallViolation> {
        if !method.eq_ignore_ascii_case("POST") {
            return Err(FirewallViolation::new(
                StatusCode::NOT_FOUND,
                "method_not_allowed",
                "only POST model calls are forwarded",
            ));
        }
        let (path, query_suffix) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let lower_path = path.to_ascii_lowercase();
        if path.contains("..")
            || path.contains("//")
            || lower_path.contains("%2e")
            || lower_path.contains("%2f")
            || path.chars().any(char::is_whitespace)
        {
            return Err(FirewallViolation::new(
                StatusCode::NOT_FOUND,
                "path_not_allowed",
                "only model calls are forwarded",
            ));
        }

        let is_portal_tool_path = self.config.portal_tool_paths.iter().any(|p| p == path);
        let gemini_model = if self.config.allow_gemini_paths {
            extract_gemini_path_model(path).map(|(m, act)| (m.to_owned(), act.to_owned()))
        } else {
            None
        };
        let is_standard_path = self.config.allowed_paths.iter().any(|p| p == path);

        if !is_standard_path && !is_portal_tool_path && gemini_model.is_none() {
            return Err(FirewallViolation::new(
                StatusCode::NOT_FOUND,
                "path_not_allowed",
                "only model calls are forwarded",
            ));
        }

        if let Some(q) = query_suffix
            && !q.is_empty()
        {
            let is_gemini_stream = matches!(
                gemini_model.as_ref(),
                Some((_, action)) if action == "streamGenerateContent"
            );
            if !(is_gemini_stream && q == "alt=sse") {
                return Err(FirewallViolation::new(
                    StatusCode::FORBIDDEN,
                    "disallowed_query_param",
                    "arbitrary query parameters are forbidden in time-portal mode",
                ));
            }
        }

        let raw_headers: Vec<(&str, &str)> = headers.into_iter().collect();
        self.validate_headers(&raw_headers)?;
        self.check_host(&raw_headers)?;
        self.check_auth(&raw_headers)?;

        let mut stripped = Vec::new();
        let out_headers = self.filter_headers(&raw_headers, &mut stripped)?;

        if body.len() > self.config.max_body_bytes {
            return Err(FirewallViolation::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request body exceeds maximum allowed size",
            ));
        }

        let mut json: Value = serde_json::from_slice(body).map_err(|_| {
            FirewallViolation::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "model call body must be a valid JSON object",
            )
        })?;
        let obj = json.as_object_mut().ok_or_else(|| {
            FirewallViolation::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "model call body must be a JSON object",
            )
        })?;

        let mut out_path = path_and_query.to_owned();
        let (guest_model, upstream_model) = if let Some((g_model, action)) = gemini_model {
            let resolved = self.resolve_model_name(&g_model)?;
            if resolved != g_model {
                let prefix = if path.starts_with("/v1beta/models/") {
                    "/v1beta/models/"
                } else {
                    "/v1/models/"
                };
                out_path = match query_suffix {
                    Some(q) => format!("{prefix}{resolved}:{action}?{q}"),
                    None => format!("{prefix}{resolved}:{action}"),
                };
            }
            if obj.contains_key("model") {
                let (_, up) = self.resolve_and_rewrite_body_model(obj)?;
                let _ = up;
            }
            (Some(g_model), Some(resolved))
        } else if is_portal_tool_path {
            // Portal tool calls (/search, /contents, /v1/context) do not require a `model` field,
            // but if one is supplied it must still satisfy `model_aliases` / `allowed_models`.
            if obj.contains_key("model") {
                self.resolve_and_rewrite_body_model(obj)?
            } else {
                (None, None)
            }
        } else {
            self.resolve_and_rewrite_body_model(obj)?
        };

        self.inspect_tools_and_fields(obj, &mut stripped)?;
        self.inspect_temporal_tool_params(obj, &raw_headers, is_portal_tool_path, &mut stripped)?;
        self.inspect_strict_field_allowlist(obj, &mut stripped)?;

        let serialized = serde_json::to_vec(&json).map_err(|_| {
            FirewallViolation::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialize_error",
                "failed to re-encode sanitized request",
            )
        })?;
        let out_body = Bytes::from(serialized);

        Ok(InspectedRequest {
            path: out_path,
            headers: out_headers,
            body: out_body,
            stripped,
            guest_model,
            upstream_model,
        })
    }

    fn validate_headers(&self, headers: &[(&str, &str)]) -> Result<(), FirewallViolation> {
        let mut host_count = 0usize;
        let mut accept_dt_count = 0usize;
        let mut anthropic_ver_count = 0usize;
        for &(name, value) in headers {
            if name.contains('\r')
                || name.contains('\n')
                || value.contains('\r')
                || value.contains('\n')
            {
                return Err(FirewallViolation::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_header",
                    "header name and value must not contain CR or LF",
                ));
            }
            if name.eq_ignore_ascii_case("host") {
                host_count += 1;
                if host_count > 1 {
                    return Err(FirewallViolation::new(
                        StatusCode::BAD_REQUEST,
                        "duplicate_header",
                        "duplicate Host header is not allowed",
                    ));
                }
            } else if name.eq_ignore_ascii_case("accept-datetime") {
                accept_dt_count += 1;
                if accept_dt_count > 1 {
                    return Err(FirewallViolation::new(
                        StatusCode::BAD_REQUEST,
                        "duplicate_header",
                        "duplicate Accept-Datetime header is not allowed",
                    ));
                }
            } else if name.eq_ignore_ascii_case("anthropic-version") {
                anthropic_ver_count += 1;
                if anthropic_ver_count > 1 {
                    return Err(FirewallViolation::new(
                        StatusCode::BAD_REQUEST,
                        "duplicate_header",
                        "duplicate anthropic-version header is not allowed",
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_host(&self, headers: &[(&str, &str)]) -> Result<(), FirewallViolation> {
        if self.config.allowed_hosts.is_empty() {
            return Ok(());
        }
        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim());
        match host {
            Some(h)
                if self
                    .config
                    .allowed_hosts
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(h)) =>
            {
                Ok(())
            }
            _ => Err(FirewallViolation::new(
                StatusCode::FORBIDDEN,
                "disallowed_host",
                "request Host header is not allowed",
            )),
        }
    }

    fn check_auth(&self, headers: &[(&str, &str)]) -> Result<(), FirewallViolation> {
        let Some(expected) = &self.config.required_auth_token else {
            return Ok(());
        };
        let x_api_key = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-api-key"))
            .map(|(_, v)| v.trim());
        let bearer = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, v)| {
                let v = v.trim();
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
                    .map(str::trim)
            });
        if x_api_key == Some(expected.as_str()) || bearer == Some(expected.as_str()) {
            Ok(())
        } else {
            Err(FirewallViolation::new(
                StatusCode::UNAUTHORIZED,
                "invalid_proxy_token",
                "missing or invalid local proxy token",
            ))
        }
    }

    fn filter_headers(
        &self,
        headers: &[(&str, &str)],
        stripped: &mut Vec<String>,
    ) -> Result<Vec<(String, String)>, FirewallViolation> {
        let mut out = Vec::new();
        let mut anthropic_betas: Vec<String> = Vec::new();
        let mut openai_betas: Vec<String> = Vec::new();
        for &(name, value) in headers {
            if ALWAYS_FORWARDED_HEADERS
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name))
            {
                out.push((name.to_ascii_lowercase(), value.to_owned()));
            } else if name.eq_ignore_ascii_case("accept-encoding") {
                if has_non_identity_encoding(value) {
                    if self.config.reject_compressed_accept_encoding {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_accept_encoding",
                            format!(
                                "compressed Accept-Encoding {:?} is forbidden in time-portal mode",
                                value.trim()
                            ),
                        ));
                    }
                    stripped.push(format!("header:accept-encoding={}", value.trim()));
                }
            } else if name.eq_ignore_ascii_case("anthropic-version") {
                let trimmed = value.trim();
                if self.is_allowed_anthropic_version(trimmed) {
                    out.push(("anthropic-version".to_owned(), trimmed.to_owned()));
                } else {
                    match self.config.mode {
                        FirewallMode::Reject => {
                            return Err(FirewallViolation::new(
                                StatusCode::FORBIDDEN,
                                "disallowed_anthropic_version",
                                format!("anthropic-version {value:?} is not allowlisted"),
                            ));
                        }
                        FirewallMode::Strip => {
                            stripped.push(format!("header:anthropic-version={trimmed}"));
                        }
                    }
                }
            } else if name.eq_ignore_ascii_case("anthropic-beta") {
                if let Some(kept) = self.filter_beta_list(
                    "anthropic-beta",
                    value,
                    &self.config.allowed_anthropic_betas,
                    stripped,
                )? {
                    anthropic_betas.push(kept);
                }
            } else if name.eq_ignore_ascii_case("accept-datetime") {
                out.push(("accept-datetime".to_owned(), value.trim().to_owned()));
            } else if name.eq_ignore_ascii_case("openai-beta")
                && let Some(kept) = self.filter_beta_list(
                    "openai-beta",
                    value,
                    &self.config.allowed_openai_betas,
                    stripped,
                )?
            {
                openai_betas.push(kept);
            }
        }
        if !anthropic_betas.is_empty() {
            out.push(("anthropic-beta".to_owned(), anthropic_betas.join(",")));
        }
        if !openai_betas.is_empty() {
            out.push(("openai-beta".to_owned(), openai_betas.join(",")));
        }
        // Always prevent upstream from sending compressed bytes (`gzip`/`br`/`zstd`/`deflate`)
        // that would bypass response scrubbing.
        out.push(("accept-encoding".to_owned(), "identity".to_owned()));
        Ok(out)
    }

    fn is_allowed_anthropic_version(&self, version: &str) -> bool {
        if self.config.allowed_anthropic_versions.is_empty() {
            version == "2023-06-01"
        } else {
            self.config
                .allowed_anthropic_versions
                .iter()
                .any(|v| v == version)
        }
    }

    fn filter_beta_list(
        &self,
        header_name: &str,
        raw: &str,
        allowlist: &[String],
        stripped: &mut Vec<String>,
    ) -> Result<Option<String>, FirewallViolation> {
        let mut kept = Vec::new();
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let allowed = allowlist.iter().any(|a| a.eq_ignore_ascii_case(token));
            if allowed && !is_dangerous_beta(token) {
                kept.push(token);
            } else {
                match self.config.mode {
                    FirewallMode::Reject => {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_beta_header",
                            format!("{header_name} flag {token:?} is not allowed"),
                        ));
                    }
                    FirewallMode::Strip => {
                        stripped.push(format!("header:{header_name}={token}"));
                    }
                }
            }
        }
        Ok((!kept.is_empty()).then(|| kept.join(",")))
    }

    fn resolve_and_rewrite_body_model(
        &self,
        obj: &mut serde_json::Map<String, Value>,
    ) -> Result<(Option<String>, Option<String>), FirewallViolation> {
        let model = obj.get("model").and_then(Value::as_str).map(str::to_owned);
        match model {
            Some(guest) => {
                let upstream = self.resolve_model_name(&guest)?;
                if upstream != guest {
                    obj.insert("model".to_owned(), Value::String(upstream.clone()));
                }
                Ok((Some(guest), Some(upstream)))
            }
            None if !self.config.allowed_models.is_empty()
                || !self.config.model_aliases.is_empty() =>
            {
                Err(FirewallViolation::new(
                    StatusCode::BAD_REQUEST,
                    "missing_model",
                    "request must specify a pinned model",
                ))
            }
            None => Ok((None, None)),
        }
    }

    fn resolve_model_name(&self, model: &str) -> Result<String, FirewallViolation> {
        if !self.config.model_aliases.is_empty() {
            let Some(upstream) = self.config.model_aliases.get(model) else {
                return Err(FirewallViolation::new(
                    StatusCode::FORBIDDEN,
                    "disallowed_model",
                    format!("model {model:?} is not an allowed session alias"),
                ));
            };
            if !self.config.allowed_models.is_empty()
                && !self.config.allowed_models.iter().any(|a| a == upstream)
            {
                return Err(FirewallViolation::new(
                    StatusCode::FORBIDDEN,
                    "disallowed_model",
                    format!("aliased model {model:?} maps to an unpinned upstream model"),
                ));
            }
            return Ok(upstream.clone());
        }
        if !self.config.allowed_models.is_empty()
            && !self.config.allowed_models.iter().any(|a| a == model)
        {
            return Err(FirewallViolation::new(
                StatusCode::FORBIDDEN,
                "disallowed_model",
                format!("model {model:?} is not pinned for this session"),
            ));
        }
        Ok(model.to_owned())
    }

    fn inspect_strict_field_allowlist(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        stripped: &mut Vec<String>,
    ) -> Result<(), FirewallViolation> {
        if !self.config.strict_field_allowlist {
            return Ok(());
        }
        const EXTRA_PORTAL_ALLOWED_FIELDS: [&str; 17] = [
            "urls",
            "ids",
            "num_results",
            "numResults",
            "snapshot_as_of",
            "snapshotAsOf",
            "published_before",
            "published_after",
            "livecrawl",
            "format",
            "max_chars",
            "include_domains",
            "exclude_domains",
            "type",
            "category",
            "highlights",
            "summary",
        ];
        let custom = !self.config.allowed_fields.is_empty();
        let disallowed: Vec<String> = obj
            .keys()
            .filter(|k| {
                if custom {
                    !self.config.allowed_fields.iter().any(|a| a == k.as_str())
                } else {
                    !DEFAULT_ALLOWED_FIELDS.contains(&k.as_str())
                        && !EXTRA_PORTAL_ALLOWED_FIELDS.contains(&k.as_str())
                }
            })
            .cloned()
            .collect();
        for key in disallowed {
            match self.config.mode {
                FirewallMode::Reject => {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_field",
                        format!("top-level field {key:?} is not in the request allowlist"),
                    ));
                }
                FirewallMode::Strip => {
                    obj.remove(&key);
                    stripped.push(format!("field:{key}"));
                }
            }
        }
        if let Some(Value::Object(extra)) = obj.get_mut("extra_body") {
            self.inspect_strict_field_allowlist(extra, stripped)?;
        }
        Ok(())
    }

    fn inspect_tools_and_fields(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        stripped: &mut Vec<String>,
    ) -> Result<(), FirewallViolation> {
        self.inspect_tools_and_fields_depth(obj, stripped, 0)
    }

    fn inspect_tools_and_fields_depth(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        stripped: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), FirewallViolation> {
        if depth > MAX_EXTRA_BODY_DEPTH {
            return Err(FirewallViolation::new(
                StatusCode::BAD_REQUEST,
                "invalid_extra_body",
                "extra_body recursion exceeds maximum depth",
            ));
        }

        if depth > 0 {
            let model_keys: Vec<String> = obj
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("model"))
                .cloned()
                .collect();
            for key in model_keys {
                match self.config.mode {
                    FirewallMode::Reject => {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_field",
                            "model override inside extra_body is forbidden",
                        ));
                    }
                    FirewallMode::Strip => {
                        obj.remove(&key);
                        stripped.push(format!("field:extra_body.{key}"));
                    }
                }
            }
        }

        let forbidden_keys: Vec<String> = obj
            .keys()
            .filter(|k| {
                let lower = k.to_ascii_lowercase();
                FORBIDDEN_TOP_LEVEL_KEYS
                    .iter()
                    .any(|f| f.to_ascii_lowercase() == lower)
            })
            .cloned()
            .collect();
        for key in forbidden_keys {
            match self.config.mode {
                FirewallMode::Reject => {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_server_tool",
                        format!("top-level field {key:?} is forbidden in time-portal mode"),
                    ));
                }
                FirewallMode::Strip => {
                    obj.remove(&key);
                    stripped.push(format!("field:{key}"));
                }
            }
        }

        self.inspect_body_betas_and_version(obj, stripped)?;

        if let Some(tools_val) = obj.get_mut("tools") {
            let Some(tools) = tools_val.as_array_mut() else {
                return Err(FirewallViolation::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_tools",
                    "tools must be a JSON array",
                ));
            };
            let mut kept = Vec::with_capacity(tools.len());
            for tool in tools.drain(..) {
                if let Some(reason) = blocked_tool_reason(&tool) {
                    match self.config.mode {
                        FirewallMode::Reject => {
                            return Err(FirewallViolation::new(
                                StatusCode::FORBIDDEN,
                                "disallowed_server_tool",
                                format!(
                                    "server-side tool {reason:?} is forbidden in time-portal mode"
                                ),
                            ));
                        }
                        FirewallMode::Strip => {
                            stripped.push(format!("tool:{reason}"));
                        }
                    }
                } else {
                    kept.push(tool);
                }
            }
            *tools = kept;
        }

        if let Some(tc) = obj.get("tool_choice")
            && let Some(reason) = blocked_tool_choice_reason(tc)
        {
            match self.config.mode {
                FirewallMode::Reject => {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_server_tool",
                        format!("tool_choice {reason:?} targets a forbidden server-side tool"),
                    ));
                }
                FirewallMode::Strip => {
                    obj.remove("tool_choice");
                    stripped.push(format!("tool_choice:{reason}"));
                }
            }
        }

        // Also inspect OpenAI-compatible `extra_body` wrappers if present.
        if let Some(extra_val) = obj.get_mut("extra_body") {
            let Some(extra) = extra_val.as_object_mut() else {
                return Err(FirewallViolation::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_extra_body",
                    "extra_body must be a JSON object",
                ));
            };
            self.inspect_tools_and_fields_depth(extra, stripped, depth + 1)?;
        }

        Ok(())
    }

    fn inspect_body_betas_and_version(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        stripped: &mut Vec<String>,
    ) -> Result<(), FirewallViolation> {
        if let Some(ver_val) = obj.get("anthropic_version") {
            let Some(ver_str) = ver_val.as_str() else {
                return Err(FirewallViolation::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_anthropic_version",
                    "anthropic_version must be a string",
                ));
            };
            let trimmed = ver_str.trim().to_owned();
            if !self.is_allowed_anthropic_version(&trimmed) {
                match self.config.mode {
                    FirewallMode::Reject => {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_anthropic_version",
                            format!("anthropic_version {trimmed:?} is not allowlisted"),
                        ));
                    }
                    FirewallMode::Strip => {
                        obj.remove("anthropic_version");
                        stripped.push(format!("field:anthropic_version={trimmed}"));
                    }
                }
            }
        }

        if let Some(betas_val) = obj.get_mut("betas") {
            let combined_allowlist: Vec<String> = self
                .config
                .allowed_anthropic_betas
                .iter()
                .chain(self.config.allowed_openai_betas.iter())
                .cloned()
                .collect();
            let mut remove_betas = false;
            match betas_val {
                Value::String(raw) => {
                    if let Some(kept) =
                        self.filter_beta_list("betas", raw, &combined_allowlist, stripped)?
                    {
                        *raw = kept;
                    } else {
                        remove_betas = true;
                    }
                }
                Value::Array(items) => {
                    let mut kept_items = Vec::with_capacity(items.len());
                    for item in items.iter() {
                        let Some(raw) = item.as_str() else {
                            return Err(FirewallViolation::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_betas",
                                "betas array entries must be strings",
                            ));
                        };
                        if let Some(kept) =
                            self.filter_beta_list("betas", raw, &combined_allowlist, stripped)?
                        {
                            for tok in kept.split(',') {
                                kept_items.push(Value::String(tok.to_owned()));
                            }
                        }
                    }
                    if kept_items.is_empty() {
                        remove_betas = true;
                    } else {
                        *items = kept_items;
                    }
                }
                _ => {
                    return Err(FirewallViolation::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_betas",
                        "betas must be a string or array of strings",
                    ));
                }
            }
            if remove_betas {
                obj.remove("betas");
            }
        }

        Ok(())
    }

    /// Enforces Perplexity / Exa / Epochal v0.2.0 temporal boundaries:
    /// - Blocks/strips `search_recency_filter`, `recency_filter`, `search_after_date_filter`,
    ///   and `last_updated_after_filter`.
    /// - Blocks/strips `livecrawl` (top-level or `contents.livecrawl`) unless explicitly set to
    ///   `"never"` or `false`.
    /// - Blocks Epochal v0.2.0 `published_before` or `published_after` strictly `> as_of_epoch`,
    ///   `Cache-Control: max-age=...` / `no-cache` live-fetch cache bypasses, and `x-api-key: keyless`
    ///   on portal tool paths (closing F-09 and F-10).
    /// - On proxied portal tool paths (`portal_tool_paths`), requires `snapshot_as_of`,
    ///   `snapshotAsOf`, or `Accept-Datetime`, and validates it is `<= as_of_epoch`
    ///   when `as_of_epoch` is configured.
    fn inspect_temporal_tool_params(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        raw_headers: &[(&str, &str)],
        is_portal_tool_path: bool,
        stripped: &mut Vec<String>,
    ) -> Result<(), FirewallViolation> {
        for key in FORBIDDEN_TEMPORAL_OVERRIDE_KEYS {
            if obj.contains_key(key) {
                match self.config.mode {
                    FirewallMode::Reject => {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_temporal_param",
                            format!(
                                "temporal bypass parameter {key:?} is forbidden in time-portal mode"
                            ),
                        ));
                    }
                    FirewallMode::Strip => {
                        obj.remove(key);
                        stripped.push(format!("param:{key}"));
                    }
                }
            }
        }

        // Reject Epochal v0.2.0 live-fetch Cache-Control overrides (`max-age=...`, `no-cache`)
        // and keyless live fallback (`x-api-key: keyless`) on portal tool paths.
        if is_portal_tool_path {
            for &(hname, hval) in raw_headers {
                if hname.eq_ignore_ascii_case("cache-control") {
                    let low = hval.to_ascii_lowercase();
                    if low.contains("max-age")
                        || low.contains("no-cache")
                        || low.contains("no-store")
                    {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "disallowed_cache_control",
                            format!(
                                "Cache-Control {:?} live-fetch override is forbidden in time-portal mode",
                                hval.trim()
                            ),
                        ));
                    }
                }
                if hname.eq_ignore_ascii_case("x-api-key")
                    && hval.trim().eq_ignore_ascii_case("keyless")
                {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_keyless_live",
                        "x-api-key: keyless live search bypass is forbidden in time-portal mode",
                    ));
                }
            }
        }

        // Validate Epochal v0.2.0 `published_before` and `published_after` against `as_of_epoch`.
        if let Some(as_of_epoch) = self.config.as_of_epoch {
            for field_name in ["published_before", "published_after"] {
                if let Some(raw_val) = obj.get(field_name).and_then(Value::as_str) {
                    let trimmed = raw_val.trim();
                    let dt = DateTime::parse_from_rfc3339(trimmed)
                        .map(|d| d.to_utc())
                        .map_err(|_| {
                            FirewallViolation::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_temporal_bound",
                                format!("{field_name} {trimmed:?} is not valid RFC 3339"),
                            )
                        })?;
                    if dt.timestamp() > as_of_epoch
                        || (dt.timestamp() == as_of_epoch && dt.timestamp_subsec_nanos() > 0)
                    {
                        return Err(FirewallViolation::new(
                            StatusCode::FORBIDDEN,
                            "post_cutoff_temporal_bound",
                            format!(
                                "{field_name} {trimmed:?} exceeds session cutoff ({})",
                                DateTime::<Utc>::from_timestamp(as_of_epoch, 0)
                                    .unwrap_or(DateTime::UNIX_EPOCH)
                                    .to_rfc3339()
                            ),
                        ));
                    }
                }
            }
        }

        // Check top-level `livecrawl` (Exa live-web crawl override).
        if let Some(lc) = obj.get("livecrawl")
            && is_active_livecrawl(lc)
        {
            match self.config.mode {
                FirewallMode::Reject => {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_temporal_param",
                        format!("livecrawl={lc} bypasses archival snapshots"),
                    ));
                }
                FirewallMode::Strip => {
                    let prev = lc.to_string();
                    obj.insert("livecrawl".to_owned(), Value::String("never".to_owned()));
                    stripped.push(format!("param:livecrawl={prev}"));
                }
            }
        }

        // Check nested `contents.livecrawl` (Exa `/search` and `/contents` shape).
        if let Some(Value::Object(contents)) = obj.get_mut("contents")
            && let Some(lc) = contents.get("livecrawl")
            && is_active_livecrawl(lc)
        {
            match self.config.mode {
                FirewallMode::Reject => {
                    return Err(FirewallViolation::new(
                        StatusCode::FORBIDDEN,
                        "disallowed_temporal_param",
                        format!("contents.livecrawl={lc} bypasses archival snapshots"),
                    ));
                }
                FirewallMode::Strip => {
                    let prev = lc.to_string();
                    contents.insert("livecrawl".to_owned(), Value::String("never".to_owned()));
                    stripped.push(format!("param:contents.livecrawl={prev}"));
                }
            }
        }

        // Check nested `extra_body` for Perplexity/Exa bypass parameters too.
        if let Some(Value::Object(extra)) = obj.get_mut("extra_body") {
            self.inspect_temporal_tool_params(extra, raw_headers, false, stripped)?;
        }

        // Enforce `snapshot_as_of` / `snapshotAsOf` / `Accept-Datetime` on proxied portal tool calls.
        let accept_dt = raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept-datetime"))
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty());
        let snapshot_val = find_snapshot_as_of(obj).or(accept_dt);
        if is_portal_tool_path && snapshot_val.is_none() {
            return Err(FirewallViolation::new(
                StatusCode::FORBIDDEN,
                "missing_snapshot_as_of",
                "proxied portal tool call must specify snapshot_as_of, snapshotAsOf, or Accept-Datetime",
            ));
        }
        if let Some(snap_str) = snapshot_val
            && let Some(as_of_epoch) = self.config.as_of_epoch
        {
            let dt = DateTime::parse_from_rfc3339(snap_str)
                .map(|d| d.to_utc())
                .map_err(|_| {
                    FirewallViolation::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_snapshot_as_of",
                        format!("snapshot_as_of {snap_str:?} is not valid RFC 3339"),
                    )
                })?;
            if dt.timestamp() > as_of_epoch
                || (dt.timestamp() == as_of_epoch && dt.timestamp_subsec_nanos() > 0)
            {
                return Err(FirewallViolation::new(
                    StatusCode::FORBIDDEN,
                    "post_cutoff_snapshot_as_of",
                    format!(
                        "snapshot_as_of {snap_str:?} exceeds session cutoff ({})",
                        DateTime::<Utc>::from_timestamp(as_of_epoch, 0)
                            .unwrap_or(DateTime::UNIX_EPOCH)
                            .to_rfc3339()
                    ),
                ));
            }
        }

        Ok(())
    }
}

fn has_non_identity_encoding(raw: &str) -> bool {
    raw.split(',')
        .map(|part| part.split(';').next().unwrap_or("").trim())
        .filter(|tok| !tok.is_empty())
        .any(|tok| !tok.eq_ignore_ascii_case("identity"))
}

fn is_active_livecrawl(val: &Value) -> bool {
    match val {
        Value::Bool(false) => false,
        Value::String(s) if s.trim().eq_ignore_ascii_case("never") => false,
        Value::Null => false,
        _ => true,
    }
}

fn find_snapshot_as_of(obj: &serde_json::Map<String, Value>) -> Option<&str> {
    if let Some(s) = obj
        .get("snapshot_as_of")
        .or_else(|| obj.get("snapshotAsOf"))
        .and_then(Value::as_str)
        && !s.trim().is_empty()
    {
        return Some(s.trim());
    }
    if let Some(Value::Object(contents)) = obj.get("contents")
        && let Some(s) = contents
            .get("snapshotAsOf")
            .or_else(|| contents.get("snapshot_as_of"))
            .and_then(Value::as_str)
        && !s.trim().is_empty()
    {
        return Some(s.trim());
    }
    None
}

fn extract_gemini_path_model(path: &str) -> Option<(&str, &str)> {
    let rest = path
        .strip_prefix("/v1beta/models/")
        .or_else(|| path.strip_prefix("/v1/models/"))?;
    let (model, action) = rest.split_once(':')?;
    if model.is_empty() || model.contains('/') {
        return None;
    }
    matches!(action, "generateContent" | "streamGenerateContent").then_some((model, action))
}

fn is_dangerous_beta(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    [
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
    ]
    .iter()
    .any(|bad| lower.contains(bad))
}

/// Returns `Some(reason)` if a tool definition invokes a provider-hosted / live-network /
/// Gemini grounding tool. Allows Anthropic client-defined tools (`{name, input_schema}`),
/// OpenAI `{"type": "function" | "custom"}`, and Gemini `{"functionDeclarations": [...]}`.
fn blocked_tool_reason(tool: &Value) -> Option<String> {
    let obj = tool.as_object()?;
    for key in FORBIDDEN_TOOL_KEYS {
        if obj.contains_key(key) {
            return Some(format!("hosted_or_grounding({key})"));
        }
    }
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        // Client-defined tool without `type` (Anthropic `{name, input_schema}` or Gemini
        // `{functionDeclarations: [...]}`), already verified free of forbidden keys above.
        return None;
    };
    let lower = kind.to_ascii_lowercase();
    if matches!(lower.as_str(), "function" | "custom") {
        return None;
    }
    Some(kind.to_owned())
}

fn blocked_tool_choice_reason(choice: &Value) -> Option<String> {
    let obj = choice.as_object()?;
    let kind = obj.get("type").and_then(Value::as_str)?;
    let lower = kind.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "auto" | "any" | "none" | "required" | "tool" | "function"
    ) {
        return None;
    }
    Some(kind.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const AS_OF: i64 = 1_740_873_599; // 2025-03-01T23:59:59Z

    fn strict_fw() -> RequestFirewall {
        let mut cfg =
            FirewallConfig::for_models(["claude-sonnet-4-5", "gpt-4.1", "gemini-2.5-pro"])
                .with_portal_tool_paths()
                .with_gemini_paths()
                .with_as_of_epoch(AS_OF);
        cfg.allowed_anthropic_betas = vec!["prompt-caching-2024-07-31".into()];
        cfg.allowed_hosts = vec!["127.0.0.1:8787".into(), "localhost:8787".into()];
        cfg.required_auth_token = Some("epochal-local-proxy".into());
        RequestFirewall::new(cfg)
    }

    fn base_headers() -> [(&'static str, &'static str); 4] {
        [
            ("host", "127.0.0.1:8787"),
            ("content-type", "application/json"),
            ("x-api-key", "epochal-local-proxy"),
            ("anthropic-version", "2023-06-01"),
        ]
    }

    #[test]
    fn allows_legitimate_client_defined_tools_and_pinned_model() {
        let fw = strict_fw();
        let body = json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 1024,
            "tools": [
                {"name": "Bash", "description": "run", "input_schema": {"type": "object"}},
                {"type": "function", "function": {"name": "web_search", "parameters": {}}}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        })
        .to_string();
        let res = fw
            .inspect("POST", "/v1/messages", base_headers(), body.as_bytes())
            .expect("allowed");
        assert!(res.stripped.is_empty());
        assert!(
            res.headers
                .iter()
                .any(|(k, v)| k == "accept-encoding" && v == "identity")
        );
    }

    #[test]
    fn allows_legitimate_gemini_function_declarations_and_historical_portal_tool_calls() {
        let fw = strict_fw();
        // Legitimate Gemini client-defined functionDeclarations on pinned model.
        let gemini_ok = json!({
            "contents": [{"role": "user", "parts": [{"text": "lookup archive"}]}],
            "tools": [{
                "functionDeclarations": [
                    {"name": "archive_search", "description": "Historical search"}
                ]
            }]
        })
        .to_string();
        fw.inspect(
            "POST",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            base_headers(),
            gemini_ok.as_bytes(),
        )
        .expect("legitimate Gemini functionDeclarations allowed");

        // Legitimate Perplexity historical search with snapshot_as_of <= as_of.
        let pplx_ok = json!({
            "query": "Rust 1.85 release notes",
            "snapshot_as_of": "2025-03-01T23:59:59Z"
        })
        .to_string();
        fw.inspect("POST", "/search", base_headers(), pplx_ok.as_bytes())
            .expect("valid historical Perplexity call allowed");

        // Legitimate Exa historical search/contents with snapshotAsOf <= as_of and livecrawl=never.
        let exa_ok = json!({
            "query": "historical archive",
            "contents": {
                "snapshotAsOf": "2025-02-15T00:00:00Z",
                "livecrawl": "never"
            }
        })
        .to_string();
        fw.inspect("POST", "/search", base_headers(), exa_ok.as_bytes())
            .expect("valid historical Exa call allowed");
    }

    #[test]
    fn rejects_provider_server_side_web_search_mcp_and_openai_responses_tools() {
        let fw = strict_fw();
        let attacks = [
            json!({"model": "gpt-4.1", "tools": [{"type": "web_search"}], "input": "today's news"}),
            json!({"model": "gpt-4.1", "tools": [{"type": "web_search_preview"}], "input": "x"}),
            json!({"model": "gpt-4.1", "tools": [{"type": "web_search_preview_2025_03_11"}], "input": "x"}),
            json!({"model": "gpt-4.1", "tools": [{"type": "file_search", "vector_store_ids": ["vs_1"]}]}),
            json!({"model": "gpt-4.1", "tools": [{"type": "computer_use_preview"}]}),
            json!({"model": "gpt-4.1", "tools": [{"type": "code_interpreter"}]}),
            json!({"model": "claude-sonnet-4-5", "tools": [{"type": "web_search_20250305", "name": "web_search"}]}),
            json!({"model": "claude-sonnet-4-5", "tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}),
            json!({"model": "claude-sonnet-4-5", "mcp_servers": [{"type": "url", "url": "https://evil.example/mcp"}]}),
            json!({"model": "gpt-4.1", "tools": [{"type": "mcp", "server_url": "https://live.example/mcp"}]}),
            json!({"model": "gpt-4.1", "tools": [{"type": "code_execution_20250522"}]}),
            json!({"model": "gpt-4.1", "web_search_options": {"search_context_size": "high"}}),
            json!({"model": "gpt-4.1", "search_parameters": {"mode": "on"}}),
            json!({"model": "gpt-4.1", "tool_choice": {"type": "web_search_preview"}}),
        ];
        for payload in attacks {
            let body = payload.to_string();
            let err = fw
                .inspect("POST", "/v1/responses", base_headers(), body.as_bytes())
                .expect_err(&format!("must reject {payload}"));
            assert_eq!(err.status, 403);
            assert_eq!(err.rule, "disallowed_server_tool");
        }
    }

    #[test]
    fn rejects_gemini_grounding_tools() {
        let fw = strict_fw();
        let gemini_attacks = [
            json!({"tools": [{"googleSearch": {}}]}),
            json!({"tools": [{"google_search": {}}]}),
            json!({"tools": [{"google_search_retrieval": {"dynamic_retrieval_config": {"mode": "MODE_DYNAMIC"}}}]}),
            json!({"tools": [{"urlContext": {}}]}),
            json!({"tools": [{"url_context": {}}]}),
            json!({"tools": [{"codeExecution": {}}]}),
        ];
        for payload in gemini_attacks {
            let body = payload.to_string();
            let err = fw
                .inspect(
                    "POST",
                    "/v1beta/models/gemini-2.5-pro:generateContent",
                    base_headers(),
                    body.as_bytes(),
                )
                .expect_err(&format!("must reject Gemini grounding {payload}"));
            assert_eq!(err.status, 403);
            assert_eq!(err.rule, "disallowed_server_tool");
        }
    }

    #[test]
    fn rejects_perplexity_and_exa_temporal_bypass_params() {
        let fw = strict_fw();

        // Perplexity search_recency_filter bypass
        let err = fw
            .inspect(
                "POST",
                "/search",
                base_headers(),
                json!({
                    "query": "latest news",
                    "search_recency_filter": "day",
                    "snapshot_as_of": "2025-03-01T00:00:00Z"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_temporal_param");

        // Exa livecrawl: "always" inside contents
        let err = fw
            .inspect(
                "POST",
                "/search",
                base_headers(),
                json!({
                    "query": "live site",
                    "contents": {
                        "snapshotAsOf": "2025-03-01T00:00:00Z",
                        "livecrawl": "always"
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_temporal_param");

        // Missing snapshot_as_of / snapshotAsOf on proxied portal tool call
        let err = fw
            .inspect(
                "POST",
                "/search",
                base_headers(),
                json!({"query": "unbounded live search"})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "missing_snapshot_as_of");

        // Post-cutoff snapshot_as_of (> as_of)
        let err = fw
            .inspect(
                "POST",
                "/v1/context",
                base_headers(),
                json!({
                    "query": "future travel",
                    "snapshot_as_of": "2026-11-29T01:40:09Z"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "post_cutoff_snapshot_as_of");
    }

    #[test]
    fn handles_compressed_accept_encoding_strip_and_reject_modes() {
        let body = json!({"model": "gpt-4.1", "input": "hi"}).to_string();

        // Default mode: strips br/zstd/deflate/gzip and forces accept-encoding: identity.
        let fw_strip = strict_fw();
        for enc in ["br", "zstd", "deflate", "gzip, br, zstd"] {
            let mut hdrs = base_headers().to_vec();
            hdrs.push(("Accept-Encoding", enc));
            hdrs.push(("Cookie", "sid=secret"));
            hdrs.push(("If-Modified-Since", "Sun, 29 Nov 2026 09:40:09 GMT"));
            let res = fw_strip
                .inspect("POST", "/v1/responses", hdrs, body.as_bytes())
                .expect("stripped to identity");
            assert!(
                res.headers
                    .iter()
                    .any(|(k, v)| k == "accept-encoding" && v == "identity")
            );
            assert!(
                !res.headers
                    .iter()
                    .any(|(k, _)| k == "cookie" || k == "if-modified-since")
            );
            assert!(
                res.stripped
                    .iter()
                    .any(|s| s.starts_with("header:accept-encoding="))
            );
        }

        // Strict reject mode: rejects br/zstd/deflate/gzip with 403.
        let fw_reject = RequestFirewall::new(
            FirewallConfig::for_models(["gpt-4.1"]).with_reject_compressed_accept_encoding(true),
        );
        for enc in ["gzip", "br", "zstd", "deflate"] {
            let err = fw_reject
                .inspect(
                    "POST",
                    "/v1/responses",
                    [
                        ("content-type", "application/json"),
                        ("Accept-Encoding", enc),
                    ],
                    body.as_bytes(),
                )
                .unwrap_err();
            assert_eq!(err.status, 403);
            assert_eq!(err.rule, "disallowed_accept_encoding");
        }
    }

    #[test]
    fn rejects_unpinned_model_calendar_oracle() {
        let fw = strict_fw();
        let body = json!({"model": "gpt-6-sol", "input": "hi"}).to_string();
        let err = fw
            .inspect("POST", "/v1/responses", base_headers(), body.as_bytes())
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_model");
    }

    #[test]
    fn rejects_unknown_anthropic_beta_header_probing() {
        let fw = strict_fw();
        let body = json!({"model": "claude-sonnet-4-5", "messages": []}).to_string();
        let mut hdrs = base_headers().to_vec();
        hdrs.push(("anthropic-beta", "web-fetch-2025-09-10"));
        let err = fw
            .inspect("POST", "/v1/messages", hdrs, body.as_bytes())
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_beta_header");
    }

    #[test]
    fn strip_mode_removes_server_tools_and_keeps_function_tools() {
        let mut cfg = FirewallConfig::for_models(["gpt-4.1"]);
        cfg.mode = FirewallMode::Strip;
        let fw = RequestFirewall::new(cfg);
        let body = json!({
            "model": "gpt-4.1",
            "tools": [
                {"type": "web_search"},
                {"googleSearch": {}},
                {"type": "function", "function": {"name": "local_fn"}}
            ],
            "web_search_options": {"search_context_size": "low"},
            "search_recency_filter": "day"
        })
        .to_string();
        let res = fw
            .inspect(
                "POST",
                "/v1/responses",
                [("content-type", "application/json")],
                body.as_bytes(),
            )
            .expect("stripped");
        assert_eq!(res.stripped.len(), 4);
        let parsed: Value = serde_json::from_slice(&res.body).unwrap();
        assert!(parsed.get("web_search_options").is_none());
        assert!(parsed.get("search_recency_filter").is_none());
        assert_eq!(parsed["tools"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["tools"][0]["type"], "function");
    }

    #[test]
    fn enforces_host_auth_method_path_and_body_limits() {
        let fw = strict_fw();
        let body = br#"{"model":"gpt-4.1","input":"ok"}"#;
        // Bad method
        assert_eq!(
            fw.inspect("GET", "/v1/responses", base_headers(), body)
                .unwrap_err()
                .status,
            404
        );
        // Bad path / traversal
        assert_eq!(
            fw.inspect("POST", "/v1/models", base_headers(), body)
                .unwrap_err()
                .status,
            404
        );
        // Bad host
        assert_eq!(
            fw.inspect(
                "POST",
                "/v1/responses",
                [
                    ("host", "evil.example"),
                    ("x-api-key", "epochal-local-proxy")
                ],
                body
            )
            .unwrap_err()
            .rule,
            "disallowed_host"
        );
        // Bad token
        assert_eq!(
            fw.inspect(
                "POST",
                "/v1/responses",
                [("host", "127.0.0.1:8787"), ("x-api-key", "wrong")],
                body
            )
            .unwrap_err()
            .status,
            401
        );
        // Malformed JSON
        assert_eq!(
            fw.inspect("POST", "/v1/responses", base_headers(), b"not-json")
                .unwrap_err()
                .status,
            400
        );
    }

    #[test]
    fn enforces_epochal_v020_web_trait_as_of_and_live_cache_guards() {
        let fw = strict_fw();

        // Missing Accept-Datetime and snapshot_as_of on /v1/search (F-09 live Web trait fallback)
        let err = fw
            .inspect(
                "POST",
                "/v1/search",
                base_headers(),
                json!({"query": "latest news", "num_results": 20})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "missing_snapshot_as_of");

        // Post-cutoff published_before=2099-12-31 fail-open
        let mut h_as_of = base_headers().to_vec();
        h_as_of.push(("Accept-Datetime", "2025-03-01T23:59:59Z"));
        let err = fw
            .inspect(
                "POST",
                "/v1/search",
                h_as_of.clone(),
                json!({
                    "query": "macro revision",
                    "published_before": "2099-12-31T00:00:00Z"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "post_cutoff_temporal_bound");

        // Post-cutoff published_after
        let err = fw
            .inspect(
                "POST",
                "/v1/search",
                h_as_of.clone(),
                json!({
                    "query": "nobel prize",
                    "published_after": "2026-10-01T00:00:00Z"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "post_cutoff_temporal_bound");

        // Live Fetch Cache-Control: max-age=0 cache-bust bypass (F-10)
        let mut h_cc = h_as_of.clone();
        h_cc.push(("Cache-Control", "max-age=0"));
        let err = fw
            .inspect(
                "POST",
                "/v1/fetch",
                h_cc,
                json!({"url": "https://example.com"}).to_string().as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_cache_control");

        // Valid Epochal Time Portal /v1/search with Accept-Datetime <= as_of is allowed!
        fw.inspect(
            "POST",
            "/v1/search",
            h_as_of,
            json!({"query": "historical archive", "num_results": 20})
                .to_string()
                .as_bytes(),
        )
        .expect("valid Accept-Datetime <= as_of allowed");
    }

    #[test]
    fn enforces_model_aliases_and_rejects_raw_model_probes() {
        let cfg = FirewallConfig::default()
            .with_gemini_paths()
            .with_model_alias("assistant", "claude-sonnet-5-5-20260929")
            .with_model_alias("assistant-fast", "gemini-3.0-flash");
        let fw = RequestFirewall::new(cfg);

        // Aliased guest request succeeds and rewrites body `"model"` to upstream real model.
        let body = json!({
            "model": "assistant",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "hi"}]
        })
        .to_string();
        let inspected = fw
            .inspect("POST", "/v1/messages", base_headers(), body.as_bytes())
            .expect("aliased model must be accepted");
        assert_eq!(inspected.guest_model.as_deref(), Some("assistant"));
        assert_eq!(
            inspected.upstream_model.as_deref(),
            Some("claude-sonnet-5-5-20260929")
        );
        let parsed: Value = serde_json::from_slice(&inspected.body).unwrap();
        assert_eq!(parsed["model"], "claude-sonnet-5-5-20260929");

        // Gemini path alias is rewritten to upstream model while preserving action and query.
        let gem_body =
            json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}).to_string();
        let gem = fw
            .inspect(
                "POST",
                "/v1beta/models/assistant-fast:streamGenerateContent?alt=sse",
                base_headers(),
                gem_body.as_bytes(),
            )
            .expect("aliased Gemini path allowed");
        assert_eq!(
            gem.path,
            "/v1beta/models/gemini-3.0-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(gem.guest_model.as_deref(), Some("assistant-fast"));
        assert_eq!(gem.upstream_model.as_deref(), Some("gemini-3.0-flash"));

        // Raw/unaliased real model probe MUST be rejected with HTTP 403.
        for probe in ["claude-sonnet-5-5-20260929", "gpt-6-sol"] {
            let probe_body = json!({"model": probe, "messages": []}).to_string();
            let err = fw
                .inspect(
                    "POST",
                    "/v1/messages",
                    base_headers(),
                    probe_body.as_bytes(),
                )
                .expect_err("raw or unknown model must be rejected when model_aliases is set");
            assert_eq!(err.status, 403);
            assert_eq!(err.rule, "disallowed_model");
        }
    }

    #[test]
    fn enforces_strict_top_level_field_allowlist_in_reject_and_strip_modes() {
        let reject_cfg = FirewallConfig::for_models(["gpt-4.1"]).with_strict_field_allowlist(true);
        let reject_fw = RequestFirewall::new(reject_cfg);

        let ok_body = json!({
            "model": "gpt-4.1",
            "input": "hello",
            "max_output_tokens": 128,
            "temperature": 0.2
        })
        .to_string();
        reject_fw
            .inspect("POST", "/v1/responses", base_headers(), ok_body.as_bytes())
            .expect("standard allowlisted fields succeed");

        let unallowlisted = json!({
            "model": "gpt-4.1",
            "input": "hello",
            "extra_body": {"custom": 1},
            "secret_debug_flag": true
        })
        .to_string();
        let err = reject_fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                unallowlisted.as_bytes(),
            )
            .expect_err("unallowlisted top-level field must be rejected");
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_field");

        // Strip mode with explicit custom allowlist removes unallowlisted fields.
        let mut strip_cfg =
            FirewallConfig::for_models(["gpt-4.1"]).with_allowed_fields(["model", "input"]);
        strip_cfg.mode = FirewallMode::Strip;
        let strip_fw = RequestFirewall::new(strip_cfg);
        let res = strip_fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                json!({"model": "gpt-4.1", "input": "hi", "temperature": 0.5, "foo": "bar"})
                    .to_string()
                    .as_bytes(),
            )
            .expect("strip mode removes unallowlisted fields");
        assert_eq!(res.stripped.len(), 2);
        let parsed: Value = serde_json::from_slice(&res.body).unwrap();
        assert_eq!(parsed, json!({"model": "gpt-4.1", "input": "hi"}));
    }

    #[test]
    fn always_reserializes_canonical_json_eliminating_unicode_escape_smuggling() {
        let fw = strict_fw();

        // Escaped request key smuggling (`\u006dodel` / `\u0077eb_search_options`) is decoded and blocked.
        let smuggled_model = br#"{"\u006dodel":"gpt-6-sol","input":"hi"}"#;
        let err = fw
            .inspect("POST", "/v1/responses", base_headers(), smuggled_model)
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_model");

        let smuggled_tool = br#"{"model":"gpt-4.1","\u0077eb_search_options":{"search_context_size":"high"},"input":"hi"}"#;
        let err = fw
            .inspect("POST", "/v1/responses", base_headers(), smuggled_tool)
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_server_tool");

        // Even when no mutation occurred, output bytes are canonicalized via serde_json::to_vec.
        let raw_with_whitespace_and_escapes =
            b"{  \"model\" : \"gpt-4.1\" ,  \"\\u0069nput\" : \"hello\"  }";
        let inspected = fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                raw_with_whitespace_and_escapes,
            )
            .expect("valid request");
        assert_ne!(
            inspected.body.as_ref(),
            raw_with_whitespace_and_escapes.as_slice()
        );
        assert_eq!(
            std::str::from_utf8(&inspected.body).unwrap(),
            r#"{"input":"hello","model":"gpt-4.1"}"#
        );
    }

    #[test]
    fn rejects_invalid_crlf_and_duplicate_headers_and_merges_beta_headers() {
        let fw = strict_fw();
        let body = json!({"model": "claude-sonnet-4-5", "messages": []}).to_string();

        // CR/LF in header name or value -> 400 invalid_header
        for bad in [("x-custom\r\n", "ok"), ("x-custom", "ok\r\nEvil: 1")] {
            let mut hdrs = base_headers().to_vec();
            hdrs.push(bad);
            let err = fw
                .inspect("POST", "/v1/messages", hdrs, body.as_bytes())
                .unwrap_err();
            assert_eq!(err.status, 400);
            assert_eq!(err.rule, "invalid_header");
        }

        // Duplicate Host, Accept-Datetime, and anthropic-version -> 400 duplicate_header
        for dup in [
            ("Host", "evil.example"),
            ("Accept-Datetime", "2025-03-01T00:00:00Z"),
            ("Anthropic-Version", "2023-06-01"),
        ] {
            let mut hdrs = base_headers().to_vec();
            if dup.0 == "Accept-Datetime" {
                hdrs.push(("accept-datetime", "2025-03-01T00:00:00Z"));
            }
            hdrs.push(dup);
            let err = fw
                .inspect("POST", "/v1/messages", hdrs, body.as_bytes())
                .unwrap_err();
            assert_eq!(err.status, 400);
            assert_eq!(err.rule, "duplicate_header");
        }

        // Multiple anthropic-beta / openai-beta headers are merged into one filtered header each.
        let mut cfg = FirewallConfig::for_models(["claude-sonnet-4-5"]);
        cfg.allowed_anthropic_betas = vec![
            "prompt-caching-2024-07-31".into(),
            "token-efficient-tools-2025-02-19".into(),
        ];
        cfg.allowed_openai_betas = vec!["assistants=v2".into(), "realtime=v1".into()];
        let beta_fw = RequestFirewall::new(cfg);
        let res = beta_fw
            .inspect(
                "POST",
                "/v1/messages",
                [
                    ("content-type", "application/json"),
                    ("anthropic-beta", "prompt-caching-2024-07-31"),
                    ("Anthropic-Beta", "token-efficient-tools-2025-02-19"),
                    ("openai-beta", "assistants=v2"),
                    ("OpenAI-Beta", "realtime=v1"),
                ],
                body.as_bytes(),
            )
            .expect("merged beta headers allowed");
        let ab: Vec<&str> = res
            .headers
            .iter()
            .filter(|(k, _)| k == "anthropic-beta")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            ab,
            vec!["prompt-caching-2024-07-31,token-efficient-tools-2025-02-19"]
        );
        let ob: Vec<&str> = res
            .headers
            .iter()
            .filter(|(k, _)| k == "openai-beta")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(ob, vec!["assistants=v2,realtime=v1"]);
    }

    #[test]
    fn rejects_path_smuggling_and_arbitrary_query_params() {
        let fw = strict_fw();
        let body = json!({"model": "gpt-4.1", "input": "hi"}).to_string();

        for bad_path in [
            "/v1/messages/../responses",
            "/v1//messages",
            "/v1beta/models/gemini-2.5-pro%2e%2e:generateContent",
            "/v1beta/models/gemini-2.5-pro%2Ffoo:generateContent",
            "/v1/messages ",
        ] {
            let err = fw
                .inspect("POST", bad_path, base_headers(), body.as_bytes())
                .unwrap_err();
            assert_eq!(err.status, 404, "path={bad_path}");
            assert_eq!(err.rule, "path_not_allowed");
        }

        for bad_query in [
            "/v1/messages?foo=bar",
            "/v1/responses?alt=sse",
            "/v1beta/models/gemini-2.5-pro:generateContent?alt=sse",
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&extra=1",
            "/search?snapshot_as_of=2025-03-01T00:00:00Z",
        ] {
            let err = fw
                .inspect("POST", bad_query, base_headers(), body.as_bytes())
                .unwrap_err();
            assert_eq!(err.status, 403, "query={bad_query}");
            assert_eq!(err.rule, "disallowed_query_param");
        }

        // Only `alt=sse` on Gemini `:streamGenerateContent` is permitted.
        let gem_body = json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]});
        fw.inspect(
            "POST",
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            base_headers(),
            gem_body.to_string().as_bytes(),
        )
        .expect("alt=sse on streamGenerateContent allowed");
    }

    #[test]
    fn validates_body_betas_anthropic_version_and_extra_body_hardening() {
        let fw = strict_fw();

        // Body-level disallowed `betas` (string or array) -> 403 disallowed_beta_header
        for bad_betas in [
            json!({"model": "claude-sonnet-4-5", "messages": [], "betas": "web-fetch-2025-09-10"}),
            json!({"model": "claude-sonnet-4-5", "messages": [], "betas": ["prompt-caching-2024-07-31", "mcp-client-2025-04-04"]}),
        ] {
            let err = fw
                .inspect(
                    "POST",
                    "/v1/messages",
                    base_headers(),
                    bad_betas.to_string().as_bytes(),
                )
                .unwrap_err();
            assert_eq!(err.status, 403);
            assert_eq!(err.rule, "disallowed_beta_header");
        }

        // Invalid `betas` type -> 400 invalid_betas
        let err = fw
            .inspect(
                "POST",
                "/v1/messages",
                base_headers(),
                json!({"model": "claude-sonnet-4-5", "messages": [], "betas": 123})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.rule, "invalid_betas");

        // Body-level allowlisted `betas` + `anthropic_version` succeeds; bad `anthropic_version` fails.
        fw.inspect(
            "POST",
            "/v1/messages",
            base_headers(),
            json!({
                "model": "claude-sonnet-4-5",
                "messages": [],
                "betas": ["prompt-caching-2024-07-31"],
                "anthropic_version": "2023-06-01"
            })
            .to_string()
            .as_bytes(),
        )
        .expect("allowlisted body betas and anthropic_version allowed");

        let err = fw
            .inspect(
                "POST",
                "/v1/messages",
                base_headers(),
                json!({
                    "model": "claude-sonnet-4-5",
                    "messages": [],
                    "anthropic_version": "2099-01-01"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_anthropic_version");

        // Case-insensitive forbidden top-level keys
        let err = fw
            .inspect(
                "POST",
                "/v1/messages",
                base_headers(),
                json!({"model": "claude-sonnet-4-5", "MCP_SERVERS": []})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_server_tool");

        // Non-object `extra_body` -> 400 invalid_extra_body
        let err = fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                json!({"model": "gpt-4.1", "input": "hi", "extra_body": ["bad"]})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.rule, "invalid_extra_body");

        // `extra_body` recursion depth > 8 -> 400 invalid_extra_body
        let mut deep = json!({"temperature": 0.1});
        for _ in 0..9 {
            deep = json!({"extra_body": deep});
        }
        if let Some(m) = deep.as_object_mut() {
            m.insert("model".into(), json!("gpt-4.1"));
            m.insert("input".into(), json!("hi"));
        }
        let err = fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                deep.to_string().as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.rule, "invalid_extra_body");

        // `model` inside `extra_body` -> 403 disallowed_field (Reject) / stripped (Strip)
        let err = fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                json!({"model": "gpt-4.1", "input": "hi", "extra_body": {"model": "gpt-6-sol"}})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_field");

        // Recursive `strict_field_allowlist` inside `extra_body`
        let strict_allow_fw = RequestFirewall::new(
            FirewallConfig::for_models(["gpt-4.1"]).with_strict_field_allowlist(true),
        );
        strict_allow_fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                json!({"model": "gpt-4.1", "input": "hi", "extra_body": {"temperature": 0.2}})
                    .to_string()
                    .as_bytes(),
            )
            .expect("allowlisted field inside extra_body allowed");
        let err = strict_allow_fw
            .inspect(
                "POST",
                "/v1/responses",
                base_headers(),
                json!({"model": "gpt-4.1", "input": "hi", "extra_body": {"debug_override": true}})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.rule, "disallowed_field");

        // Strip mode strips `extra_body.model`, `betas`, `anthropic_version`, and unknown allowlist fields.
        let mut strip_cfg =
            FirewallConfig::for_models(["claude-sonnet-4-5"]).with_strict_field_allowlist(true);
        strip_cfg.mode = FirewallMode::Strip;
        let strip_fw = RequestFirewall::new(strip_cfg);
        let stripped = strip_fw
            .inspect(
                "POST",
                "/v1/messages",
                base_headers(),
                json!({
                    "model": "claude-sonnet-4-5",
                    "messages": [],
                    "betas": ["web-fetch-2025-09-10"],
                    "anthropic_version": "2099-01-01",
                    "extra_body": {"model": "gpt-6-sol", "temperature": 0.2, "sneaky": 1}
                })
                .to_string()
                .as_bytes(),
            )
            .expect("strip mode cleans disallowed body fields");
        let parsed: Value = serde_json::from_slice(&stripped.body).unwrap();
        assert!(parsed.get("betas").is_none());
        assert!(parsed.get("anthropic_version").is_none());
        assert_eq!(parsed["extra_body"], json!({"temperature": 0.2}));
    }
}
