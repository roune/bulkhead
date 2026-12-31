//! Passive [`LlmUsageExtractor`] implementations for OpenAI Chat Completions
//! (`/v1/chat/completions`) and OpenAI Responses (`/v1/responses`), plus the
//! passive-only `inject_openai_stream_usage = false` policy and guarded opt-in
//! request helper (RFC-006 §5.1–§5.2).

use bulkhead_core::{
    LlmUsageExtractor, LlmUsageTap, TokenUsage, UsageExtractionStatus, UsageFormat,
    UsageResponseMeta,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::common::{
    BoundedJsonBuffer, ResponseBodyMode, classify_response_body_mode, finalize_validated_usage,
    non_empty_string,
};
use super::decoder::ContentEncoding;
use super::limits::{DEFAULT_MAX_BUFFERED_SCAN_BYTES, UsageTapLimits};
use super::sse::SseParser;

/// Route policy governing OpenAI Chat Completions `stream_options.include_usage`
/// request mutation (RFC-006 §5.2).
///
/// Defaults strictly to passive-only (`inject_openai_stream_usage = false`) so
/// signed/digest headers, `>256 KiB` streaming bodies, compressed requests,
/// strict gateways, and clients indexing `choices[0]` are never broken by
/// default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenAiStreamUsagePolicy {
    /// Opt-in flag to inject `{"stream_options": {"include_usage": true}}` on
    /// eligible OpenAI Chat streaming requests. Defaults to `false`.
    pub inject_openai_stream_usage: bool,
    /// Maximum request body size eligible for inspection/injection (`256 KiB`
    /// default, matching RFC-006 §3.1 `max_buffered_scan_bytes`).
    pub max_buffered_scan_bytes: usize,
}

impl Default for OpenAiStreamUsagePolicy {
    fn default() -> Self {
        Self {
            inject_openai_stream_usage: false,
            max_buffered_scan_bytes: DEFAULT_MAX_BUFFERED_SCAN_BYTES,
        }
    }
}

/// Request metadata inspected by [`maybe_inject_openai_stream_usage`] to enforce
/// RFC-006 §5.2's fail-open passthrough preconditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenAiRequestMeta<'a> {
    /// Raw `Content-Type` header value, if present.
    pub content_type: Option<&'a str>,
    /// Raw `Content-Encoding` header value, if present.
    pub content_encoding: Option<&'a str>,
    /// `true` if any integrity/signature header (`Content-MD5`, `Digest`,
    /// `Content-Digest`, `Repr-Digest`, `X-Amz-Content-Sha256`, `X-Amz-Date`,
    /// `Signature`, `Signature-Input`, or AWS SigV4 `Authorization`) is present.
    pub has_signature_or_digest_header: bool,
}

impl<'a> OpenAiRequestMeta<'a> {
    /// Builds [`OpenAiRequestMeta`] by scanning an iterator of `(header_name, header_value)` pairs.
    ///
    /// Duplicate `Content-Encoding` or `Content-Type` headers are flagged as
    /// stacked/ambiguous so [`maybe_inject_openai_stream_usage`] fails open to
    /// unmodified passthrough.
    pub fn from_headers<I>(headers: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut content_type: Option<&'a str> = None;
        let mut content_encoding: Option<&'a str> = None;
        let mut has_sig = false;

        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-type") {
                if content_type.is_some() {
                    // Duplicate Content-Type is ambiguous; force passthrough.
                    content_type = Some("");
                } else {
                    content_type = Some(value);
                }
            } else if name.eq_ignore_ascii_case("content-encoding") {
                if content_encoding.is_some() {
                    // Duplicate Content-Encoding headers are stacked per RFC 9110 §5.3.
                    content_encoding = Some(",");
                } else {
                    content_encoding = Some(value);
                }
            } else if is_signature_or_digest_header(name, value) {
                has_sig = true;
            }
        }

        Self {
            content_type,
            content_encoding,
            has_signature_or_digest_header: has_sig,
        }
    }
}

fn is_signature_or_digest_header(name: &str, value: &str) -> bool {
    if name.eq_ignore_ascii_case("content-md5")
        || name.eq_ignore_ascii_case("digest")
        || name.eq_ignore_ascii_case("content-digest")
        || name.eq_ignore_ascii_case("repr-digest")
        || name.eq_ignore_ascii_case("x-amz-content-sha256")
        || name.eq_ignore_ascii_case("x-amz-date")
        || name.eq_ignore_ascii_case("signature")
        || name.eq_ignore_ascii_case("signature-input")
    {
        return true;
    }
    if name.eq_ignore_ascii_case("authorization") {
        let trimmed = value.trim_start();
        if trimmed
            .as_bytes()
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"aws4-"))
        {
            return true;
        }
    }
    false
}

/// Evaluates whether an OpenAI Chat request body should have
/// `"stream_options": {"include_usage": true}` injected (RFC-006 §5.2).
///
/// Returns `None` (unmodified passthrough) whenever:
/// - `policy.inject_openai_stream_usage` is `false` (the passive-only default),
/// - `format != UsageFormat::OpenAiChat`,
/// - `Content-Type` is not `application/json`,
/// - `Content-Encoding` is present and not `identity`,
/// - `body.len() > policy.max_buffered_scan_bytes`,
/// - any signature or digest header is present,
/// - `body` is not a JSON object with `"stream": true`, or
/// - `stream_options.include_usage` is already explicitly specified (or
///   `stream_options` is a non-object / non-null value).
#[must_use]
pub fn maybe_inject_openai_stream_usage(
    policy: OpenAiStreamUsagePolicy,
    format: UsageFormat,
    meta: &OpenAiRequestMeta<'_>,
    body: &[u8],
) -> Option<Vec<u8>> {
    if !policy.inject_openai_stream_usage {
        return None;
    }
    if format != UsageFormat::OpenAiChat {
        return None;
    }
    if meta.has_signature_or_digest_header {
        return None;
    }
    if body.len() > policy.max_buffered_scan_bytes {
        return None;
    }
    let media_type = meta.content_type?.split(';').next()?.trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return None;
    }
    if ContentEncoding::parse_header(meta.content_encoding).ok()? != ContentEncoding::Identity {
        return None;
    }

    let mut parsed: Value = serde_json::from_slice(body).ok()?;
    let obj = parsed.as_object_mut()?;
    if obj.get("stream") != Some(&Value::Bool(true)) {
        return None;
    }

    match obj.get_mut("stream_options") {
        None | Some(Value::Null) => {
            let mut opts = Map::new();
            opts.insert("include_usage".to_owned(), Value::Bool(true));
            obj.insert("stream_options".to_owned(), Value::Object(opts));
        }
        Some(Value::Object(opts)) => {
            if opts.contains_key("include_usage") {
                return None;
            }
            opts.insert("include_usage".to_owned(), Value::Bool(true));
        }
        Some(_) => return None,
    }

    serde_json::to_vec(&parsed).ok()
}

// ---------------------------------------------------------------------------
// OpenAI Chat Completions (`/v1/chat/completions`)
// ---------------------------------------------------------------------------

/// Stateless factory creating per-response taps for OpenAI Chat Completions
/// responses (and OpenAI-compatible gateways).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenAiChatUsageExtractor {
    limits: UsageTapLimits,
}

impl OpenAiChatUsageExtractor {
    /// Creates an extractor with default RFC-006 §5.3 limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: UsageTapLimits {
                max_decompressed_tap_bytes: super::limits::MAX_DECOMPRESSED_TAP_BYTES,
                max_compression_ratio: super::limits::MAX_COMPRESSION_RATIO,
                ratio_check_threshold_bytes: super::limits::RATIO_CHECK_THRESHOLD_BYTES,
                decode_scratch_bytes: super::limits::DECODE_SCRATCH_BYTES,
                max_sse_line_bytes: super::limits::MAX_SSE_LINE_BYTES,
                max_json_tap_bytes: super::limits::MAX_JSON_TAP_BYTES,
            },
        }
    }

    /// Creates an extractor configured with explicit [`UsageTapLimits`].
    #[must_use]
    pub const fn with_limits(limits: UsageTapLimits) -> Self {
        Self { limits }
    }
}

impl LlmUsageExtractor for OpenAiChatUsageExtractor {
    fn format(&self) -> UsageFormat {
        UsageFormat::OpenAiChat
    }

    fn new_tap(&self) -> Box<dyn LlmUsageTap> {
        Box::new(OpenAiChatUsageTap::new(self.limits))
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiPromptTokensDetails {
    #[serde(default)]
    cached_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OpenAiCompletionTokensDetails {
    #[serde(default)]
    reasoning_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatRawUsage {
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
    #[serde(default)]
    prompt_tokens_details: Option<OpenAiPromptTokensDetails>,
    #[serde(default)]
    completion_tokens_details: Option<OpenAiCompletionTokensDetails>,
}

impl OpenAiChatRawUsage {
    fn is_empty(&self) -> bool {
        self.prompt_tokens.is_none()
            && self.completion_tokens.is_none()
            && self
                .prompt_tokens_details
                .as_ref()
                .and_then(|d| d.cached_tokens)
                .is_none()
            && self
                .completion_tokens_details
                .as_ref()
                .and_then(|d| d.reasoning_tokens)
                .is_none()
    }

    fn normalize(self, model_id: Option<String>, status: UsageExtractionStatus) -> TokenUsage {
        let input_tokens = self.prompt_tokens.unwrap_or(0);
        let output_tokens = self.completion_tokens.unwrap_or(0);
        let cache_read_tokens = self
            .prompt_tokens_details
            .and_then(|d| d.cached_tokens)
            .unwrap_or(0);
        let reasoning_tokens = self
            .completion_tokens_details
            .and_then(|d| d.reasoning_tokens)
            .unwrap_or(0);

        finalize_validated_usage(TokenUsage {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens: 0,
            reasoning_tokens,
            model_id,
            status,
        })
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiChatEnvelope {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    usage: Option<OpenAiChatRawUsage>,
}

#[derive(Debug)]
enum ChatTapState {
    Inactive,
    Json {
        buf: BoundedJsonBuffer,
    },
    Sse {
        parser: SseParser,
        acc: ChatSseAccumulator,
    },
}

#[derive(Debug, Default)]
struct ChatSseAccumulator {
    model_id: Option<String>,
    last_usage: Option<OpenAiChatRawUsage>,
    oversized_at_last_usage: u64,
    seen_done: bool,
    saw_parse_error: bool,
}

impl ChatSseAccumulator {
    fn handle_event(&mut self, payload: &[u8], oversized_events_so_far: u64) {
        let trimmed = payload.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        if trimmed == b"[DONE]" {
            self.seen_done = true;
            return;
        }
        let Ok(chunk) = serde_json::from_slice::<OpenAiChatEnvelope>(trimmed) else {
            self.saw_parse_error = true;
            return;
        };
        if let Some(model) = non_empty_string(chunk.model) {
            self.model_id = Some(model);
        }
        // RFC-006 §5.2: ignore `"usage": null` (and empty `{}`); never overwrite a prior non-null usage.
        if let Some(usage) = chunk.usage {
            if !usage.is_empty() {
                self.last_usage = Some(usage);
                self.oversized_at_last_usage = oversized_events_so_far;
            }
        }
    }

    fn finalize(self, stream_completed: bool, final_oversized_events: u64) -> TokenUsage {
        if self.saw_parse_error {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, self.model_id);
        }
        let Some(usage) = self.last_usage else {
            let status = if final_oversized_events > 0 {
                UsageExtractionStatus::TapLimitExceeded
            } else {
                UsageExtractionStatus::MissingUpstreamUsage
            };
            return TokenUsage::empty(status, self.model_id);
        };
        let status = if final_oversized_events > self.oversized_at_last_usage {
            UsageExtractionStatus::TapLimitExceeded
        } else if stream_completed || self.seen_done {
            UsageExtractionStatus::Ok
        } else {
            UsageExtractionStatus::Partial
        };
        usage.normalize(self.model_id, status)
    }
}

#[derive(Debug)]
struct OpenAiChatUsageTap {
    limits: UsageTapLimits,
    state: ChatTapState,
}

impl OpenAiChatUsageTap {
    fn new(limits: UsageTapLimits) -> Self {
        Self {
            limits,
            state: ChatTapState::Inactive,
        }
    }
}

impl LlmUsageTap for OpenAiChatUsageTap {
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool {
        match classify_response_body_mode(meta) {
            Some(ResponseBodyMode::Json) => {
                self.state = ChatTapState::Json {
                    buf: BoundedJsonBuffer::new(self.limits.max_json_tap_bytes),
                };
                true
            }
            Some(ResponseBodyMode::Sse) => {
                self.state = ChatTapState::Sse {
                    parser: SseParser::new(self.limits.max_sse_line_bytes),
                    acc: ChatSseAccumulator::default(),
                };
                true
            }
            None => {
                self.state = ChatTapState::Inactive;
                false
            }
        }
    }

    fn on_chunk(&mut self, decompressed_bytes: &[u8]) {
        match &mut self.state {
            ChatTapState::Inactive => {}
            ChatTapState::Json { buf } => buf.push(decompressed_bytes),
            ChatTapState::Sse { parser, acc } => {
                parser.push(decompressed_bytes, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
            }
        }
    }

    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage {
        match self.state {
            ChatTapState::Inactive => {
                TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None)
            }
            ChatTapState::Json { buf } => {
                if buf.is_limit_exceeded() {
                    return TokenUsage::empty(UsageExtractionStatus::TapLimitExceeded, None);
                }
                if buf.is_empty() {
                    return TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None);
                }
                let Ok(resp) = serde_json::from_slice::<OpenAiChatEnvelope>(buf.as_bytes()) else {
                    return TokenUsage::empty(UsageExtractionStatus::ParseError, None);
                };
                let model_id = non_empty_string(resp.model);
                let Some(usage) = resp.usage.filter(|u| !u.is_empty()) else {
                    return TokenUsage::empty(
                        UsageExtractionStatus::MissingUpstreamUsage,
                        model_id,
                    );
                };
                let status = if stream_completed {
                    UsageExtractionStatus::Ok
                } else {
                    UsageExtractionStatus::Partial
                };
                usage.normalize(model_id, status)
            }
            ChatTapState::Sse {
                mut parser,
                mut acc,
            } => {
                parser.finish(stream_completed, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
                let skipped = parser.oversized_lines_skipped();
                acc.finalize(stream_completed, skipped)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// OpenAI Responses API (`/v1/responses`)
// ---------------------------------------------------------------------------

/// Stateless factory creating per-response taps for OpenAI Responses API
/// responses (JSON and SSE).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenAiResponsesUsageExtractor {
    limits: UsageTapLimits,
}

impl OpenAiResponsesUsageExtractor {
    /// Creates an extractor with default RFC-006 §5.3 limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: UsageTapLimits {
                max_decompressed_tap_bytes: super::limits::MAX_DECOMPRESSED_TAP_BYTES,
                max_compression_ratio: super::limits::MAX_COMPRESSION_RATIO,
                ratio_check_threshold_bytes: super::limits::RATIO_CHECK_THRESHOLD_BYTES,
                decode_scratch_bytes: super::limits::DECODE_SCRATCH_BYTES,
                max_sse_line_bytes: super::limits::MAX_SSE_LINE_BYTES,
                max_json_tap_bytes: super::limits::MAX_JSON_TAP_BYTES,
            },
        }
    }

    /// Creates an extractor configured with explicit [`UsageTapLimits`].
    #[must_use]
    pub const fn with_limits(limits: UsageTapLimits) -> Self {
        Self { limits }
    }
}

impl LlmUsageExtractor for OpenAiResponsesUsageExtractor {
    fn format(&self) -> UsageFormat {
        UsageFormat::OpenAiResponses
    }

    fn new_tap(&self) -> Box<dyn LlmUsageTap> {
        Box::new(OpenAiResponsesUsageTap::new(self.limits))
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiResponsesInputDetails {
    #[serde(default)]
    cached_tokens: Option<u64>,
    #[serde(default)]
    cache_write_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OpenAiResponsesOutputDetails {
    #[serde(default)]
    reasoning_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OpenAiResponsesRawUsage {
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
    #[serde(default)]
    input_tokens_details: Option<OpenAiResponsesInputDetails>,
    #[serde(default)]
    output_tokens_details: Option<OpenAiResponsesOutputDetails>,
}

impl OpenAiResponsesRawUsage {
    fn is_empty(&self) -> bool {
        self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self
                .input_tokens_details
                .as_ref()
                .is_none_or(|d| d.cached_tokens.is_none() && d.cache_write_tokens.is_none())
            && self
                .output_tokens_details
                .as_ref()
                .and_then(|d| d.reasoning_tokens)
                .is_none()
    }

    fn normalize(self, model_id: Option<String>, status: UsageExtractionStatus) -> TokenUsage {
        let input_tokens = self.input_tokens.unwrap_or(0);
        let output_tokens = self.output_tokens.unwrap_or(0);
        let (cache_read_tokens, cache_write_tokens) = match self.input_tokens_details {
            Some(d) => (
                d.cached_tokens.unwrap_or(0),
                d.cache_write_tokens.unwrap_or(0),
            ),
            None => (0, 0),
        };
        let reasoning_tokens = self
            .output_tokens_details
            .and_then(|d| d.reasoning_tokens)
            .unwrap_or(0);

        finalize_validated_usage(TokenUsage {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            reasoning_tokens,
            model_id,
            status,
        })
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiResponsesBody {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    usage: Option<OpenAiResponsesRawUsage>,
}

#[derive(Debug, Deserialize)]
struct OpenAiResponsesSseEvent<'a> {
    #[serde(rename = "type", default)]
    event_type: Option<String>,
    #[serde(borrow, default)]
    response: Option<&'a serde_json::value::RawValue>,
}

#[derive(Debug)]
enum ResponsesTapState {
    Inactive,
    Json {
        buf: BoundedJsonBuffer,
    },
    Sse {
        parser: SseParser,
        acc: ResponsesSseAccumulator,
    },
}

#[derive(Debug, Default)]
struct ResponsesSseAccumulator {
    model_id: Option<String>,
    terminal_usage: Option<OpenAiResponsesRawUsage>,
    oversized_at_terminal_usage: u64,
    saw_parse_error: bool,
}

impl ResponsesSseAccumulator {
    fn handle_event(&mut self, payload: &[u8], oversized_events_so_far: u64) {
        let trimmed = payload.trim_ascii();
        if trimmed.is_empty() || trimmed == b"[DONE]" {
            return;
        }
        let Ok(ev) = serde_json::from_slice::<OpenAiResponsesSseEvent<'_>>(trimmed) else {
            self.saw_parse_error = true;
            return;
        };
        let is_terminal = matches!(
            ev.event_type.as_deref(),
            Some("response.completed" | "response.incomplete" | "response.failed")
        );
        let is_response_event = is_terminal
            || matches!(
                ev.event_type.as_deref(),
                Some("response.created" | "response.in_progress")
            );
        if is_response_event {
            if let Some(resp_raw) = ev.response {
                let raw_str = resp_raw.get().trim();
                if raw_str != "null" {
                    let Ok(resp) = serde_json::from_str::<OpenAiResponsesBody>(raw_str) else {
                        self.saw_parse_error = true;
                        return;
                    };
                    if let Some(model) = non_empty_string(resp.model) {
                        self.model_id = Some(model);
                    }
                    if is_terminal {
                        if let Some(usage) = resp.usage {
                            if !usage.is_empty() {
                                self.terminal_usage = Some(usage);
                                self.oversized_at_terminal_usage = oversized_events_so_far;
                            }
                        }
                    }
                }
            }
        }
    }

    fn finalize(self, final_oversized_events: u64) -> TokenUsage {
        if self.saw_parse_error {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, self.model_id);
        }
        let Some(usage) = self.terminal_usage else {
            let status = if final_oversized_events > 0 {
                UsageExtractionStatus::TapLimitExceeded
            } else {
                UsageExtractionStatus::MissingUpstreamUsage
            };
            return TokenUsage::empty(status, self.model_id);
        };
        let status = if final_oversized_events > self.oversized_at_terminal_usage {
            UsageExtractionStatus::TapLimitExceeded
        } else {
            UsageExtractionStatus::Ok
        };
        usage.normalize(self.model_id, status)
    }
}

#[derive(Debug)]
struct OpenAiResponsesUsageTap {
    limits: UsageTapLimits,
    state: ResponsesTapState,
}

impl OpenAiResponsesUsageTap {
    fn new(limits: UsageTapLimits) -> Self {
        Self {
            limits,
            state: ResponsesTapState::Inactive,
        }
    }
}

impl LlmUsageTap for OpenAiResponsesUsageTap {
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool {
        match classify_response_body_mode(meta) {
            Some(ResponseBodyMode::Json) => {
                self.state = ResponsesTapState::Json {
                    buf: BoundedJsonBuffer::new(self.limits.max_json_tap_bytes),
                };
                true
            }
            Some(ResponseBodyMode::Sse) => {
                self.state = ResponsesTapState::Sse {
                    parser: SseParser::new(self.limits.max_sse_line_bytes),
                    acc: ResponsesSseAccumulator::default(),
                };
                true
            }
            None => {
                self.state = ResponsesTapState::Inactive;
                false
            }
        }
    }

    fn on_chunk(&mut self, decompressed_bytes: &[u8]) {
        match &mut self.state {
            ResponsesTapState::Inactive => {}
            ResponsesTapState::Json { buf } => buf.push(decompressed_bytes),
            ResponsesTapState::Sse { parser, acc } => {
                parser.push(decompressed_bytes, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
            }
        }
    }

    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage {
        match self.state {
            ResponsesTapState::Inactive => {
                TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None)
            }
            ResponsesTapState::Json { buf } => {
                if buf.is_limit_exceeded() {
                    return TokenUsage::empty(UsageExtractionStatus::TapLimitExceeded, None);
                }
                if buf.is_empty() {
                    return TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None);
                }
                let Ok(resp) = serde_json::from_slice::<OpenAiResponsesBody>(buf.as_bytes()) else {
                    return TokenUsage::empty(UsageExtractionStatus::ParseError, None);
                };
                let model_id = non_empty_string(resp.model);
                let Some(usage) = resp.usage.filter(|u| !u.is_empty()) else {
                    return TokenUsage::empty(
                        UsageExtractionStatus::MissingUpstreamUsage,
                        model_id,
                    );
                };
                let status = if stream_completed {
                    UsageExtractionStatus::Ok
                } else {
                    UsageExtractionStatus::Partial
                };
                usage.normalize(model_id, status)
            }
            ResponsesTapState::Sse {
                mut parser,
                mut acc,
            } => {
                parser.finish(stream_completed, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
                let skipped = parser.oversized_lines_skipped();
                acc.finalize(skipped)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_strictly_passive() {
        let policy = OpenAiStreamUsagePolicy::default();
        assert!(!policy.inject_openai_stream_usage);
        assert_eq!(policy.max_buffered_scan_bytes, 256 * 1024);

        let meta = OpenAiRequestMeta {
            content_type: Some("application/json"),
            content_encoding: None,
            has_signature_or_digest_header: false,
        };
        let body = br#"{"model":"gpt-4.1","stream":true,"messages":[]}"#;
        assert!(
            maybe_inject_openai_stream_usage(policy, UsageFormat::OpenAiChat, &meta, body)
                .is_none()
        );
    }

    #[test]
    fn opt_in_injection_enforces_all_rfc006_safety_preconditions() {
        let opt_in = OpenAiStreamUsagePolicy {
            inject_openai_stream_usage: true,
            max_buffered_scan_bytes: 256,
        };
        let ok_meta = OpenAiRequestMeta {
            content_type: Some("application/json; charset=utf-8"),
            content_encoding: Some("identity"),
            has_signature_or_digest_header: false,
        };
        let stream_body = br#"{"model":"gpt-4.1","stream":true,"messages":[]}"#;

        // Eligible request gets stream_options.include_usage = true.
        let injected = maybe_inject_openai_stream_usage(
            opt_in,
            UsageFormat::OpenAiChat,
            &ok_meta,
            stream_body,
        )
        .expect("eligible request should inject");
        let parsed: Value = serde_json::from_slice(&injected).unwrap();
        assert_eq!(parsed["stream_options"]["include_usage"], Value::Bool(true));

        // Existing stream_options without include_usage preserves sibling keys.
        let partial_opts = br#"{"model":"gpt-4.1","stream":true,"stream_options":{"foo":"bar"}}"#;
        let injected = maybe_inject_openai_stream_usage(
            opt_in,
            UsageFormat::OpenAiChat,
            &ok_meta,
            partial_opts,
        )
        .expect("should merge into existing stream_options");
        let parsed: Value = serde_json::from_slice(&injected).unwrap();
        assert_eq!(
            parsed["stream_options"]["foo"],
            Value::String("bar".to_owned())
        );
        assert_eq!(parsed["stream_options"]["include_usage"], Value::Bool(true));

        // Respects explicit client stream_options.include_usage (even false).
        let explicit_false =
            br#"{"model":"gpt-4.1","stream":true,"stream_options":{"include_usage":false}}"#;
        assert!(
            maybe_inject_openai_stream_usage(
                opt_in,
                UsageFormat::OpenAiChat,
                &ok_meta,
                explicit_false
            )
            .is_none()
        );

        // Non-streaming request is never mutated.
        let non_stream = br#"{"model":"gpt-4.1","stream":false}"#;
        assert!(
            maybe_inject_openai_stream_usage(opt_in, UsageFormat::OpenAiChat, &ok_meta, non_stream)
                .is_none()
        );

        // Wrong format (OpenAiResponses) is never mutated.
        assert!(
            maybe_inject_openai_stream_usage(
                opt_in,
                UsageFormat::OpenAiResponses,
                &ok_meta,
                stream_body
            )
            .is_none()
        );

        // Compressed request body fails open to unmodified passthrough.
        let gzip_meta = OpenAiRequestMeta {
            content_encoding: Some("gzip"),
            ..ok_meta
        };
        assert!(
            maybe_inject_openai_stream_usage(
                opt_in,
                UsageFormat::OpenAiChat,
                &gzip_meta,
                stream_body
            )
            .is_none()
        );

        // Signed / digest headers (including RFC 9530 Content-Digest and SigV4) fail open.
        for (hdr_name, hdr_val) in [
            ("Digest", "sha-256=abc"),
            ("Content-Digest", "sha-256=:deadbeef:"),
            ("Repr-Digest", "sha-256=:deadbeef:"),
            ("Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg=="),
            ("Authorization", "AWS4-HMAC-SHA256 Credential=abc"),
        ] {
            let signed_meta = OpenAiRequestMeta::from_headers([
                ("Content-Type", "application/json"),
                (hdr_name, hdr_val),
            ]);
            assert!(
                signed_meta.has_signature_or_digest_header,
                "header={hdr_name}"
            );
            assert!(
                maybe_inject_openai_stream_usage(
                    opt_in,
                    UsageFormat::OpenAiChat,
                    &signed_meta,
                    stream_body
                )
                .is_none(),
                "header={hdr_name}"
            );
        }

        // Duplicate Content-Encoding or Content-Type headers fail open to passthrough.
        let dup_enc = OpenAiRequestMeta::from_headers([
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
            ("Content-Encoding", "identity"),
        ]);
        assert!(
            maybe_inject_openai_stream_usage(
                opt_in,
                UsageFormat::OpenAiChat,
                &dup_enc,
                stream_body
            )
            .is_none()
        );

        let dup_ct = OpenAiRequestMeta::from_headers([
            ("Content-Type", "text/plain"),
            ("Content-Type", "application/json"),
        ]);
        assert!(
            maybe_inject_openai_stream_usage(opt_in, UsageFormat::OpenAiChat, &dup_ct, stream_body)
                .is_none()
        );

        // Non-ASCII UTF-8 Authorization values straddling byte offset 5 must not panic.
        for auth_val in ["🦀🦀", "ééé", "  🦀x"] {
            let meta = OpenAiRequestMeta::from_headers([
                ("Content-Type", "application/json"),
                ("Authorization", auth_val),
            ]);
            assert!(!meta.has_signature_or_digest_header);
        }

        // Oversized body (> max_buffered_scan_bytes) fails open to passthrough.
        let oversized = format!(
            "{{\"model\":\"gpt-4.1\",\"stream\":true,\"pad\":\"{}\"}}",
            "a".repeat(300)
        );
        assert!(
            maybe_inject_openai_stream_usage(
                opt_in,
                UsageFormat::OpenAiChat,
                &ok_meta,
                oversized.as_bytes()
            )
            .is_none()
        );
    }
}
