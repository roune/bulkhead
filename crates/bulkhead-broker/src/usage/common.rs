//! Shared internal helpers for passive LLM usage extractors.

use bulkhead_core::{TokenUsage, UsageExtractionStatus, UsageResponseMeta};

use super::limits::MAX_JSON_TAP_BYTES;

/// Response wire framing mode determined from upstream HTTP response headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseBodyMode {
    /// Non-streaming JSON payload (`application/json` or `application/*+json`).
    Json,
    /// Server-Sent Events stream (`text/event-stream`).
    Sse,
}

/// Classifies an upstream HTTP response into JSON vs. SSE tap mode.
///
/// Returns `None` for non-2xx responses or unsupported content types so the
/// side-channel tap skips body decompression and parsing entirely.
pub(crate) fn classify_response_body_mode(
    meta: &UsageResponseMeta<'_>,
) -> Option<ResponseBodyMode> {
    if !(200..=299).contains(&meta.status_code) {
        return None;
    }
    let raw_ct = meta.content_type?;
    let media_type = raw_ct.split(';').next()?.trim();
    if media_type.eq_ignore_ascii_case("text/event-stream") {
        return Some(ResponseBodyMode::Sse);
    }
    if media_type.eq_ignore_ascii_case("application/json") {
        return Some(ResponseBodyMode::Json);
    }
    let lower = media_type.to_ascii_lowercase();
    if lower.starts_with("application/") && lower.ends_with("+json") {
        return Some(ResponseBodyMode::Json);
    }
    None
}

/// Memory-bounded buffer for non-streaming `application/json` responses
/// (`MAX_JSON_TAP_BYTES = 2 MiB`, RFC-006 §5.3).
#[derive(Debug)]
pub(crate) struct BoundedJsonBuffer {
    max_bytes: usize,
    buf: Vec<u8>,
    limit_exceeded: bool,
}

impl Default for BoundedJsonBuffer {
    fn default() -> Self {
        Self::new(MAX_JSON_TAP_BYTES)
    }
}

impl BoundedJsonBuffer {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            buf: Vec::new(),
            limit_exceeded: false,
        }
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        if self.limit_exceeded || bytes.is_empty() {
            return;
        }
        if self.buf.len().saturating_add(bytes.len()) > self.max_bytes {
            // Release backing storage immediately once the safety cap trips.
            self.buf = Vec::new();
            self.limit_exceeded = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) const fn is_limit_exceeded(&self) -> bool {
        self.limit_exceeded
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Returns `Some(s)` when `s` is non-empty after trimming whitespace.
pub(crate) fn non_empty_string(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !s.trim().is_empty())
}

/// Ensures every emitted [`TokenUsage`] satisfies `bulkhead-core`'s canonical
/// subset invariants (`cache_read + cache_write <= input_tokens` and
/// `reasoning_tokens <= output_tokens`), degrading malformed upstream totals to
/// [`UsageExtractionStatus::ParseError`] rather than returning an invalid struct.
pub(crate) fn finalize_validated_usage(usage: TokenUsage) -> TokenUsage {
    if usage.validate().is_ok() {
        usage
    } else {
        TokenUsage::empty(UsageExtractionStatus::ParseError, usage.model_id)
    }
}
