//! Passive [`LlmUsageExtractor`] for Anthropic Messages API (`/v1/messages`,
//! JSON and SSE; RFC-006 §5.1–§5.2).
//!
//! Normalization rules:
//! - On the Anthropic wire, `input_tokens`, `cache_creation_input_tokens`, and
//!   `cache_read_input_tokens` are **disjoint**; canonical `input_tokens` is
//!   their sum.
//! - `cache_write_tokens` equals `cache_creation_input_tokens` (nested
//!   `cache_creation.ephemeral_*` buckets are never double-added).
//! - `message_delta.usage.output_tokens` is cumulative (replace, never sum).
//! - SSE dispatch inspects JSON `data.type` (`"message_start"`,
//!   `"message_delta"`, `"message_stop"`) rather than trusting `event:` headers.

use bulkhead_core::{
    LlmUsageExtractor, LlmUsageTap, TokenUsage, UsageExtractionStatus, UsageFormat,
    UsageResponseMeta,
};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::common::{
    BoundedJsonBuffer, ResponseBodyMode, classify_response_body_mode, finalize_validated_usage,
    non_empty_string,
};
use super::limits::UsageTapLimits;
use super::sse::SseParser;

/// Stateless factory creating per-response taps for Anthropic Messages responses.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnthropicUsageExtractor {
    limits: UsageTapLimits,
}

impl AnthropicUsageExtractor {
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

impl LlmUsageExtractor for AnthropicUsageExtractor {
    fn format(&self) -> UsageFormat {
        UsageFormat::AnthropicMessages
    }

    fn new_tap(&self) -> Box<dyn LlmUsageTap> {
        Box::new(AnthropicUsageTap::new(self.limits))
    }
}

#[derive(Debug, Deserialize)]
struct AnthropicRawUsage {
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    cache_creation_input_tokens: Option<u64>,
    #[serde(default)]
    cache_read_input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
}

impl AnthropicRawUsage {
    const fn is_empty(&self) -> bool {
        self.input_tokens.is_none()
            && self.cache_creation_input_tokens.is_none()
            && self.cache_read_input_tokens.is_none()
            && self.output_tokens.is_none()
    }
}

#[derive(Debug, Deserialize)]
struct AnthropicJsonResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    usage: Option<AnthropicRawUsage>,
}

/// Top-level SSE event envelope borrowing `message` and `usage` as raw JSON
/// slices ([`RawValue`]) so unrelated event types (e.g., `{"type":"ping",
/// "message":[...]}` or `{"type":"error","message":"..."}`) incur zero DOM
/// allocation and never trigger struct-deserialization errors.
#[derive(Debug, Deserialize)]
struct AnthropicSseEvent<'a> {
    #[serde(rename = "type", default)]
    event_type: Option<String>,
    #[serde(borrow, default)]
    message: Option<&'a RawValue>,
    #[serde(borrow, default)]
    usage: Option<&'a RawValue>,
}

#[derive(Debug, Deserialize)]
struct AnthropicSseMessage {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    usage: Option<AnthropicRawUsage>,
}

#[derive(Debug, Default)]
struct RawAnthropicFields {
    input_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    cache_read_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

impl RawAnthropicFields {
    fn merge_replace_if_present(&mut self, incoming: AnthropicRawUsage) {
        if let Some(v) = incoming.input_tokens {
            self.input_tokens = Some(v);
        }
        if let Some(v) = incoming.cache_creation_input_tokens {
            self.cache_write_tokens = Some(v);
        }
        if let Some(v) = incoming.cache_read_input_tokens {
            self.cache_read_tokens = Some(v);
        }
        if let Some(v) = incoming.output_tokens {
            self.output_tokens = Some(v);
        }
    }

    fn normalize(&self, model_id: Option<String>, status: UsageExtractionStatus) -> TokenUsage {
        let raw_input = self.input_tokens.unwrap_or(0);
        let cache_write = self.cache_write_tokens.unwrap_or(0);
        let cache_read = self.cache_read_tokens.unwrap_or(0);
        let output = self.output_tokens.unwrap_or(0);

        let Some(inclusive_input) = raw_input
            .checked_add(cache_write)
            .and_then(|v| v.checked_add(cache_read))
        else {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, model_id);
        };

        finalize_validated_usage(TokenUsage {
            input_tokens: inclusive_input,
            output_tokens: output,
            cache_read_tokens: cache_read,
            cache_write_tokens: cache_write,
            reasoning_tokens: 0,
            model_id,
            status,
        })
    }
}

#[derive(Debug)]
enum TapState {
    Inactive,
    Json {
        buf: BoundedJsonBuffer,
    },
    Sse {
        parser: SseParser,
        acc: SseAccumulator,
    },
}

#[derive(Debug, Default)]
struct SseAccumulator {
    model_id: Option<String>,
    raw: RawAnthropicFields,
    seen_message_start_usage: bool,
    seen_message_delta_usage: bool,
    oversized_at_last_delta: u64,
    seen_message_stop: bool,
    saw_parse_error: bool,
}

impl SseAccumulator {
    fn handle_event(&mut self, payload: &[u8], oversized_events_so_far: u64) {
        let trimmed = payload.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        let Ok(ev) = serde_json::from_slice::<AnthropicSseEvent<'_>>(trimmed) else {
            self.saw_parse_error = true;
            return;
        };

        match ev.event_type.as_deref() {
            Some("message_start") => {
                if let Some(msg_raw) = ev.message {
                    let raw_str = msg_raw.get().trim();
                    if raw_str != "null" {
                        let Ok(msg) = serde_json::from_str::<AnthropicSseMessage>(raw_str) else {
                            self.saw_parse_error = true;
                            return;
                        };
                        if let Some(model) = non_empty_string(msg.model) {
                            self.model_id = Some(model);
                        }
                        if let Some(usage) = msg.usage {
                            if !usage.is_empty() {
                                self.raw.merge_replace_if_present(usage);
                                self.seen_message_start_usage = true;
                            }
                        }
                    }
                }
            }
            Some("message_delta") => {
                if let Some(usage_raw) = ev.usage {
                    let raw_str = usage_raw.get().trim();
                    if raw_str != "null" {
                        let Ok(usage) = serde_json::from_str::<AnthropicRawUsage>(raw_str) else {
                            self.saw_parse_error = true;
                            return;
                        };
                        if !usage.is_empty() {
                            self.raw.merge_replace_if_present(usage);
                            self.seen_message_delta_usage = true;
                            self.oversized_at_last_delta = oversized_events_so_far;
                        }
                    }
                }
            }
            Some("message_stop") => {
                self.seen_message_stop = true;
            }
            _ => {}
        }
    }

    fn finalize(self, stream_completed: bool, final_oversized_events: u64) -> TokenUsage {
        if self.saw_parse_error {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, self.model_id);
        }
        if !self.seen_message_start_usage && !self.seen_message_delta_usage {
            let status = if final_oversized_events > 0 {
                UsageExtractionStatus::TapLimitExceeded
            } else {
                UsageExtractionStatus::MissingUpstreamUsage
            };
            return TokenUsage::empty(status, self.model_id);
        }
        let status =
            if self.seen_message_delta_usage && (stream_completed || self.seen_message_stop) {
                if final_oversized_events > self.oversized_at_last_delta
                    || (!self.seen_message_start_usage && final_oversized_events > 0)
                {
                    UsageExtractionStatus::TapLimitExceeded
                } else {
                    UsageExtractionStatus::Ok
                }
            } else if stream_completed && final_oversized_events > 0 {
                // Stream completed, but an oversized SSE event was dropped and
                // terminal `message_delta` usage was never observed.
                UsageExtractionStatus::TapLimitExceeded
            } else {
                UsageExtractionStatus::Partial
            };
        self.raw.normalize(self.model_id, status)
    }
}

#[derive(Debug)]
struct AnthropicUsageTap {
    limits: UsageTapLimits,
    state: TapState,
}

impl AnthropicUsageTap {
    fn new(limits: UsageTapLimits) -> Self {
        Self {
            limits,
            state: TapState::Inactive,
        }
    }
}

impl LlmUsageTap for AnthropicUsageTap {
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool {
        match classify_response_body_mode(meta) {
            Some(ResponseBodyMode::Json) => {
                self.state = TapState::Json {
                    buf: BoundedJsonBuffer::new(self.limits.max_json_tap_bytes),
                };
                true
            }
            Some(ResponseBodyMode::Sse) => {
                self.state = TapState::Sse {
                    parser: SseParser::new(self.limits.max_sse_line_bytes),
                    acc: SseAccumulator::default(),
                };
                true
            }
            None => {
                self.state = TapState::Inactive;
                false
            }
        }
    }

    fn on_chunk(&mut self, decompressed_bytes: &[u8]) {
        match &mut self.state {
            TapState::Inactive => {}
            TapState::Json { buf } => buf.push(decompressed_bytes),
            TapState::Sse { parser, acc } => {
                parser.push(decompressed_bytes, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
            }
        }
    }

    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage {
        match self.state {
            TapState::Inactive => {
                TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None)
            }
            TapState::Json { buf } => {
                if buf.is_limit_exceeded() {
                    return TokenUsage::empty(UsageExtractionStatus::TapLimitExceeded, None);
                }
                if buf.is_empty() {
                    return TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None);
                }
                let Ok(resp) = serde_json::from_slice::<AnthropicJsonResponse>(buf.as_bytes())
                else {
                    return TokenUsage::empty(UsageExtractionStatus::ParseError, None);
                };
                let model_id = non_empty_string(resp.model);
                let Some(usage) = resp.usage.filter(|u| !u.is_empty()) else {
                    return TokenUsage::empty(
                        UsageExtractionStatus::MissingUpstreamUsage,
                        model_id,
                    );
                };
                let mut raw = RawAnthropicFields::default();
                raw.merge_replace_if_present(usage);
                let status = if stream_completed {
                    UsageExtractionStatus::Ok
                } else {
                    UsageExtractionStatus::Partial
                };
                raw.normalize(model_id, status)
            }
            TapState::Sse {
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
