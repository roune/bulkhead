//! Passive [`LlmUsageExtractor`] for Google Gemini `generateContent` and
//! `streamGenerateContent` (JSON, JSON-array, and `?alt=sse`; RFC-006 §5.1–§5.2).
//!
//! Normalization rules:
//! - `input_tokens = promptTokenCount + toolUsePromptTokenCount` (inclusive of
//!   `cachedContentTokenCount`).
//! - `output_tokens = candidatesTokenCount + thoughtsTokenCount` (**disjoint on
//!   wire**).
//! - `cache_read_tokens = cachedContentTokenCount`, `cache_write_tokens = 0`.
//! - `reasoning_tokens = thoughtsTokenCount`.
//! - `model_id` prefers wire `modelVersion` and falls back to the `{model}`
//!   segment in the request URL path (`/models/{model}:generateContent`).
//! - `usageMetadata` on `streamGenerateContent?alt=sse` is **cumulative**
//!   (overwrite on each chunk carrying it, never sum).

use bulkhead_core::{
    LlmUsageExtractor, LlmUsageTap, TokenUsage, UsageExtractionStatus, UsageFormat,
    UsageResponseMeta,
};
use serde::Deserialize;

use super::common::{
    BoundedJsonBuffer, ResponseBodyMode, classify_response_body_mode, finalize_validated_usage,
    non_empty_string,
};
use super::limits::UsageTapLimits;
use super::sse::SseParser;

/// Stateless factory creating per-response taps for Google Gemini responses.
#[derive(Debug, Clone, Copy, Default)]
pub struct GeminiUsageExtractor {
    limits: UsageTapLimits,
}

impl GeminiUsageExtractor {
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

impl LlmUsageExtractor for GeminiUsageExtractor {
    fn format(&self) -> UsageFormat {
        UsageFormat::GoogleGemini
    }

    fn new_tap(&self) -> Box<dyn LlmUsageTap> {
        Box::new(GeminiUsageTap::new(self.limits))
    }
}

/// Extracts `{model}` from a Gemini request path such as
/// `/v1beta/models/gemini-2.5-pro:generateContent` or
/// `/v1/projects/p/locations/l/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse`.
///
/// Matches the last `"models"` segment with a following non-empty model token
/// so Vertex paths whose project ID is literally `"models"` resolve cleanly.
pub(crate) fn extract_model_from_path(request_path: &str) -> Option<String> {
    let path_only = request_path
        .split(['?', '#'])
        .next()
        .unwrap_or(request_path);
    let mut segments = path_only.split('/').filter(|s| !s.is_empty()).peekable();
    let mut matched = None;
    while let Some(seg) = segments.next() {
        if seg == "models" {
            if let Some(&model_action) = segments.peek() {
                let model = model_action.split(':').next().unwrap_or("").trim();
                if !model.is_empty() {
                    matched = Some(model.to_owned());
                }
            }
        }
    }
    matched
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiRawUsage {
    #[serde(default)]
    prompt_token_count: Option<u64>,
    #[serde(default)]
    tool_use_prompt_token_count: Option<u64>,
    #[serde(default)]
    cached_content_token_count: Option<u64>,
    #[serde(default)]
    candidates_token_count: Option<u64>,
    #[serde(default)]
    thoughts_token_count: Option<u64>,
}

impl GeminiRawUsage {
    const fn is_empty(&self) -> bool {
        self.prompt_token_count.is_none()
            && self.tool_use_prompt_token_count.is_none()
            && self.cached_content_token_count.is_none()
            && self.candidates_token_count.is_none()
            && self.thoughts_token_count.is_none()
    }

    fn normalize(self, model_id: Option<String>, status: UsageExtractionStatus) -> TokenUsage {
        let prompt = self.prompt_token_count.unwrap_or(0);
        let tool_use_prompt = self.tool_use_prompt_token_count.unwrap_or(0);
        let cache_read_tokens = self.cached_content_token_count.unwrap_or(0);
        let candidates = self.candidates_token_count.unwrap_or(0);
        let thoughts = self.thoughts_token_count.unwrap_or(0);

        let Some(input_tokens) = prompt.checked_add(tool_use_prompt) else {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, model_id);
        };
        let Some(output_tokens) = candidates.checked_add(thoughts) else {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, model_id);
        };

        finalize_validated_usage(TokenUsage {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens: 0,
            reasoning_tokens: thoughts,
            model_id,
            status,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiChunkEnvelope {
    #[serde(default)]
    model_version: Option<String>,
    #[serde(default)]
    usage_metadata: Option<GeminiRawUsage>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum GeminiJsonPayload {
    Single(GeminiChunkEnvelope),
    Array(Vec<GeminiChunkEnvelope>),
}

#[derive(Debug)]
enum GeminiTapState {
    Inactive,
    Json {
        buf: BoundedJsonBuffer,
    },
    Sse {
        parser: SseParser,
        acc: GeminiSseAccumulator,
    },
}

#[derive(Debug, Default)]
struct GeminiSseAccumulator {
    model_id: Option<String>,
    last_usage: Option<GeminiRawUsage>,
    oversized_at_last_usage: u64,
    saw_parse_error: bool,
}

impl GeminiSseAccumulator {
    fn handle_event(&mut self, payload: &[u8], oversized_events_so_far: u64) {
        let trimmed = payload.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        let Ok(chunk) = serde_json::from_slice::<GeminiChunkEnvelope>(trimmed) else {
            self.saw_parse_error = true;
            return;
        };
        if let Some(model) = non_empty_string(chunk.model_version) {
            self.model_id = Some(model);
        }
        // RFC-006 §5.2: `usageMetadata` is cumulative; overwrite, never sum.
        if let Some(usage) = chunk.usage_metadata {
            if !usage.is_empty() {
                self.last_usage = Some(usage);
                self.oversized_at_last_usage = oversized_events_so_far;
            }
        }
    }

    fn finalize(
        self,
        fallback_model: Option<String>,
        stream_completed: bool,
        final_oversized_events: u64,
    ) -> TokenUsage {
        let model_id = self.model_id.or(fallback_model);
        if self.saw_parse_error {
            return TokenUsage::empty(UsageExtractionStatus::ParseError, model_id);
        }
        let Some(usage) = self.last_usage else {
            let status = if final_oversized_events > 0 {
                UsageExtractionStatus::TapLimitExceeded
            } else {
                UsageExtractionStatus::MissingUpstreamUsage
            };
            return TokenUsage::empty(status, model_id);
        };
        let status = if final_oversized_events > self.oversized_at_last_usage {
            UsageExtractionStatus::TapLimitExceeded
        } else if stream_completed {
            UsageExtractionStatus::Ok
        } else {
            UsageExtractionStatus::Partial
        };
        usage.normalize(model_id, status)
    }
}

#[derive(Debug)]
struct GeminiUsageTap {
    limits: UsageTapLimits,
    path_model_fallback: Option<String>,
    state: GeminiTapState,
}

impl GeminiUsageTap {
    fn new(limits: UsageTapLimits) -> Self {
        Self {
            limits,
            path_model_fallback: None,
            state: GeminiTapState::Inactive,
        }
    }
}

impl LlmUsageTap for GeminiUsageTap {
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool {
        self.path_model_fallback = extract_model_from_path(meta.request_path);
        match classify_response_body_mode(meta) {
            Some(ResponseBodyMode::Json) => {
                self.state = GeminiTapState::Json {
                    buf: BoundedJsonBuffer::new(self.limits.max_json_tap_bytes),
                };
                true
            }
            Some(ResponseBodyMode::Sse) => {
                self.state = GeminiTapState::Sse {
                    parser: SseParser::new(self.limits.max_sse_line_bytes),
                    acc: GeminiSseAccumulator::default(),
                };
                true
            }
            None => {
                self.state = GeminiTapState::Inactive;
                false
            }
        }
    }

    fn on_chunk(&mut self, decompressed_bytes: &[u8]) {
        match &mut self.state {
            GeminiTapState::Inactive => {}
            GeminiTapState::Json { buf } => buf.push(decompressed_bytes),
            GeminiTapState::Sse { parser, acc } => {
                parser.push(decompressed_bytes, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
            }
        }
    }

    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage {
        let fallback = self.path_model_fallback;
        match self.state {
            GeminiTapState::Inactive => {
                TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, fallback)
            }
            GeminiTapState::Json { buf } => {
                if buf.is_limit_exceeded() {
                    return TokenUsage::empty(UsageExtractionStatus::TapLimitExceeded, fallback);
                }
                if buf.is_empty() {
                    return TokenUsage::empty(
                        UsageExtractionStatus::MissingUpstreamUsage,
                        fallback,
                    );
                }
                let Ok(payload) = serde_json::from_slice::<GeminiJsonPayload>(buf.as_bytes())
                else {
                    return TokenUsage::empty(UsageExtractionStatus::ParseError, fallback);
                };

                let mut model_id: Option<String> = None;
                let mut last_usage: Option<GeminiRawUsage> = None;
                match payload {
                    GeminiJsonPayload::Single(item) => {
                        if let Some(m) = non_empty_string(item.model_version) {
                            model_id = Some(m);
                        }
                        if let Some(u) = item.usage_metadata {
                            if !u.is_empty() {
                                last_usage = Some(u);
                            }
                        }
                    }
                    GeminiJsonPayload::Array(items) => {
                        for item in items {
                            if let Some(m) = non_empty_string(item.model_version) {
                                model_id = Some(m);
                            }
                            if let Some(u) = item.usage_metadata {
                                if !u.is_empty() {
                                    last_usage = Some(u);
                                }
                            }
                        }
                    }
                }

                let model_id = model_id.or(fallback);
                let Some(usage) = last_usage else {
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
            GeminiTapState::Sse {
                mut parser,
                mut acc,
            } => {
                parser.finish(stream_completed, &mut |ev, skipped| {
                    acc.handle_event(ev, skipped);
                });
                let skipped = parser.oversized_lines_skipped();
                acc.finalize(fallback, stream_completed, skipped)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_model_fallback_from_gemini_and_vertex_paths() {
        assert_eq!(
            extract_model_from_path("/v1beta/models/gemini-2.5-pro:generateContent").as_deref(),
            Some("gemini-2.5-pro")
        );
        assert_eq!(
            extract_model_from_path(
                "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
            )
            .as_deref(),
            Some("gemini-2.5-flash")
        );
        assert_eq!(
            extract_model_from_path(
                "/v1/projects/demo/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
            )
            .as_deref(),
            Some("gemini-2.5-pro")
        );
        assert_eq!(
            extract_model_from_path(
                "/v1/projects/models/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
            )
            .as_deref(),
            Some("gemini-2.5-pro")
        );
        assert_eq!(extract_model_from_path("/v1/other"), None);
    }
}
