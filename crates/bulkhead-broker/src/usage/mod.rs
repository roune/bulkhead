//! Passive, zero-client-buffer LLM token usage extraction and bounded
//! streaming decompression (`RFC-006 §5`, `RFC-002 §3.3`).
//!
//! # Architecture
//! - [`PassiveUsageTee`] borrows raw upstream wire chunks into a bounded
//!   side-channel streaming decoder ([`ContentEncoding`]: `identity`, `gzip`,
//!   `br`, `deflate`) while forwarding original client-bound bytes untouched.
//! - Decompression-bomb guards ([`UsageTapLimits`]) enforce an `8 MiB`
//!   cumulative decompressed cap, a `100:1` ratio cap past `256 KiB`, a `16 KiB`
//!   scratch buffer, `512 KiB` SSE line resync, and `2 MiB` non-streaming JSON
//!   buffering so hostile or corrupt streams fail safely without OOM or client
//!   disruption.
//! - Canonical [`LlmUsageExtractor`] implementations normalize wire schemas for
//!   Anthropic Messages ([`AnthropicUsageExtractor`]), OpenAI Chat Completions
//!   ([`OpenAiChatUsageExtractor`]), OpenAI Responses
//!   ([`OpenAiResponsesUsageExtractor`]), and Google Gemini
//!   ([`GeminiUsageExtractor`]) to `bulkhead-core`'s inclusive `input_tokens` /
//!   `output_tokens` invariant.
//! - OpenAI Chat `stream_options.include_usage` defaults to passive-only
//!   ([`OpenAiStreamUsagePolicy::default`] sets
//!   `inject_openai_stream_usage = false`).

mod anthropic;
mod common;
mod decoder;
mod gemini;
mod limits;
mod openai;
mod sse;
mod tee;

use bulkhead_core::{
    LlmUsageExtractor, LlmUsageTap, TokenUsage, UsageExtractionStatus, UsageFormat,
    UsageResponseMeta,
};

pub use anthropic::AnthropicUsageExtractor;
pub use decoder::ContentEncoding;
pub use gemini::GeminiUsageExtractor;
pub use limits::{
    DECODE_SCRATCH_BYTES, DEFAULT_MAX_BUFFERED_SCAN_BYTES, MAX_COMPRESSION_RATIO,
    MAX_CONFIGURABLE_DECOMPRESSED_TAP_BYTES, MAX_DECOMPRESSED_TAP_BYTES, MAX_JSON_TAP_BYTES,
    MAX_SSE_LINE_BYTES, MIN_CONFIGURABLE_DECOMPRESSED_TAP_BYTES, RATIO_CHECK_THRESHOLD_BYTES,
    UsageLimitsError, UsageTapLimits,
};
pub use openai::{
    OpenAiChatUsageExtractor, OpenAiRequestMeta, OpenAiResponsesUsageExtractor,
    OpenAiStreamUsagePolicy, maybe_inject_openai_stream_usage,
};
pub use tee::{PassiveTeeReader, PassiveTeeWriter, PassiveUsageTee};

/// No-op [`LlmUsageExtractor`] for routes configured with [`UsageFormat::None`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopUsageExtractor;

#[derive(Debug)]
struct NoopUsageTap;

impl LlmUsageTap for NoopUsageTap {
    fn on_headers(&mut self, _meta: &UsageResponseMeta<'_>) -> bool {
        false
    }

    fn on_chunk(&mut self, _decompressed_bytes: &[u8]) {}

    fn finish(self: Box<Self>, _stream_completed: bool) -> TokenUsage {
        TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None)
    }
}

impl LlmUsageExtractor for NoopUsageExtractor {
    fn format(&self) -> UsageFormat {
        UsageFormat::None
    }

    fn new_tap(&self) -> Box<dyn LlmUsageTap> {
        Box::new(NoopUsageTap)
    }
}

/// Returns a boxed canonical [`LlmUsageExtractor`] matching `format` with
/// default RFC-006 §5.3 safety limits.
#[must_use]
pub fn extractor_for_format(format: UsageFormat) -> Box<dyn LlmUsageExtractor> {
    extractor_for_format_with_limits(format, UsageTapLimits::default())
}

/// Returns a boxed canonical [`LlmUsageExtractor`] matching `format` with
/// explicit [`UsageTapLimits`].
#[must_use]
pub fn extractor_for_format_with_limits(
    format: UsageFormat,
    limits: UsageTapLimits,
) -> Box<dyn LlmUsageExtractor> {
    match format {
        UsageFormat::None => Box::new(NoopUsageExtractor),
        UsageFormat::AnthropicMessages => Box::new(AnthropicUsageExtractor::with_limits(limits)),
        UsageFormat::OpenAiChat => Box::new(OpenAiChatUsageExtractor::with_limits(limits)),
        UsageFormat::OpenAiResponses => {
            Box::new(OpenAiResponsesUsageExtractor::with_limits(limits))
        }
        UsageFormat::GoogleGemini => Box::new(GeminiUsageExtractor::with_limits(limits)),
    }
}
