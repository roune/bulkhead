//! Canonical LLM token usage types and passive extraction contracts (RFC-006 §5).
//!
//! Enforces one provider-neutral normalization invariant so cached and
//! reasoning tokens are never double-counted across Anthropic, OpenAI, Gemini,
//! or internal gateways:
//! - `input_tokens` is **inclusive** of `cache_read_tokens` and `cache_write_tokens`.
//! - `output_tokens` is **inclusive** of `reasoning_tokens`.
//! - `total_tokens() == input_tokens + output_tokens`.

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::CoreError;

/// Declarative provider wire format used by [`crate::LlmUsageExtractor`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageFormat {
    /// Route does not carry LLM usage payloads.
    #[default]
    None,
    /// Anthropic Messages API (`/v1/messages`).
    AnthropicMessages,
    /// OpenAI Chat Completions API (`/v1/chat/completions`).
    #[serde(rename = "openai_chat")]
    OpenAiChat,
    /// OpenAI Responses API (`/v1/responses`).
    #[serde(rename = "openai_responses")]
    OpenAiResponses,
    /// Google Gemini `generateContent` / `streamGenerateContent?alt=sse`.
    GoogleGemini,
}

/// Outcome of passive side-channel LLM token extraction (RFC-006 §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageExtractionStatus {
    /// Complete canonical token usage extracted cleanly.
    Ok,
    /// Stream ended early after partial usage (e.g., Anthropic `message_start`
    /// without terminal `message_delta`).
    Partial,
    /// Upstream omitted usage metadata (e.g., OpenAI Chat SSE without
    /// `stream_options.include_usage`).
    MissingUpstreamUsage,
    /// Response used an unsupported or stacked `Content-Encoding`.
    UnsupportedEncoding,
    /// Side-channel tap hit a decompression-bomb or byte/line safety cap.
    TapLimitExceeded,
    /// Malformed JSON or SSE payload on the side-channel tap.
    ParseError,
}

/// Zero-copy HTTP response metadata passed to [`crate::LlmUsageTap::on_headers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageResponseMeta<'a> {
    /// Upstream HTTP status code.
    pub status_code: u16,
    /// Raw `Content-Type` header value, if present.
    pub content_type: Option<&'a str>,
    /// Raw `Content-Encoding` header value, if present.
    pub content_encoding: Option<&'a str>,
    /// Canonical request path (used e.g. as Gemini model fallback).
    pub request_path: &'a str,
}

/// Canonical normalized LLM token usage for a single inference request
/// (RFC-006 §5.1).
///
/// Deserialization validates canonical subset invariants so corrupted payloads
/// cannot violate `cache_read_tokens + cache_write_tokens <= input_tokens` or
/// `reasoning_tokens <= output_tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenUsage {
    /// Total effective prompt tokens (inclusive of cache read & write subsets).
    pub input_tokens: u64,
    /// Total generated tokens (inclusive of reasoning tokens).
    pub output_tokens: u64,
    /// Prompt tokens served from provider cache (subset of `input_tokens`).
    pub cache_read_tokens: u64,
    /// Prompt tokens written to provider cache (subset of `input_tokens`).
    pub cache_write_tokens: u64,
    /// Reasoning/thinking output tokens (subset of `output_tokens`).
    pub reasoning_tokens: u64,
    /// Provider-reported model identifier, if observed on the wire.
    pub model_id: Option<String>,
    /// Extraction completeness / failure status.
    pub status: UsageExtractionStatus,
}

#[derive(Deserialize)]
struct RawTokenUsage {
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
    model_id: Option<String>,
    status: UsageExtractionStatus,
}

impl<'de> Deserialize<'de> for TokenUsage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawTokenUsage::deserialize(deserializer)?;
        let usage = Self {
            input_tokens: raw.input_tokens,
            output_tokens: raw.output_tokens,
            cache_read_tokens: raw.cache_read_tokens,
            cache_write_tokens: raw.cache_write_tokens,
            reasoning_tokens: raw.reasoning_tokens,
            model_id: raw.model_id,
            status: raw.status,
        };
        usage.validate().map_err(serde::de::Error::custom)?;
        Ok(usage)
    }
}

impl TokenUsage {
    /// Creates a zero-token record with the given extraction status.
    #[must_use]
    pub fn empty(status: UsageExtractionStatus, model_id: Option<String>) -> Self {
        Self {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            model_id,
            status,
        }
    }

    /// Total effective tokens (`input_tokens + output_tokens`).
    #[must_use]
    pub const fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Prompt tokens that were neither read from nor written to cache.
    #[must_use]
    pub const fn uncached_input_tokens(&self) -> u64 {
        self.input_tokens.saturating_sub(
            self.cache_read_tokens
                .saturating_add(self.cache_write_tokens),
        )
    }

    /// Policy-configurable budget-chargeable input tokens (RFC-006 §4.1).
    ///
    /// Computes `uncached_input + (cache_write if flag) + (cache_read if flag)`
    /// while preserving canonical raw counters untouched.
    #[must_use]
    pub const fn chargeable_input_tokens(
        &self,
        include_cache_read: bool,
        include_cache_write: bool,
    ) -> u64 {
        let mut charged = self.uncached_input_tokens();
        if include_cache_write {
            charged = charged.saturating_add(self.cache_write_tokens);
        }
        if include_cache_read {
            charged = charged.saturating_add(self.cache_read_tokens);
        }
        charged
    }

    /// Returns `true` when cache and reasoning subsets do not overflow and do
    /// not exceed their respective inclusive totals.
    #[must_use]
    pub const fn is_canonical_valid(&self) -> bool {
        match self.cache_read_tokens.checked_add(self.cache_write_tokens) {
            Some(cache_total) => {
                cache_total <= self.input_tokens && self.reasoning_tokens <= self.output_tokens
            }
            None => false,
        }
    }

    /// Validates the canonical subset invariants, returning [`CoreError::InvalidTokenUsage`]
    /// on violation.
    pub fn validate(&self) -> Result<(), CoreError> {
        let Some(cache_total) = self.cache_read_tokens.checked_add(self.cache_write_tokens) else {
            return Err(CoreError::InvalidTokenUsage(
                "cache_read_tokens + cache_write_tokens overflows u64",
            ));
        };
        if cache_total > self.input_tokens {
            return Err(CoreError::InvalidTokenUsage(
                "cache_read_tokens + cache_write_tokens exceeds input_tokens",
            ));
        }
        if self.reasoning_tokens > self.output_tokens {
            return Err(CoreError::InvalidTokenUsage(
                "reasoning_tokens exceeds output_tokens",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_format_and_status_wire_strings_match_rfc006() {
        assert_eq!(
            serde_json::to_string(&UsageFormat::None).unwrap(),
            "\"none\""
        );
        assert_eq!(
            serde_json::to_string(&UsageFormat::AnthropicMessages).unwrap(),
            "\"anthropic_messages\""
        );
        assert_eq!(
            serde_json::to_string(&UsageFormat::OpenAiChat).unwrap(),
            "\"openai_chat\""
        );
        assert_eq!(
            serde_json::to_string(&UsageFormat::OpenAiResponses).unwrap(),
            "\"openai_responses\""
        );
        assert_eq!(
            serde_json::to_string(&UsageFormat::GoogleGemini).unwrap(),
            "\"google_gemini\""
        );

        assert_eq!(
            serde_json::from_str::<UsageFormat>("\"openai_chat\"").unwrap(),
            UsageFormat::OpenAiChat
        );
        assert_eq!(
            serde_json::from_str::<UsageFormat>("\"openai_responses\"").unwrap(),
            UsageFormat::OpenAiResponses
        );
        assert!(serde_json::from_str::<UsageFormat>("\"open_ai_chat\"").is_err());

        assert_eq!(
            serde_json::to_string(&UsageExtractionStatus::MissingUpstreamUsage).unwrap(),
            "\"missing_upstream_usage\""
        );
        assert_eq!(
            serde_json::to_string(&UsageExtractionStatus::TapLimitExceeded).unwrap(),
            "\"tap_limit_exceeded\""
        );
    }

    #[test]
    fn canonical_token_usage_accounting_and_validation() {
        // Matches RFC-006 §7.3 summary example: in=173_510 (cache_r=118_400, cache_w=12_300), out=6_140.
        let usage = TokenUsage {
            input_tokens: 173_510,
            output_tokens: 6_140,
            cache_read_tokens: 118_400,
            cache_write_tokens: 12_300,
            reasoning_tokens: 1_200,
            model_id: Some("claude-sonnet-4-5".to_owned()),
            status: UsageExtractionStatus::Ok,
        };

        assert!(usage.is_canonical_valid());
        assert!(usage.validate().is_ok());
        assert_eq!(usage.total_tokens(), 179_650);
        assert_eq!(usage.uncached_input_tokens(), 42_810);

        // Default RFC-006 §3.1 flags: include_cache_read=false, include_cache_write=true.
        assert_eq!(usage.chargeable_input_tokens(false, true), 55_110);
        assert_eq!(usage.chargeable_input_tokens(false, false), 42_810);
        assert_eq!(usage.chargeable_input_tokens(true, true), 173_510);

        let json = serde_json::to_string(&usage).unwrap();
        let back: TokenUsage = serde_json::from_str(&json).unwrap();
        assert_eq!(back, usage);
    }

    #[test]
    fn rejects_invalid_and_overflowing_subset_totals_including_on_deserialize() {
        let bad_cache = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            cache_read_tokens: 60,
            cache_write_tokens: 50,
            reasoning_tokens: 0,
            model_id: None,
            status: UsageExtractionStatus::Ok,
        };
        assert!(!bad_cache.is_canonical_valid());
        assert!(bad_cache.validate().is_err());
        let bad_json = serde_json::to_string(&bad_cache).unwrap();
        assert!(serde_json::from_str::<TokenUsage>(&bad_json).is_err());

        let overflow_cache = TokenUsage {
            input_tokens: u64::MAX,
            output_tokens: 10,
            cache_read_tokens: u64::MAX,
            cache_write_tokens: u64::MAX,
            reasoning_tokens: 0,
            model_id: None,
            status: UsageExtractionStatus::Ok,
        };
        assert!(!overflow_cache.is_canonical_valid());
        assert!(overflow_cache.validate().is_err());
        let overflow_json = serde_json::to_string(&overflow_cache).unwrap();
        assert!(serde_json::from_str::<TokenUsage>(&overflow_json).is_err());

        let bad_reasoning = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 51,
            model_id: None,
            status: UsageExtractionStatus::Ok,
        };
        assert!(!bad_reasoning.is_canonical_valid());
        assert!(bad_reasoning.validate().is_err());
        let bad_reason_json = serde_json::to_string(&bad_reasoning).unwrap();
        assert!(serde_json::from_str::<TokenUsage>(&bad_reason_json).is_err());
    }
}
