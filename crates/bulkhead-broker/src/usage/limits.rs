//! Safety bounds for passive side-channel LLM usage extraction (RFC-006 §5.3, §3.1).
//!
//! Every constant and validated limit here ensures hostile, corrupt, or
//! decompression-bomb upstream responses fail safely on the side-channel tap
//! without OOMing the broker or stalling raw wire pass-through to the client.

use thiserror::Error;

/// Default maximum cumulative decompressed bytes inspected per response (`8 MiB`).
pub const MAX_DECOMPRESSED_TAP_BYTES: usize = 8 * 1024 * 1024;

/// Minimum policy-configurable `max_decompressed_tap_bytes` (`256 KiB`, RFC-006 §3.1).
pub const MIN_CONFIGURABLE_DECOMPRESSED_TAP_BYTES: usize = 256 * 1024;

/// Maximum policy-configurable `max_decompressed_tap_bytes` (`64 MiB`, RFC-006 §3.1).
pub const MAX_CONFIGURABLE_DECOMPRESSED_TAP_BYTES: usize = 64 * 1024 * 1024;

/// Maximum cumulative decompression expansion ratio (`100:1`) enforced once
/// decompressed output exceeds [`RATIO_CHECK_THRESHOLD_BYTES`].
pub const MAX_COMPRESSION_RATIO: u64 = 100;

/// Cumulative decompressed byte threshold (`256 KiB`) after which
/// [`MAX_COMPRESSION_RATIO`] is enforced to terminate decompression bombs early.
pub const RATIO_CHECK_THRESHOLD_BYTES: usize = 256 * 1024;

/// Fixed per-tap decompression scratch buffer size (`16 KiB`).
pub const DECODE_SCRATCH_BYTES: usize = 16 * 1024;

/// Maximum buffered SSE line / event payload size (`512 KiB`).
///
/// Oversized non-usage delta lines are discarded up to the next newline so
/// trailing usage events in the same SSE stream still parse cleanly.
pub const MAX_SSE_LINE_BYTES: usize = 512 * 1024;

/// Maximum buffered decompressed bytes for non-streaming `application/json`
/// responses (`2 MiB`).
pub const MAX_JSON_TAP_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum request body size eligible for opt-in OpenAI Chat
/// `stream_options.include_usage` injection (`256 KiB`, RFC-006 §3.1 / §5.2).
pub const DEFAULT_MAX_BUFFERED_SCAN_BYTES: usize = 256 * 1024;

/// Error returned when constructing invalid [`UsageTapLimits`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsageLimitsError {
    /// Configured `max_decompressed_tap_bytes` fell outside the policy-allowed
    /// `256 KiB..=64 MiB` range.
    #[error(
        "max_decompressed_tap_bytes ({value}) must be within {MIN_CONFIGURABLE_DECOMPRESSED_TAP_BYTES}..={MAX_CONFIGURABLE_DECOMPRESSED_TAP_BYTES}"
    )]
    DecompressedCapOutOfRange {
        /// Rejected value.
        value: usize,
    },

    /// Configured limit must be strictly positive.
    #[error("{field} must be >= 1")]
    MustBePositive {
        /// Field name.
        field: &'static str,
    },
}

/// Runtime safety limits governing passive side-channel decompression and
/// incremental parsing for a single HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageTapLimits {
    /// Maximum cumulative decompressed bytes inspected per response.
    pub max_decompressed_tap_bytes: usize,
    /// Maximum cumulative decompression ratio (`decompressed / compressed`)
    /// enforced once decompressed bytes exceed `ratio_check_threshold_bytes`.
    pub max_compression_ratio: u64,
    /// Minimum cumulative decompressed bytes before enforcing `max_compression_ratio`.
    pub ratio_check_threshold_bytes: usize,
    /// Fixed scratch buffer size used by streaming decompressors.
    pub decode_scratch_bytes: usize,
    /// Maximum single SSE line / event payload size before discarding and resyncing.
    pub max_sse_line_bytes: usize,
    /// Maximum buffered bytes for non-streaming `application/json` payloads.
    pub max_json_tap_bytes: usize,
}

impl Default for UsageTapLimits {
    fn default() -> Self {
        Self {
            max_decompressed_tap_bytes: MAX_DECOMPRESSED_TAP_BYTES,
            max_compression_ratio: MAX_COMPRESSION_RATIO,
            ratio_check_threshold_bytes: RATIO_CHECK_THRESHOLD_BYTES,
            decode_scratch_bytes: DECODE_SCRATCH_BYTES,
            max_sse_line_bytes: MAX_SSE_LINE_BYTES,
            max_json_tap_bytes: MAX_JSON_TAP_BYTES,
        }
    }
}

impl UsageTapLimits {
    /// Constructs policy-validated limits with a custom `max_decompressed_tap_bytes`
    /// clamped within RFC-006 §3.1's `256 KiB..=64 MiB` bounds.
    pub fn with_decompressed_cap(
        max_decompressed_tap_bytes: usize,
    ) -> Result<Self, UsageLimitsError> {
        if !(MIN_CONFIGURABLE_DECOMPRESSED_TAP_BYTES..=MAX_CONFIGURABLE_DECOMPRESSED_TAP_BYTES)
            .contains(&max_decompressed_tap_bytes)
        {
            return Err(UsageLimitsError::DecompressedCapOutOfRange {
                value: max_decompressed_tap_bytes,
            });
        }
        Ok(Self {
            max_decompressed_tap_bytes,
            ..Self::default()
        })
    }

    /// Validates that all fields are nonzero and internally consistent.
    pub fn validate(&self) -> Result<(), UsageLimitsError> {
        if self.max_decompressed_tap_bytes == 0 {
            return Err(UsageLimitsError::MustBePositive {
                field: "max_decompressed_tap_bytes",
            });
        }
        if self.max_compression_ratio == 0 {
            return Err(UsageLimitsError::MustBePositive {
                field: "max_compression_ratio",
            });
        }
        if self.decode_scratch_bytes == 0 {
            return Err(UsageLimitsError::MustBePositive {
                field: "decode_scratch_bytes",
            });
        }
        if self.max_sse_line_bytes == 0 {
            return Err(UsageLimitsError::MustBePositive {
                field: "max_sse_line_bytes",
            });
        }
        if self.max_json_tap_bytes == 0 {
            return Err(UsageLimitsError::MustBePositive {
                field: "max_json_tap_bytes",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_match_rfc006_constants() {
        let limits = UsageTapLimits::default();
        assert_eq!(limits.max_decompressed_tap_bytes, 8 * 1024 * 1024);
        assert_eq!(limits.max_compression_ratio, 100);
        assert_eq!(limits.ratio_check_threshold_bytes, 256 * 1024);
        assert_eq!(limits.decode_scratch_bytes, 16 * 1024);
        assert_eq!(limits.max_sse_line_bytes, 512 * 1024);
        assert_eq!(limits.max_json_tap_bytes, 2 * 1024 * 1024);
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn configurable_decompressed_cap_enforces_rfc006_bounds() {
        assert!(UsageTapLimits::with_decompressed_cap(256 * 1024).is_ok());
        assert!(UsageTapLimits::with_decompressed_cap(64 * 1024 * 1024).is_ok());
        assert!(UsageTapLimits::with_decompressed_cap(256 * 1024 - 1).is_err());
        assert!(UsageTapLimits::with_decompressed_cap(64 * 1024 * 1024 + 1).is_err());
    }
}
