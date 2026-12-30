//! Passive, zero-client-buffer wire-chunk teeing abstraction (RFC-006 §5.3).
//!
//! [`PassiveUsageTee`] borrows raw upstream wire bytes into a bounded
//! side-channel streaming decoder and [`bulkhead_core::LlmUsageTap`] while
//! forwarding the original client-bound bytes untouched (preserving
//! `Content-Encoding`, `Content-Length`, trailers, and byte-exact framing).

use std::io::{self, Read, Write};

use bulkhead_core::{LlmUsageExtractor, TokenUsage, UsageExtractionStatus, UsageResponseMeta};

use super::decoder::{BoundedStreamDecoder, ContentEncoding};
use super::limits::UsageTapLimits;

/// Passive side-channel wire-chunk tee for a single upstream HTTP response.
///
/// Designed for direct integration into streaming HTTP proxy bodies (such as
/// `CancellableMeteredBody::poll_frame`): call [`Self::observe_wire_chunk`] or
/// [`Self::tee_chunk`] on every raw upstream body frame and call
/// [`Self::finish`] once the stream completes or aborts.
#[derive(Debug)]
pub struct PassiveUsageTee {
    decoder: BoundedStreamDecoder,
}

impl PassiveUsageTee {
    /// Initializes a passive usage tee for an upstream response using default
    /// RFC-006 §5.3 safety limits.
    pub fn new(extractor: &dyn LlmUsageExtractor, meta: &UsageResponseMeta<'_>) -> Self {
        Self::with_limits(extractor, meta, UsageTapLimits::default())
    }

    /// Initializes a passive usage tee with explicit [`UsageTapLimits`].
    ///
    /// Note: `limits` governs the side-channel streaming decompressor bounds
    /// (`max_decompressed_tap_bytes`, `max_compression_ratio`,
    /// `ratio_check_threshold_bytes`, `decode_scratch_bytes`). To also apply
    /// custom SSE line or JSON buffer limits inside the provider tap, construct
    /// `extractor` with the same `limits` (e.g. via
    /// [`super::extractor_for_format_with_limits`]).
    pub fn with_limits(
        extractor: &dyn LlmUsageExtractor,
        meta: &UsageResponseMeta<'_>,
        limits: UsageTapLimits,
    ) -> Self {
        let mut tap = extractor.new_tap();
        let wants_body = tap.on_headers(meta);
        if !wants_body {
            let mut usage = tap.finish(false);
            if usage.validate().is_err() {
                usage = TokenUsage::empty(UsageExtractionStatus::ParseError, usage.model_id);
            }
            return Self {
                decoder: BoundedStreamDecoder::disabled(usage, None),
            };
        }

        let encoding = match ContentEncoding::parse_header(meta.content_encoding) {
            Ok(enc) => enc,
            Err(status) => {
                // Preserve any header-derived metadata (e.g., Gemini path model_id)
                // while immediately disabling side-channel decompression.
                let mut usage = tap.finish(false);
                usage.status = status;
                if usage.validate().is_err() {
                    usage = TokenUsage::empty(status, usage.model_id);
                }
                return Self {
                    decoder: BoundedStreamDecoder::disabled(usage, Some(status)),
                };
            }
        };

        Self {
            decoder: BoundedStreamDecoder::new(encoding, tap, limits),
        }
    }

    /// Passively observes `chunk` on the side-channel tap and returns `chunk`
    /// untouched by value for zero-buffer client forwarding.
    #[inline]
    pub fn tee_chunk<C: AsRef<[u8]>>(&mut self, chunk: C) -> C {
        self.observe_wire_chunk(chunk.as_ref());
        chunk
    }

    /// Passively observes raw upstream wire bytes without modifying or
    /// buffering them for the client.
    ///
    /// Side-channel decompression errors and bomb limits are isolated here and
    /// never propagate to client forwarding.
    #[inline]
    pub fn observe_wire_chunk(&mut self, raw_wire_bytes: &[u8]) {
        self.decoder.observe_wire_chunk(raw_wire_bytes);
    }

    /// Returns `true` if the side-channel decoder is still actively inspecting
    /// chunks (`false` once disabled by headers, unsupported encoding, parse
    /// failure, or a safety-limit trip).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.decoder.is_active()
    }

    /// Total raw upstream wire bytes observed across all chunks.
    #[must_use]
    pub const fn wire_bytes_seen(&self) -> u64 {
        self.decoder.wire_bytes_seen()
    }

    /// Total decompressed bytes inspected by the side-channel tap.
    #[must_use]
    pub const fn decompressed_bytes_seen(&self) -> u64 {
        self.decoder.decompressed_bytes_seen()
    }

    /// Returns the latched terminal status if the side-channel decoder disabled
    /// itself early (e.g., `UnsupportedEncoding`, `TapLimitExceeded`, or
    /// compressed-stream `ParseError`).
    #[must_use]
    pub const fn latched_status(&self) -> Option<UsageExtractionStatus> {
        self.decoder.latched_status()
    }

    /// Finalizes extraction when the response stream finishes (`stream_completed = true`)
    /// or is aborted/cancelled mid-stream (`stream_completed = false`).
    #[must_use]
    pub fn finish(self, stream_completed: bool) -> TokenUsage {
        self.decoder.finish(stream_completed)
    }
}

/// [`Write`] adapter forwarding raw bytes directly to `inner` untouched while
/// passively teeing written bytes into a [`PassiveUsageTee`].
#[derive(Debug)]
pub struct PassiveTeeWriter<W> {
    inner: W,
    tee: PassiveUsageTee,
}

impl<W> PassiveTeeWriter<W> {
    /// Wraps `inner` with a passive usage tee.
    pub fn new(inner: W, tee: PassiveUsageTee) -> Self {
        Self { inner, tee }
    }

    /// Borrows the underlying writer.
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Borrows the passive usage tee.
    pub const fn tee(&self) -> &PassiveUsageTee {
        &self.tee
    }

    /// Consumes the adapter, finalizing usage extraction and returning the
    /// untouched inner writer alongside the extracted [`TokenUsage`].
    pub fn finish(self, stream_completed: bool) -> (W, TokenUsage) {
        let usage = self.tee.finish(stream_completed);
        (self.inner, usage)
    }
}

impl<W: Write> Write for PassiveTeeWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.tee.observe_wire_chunk(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// [`Read`] adapter passing raw bytes directly from `inner` untouched while
/// passively teeing read bytes into a [`PassiveUsageTee`].
#[derive(Debug)]
pub struct PassiveTeeReader<R> {
    inner: R,
    tee: PassiveUsageTee,
}

impl<R> PassiveTeeReader<R> {
    /// Wraps `inner` with a passive usage tee.
    pub fn new(inner: R, tee: PassiveUsageTee) -> Self {
        Self { inner, tee }
    }

    /// Borrows the underlying reader.
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Borrows the passive usage tee.
    pub const fn tee(&self) -> &PassiveUsageTee {
        &self.tee
    }

    /// Consumes the adapter, finalizing usage extraction and returning the
    /// inner reader alongside the extracted [`TokenUsage`].
    pub fn finish(self, stream_completed: bool) -> (R, TokenUsage) {
        let usage = self.tee.finish(stream_completed);
        (self.inner, usage)
    }
}

impl<R: Read> Read for PassiveTeeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.tee.observe_wire_chunk(&buf[..n]);
        }
        Ok(n)
    }
}
