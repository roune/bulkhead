//! Bounded side-channel streaming decompression (`identity`, `gzip`, `br`,
//! `deflate`) with decompression-bomb protection (RFC-006 §5.3, RFC-002 §3.3).
//!
//! Uses pure-Rust `flate2` (`miniz_oxide` backend) and `brotli-decompressor`
//! with fixed scratch buffers and a memory-bounded Brotli `Allocator<u8>`, enforcing:
//! - `MAX_DECOMPRESSED_TAP_BYTES` (`8 MiB` default cumulative cap)
//! - `MAX_COMPRESSION_RATIO` (`100:1` once decompressed output exceeds `256 KiB`)
//! - Strict Brotli ring-buffer allocation cap + `LARGE_WINDOW = 0` (blocking
//!   crafted `WBITS = 24..30` / `MLEN = 16 MiB` pre-output OOM bombs)
//! - Compressed input cap (`2 * max_decompressed_tap_bytes`) blocking
//!   zero-output compressed CPU-DoS streams
//! - `32 KiB` gzip member header cap
//! - Immediate `UnsupportedEncoding` latch on stacked/chained encodings (e.g.,
//!   `gzip, br`) or unknown tokens (including `zstd`, intentionally omitted in
//!   v0.1 to avoid C `zstd-sys` per RFC-002 §2.1).
//!
//! Any limit violation or corrupt compressed stream immediately drops the
//! internal decompressor state, finalizes/freezes the side-channel tap, and
//! transitions into a single-branch no-op `Disabled` state so client wire
//! forwarding is never stalled or broken.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use brotli_decompressor::writer::{DecompressorWriterCustomAlloc, StandardAlloc};
use brotli_decompressor::{Allocator, BrotliDecoderParameter, SliceWrapper};
use bulkhead_core::{LlmUsageTap, TokenUsage, UsageExtractionStatus};
use flate2::write::{MultiGzDecoder, ZlibDecoder};

use super::limits::UsageTapLimits;

/// Maximum input slice fed per decoder step so decompression bombs buried at
/// the front of a large incoming wire chunk trip the ratio guard early.
const INPUT_FEED_SLICE_BYTES: usize = 4 * 1024;

/// Maximum bytes accepted while parsing a single gzip member header (preventing
/// oversized `FEXTRA`/`FNAME`/`FCOMMENT` headers before decompression starts).
const MAX_GZIP_HEADER_BYTES: usize = 32 * 1024;

/// Maximum standard RFC 7932 Brotli sliding window size (`2^24 = 16 MiB`).
const MAX_RFC7932_BROTLI_WINDOW_BYTES: usize = 16 * 1024 * 1024;

/// Slack added to the Brotli single-allocation cap to accommodate Brotli's
/// ring-buffer allocation tail slack (`~566 B`) and small metadata buffers.
const BROTLI_ALLOC_SLACK_BYTES: usize = 64 * 1024;

/// Supported single-layer HTTP `Content-Encoding` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// Uncompressed payload (missing header, empty header, or `identity`).
    Identity,
    /// RFC 1952 `gzip` (also accepts legacy `x-gzip` alias per RFC 9110 §8.4.1.3).
    Gzip,
    /// RFC 7932 Brotli (`br`).
    Brotli,
    /// RFC 9110 §8.4.2 zlib-wrapped `deflate`.
    Deflate,
}

impl ContentEncoding {
    /// Parses a raw HTTP `Content-Encoding` header value.
    ///
    /// Stacked/chained encodings (e.g. `"gzip, br"`, `"gzip, gzip"`) and
    /// unknown encoding tokens return `Err(UsageExtractionStatus::UnsupportedEncoding)`.
    pub fn parse_header(header: Option<&str>) -> Result<Self, UsageExtractionStatus> {
        let Some(raw) = header else {
            return Ok(Self::Identity);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::Identity);
        }
        // RFC-006 §5.3: reject any stacked/chained encoding list immediately.
        if trimmed.contains(',') {
            return Err(UsageExtractionStatus::UnsupportedEncoding);
        }
        if trimmed.eq_ignore_ascii_case("identity") {
            Ok(Self::Identity)
        } else if trimmed.eq_ignore_ascii_case("gzip") || trimmed.eq_ignore_ascii_case("x-gzip") {
            Ok(Self::Gzip)
        } else if trimmed.eq_ignore_ascii_case("br") {
            Ok(Self::Brotli)
        } else if trimmed.eq_ignore_ascii_case("deflate") {
            Ok(Self::Deflate)
        } else {
            Err(UsageExtractionStatus::UnsupportedEncoding)
        }
    }
}

/// Marker error returned by [`BoundedTapSink::write`] to distinguish a safety
/// bound trip from corrupt compressed data (`InvalidData`).
#[derive(Debug)]
struct LimitExceededError;

impl fmt::Display for LimitExceededError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("side-channel decompression limit exceeded")
    }
}

impl std::error::Error for LimitExceededError {}

fn is_limit_error(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<LimitExceededError>())
}

/// Memory-bounded `Allocator<u8>` for `brotli-decompressor`.
///
/// Prevents crafted small Brotli headers (`WBITS = 24..30`, `MLEN = 16 MiB`)
/// from allocating 16 MiB–1 GiB ring buffers before emitting a single byte to
/// [`BoundedTapSink`]. When an allocation would exceed `max_single_alloc` or
/// `max_live_bytes`, returns an empty cell (triggering Brotli's clean fallible
/// `BROTLI_DECODER_ERROR_ALLOC_RING_BUFFER_*` error path) and latches
/// `tripped` so the decoder classifies the failure as `TapLimitExceeded`.
struct BoundedBrotliAlloc {
    inner: StandardAlloc,
    live_bytes: usize,
    max_single_alloc: usize,
    max_live_bytes: usize,
    tripped: Arc<AtomicBool>,
}

impl BoundedBrotliAlloc {
    fn compute_max_single_alloc(limits: UsageTapLimits) -> usize {
        // Under the default 8 MiB cap this stays 8 MiB + 64 KiB (blocking 16 MiB
        // WBITS=24 bombs); if policy explicitly raises max_decompressed_tap_bytes
        // to 16..=64 MiB, standard RFC 7932 windows up to 16 MiB are allowed.
        limits
            .max_decompressed_tap_bytes
            .min(MAX_RFC7932_BROTLI_WINDOW_BYTES)
            .saturating_add(BROTLI_ALLOC_SLACK_BYTES)
    }

    fn new(limits: UsageTapLimits, scratch: usize, tripped: Arc<AtomicBool>) -> Self {
        let max_single_alloc = Self::compute_max_single_alloc(limits);
        // Allow transient 2x peak while Brotli copies from an old ring buffer
        // to a doubled ring buffer before freeing the old allocation.
        let max_live_bytes = max_single_alloc.saturating_mul(2).saturating_add(scratch);
        Self {
            inner: StandardAlloc::default(),
            live_bytes: 0,
            max_single_alloc,
            max_live_bytes,
            tripped,
        }
    }
}

impl Allocator<u8> for BoundedBrotliAlloc {
    type AllocatedMemory = <StandardAlloc as Allocator<u8>>::AllocatedMemory;

    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        if len == 0 {
            return Self::AllocatedMemory::default();
        }
        let next_live = self.live_bytes.saturating_add(len);
        if len > self.max_single_alloc || next_live > self.max_live_bytes {
            self.tripped.store(true, Ordering::Release);
            return Self::AllocatedMemory::default();
        }
        let mem = self.inner.alloc_cell(len);
        self.live_bytes = self.live_bytes.saturating_add(mem.slice().len());
        mem
    }

    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let freed = data.slice().len();
        self.live_bytes = self.live_bytes.saturating_sub(freed);
        self.inner.free_cell(data);
    }
}

type BoundedBrotliDecompressor = DecompressorWriterCustomAlloc<
    BoundedTapSink,
    <StandardAlloc as Allocator<u8>>::AllocatedMemory,
    BoundedBrotliAlloc,
    StandardAlloc,
    StandardAlloc,
>;

fn new_bounded_brotli(
    sink: BoundedTapSink,
    limits: UsageTapLimits,
) -> (BoundedBrotliDecompressor, Arc<AtomicBool>) {
    let max_single_alloc = BoundedBrotliAlloc::compute_max_single_alloc(limits);
    // Always clamp scratch within `1..=max_single_alloc` so `output_buf` can
    // never fail allocation into a 0-byte slice (which would cause
    // `DecompressorWriterCustomIo` to spin on `NeedsMoreOutput` with `avail_out == 0`).
    let scratch = limits.decode_scratch_bytes.clamp(1, max_single_alloc);
    let tripped = Arc::new(AtomicBool::new(false));
    let mut alloc_u8 = BoundedBrotliAlloc::new(limits, scratch, Arc::clone(&tripped));
    let output_buf = alloc_u8.alloc_cell(scratch);
    let mut decoder = DecompressorWriterCustomAlloc::new(
        sink,
        output_buf,
        alloc_u8,
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    // Disable non-RFC-7932 large-window Brotli (> 16 MiB windows up to 1 GiB).
    let _ = decoder.set_parameter(BrotliDecoderParameter::BROTLI_DECODER_PARAM_LARGE_WINDOW, 0);
    (decoder, tripped)
}

/// Bounded [`Write`] sink feeding already-decompressed slices directly into an
/// [`LlmUsageTap`] while enforcing cumulative byte, compressed-input, and
/// expansion-ratio caps.
struct BoundedTapSink {
    tap: Option<Box<dyn LlmUsageTap>>,
    limits: UsageTapLimits,
    enforce_ratio: bool,
    wire_bytes_fed: u64,
    decompressed_bytes: u64,
    limit_tripped: bool,
}

impl BoundedTapSink {
    fn new(tap: Box<dyn LlmUsageTap>, limits: UsageTapLimits, enforce_ratio: bool) -> Self {
        Self {
            tap: Some(tap),
            limits,
            enforce_ratio,
            wire_bytes_fed: 0,
            decompressed_bytes: 0,
            limit_tripped: false,
        }
    }

    /// Records incoming wire bytes and enforces the compressed wire-input cap
    /// (`2 * max_decompressed_tap_bytes`) so zero-output compressed streams
    /// cannot spin CPU indefinitely without producing decompressed bytes.
    fn note_wire_bytes(&mut self, len: usize) -> io::Result<()> {
        self.wire_bytes_fed = self.wire_bytes_fed.saturating_add(len as u64);
        if self.enforce_ratio {
            let max_compressed = (self.limits.max_decompressed_tap_bytes as u64).saturating_mul(2);
            if self.wire_bytes_fed > max_compressed {
                self.limit_tripped = true;
                return Err(io::Error::other(LimitExceededError));
            }
        }
        Ok(())
    }

    fn take_tap(&mut self) -> Option<Box<dyn LlmUsageTap>> {
        self.limit_tripped = true;
        self.tap.take()
    }

    fn push_decompressed(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.limit_tripped {
            return Err(io::Error::other(LimitExceededError));
        }
        if buf.is_empty() {
            return Ok(());
        }

        let next_decompressed = self.decompressed_bytes.saturating_add(buf.len() as u64);
        if next_decompressed > self.limits.max_decompressed_tap_bytes as u64 {
            self.limit_tripped = true;
            return Err(io::Error::other(LimitExceededError));
        }

        if self.enforce_ratio && next_decompressed > self.limits.ratio_check_threshold_bytes as u64
        {
            let max_allowed = self
                .wire_bytes_fed
                .saturating_mul(self.limits.max_compression_ratio);
            if next_decompressed > max_allowed {
                self.limit_tripped = true;
                return Err(io::Error::other(LimitExceededError));
            }
        }

        self.decompressed_bytes = next_decompressed;
        if let Some(tap) = self.tap.as_deref_mut() {
            let chunk_size = self.limits.decode_scratch_bytes.max(1);
            for slice in buf.chunks(chunk_size) {
                tap.on_chunk(slice);
            }
        }
        Ok(())
    }
}

impl Write for BoundedTapSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.push_decompressed(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.limit_tripped {
            return Err(io::Error::other(LimitExceededError));
        }
        Ok(())
    }
}

enum DecoderInner {
    Identity(BoundedTapSink),
    Gzip(Box<MultiGzDecoder<BoundedTapSink>>),
    Deflate(Box<ZlibDecoder<BoundedTapSink>>),
    Brotli {
        decoder: Box<BoundedBrotliDecompressor>,
        alloc_limit_tripped: Arc<AtomicBool>,
    },
    /// Single-branch no-op terminal state holding pre-finalized usage after a
    /// safety-cap trip, corrupt stream, or unsupported encoding.
    Disabled(TokenUsage),
}

impl fmt::Debug for DecoderInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(s) => f
                .debug_struct("Identity")
                .field("wire_bytes", &s.wire_bytes_fed)
                .field("decompressed_bytes", &s.decompressed_bytes)
                .finish(),
            Self::Gzip(d) => f
                .debug_struct("Gzip")
                .field("wire_bytes", &d.get_ref().wire_bytes_fed)
                .field("decompressed_bytes", &d.get_ref().decompressed_bytes)
                .finish(),
            Self::Deflate(d) => f
                .debug_struct("Deflate")
                .field("wire_bytes", &d.get_ref().wire_bytes_fed)
                .field("decompressed_bytes", &d.get_ref().decompressed_bytes)
                .finish(),
            Self::Brotli {
                decoder,
                alloc_limit_tripped,
            } => f
                .debug_struct("Brotli")
                .field("wire_bytes", &decoder.get_ref().wire_bytes_fed)
                .field("decompressed_bytes", &decoder.get_ref().decompressed_bytes)
                .field(
                    "alloc_limit_tripped",
                    &alloc_limit_tripped.load(Ordering::Acquire),
                )
                .finish(),
            Self::Disabled(usage) => f.debug_tuple("Disabled").field(usage).finish(),
        }
    }
}

/// Side-channel streaming decoder driving an [`LlmUsageTap`] under hard
/// decompression-bomb safety bounds.
#[derive(Debug)]
pub(crate) struct BoundedStreamDecoder {
    inner: DecoderInner,
    wire_bytes_seen: u64,
    decompressed_bytes_seen: u64,
    pending_gzip_header_bytes: usize,
    latched_status: Option<UsageExtractionStatus>,
}

impl BoundedStreamDecoder {
    /// Creates an active streaming decoder for `encoding`.
    pub(crate) fn new(
        encoding: ContentEncoding,
        tap: Box<dyn LlmUsageTap>,
        limits: UsageTapLimits,
    ) -> Self {
        let inner = match encoding {
            ContentEncoding::Identity => {
                DecoderInner::Identity(BoundedTapSink::new(tap, limits, false))
            }
            ContentEncoding::Gzip => DecoderInner::Gzip(Box::new(MultiGzDecoder::new(
                BoundedTapSink::new(tap, limits, true),
            ))),
            ContentEncoding::Deflate => DecoderInner::Deflate(Box::new(ZlibDecoder::new(
                BoundedTapSink::new(tap, limits, true),
            ))),
            ContentEncoding::Brotli => {
                let (decoder, alloc_limit_tripped) =
                    new_bounded_brotli(BoundedTapSink::new(tap, limits, true), limits);
                DecoderInner::Brotli {
                    decoder: Box::new(decoder),
                    alloc_limit_tripped,
                }
            }
        };
        Self {
            inner,
            wire_bytes_seen: 0,
            decompressed_bytes_seen: 0,
            pending_gzip_header_bytes: 0,
            latched_status: None,
        }
    }

    /// Creates a pre-disabled decoder that ignores all wire chunks and returns
    /// `usage` on [`Self::finish`].
    pub(crate) fn disabled(
        usage: TokenUsage,
        latched_status: Option<UsageExtractionStatus>,
    ) -> Self {
        Self {
            inner: DecoderInner::Disabled(usage),
            wire_bytes_seen: 0,
            decompressed_bytes_seen: 0,
            pending_gzip_header_bytes: 0,
            latched_status,
        }
    }

    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self.inner, DecoderInner::Disabled(_))
    }

    pub(crate) const fn wire_bytes_seen(&self) -> u64 {
        self.wire_bytes_seen
    }

    pub(crate) const fn decompressed_bytes_seen(&self) -> u64 {
        self.decompressed_bytes_seen
    }

    pub(crate) const fn latched_status(&self) -> Option<UsageExtractionStatus> {
        self.latched_status
    }

    /// Feeds raw upstream wire bytes into the side-channel decoder.
    ///
    /// Never panics and never surfaces errors to the caller: any safety-cap
    /// trip or decompression error immediately frees decoder state and latches
    /// `Disabled`.
    pub(crate) fn observe_wire_chunk(&mut self, raw_wire_bytes: &[u8]) {
        if raw_wire_bytes.is_empty() {
            return;
        }
        self.wire_bytes_seen = self
            .wire_bytes_seen
            .saturating_add(raw_wire_bytes.len() as u64);

        if matches!(self.inner, DecoderInner::Disabled(_)) {
            return;
        }

        let res = match &mut self.inner {
            DecoderInner::Identity(sink) => {
                let r = sink
                    .note_wire_bytes(raw_wire_bytes.len())
                    .and_then(|()| sink.push_decompressed(raw_wire_bytes));
                self.decompressed_bytes_seen = sink.decompressed_bytes;
                r
            }
            DecoderInner::Gzip(decoder) => {
                let mut err = Ok(());
                for slice in raw_wire_bytes.chunks(INPUT_FEED_SLICE_BYTES) {
                    if decoder.header().is_none() {
                        self.pending_gzip_header_bytes =
                            self.pending_gzip_header_bytes.saturating_add(slice.len());
                        if self.pending_gzip_header_bytes > MAX_GZIP_HEADER_BYTES {
                            err = Err(io::Error::other(LimitExceededError));
                            break;
                        }
                    }
                    if let Err(e) = decoder
                        .get_mut()
                        .note_wire_bytes(slice.len())
                        .and_then(|()| write_all_checked(decoder.as_mut(), slice))
                        .and_then(|()| decoder.flush())
                    {
                        err = Err(e);
                        break;
                    }
                    if decoder.header().is_some() {
                        self.pending_gzip_header_bytes = 0;
                    }
                }
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                err
            }
            DecoderInner::Deflate(decoder) => {
                let mut err = Ok(());
                for slice in raw_wire_bytes.chunks(INPUT_FEED_SLICE_BYTES) {
                    if let Err(e) = decoder
                        .get_mut()
                        .note_wire_bytes(slice.len())
                        .and_then(|()| write_all_checked(decoder.as_mut(), slice))
                        .and_then(|()| decoder.flush())
                    {
                        err = Err(e);
                        break;
                    }
                }
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                err
            }
            DecoderInner::Brotli { decoder, .. } => {
                let mut err = Ok(());
                for slice in raw_wire_bytes.chunks(INPUT_FEED_SLICE_BYTES) {
                    if let Err(e) = decoder
                        .get_mut()
                        .note_wire_bytes(slice.len())
                        .and_then(|()| write_all_checked(decoder.as_mut(), slice))
                        .and_then(|()| decoder.flush())
                    {
                        err = Err(e);
                        break;
                    }
                }
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                err
            }
            DecoderInner::Disabled(_) => return,
        };

        if let Err(err) = res {
            let status = self.classify_io_error(&err);
            self.trip_and_disable(status);
        }
    }

    /// Finalizes decoding and returns the normalized [`TokenUsage`].
    pub(crate) fn finish(mut self, stream_completed: bool) -> TokenUsage {
        let finish_res: io::Result<()> = match &mut self.inner {
            DecoderInner::Disabled(_) => Ok(()),
            DecoderInner::Identity(_) => Ok(()),
            DecoderInner::Gzip(decoder) => {
                let res = if stream_completed && self.wire_bytes_seen > 0 {
                    decoder.try_finish()
                } else {
                    decoder.flush()
                };
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                res
            }
            DecoderInner::Deflate(decoder) => {
                let res = if stream_completed && self.wire_bytes_seen > 0 {
                    decoder.try_finish()
                } else {
                    decoder.flush()
                };
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                res
            }
            DecoderInner::Brotli { decoder, .. } => {
                let res = if stream_completed && self.wire_bytes_seen > 0 {
                    decoder.flush().and_then(|()| decoder.close())
                } else {
                    decoder.flush()
                };
                self.decompressed_bytes_seen = decoder.get_ref().decompressed_bytes;
                res
            }
        };

        if let Err(err) = finish_res {
            let status = self.classify_io_error(&err);
            self.trip_and_disable(status);
        }

        match self.inner {
            DecoderInner::Disabled(usage) => usage,
            DecoderInner::Identity(mut sink) => {
                finalize_taken_tap(sink.take_tap(), stream_completed)
            }
            DecoderInner::Gzip(mut decoder) => {
                finalize_taken_tap(decoder.get_mut().take_tap(), stream_completed)
            }
            DecoderInner::Deflate(mut decoder) => {
                finalize_taken_tap(decoder.get_mut().take_tap(), stream_completed)
            }
            DecoderInner::Brotli { mut decoder, .. } => {
                finalize_taken_tap(decoder.get_mut().take_tap(), stream_completed)
            }
        }
    }

    fn classify_io_error(&self, err: &io::Error) -> UsageExtractionStatus {
        let limit_tripped = match &self.inner {
            DecoderInner::Identity(s) => s.limit_tripped,
            DecoderInner::Gzip(d) => d.get_ref().limit_tripped,
            DecoderInner::Deflate(d) => d.get_ref().limit_tripped,
            DecoderInner::Brotli {
                decoder,
                alloc_limit_tripped,
            } => decoder.get_ref().limit_tripped || alloc_limit_tripped.load(Ordering::Acquire),
            DecoderInner::Disabled(_) => false,
        };
        if limit_tripped || is_limit_error(err) {
            UsageExtractionStatus::TapLimitExceeded
        } else {
            UsageExtractionStatus::ParseError
        }
    }

    fn trip_and_disable(&mut self, status: UsageExtractionStatus) {
        let tap = match &mut self.inner {
            DecoderInner::Identity(sink) => sink.take_tap(),
            DecoderInner::Gzip(decoder) => decoder.get_mut().take_tap(),
            DecoderInner::Deflate(decoder) => decoder.get_mut().take_tap(),
            DecoderInner::Brotli { decoder, .. } => decoder.get_mut().take_tap(),
            DecoderInner::Disabled(_) => return,
        };

        let mut usage = finalize_taken_tap(tap, false);
        if status == UsageExtractionStatus::ParseError || usage.validate().is_err() {
            usage = TokenUsage::empty(status, usage.model_id);
        } else {
            usage.status = status;
        }
        self.latched_status = Some(status);
        // Replace `inner` immediately so decompressor windows/buffers are freed now.
        self.inner = DecoderInner::Disabled(usage);
    }
}

fn finalize_taken_tap(tap: Option<Box<dyn LlmUsageTap>>, stream_completed: bool) -> TokenUsage {
    match tap {
        Some(t) => {
            let usage = t.finish(stream_completed);
            if usage.validate().is_ok() {
                usage
            } else {
                TokenUsage::empty(UsageExtractionStatus::ParseError, usage.model_id)
            }
        }
        None => TokenUsage::empty(UsageExtractionStatus::ParseError, None),
    }
}

fn write_all_checked<W: Write>(writer: &mut W, mut slice: &[u8]) -> io::Result<()> {
    while !slice.is_empty() {
        match writer.write(slice) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "decompressor made no forward progress",
                ));
            }
            Ok(n) => slice = &slice[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_encoding_header_parsing_and_stacked_rejection() {
        assert_eq!(
            ContentEncoding::parse_header(None),
            Ok(ContentEncoding::Identity)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("")),
            Ok(ContentEncoding::Identity)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("  IDENTITY  ")),
            Ok(ContentEncoding::Identity)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("GZIP")),
            Ok(ContentEncoding::Gzip)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some(" x-gzip ")),
            Ok(ContentEncoding::Gzip)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("Br")),
            Ok(ContentEncoding::Brotli)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("deflate")),
            Ok(ContentEncoding::Deflate)
        );

        // Stacked/chained and unknown encodings latch UnsupportedEncoding.
        assert_eq!(
            ContentEncoding::parse_header(Some("gzip, br")),
            Err(UsageExtractionStatus::UnsupportedEncoding)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("gzip, gzip")),
            Err(UsageExtractionStatus::UnsupportedEncoding)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("identity, gzip")),
            Err(UsageExtractionStatus::UnsupportedEncoding)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("zstd")),
            Err(UsageExtractionStatus::UnsupportedEncoding)
        );
        assert_eq!(
            ContentEncoding::parse_header(Some("lz4")),
            Err(UsageExtractionStatus::UnsupportedEncoding)
        );
    }
}
