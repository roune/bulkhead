//! Request and response bodies bound to the session lease.
//!
//! [`UploadBody`] implements `StreamWithRollingAbort` (`OQ-08`): a pre-flight
//! prefix scanned before the upstream is contacted, then a rolling scan of the
//! rest. [`MeteredBody`] relays the response while metering it and teeing it
//! into the passive usage extractor.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bulkhead_core::{
    Decision, ExhaustionMode, RevocationReason, TrafficClass, TripwireKind, UsageFormat,
};
use bulkhead_policy::TokenEnforcement;
use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::WaitForCancellationFutureOwned;

use super::Shared;
use super::canonical::placeholder_tripwire;
use super::record::{RequestFlags, RequestRecord};
use crate::canary::{CanaryHit, PlaceholderMatcher, RollingScanner};
use crate::upstream::Origin;
use crate::usage::PassiveUsageTee;

type Cancelled = Pin<Box<WaitForCancellationFutureOwned>>;

/// Why a relayed body ended early. Surfaces as a connection abort, never as a
/// clean end of stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BodyAbort {
    #[error("session lease revoked")]
    Revoked,
    #[error("upload blocked by exfiltration canary")]
    Canary,
    #[error("egress budget exhausted")]
    EgressBudget,
    #[error("client upload failed")]
    Client,
    #[error("upstream response failed")]
    Upstream,
}

// ---------------------------------------------------------------------------
// Pre-flight
// ---------------------------------------------------------------------------

/// Result of scanning the head of a request body.
#[derive(Debug)]
pub(crate) struct Preflight {
    chunks: VecDeque<Bytes>,
    scanner: RollingScanner,
    buffered: u64,
    /// Unread remainder, or `None` once the body ended.
    pub(crate) rest: Option<Incoming>,
}

/// Why a pre-flight read stopped.
#[derive(Debug)]
pub(crate) enum PreflightError {
    Canary(CanaryHit),
    Client,
    TimedOut,
}

impl Preflight {
    /// Reads until `limit` bytes plus one full overlap window have been scanned,
    /// so a placeholder straddling the `limit` boundary is always caught before
    /// the upstream is contacted.
    ///
    /// On failure the unread remainder is handed back so it can be drained.
    pub(crate) async fn read(
        mut body: Incoming,
        matcher: Arc<PlaceholderMatcher>,
        limit: u64,
        idle: Duration,
    ) -> Result<Self, (PreflightError, Incoming)> {
        let target = limit + matcher.overlap().max(1) as u64;
        let mut chunks = VecDeque::new();
        let mut buffered = 0u64;
        let mut scanner = RollingScanner::new(Arc::clone(&matcher));
        while buffered < target {
            // Known-length bodies report their end without another poll.
            if body.is_end_stream() {
                scanner.finish(&mut chunks);
                return Ok(Self {
                    chunks,
                    scanner,
                    buffered,
                    rest: None,
                });
            }
            let frame = match tokio::time::timeout(idle, body.frame()).await {
                Err(_) => return Err((PreflightError::TimedOut, body)),
                Ok(Some(Err(_))) => return Err((PreflightError::Client, body)),
                Ok(Some(Ok(frame))) => frame,
                Ok(None) => {
                    scanner.finish(&mut chunks);
                    return Ok(Self {
                        chunks,
                        scanner,
                        buffered,
                        rest: None,
                    });
                }
            };
            match frame.into_data() {
                Ok(data) => {
                    buffered += data.len() as u64;
                    if let Err(hit) = scanner.push(data, &mut chunks) {
                        return Err((PreflightError::Canary(hit), body));
                    }
                }
                Err(frame) => {
                    if let Some(hit) = scan_trailers(&matcher, &frame) {
                        return Err((PreflightError::Canary(hit), body));
                    }
                }
            }
        }
        Ok(Self {
            chunks,
            scanner,
            buffered,
            rest: Some(body),
        })
    }

    /// Total body length, if the body ended within the pre-flight window.
    pub(crate) fn complete_len(&self) -> Option<u64> {
        self.rest.is_none().then_some(self.buffered)
    }

    pub(crate) fn exceeds(&self, limit: u64) -> bool {
        self.buffered > limit
    }

    /// Contiguous copy of a fully buffered body.
    pub(crate) fn complete_body(&self) -> Option<Vec<u8>> {
        self.rest
            .is_none()
            .then(|| self.chunks.iter().flatten().copied().collect())
    }

    /// Replaces a fully buffered body.
    pub(crate) fn replace(&mut self, body: Vec<u8>) {
        self.buffered = body.len() as u64;
        self.chunks = VecDeque::from([Bytes::from(body)]);
    }
}

/// Request trailers are never forwarded, but a placeholder in one is still a
/// leak attempt.
fn scan_trailers(matcher: &PlaceholderMatcher, frame: &Frame<Bytes>) -> Option<CanaryHit> {
    frame.trailers_ref()?.iter().find_map(|(name, value)| {
        matcher
            .find(name.as_str().as_bytes())
            .or_else(|| matcher.find(value.as_bytes()))
    })
}

/// Discards up to `limit` unread request bytes within `deadline` so the client
/// can finish writing and read the response instead of seeing a reset.
pub(crate) async fn drain(body: Option<Incoming>, limit: u64, deadline: Duration) {
    let Some(mut body) = body else { return };
    let _ = tokio::time::timeout(deadline, async {
        let mut seen = 0u64;
        while let Some(Ok(frame)) = body.frame().await {
            seen += frame.data_ref().map_or(0, |d| d.len() as u64);
            if seen > limit {
                break;
            }
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// Upload
// ---------------------------------------------------------------------------

/// Upstream-bound request body: pre-flight replay, then a rolling canary.
pub(crate) struct UploadBody {
    shared: Arc<Shared>,
    flags: Arc<RequestFlags>,
    class: TrafficClass,
    queue: VecDeque<Bytes>,
    scanner: RollingScanner,
    rest: Option<Incoming>,
    /// Bytes still owed to the upstream, when the total is known.
    remaining: Option<u64>,
    /// Buffer budget held until the pre-flight prefix has been replayed.
    buffer_permit: Option<OwnedSemaphorePermit>,
    cancelled: Cancelled,
    aborted: bool,
}

impl std::fmt::Debug for UploadBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadBody")
            .field("remaining", &self.remaining)
            .field("aborted", &self.aborted)
            .finish_non_exhaustive()
    }
}

impl UploadBody {
    pub(crate) fn new(
        shared: Arc<Shared>,
        flags: Arc<RequestFlags>,
        class: TrafficClass,
        preflight: Preflight,
        declared_len: Option<u64>,
        buffer_permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let remaining = preflight.complete_len().or(declared_len);
        let cancelled = shared.lease.cancelled_owned();
        let body = Self {
            shared,
            flags,
            class,
            queue: preflight.chunks,
            scanner: preflight.scanner,
            rest: preflight.rest,
            remaining,
            buffer_permit,
            cancelled,
            aborted: false,
        };
        if body.is_end_stream() {
            body.flags.finish_upload();
        }
        body
    }

    fn abort(&mut self, why: BodyAbort) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        self.aborted = true;
        self.queue.clear();
        self.rest = None;
        Poll::Ready(Some(Err(why)))
    }

    /// Phase 1 runs here, inside the poll, with no I/O. The `DiskBarrier` audit
    /// record follows from the request record's `Drop` on the writer thread.
    fn trip(&mut self, hit: &CanaryHit) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        self.flags
            .cut_off(placeholder_tripwire(&hit.slot, "the request body"));
        self.shared
            .lease
            .revoke_now(RevocationReason::Tripwire(TripwireKind::PlaceholderExfil));
        self.abort(BodyAbort::Canary)
    }

    fn emit(&mut self, chunk: Bytes) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        let len = chunk.len() as u64;
        match self
            .shared
            .budgets
            .record_egress_bytes(self.class, len, self.shared.mode)
        {
            Some(decision @ Decision::BudgetExceeded { exhaustion, .. }) => {
                self.shared.metrics.upload_cutoff(self.class);
                self.flags.cut_off(decision);
                if exhaustion == ExhaustionMode::HardStop {
                    self.shared
                        .lease
                        .revoke_now(RevocationReason::BudgetHardStop);
                }
                return self.abort(BodyAbort::EgressBudget);
            }
            Some(shadow) => self.flags.note_shadow(shadow),
            None => {}
        }
        if self.shared.lease.is_revoked() {
            return self.abort(BodyAbort::Revoked);
        }
        self.flags.add_egress(len);
        if let Some(remaining) = &mut self.remaining {
            *remaining = remaining.saturating_sub(len);
        }
        if self.is_end_stream() {
            self.flags.finish_upload();
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }
}

impl Body for UploadBody {
    type Data = Bytes;
    type Error = BodyAbort;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        let this = self.get_mut();
        if this.aborted {
            return Poll::Ready(None);
        }
        if this.shared.lease.is_revoked() || this.cancelled.as_mut().poll(cx).is_ready() {
            return this.abort(BodyAbort::Revoked);
        }
        loop {
            if let Some(chunk) = this.queue.pop_front() {
                return this.emit(chunk);
            }
            this.buffer_permit = None;
            let Some(rest) = this.rest.as_mut() else {
                this.flags.finish_upload();
                return Poll::Ready(None);
            };
            match ready!(Pin::new(&mut *rest).poll_frame(cx)) {
                None => {
                    this.rest = None;
                    this.scanner.finish(&mut this.queue);
                }
                Some(Err(_)) => {
                    this.flags.fail_client();
                    return this.abort(BodyAbort::Client);
                }
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        // `hyper` stops polling once a known-length body has
                        // been written, so release the withheld tail now.
                        let ended = rest.is_end_stream();
                        if let Err(hit) = this.scanner.push(data, &mut this.queue) {
                            return this.trip(&hit);
                        }
                        if ended {
                            this.rest = None;
                            this.scanner.finish(&mut this.queue);
                        }
                    }
                    Err(frame) => {
                        if let Some(hit) = scan_trailers(&this.shared.matcher, &frame) {
                            return this.trip(&hit);
                        }
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        !self.aborted && self.queue.is_empty() && self.rest.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        self.remaining
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

// ---------------------------------------------------------------------------
// Response
// ---------------------------------------------------------------------------

/// Response body sent to the sandboxed client.
#[derive(Debug)]
pub(crate) enum ProxyBody {
    /// Broker-generated body.
    Full(Full<Bytes>),
    /// Relayed upstream response.
    Metered(Box<MeteredBody>),
}

impl ProxyBody {
    pub(crate) fn full(bytes: Bytes) -> Self {
        Self::Full(Full::new(bytes))
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = BodyAbort;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        match self.get_mut() {
            Self::Full(body) => Pin::new(body)
                .poll_frame(cx)
                .map_err(|never: Infallible| match never {}),
            Self::Metered(body) => Pin::new(body.as_mut()).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(body) => body.is_end_stream(),
            Self::Metered(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(body) => body.size_hint(),
            Self::Metered(body) => body.size_hint(),
        }
    }
}

/// Cancellable, metered relay of one upstream response.
pub(crate) struct MeteredBody {
    shared: Arc<Shared>,
    inner: Incoming,
    /// Present until the exchange is finalized.
    record: Option<RequestRecord>,
    tee: Option<PassiveUsageTee>,
    connection: Option<(Origin, SendRequest<UploadBody>)>,
    expected_len: Option<u64>,
    cancelled: Cancelled,
}

impl std::fmt::Debug for MeteredBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredBody")
            .field("record", &self.record)
            .field("expected_len", &self.expected_len)
            .finish_non_exhaustive()
    }
}

impl MeteredBody {
    pub(crate) fn new(
        shared: Arc<Shared>,
        inner: Incoming,
        record: RequestRecord,
        tee: Option<PassiveUsageTee>,
        connection: (Origin, SendRequest<UploadBody>),
    ) -> Self {
        let expected_len = inner.size_hint().exact();
        let cancelled = shared.lease.cancelled_owned();
        let mut body = Self {
            shared,
            inner,
            record: Some(record),
            tee,
            connection: Some(connection),
            expected_len,
            cancelled,
        };
        // `hyper` may never poll a body that is already finished.
        if body.inner.is_end_stream() {
            body.finalize(true);
        }
        body
    }

    /// Settles usage, the audit record, and the upstream connection. Runs as
    /// soon as the last byte is seen, so token totals are visible to the
    /// client's next request.
    fn finalize(&mut self, complete: bool) {
        let Some(mut record) = self.record.take() else {
            return;
        };
        if complete {
            record.complete();
        }
        let mut hard_stop = false;
        if let Some(tee) = self.tee.take() {
            let usage = tee.finish(complete);
            self.shared.metrics.tokens(usage.total_tokens());
            let crossed = self
                .shared
                .budgets
                .record_token_usage(&usage, self.shared.mode);
            record.set_usage(usage);
            // `next_request` enforcement leaves the stop to request N+1.
            hard_stop = self.shared.policy.config().accounting.token_enforcement
                == TokenEnforcement::MidStreamCutoff
                && matches!(
                    crossed,
                    Ok(Some(Decision::BudgetExceeded {
                        exhaustion: ExhaustionMode::HardStop,
                        ..
                    }))
                );
        }
        let reusable = complete && record.flags.upload_complete();
        drop(record);
        if hard_stop {
            self.shared
                .lease
                .revoke_now(RevocationReason::BudgetHardStop);
        }
        if let Some((origin, sender)) = self.connection.take() {
            if reusable {
                self.shared.upstream.check_in(&origin, sender);
            }
        }
    }

    fn received_all(&self) -> bool {
        self.inner.is_end_stream()
            || self
                .record
                .as_ref()
                .is_some_and(|r| self.expected_len == Some(r.bytes_ingress()))
    }
}

impl Body for MeteredBody {
    type Data = Bytes;
    type Error = BodyAbort;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyAbort>>> {
        let this = self.get_mut();
        if this.record.is_none() {
            // Finalized: either complete, or already reported as aborted.
            return Poll::Ready(None);
        }
        if this.shared.lease.is_revoked() || this.cancelled.as_mut().poll(cx).is_ready() {
            this.finalize(false);
            return Poll::Ready(Some(Err(BodyAbort::Revoked)));
        }
        match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
            None => {
                this.finalize(true);
                Poll::Ready(None)
            }
            Some(Err(_)) => {
                if let Some(record) = &mut this.record {
                    record.upstream_failed();
                }
                this.finalize(false);
                Poll::Ready(Some(Err(BodyAbort::Upstream)))
            }
            Some(Ok(frame)) => {
                let len = frame.data_ref().map_or(0, |d| d.len() as u64);
                if let (Some(tee), Some(data)) = (&mut this.tee, frame.data_ref()) {
                    tee.observe_wire_chunk(data);
                }
                if let Some(record) = &mut this.record {
                    record.add_ingress(len);
                }
                // A chunk that lost the race with revocation is not delivered;
                // the write gate covers the remaining window to the socket.
                let revoked = this.shared.lease.is_revoked();
                if this.received_all() {
                    this.finalize(true);
                }
                if revoked {
                    this.finalize(false);
                    return Poll::Ready(Some(Err(BodyAbort::Revoked)));
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for MeteredBody {
    fn drop(&mut self) {
        let complete = self.received_all();
        self.finalize(complete);
    }
}

/// Builds the passive usage tap for a response, if the route wants one.
pub(crate) fn usage_tee(
    shared: &Shared,
    format: UsageFormat,
    status: u16,
    headers: &http::HeaderMap,
    path: &str,
) -> Option<PassiveUsageTee> {
    let enabled = shared.policy.config().telemetry.extract_llm_usage;
    if !enabled || format == UsageFormat::None || !(200..=299).contains(&status) {
        return None;
    }
    let header = |name: http::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
    let meta = bulkhead_core::UsageResponseMeta {
        status_code: status,
        content_type: header(http::header::CONTENT_TYPE),
        content_encoding: header(http::header::CONTENT_ENCODING),
        request_path: path,
    };
    let extractor = crate::usage::extractor_for_format_with_limits(format, shared.tap_limits);
    Some(PassiveUsageTee::with_limits(
        extractor.as_ref(),
        &meta,
        shared.tap_limits,
    ))
}
