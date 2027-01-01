//! Per-request audit record, committed exactly once on every path (RFC-004
//! §3.3, §6.2).
//!
//! A [`RequestRecord`] owns the queue slot reserved at Stage 2. Blocking paths
//! consume it with [`RequestRecord::commit_block`]; every other path, including
//! a future or body dropped by revocation or client disconnect, commits from
//! `Drop`. If the upstream finishes responding before the upload ends, the record
//! passes to the upload through [`RequestFlags`] and commits when that ends. No
//! request that passed Stage 2 can therefore go unrecorded.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditPermit, CredentialSlot, Decision, DecisionReason,
    Durability, HttpRequestAudit, PhaseTimings, RevocationReason, TokenUsage,
};
use bulkhead_watch::audit::utc_timestamp_ms;

use super::Shared;
use super::canonical::Canonical;
use super::respond::rule_id;

/// Who is responsible for the audit record while an upload runs.
#[derive(Debug, Default)]
enum Upload {
    /// Forwarding; the handler or response body owns the record.
    #[default]
    Running,
    /// Forwarding; the response is complete and its record waits here.
    Parked(Box<RequestRecord>),
    /// Ended, or its record is committed: nothing more may be forwarded.
    Over,
}

#[derive(Debug, Default)]
struct Egress {
    upload: Upload,
    bytes: u64,
}

/// State shared between a request's handler and its streaming bodies.
#[derive(Debug, Default)]
pub(crate) struct RequestFlags {
    /// Decision that cut the upload short (tripwire or egress cap).
    cutoff: OnceLock<Decision>,
    /// Shadow-mode egress breach observed while streaming.
    shadow: OnceLock<Decision>,
    client_failed: AtomicBool,
    upload_complete: AtomicBool,
    egress: Mutex<Egress>,
}

impl RequestFlags {
    pub(crate) fn cut_off(&self, decision: Decision) {
        let _ = self.cutoff.set(decision);
    }

    pub(crate) fn cutoff(&self) -> Option<&Decision> {
        self.cutoff.get()
    }

    pub(crate) fn note_shadow(&self, decision: Decision) {
        let _ = self.shadow.set(decision);
    }

    pub(crate) fn fail_client(&self) {
        self.client_failed.store(true, Ordering::Release);
    }

    pub(crate) fn client_failed(&self) -> bool {
        self.client_failed.load(Ordering::Acquire)
    }

    pub(crate) fn finish_upload(&self) {
        self.upload_complete.store(true, Ordering::Release);
        self.end_upload();
    }

    pub(crate) fn upload_complete(&self) -> bool {
        self.upload_complete.load(Ordering::Acquire)
    }

    fn egress(&self) -> MutexGuard<'_, Egress> {
        self.egress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts bytes about to be forwarded. Returns `false` if the record is
    /// already committed, in which case they must not be sent.
    #[must_use]
    pub(crate) fn add_egress(&self, bytes: u64) -> bool {
        let mut egress = self.egress();
        if matches!(egress.upload, Upload::Over) {
            return false;
        }
        egress.bytes += bytes;
        true
    }

    /// Ends the upload, committing a record left waiting for it.
    pub(crate) fn end_upload(&self) {
        let previous = std::mem::replace(&mut self.egress().upload, Upload::Over);
        // Committing takes the lock again, which `previous` no longer holds.
        if let Upload::Parked(record) = previous {
            drop(record);
        }
    }

    /// Leaves `record` with a running upload, or returns it if that has ended.
    fn park(&self, record: RequestRecord) -> Option<RequestRecord> {
        let mut egress = self.egress();
        if matches!(egress.upload, Upload::Over) {
            return Some(record);
        }
        egress.upload = Upload::Parked(Box::new(record));
        None
    }

    /// Stops further forwarding and returns the final byte count.
    fn close(&self) -> u64 {
        let mut egress = self.egress();
        egress.upload = Upload::Over;
        egress.bytes
    }
}

/// How the exchange ended, as seen by whoever held the record last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The client went away, or the lease was revoked.
    Interrupted,
    /// The upstream response was fully relayed.
    Complete,
    /// The upstream failed before or during the response.
    UpstreamFailed,
    /// A blocking decision was already rendered.
    Blocked,
}

/// Affine audit record for one request.
pub(crate) struct RequestRecord {
    shared: Arc<Shared>,
    permit: Option<Box<dyn AuditPermit>>,
    pub(crate) flags: Arc<RequestFlags>,
    audit: HttpRequestAudit,
    end: End,
}

impl std::fmt::Debug for RequestRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestRecord")
            .field("audit", &self.audit)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl RequestRecord {
    pub(crate) fn new(
        shared: Arc<Shared>,
        permit: Box<dyn AuditPermit>,
        request: &Canonical<'_>,
        t_recv_us: u64,
    ) -> Self {
        shared.metrics.raw_request(request.meta.traffic_class);
        Self {
            shared,
            permit: Some(permit),
            flags: Arc::new(RequestFlags::default()),
            audit: HttpRequestAudit {
                transport: request.meta.transport,
                method: request.audit_method.clone(),
                host: request.audit_host.clone(),
                path: request.audit_path.clone(),
                traffic_class: request.meta.traffic_class,
                endpoint_role: request.endpoint_role(),
                route_id: request.meta.route_id.clone(),
                // Stands until a stage decides: the client vanished first.
                decision: Decision::Deny {
                    rule_id: "broker.request-incomplete".to_owned(),
                    reason: DecisionReason::ClientDisconnectedMidStream,
                    status_code: 400,
                },
                stream_outcome: None,
                // `0` records that no status line was ever produced.
                status_code: 0,
                upstream_5xx_refunded: false,
                credential_slot: None,
                bytes_egress: 0,
                bytes_ingress: 0,
                timings: PhaseTimings {
                    t_recv_us,
                    t_send_upstream_us: None,
                    t_first_byte_us: None,
                    t_finish_us: t_recv_us,
                },
                token_usage: None,
            },
            end: End::Interrupted,
        }
    }

    /// Records an admitting (or shadow) decision.
    pub(crate) fn admit(&mut self, decision: Decision) {
        self.audit.decision = decision;
    }

    pub(crate) fn inject_slot(&mut self, slot: &CredentialSlot) {
        self.audit.credential_slot = Some(slot.clone());
    }

    pub(crate) fn mark_sent(&mut self) {
        self.audit.timings.t_send_upstream_us = Some(self.shared.now_us());
    }

    pub(crate) fn mark_response(&mut self, status: u16, refunded: bool) {
        self.audit.timings.t_first_byte_us = Some(self.shared.now_us());
        self.audit.status_code = status;
        self.audit.upstream_5xx_refunded = refunded;
    }

    /// Adds relayed response bytes.
    pub(crate) fn add_ingress(&mut self, bytes: u64) {
        self.audit.bytes_ingress += bytes;
    }

    pub(crate) const fn bytes_ingress(&self) -> u64 {
        self.audit.bytes_ingress
    }

    pub(crate) fn set_usage(&mut self, usage: TokenUsage) {
        self.audit.token_usage = Some(usage);
    }

    pub(crate) fn complete(&mut self) {
        self.end = End::Complete;
    }

    /// Commits now, or once a still-running upload ends after a complete
    /// response. An incomplete exchange commits now, which stops its upload.
    pub(crate) fn settle(self) {
        if self.end == End::Complete {
            let flags = Arc::clone(&self.flags);
            drop(flags.park(self));
        }
    }

    pub(crate) fn upstream_failed(&mut self) {
        self.end = End::UpstreamFailed;
    }

    /// Commits a failed exchange and returns its event id.
    pub(crate) async fn commit_upstream_failure(
        mut self,
        status: u16,
        refunded: bool,
    ) -> Result<u64, AuditError> {
        self.audit.status_code = status;
        self.audit.upstream_5xx_refunded = refunded;
        self.end = End::UpstreamFailed;
        self.commit_and_wait().await
    }

    /// Fixes the blocking decision, so that even an immediate drop records it.
    pub(crate) fn block(&mut self, decision: Decision, status: u16) {
        self.shared.metrics.rule_hit(&rule_id(&decision));
        if matches!(decision, Decision::Deny { .. }) {
            self.shared.metrics.policy_denied(self.audit.traffic_class);
        }
        self.audit.decision = decision;
        self.audit.status_code = status;
        self.end = End::Blocked;
    }

    /// Commits a blocked request and returns its event id.
    pub(crate) async fn commit_block(self) -> Result<u64, AuditError> {
        let shared = Arc::clone(&self.shared);
        let rule = rule_id(&self.audit.decision);
        let seq = self.commit_and_wait().await?;
        shared.metrics.first_denial(seq, &rule);
        Ok(seq)
    }

    async fn commit_and_wait(mut self) -> Result<u64, AuditError> {
        let event = self.finalize();
        let permit = self.permit.take();
        // The permit enqueues synchronously; only the acknowledgement is awaited.
        drop(self);
        match permit {
            Some(permit) => permit.commit_and_wait(event).await,
            None => Err(AuditError::SinkFaulted("audit permit missing".to_owned())),
        }
    }

    /// Applies RFC-004 §3.3 classification and builds the audit event.
    fn finalize(&mut self) -> AuditEvent {
        let audit = &mut self.audit;
        audit.bytes_egress = self.flags.close();
        audit.timings.t_finish_us = self.shared.now_us();
        let complete = self.end == End::Complete;
        if self.end != End::Blocked {
            if let Some(cutoff) = self.flags.cutoff() {
                audit.decision = cutoff.clone();
                audit.stream_outcome = self
                    .shared
                    .lease
                    .is_revoked()
                    .then_some(DecisionReason::SessionRevokedStreamDropped);
                self.shared.metrics.rule_hit(&rule_id(cutoff));
            } else if self.shared.lease.is_revoked() {
                let reason = if complete {
                    DecisionReason::SessionRevokedAfterUpstreamEof
                } else {
                    DecisionReason::SessionRevokedStreamDropped
                };
                audit.decision = Decision::RevokedMidStream {
                    reason,
                    upstream_complete: complete,
                };
                audit.stream_outcome = Some(reason);
            } else {
                if let (Decision::Allow { .. }, Some(shadow)) =
                    (&audit.decision, self.flags.shadow.get())
                {
                    audit.decision = shadow.clone();
                }
                if audit.decision.is_shadow() {
                    self.shared.metrics.rule_hit(&rule_id(&audit.decision));
                }
                audit.stream_outcome = match self.end {
                    End::Complete => Some(DecisionReason::UpstreamCompleted),
                    End::Interrupted => Some(DecisionReason::ClientDisconnectedMidStream),
                    End::UpstreamFailed | End::Blocked => None,
                };
            }
        }
        self.shared.metrics.wire_bytes(
            audit.traffic_class,
            audit.bytes_egress,
            audit.bytes_ingress,
        );
        AuditEvent {
            session_id: self.shared.session_id.clone(),
            run_id: self.shared.run_id.clone(),
            timestamp_ms: utc_timestamp_ms(),
            // The sink upgrades tripwires and hard stops to `DiskBarrier`.
            durability: Durability::PageCache,
            kind: AuditEventKind::HttpRequest(Box::new(audit.clone())),
        }
    }
}

impl Drop for RequestRecord {
    fn drop(&mut self) {
        if self.permit.is_none() {
            return;
        }
        let event = self.finalize();
        if let Some(permit) = self.permit.take() {
            permit.commit(event);
        }
        // `commit` discards silently once the sink has latched a fault.
        if !self.shared.audit.is_healthy() {
            self.shared.lease.revoke_now(RevocationReason::AuditFailed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_may_be_forwarded_once_the_byte_count_is_final() {
        let flags = RequestFlags::default();
        assert!(flags.add_egress(3));
        assert_eq!(flags.close(), 3);
        assert!(!flags.add_egress(4));
        assert_eq!(flags.close(), 3);
    }
}
