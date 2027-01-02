//! Observing [`AuditSink`] wrapper that bridges `bulkhead-broker` and
//! `bulkhead-watch` to host-side notices, `TurnActivity`, and live summary
//! telemetry without modifying upstream crate contracts.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditPermit, AuditSink, BoxFuture, DnsSummary,
    EndpointRole, HttpRequestAudit, LlmSummary, UsageExtractionStatus,
};
use bulkhead_policy::PolicyConfig;
use bulkhead_watch::{RequestActivity, TurnActivity};
use tokio::sync::OnceCell;

use crate::notices::NoticeRouter;

/// Maximum distinct denied FQDNs retained in `DnsSummary`.
const MAX_DENIED_FQDNS: usize = 256;

/// Aggregated live telemetry observed from audit events during a session.
#[derive(Debug, Default, Clone)]
pub struct ObservedTelemetry {
    /// Per-request synchronous broker pre-dispatch latency samples (microseconds).
    pub proxy_pre_us: Vec<u64>,
    /// Disjoint-union input intervals for synchronous broker stages (`[t_recv_us, t_send_us]`).
    pub proxy_intervals_us: Vec<(u64, u64)>,
    /// Disjoint-union input intervals for LLM inference upstream waits (`[t_send_us, t_finish_us]`).
    pub llm_wait_intervals_us: Vec<(u64, u64)>,
    /// Aggregate LLM token and turn counters.
    pub llm: LlmSummary,
    /// Distinct observed model identifiers.
    pub models_observed: BTreeSet<String>,
    /// DNS gate query statistics.
    pub dns: DnsSummary,
    /// Set of denied FQDNs for bounded deduplication.
    denied_fqdns_set: BTreeSet<String>,
}

impl ObservedTelemetry {
    /// Records one completed or blocked [`HttpRequestAudit`] event.
    pub fn record_http(&mut self, req: &HttpRequestAudit) {
        if let Some(pre_us) = req.timings.proxy_pre_us() {
            self.proxy_pre_us.push(pre_us);
        }
        if let Some(send_us) = req.timings.t_send_upstream_us {
            if send_us >= req.timings.t_recv_us {
                self.proxy_intervals_us
                    .push((req.timings.t_recv_us, send_us));
            }
            if req.endpoint_role == Some(EndpointRole::Inference)
                && req.timings.t_finish_us >= send_us
            {
                self.llm_wait_intervals_us
                    .push((send_us, req.timings.t_finish_us));
            }
        }

        let admitted_or_shadow = matches!(req.decision, bulkhead_core::Decision::Allow { .. })
            || req.decision.is_shadow();
        if admitted_or_shadow && !req.upstream_5xx_refunded {
            match req.endpoint_role {
                Some(EndpointRole::Inference) => {
                    self.llm.turns = self.llm.turns.saturating_add(1);
                }
                Some(EndpointRole::Auxiliary) => {
                    self.llm.auxiliary_calls = self.llm.auxiliary_calls.saturating_add(1);
                }
                _ => {}
            }
        }

        if let Some(ref usage) = req.token_usage {
            self.llm.input_tokens = self.llm.input_tokens.saturating_add(usage.input_tokens);
            self.llm.output_tokens = self.llm.output_tokens.saturating_add(usage.output_tokens);
            self.llm.cache_read_tokens = self
                .llm
                .cache_read_tokens
                .saturating_add(usage.cache_read_tokens);
            self.llm.cache_write_tokens = self
                .llm
                .cache_write_tokens
                .saturating_add(usage.cache_write_tokens);
            self.llm.reasoning_tokens = self
                .llm
                .reasoning_tokens
                .saturating_add(usage.reasoning_tokens);
            if usage.status != UsageExtractionStatus::Ok {
                self.llm.usage_incomplete_streams =
                    self.llm.usage_incomplete_streams.saturating_add(1);
            }
            if let Some(ref model) = usage.model_id
                && !model.is_empty()
            {
                self.models_observed.insert(model.clone());
            }
        }
    }

    /// Records one [`AuditEventKind::DnsQuery`] event.
    pub fn record_dns(&mut self, fqdn: &str, allowed: bool) {
        if allowed {
            self.dns.queries_allowed = self.dns.queries_allowed.saturating_add(1);
        } else {
            self.dns.queries_denied = self.dns.queries_denied.saturating_add(1);
            if self.denied_fqdns_set.len() < MAX_DENIED_FQDNS
                && self.denied_fqdns_set.insert(fqdn.to_owned())
            {
                self.dns.denied_fqdns = self.denied_fqdns_set.iter().cloned().collect();
            }
        }
    }
}

/// [`AuditSink`] wrapper that forwards all writes to the underlying fail-closed
/// `JsonlAuditSink` while observing HTTP/DNS events, emitting host-side
/// notices, reconciling interactive turn activity, and deduplicating duplicate
/// `SessionRevoked` lifecycle events across `ReverseProxy` and `Supervisor`.
pub struct ObservingAuditSink {
    inner: Arc<dyn AuditSink>,
    notices: Arc<NoticeRouter>,
    turn_activity: Arc<TurnActivity>,
    route_activity: HashMap<String, bool>,
    telemetry: Arc<Mutex<ObservedTelemetry>>,
    revoked_event_seq: Arc<OnceCell<Result<u64, AuditError>>>,
}

impl fmt::Debug for ObservingAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservingAuditSink")
            .field("healthy", &self.inner.is_healthy())
            .finish_non_exhaustive()
    }
}

impl ObservingAuditSink {
    /// Wraps `inner` with notice routing, turn-activity observation, and
    /// telemetry collection for `policy`.
    #[must_use]
    pub fn new(
        inner: Arc<dyn AuditSink>,
        notices: Arc<NoticeRouter>,
        turn_activity: Arc<TurnActivity>,
        policy: &PolicyConfig,
    ) -> Self {
        let route_activity = policy
            .routes
            .iter()
            .map(|r| (r.id.clone(), r.counts_as_autonomous_activity))
            .collect();
        Self {
            inner,
            notices,
            turn_activity,
            route_activity,
            telemetry: Arc::new(Mutex::new(ObservedTelemetry::default())),
            revoked_event_seq: Arc::new(OnceCell::new()),
        }
    }

    /// Returns a snapshot of observed live telemetry.
    #[must_use]
    pub fn snapshot(&self) -> ObservedTelemetry {
        self.telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn reconcile_turn_activity(&self, req: &HttpRequestAudit) {
        let counts = req
            .route_id
            .as_deref()
            .and_then(|id| self.route_activity.get(id).copied())
            .unwrap_or(req.endpoint_role != Some(EndpointRole::Auxiliary));
        if !counts {
            return;
        }
        let activity = RequestActivity {
            role: req.endpoint_role.unwrap_or(EndpointRole::Tool),
            counts_as_autonomous_activity: true,
        };
        // Opening and dropping a span reconciles any zero-human-submit gap in
        // interactive mode without failing or panicking in `Drop`.
        if let Ok(mut span) = self.turn_activity.begin_request(activity) {
            if req.timings.t_send_upstream_us.is_some() {
                span.upstream_dispatched();
            }
            drop(span);
        }
    }
}

impl AuditSink for ObservingAuditSink {
    fn is_healthy(&self) -> bool {
        self.inner.is_healthy()
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        let permit = self.inner.reserve()?;
        Ok(Box::new(ObservingAuditPermit {
            inner: permit,
            notices: Arc::clone(&self.notices),
            turn_activity: Arc::clone(&self.turn_activity),
            route_activity: self.route_activity.clone(),
            telemetry: Arc::clone(&self.telemetry),
        }))
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        if matches!(event.kind, AuditEventKind::SessionRevoked { .. }) {
            let inner = Arc::clone(&self.inner);
            let cell = Arc::clone(&self.revoked_event_seq);
            return Box::pin(async move {
                cell.get_or_init(|| async move { inner.record_and_wait(event).await })
                    .await
                    .clone()
            });
        }
        Box::pin(async move {
            let http_copy = match &event.kind {
                AuditEventKind::HttpRequest(req) => Some((**req).clone()),
                _ => None,
            };
            let dns_copy = match &event.kind {
                AuditEventKind::DnsQuery { fqdn, allowed, .. } => Some((fqdn.clone(), *allowed)),
                _ => None,
            };
            let seq = self.inner.record_and_wait(event).await?;
            if let Some(req) = http_copy {
                {
                    let mut stats = self
                        .telemetry
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    stats.record_http(&req);
                }
                self.notices.emit_http_notice(Some(seq), &req);
                self.reconcile_turn_activity(&req);
            } else if let Some((fqdn, allowed)) = dns_copy {
                let mut stats = self
                    .telemetry
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                stats.record_dns(&fqdn, allowed);
            }
            Ok(seq)
        })
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        self.inner.flush()
    }
}

struct ObservingAuditPermit {
    inner: Box<dyn AuditPermit>,
    notices: Arc<NoticeRouter>,
    turn_activity: Arc<TurnActivity>,
    route_activity: HashMap<String, bool>,
    telemetry: Arc<Mutex<ObservedTelemetry>>,
}

impl ObservingAuditPermit {
    fn observe(&self, seq: Option<u64>, event: &AuditEvent) {
        match &event.kind {
            AuditEventKind::HttpRequest(req) => {
                {
                    let mut stats = self
                        .telemetry
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    stats.record_http(req);
                }
                self.notices.emit_http_notice(seq, req);
                let counts = req
                    .route_id
                    .as_deref()
                    .and_then(|id| self.route_activity.get(id).copied())
                    .unwrap_or(req.endpoint_role != Some(EndpointRole::Auxiliary));
                if counts {
                    let activity = RequestActivity {
                        role: req.endpoint_role.unwrap_or(EndpointRole::Tool),
                        counts_as_autonomous_activity: true,
                    };
                    if let Ok(mut span) = self.turn_activity.begin_request(activity) {
                        if req.timings.t_send_upstream_us.is_some() {
                            span.upstream_dispatched();
                        }
                        drop(span);
                    }
                }
            }
            AuditEventKind::DnsQuery { fqdn, allowed, .. } => {
                let mut stats = self
                    .telemetry
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                stats.record_dns(fqdn, *allowed);
            }
            _ => {}
        }
    }
}

impl AuditPermit for ObservingAuditPermit {
    fn commit(self: Box<Self>, event: AuditEvent) {
        self.observe(None, &event);
        self.inner.commit(event);
    }

    fn commit_and_wait(
        self: Box<Self>,
        event: AuditEvent,
    ) -> BoxFuture<'static, Result<u64, AuditError>> {
        let notices = Arc::clone(&self.notices);
        let turn_activity = Arc::clone(&self.turn_activity);
        let route_activity = self.route_activity.clone();
        let telemetry = Arc::clone(&self.telemetry);
        let inner = self.inner;
        let http_copy = match &event.kind {
            AuditEventKind::HttpRequest(req) => Some((**req).clone()),
            _ => None,
        };
        let dns_copy = match &event.kind {
            AuditEventKind::DnsQuery { fqdn, allowed, .. } => Some((fqdn.clone(), *allowed)),
            _ => None,
        };
        Box::pin(async move {
            let seq = inner.commit_and_wait(event).await?;
            if let Some(req) = http_copy {
                {
                    let mut stats = telemetry.lock().unwrap_or_else(PoisonError::into_inner);
                    stats.record_http(&req);
                }
                notices.emit_http_notice(Some(seq), &req);
                let counts = req
                    .route_id
                    .as_deref()
                    .and_then(|id| route_activity.get(id).copied())
                    .unwrap_or(req.endpoint_role != Some(EndpointRole::Auxiliary));
                if counts {
                    let activity = RequestActivity {
                        role: req.endpoint_role.unwrap_or(EndpointRole::Tool),
                        counts_as_autonomous_activity: true,
                    };
                    if let Ok(mut span) = turn_activity.begin_request(activity) {
                        if req.timings.t_send_upstream_us.is_some() {
                            span.upstream_dispatched();
                        }
                        drop(span);
                    }
                }
            } else if let Some((fqdn, allowed)) = dns_copy {
                let mut stats = telemetry.lock().unwrap_or_else(PoisonError::into_inner);
                stats.record_dns(&fqdn, allowed);
            }
            Ok(seq)
        })
    }
}
