//! The seven-stage request pipeline (RFC-004 §2).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bulkhead_core::{
    AuditError, Decision, DecisionReason, ExhaustionMode, HttpMethod, PolicyEngine,
    RevocationReason, SessionState, TrafficClass, TripwireKind, UsageFormat,
};
use bulkhead_policy::{BudgetCheckRequest, BudgetOutcome, CallReservation, LargeBodyAction};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Body;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use tokio::sync::OwnedSemaphorePermit;
use zeroize::Zeroizing;

use super::Shared;
use super::body::{
    MeteredBody, Preflight, PreflightError, ProxyBody, UploadBody, drain, usage_tee,
};
use super::canonical::{
    Canonical, Target, TargetCredential, canonicalize, placeholder_tripwire,
    strip_connection_headers, upstream_headers, upstream_uri,
};
use super::record::RequestRecord;
use super::respond::{Block, remaining};
use crate::canary::CanaryHit;
use crate::lease::ConnectionLease;
use crate::upstream::UpstreamError;
use crate::usage::{OpenAiRequestMeta, OpenAiStreamUsagePolicy, maybe_inject_openai_stream_usage};

/// How long a revoking caller's connection may linger to flush its `403`.
const FLUSH_GRACE: Duration = Duration::from_millis(5);
/// Bounds on reading the rest of a rejected upload so its response is readable.
const DENY_DRAIN_BYTES: u64 = 8 * 1024 * 1024;
const DENY_DRAIN_TIME: Duration = Duration::from_millis(500);

/// Serves one request. Infallible: every failure is rendered as a response.
pub(crate) async fn handle(
    shared: Arc<Shared>,
    conn: Arc<ConnectionLease>,
    request: Request<Incoming>,
) -> Response<ProxyBody> {
    let t_recv_us = shared.now_us();

    // Stage 1: revoked sessions are refused before any other work.
    if shared.lease.is_revoked() {
        return revoked_response(&shared, &conn);
    }

    // Stage 2: no decision is taken unless its audit record has a slot.
    let permit = match shared.audit.reserve() {
        Ok(permit) if shared.audit.is_healthy() => permit,
        Ok(_) => {
            let fault = AuditError::SinkFaulted("audit sink unhealthy".to_owned());
            return audit_fault(&shared, &conn, &fault, TrafficClass::Unknown);
        }
        Err(err) => return audit_fault(&shared, &conn, &err, TrafficClass::Unknown),
    };

    // Pre-Stage-3: canonicalize exactly once, rejecting nothing.
    let (parts, body) = request.into_parts();
    let canonical = canonicalize(
        &parts,
        shared.local_addr,
        &shared.policy,
        &shared.targets,
        &shared.matcher,
    );
    let record = RequestRecord::new(Arc::clone(&shared), permit, &canonical, t_recv_us);
    let exchange = Exchange {
        shared: &shared,
        conn: &conn,
        parts,
        canonical,
    };
    exchange.run(record, body).await
}

/// One request in flight through Stages 3–7.
struct Exchange<'a> {
    shared: &'a Arc<Shared>,
    conn: &'a Arc<ConnectionLease>,
    parts: Parts,
    canonical: Canonical<'a>,
}

impl Exchange<'_> {
    async fn run(mut self, mut record: RequestRecord, body: Incoming) -> Response<ProxyBody> {
        let shared = self.shared;

        // Stage 3: placeholder and metadata safety floor, ahead of policy so a
        // tripwire is never masked by a quiet denial.
        match self.canonical.inspect_credentials(
            &self.parts,
            &shared.policy,
            &shared.matcher,
            &shared.lease,
        ) {
            Ok(None) => {}
            Ok(Some(tripwire)) => {
                let rest = self.drainable(body);
                return self.contain(record, tripwire, rest).await;
            }
            Err(_) => return revoked_response(shared, self.conn),
        }
        let verdict = self.evaluate();
        if matches!(verdict, Decision::Tripwire { .. }) {
            let rest = self.drainable(body);
            return self.contain(record, verdict, rest).await;
        }

        let scan_limit = shared.policy.config().accounting.max_buffered_scan_bytes;
        let Ok(buffer_permit) = self.reserve_buffer(&body, scan_limit).await else {
            return revoked_response(shared, self.conn);
        };
        let read = Preflight::read(
            body,
            Arc::clone(&shared.matcher),
            scan_limit,
            shared.limits.body_idle_timeout,
            buffer_permit,
        );
        let mut preflight = match shared.lease.until_revoked(read).await {
            Err(_) => return revoked_response(shared, self.conn),
            Ok(Ok(preflight)) => preflight,
            Ok(Err((PreflightError::Canary(hit), rest))) => {
                let tripwire = placeholder_tripwire(&hit.slot, "the request body");
                return self.contain(record, tripwire, Some(rest)).await;
            }
            Ok(Err((err @ (PreflightError::Client | PreflightError::TimedOut), _))) => {
                let status = if matches!(err, PreflightError::TimedOut) {
                    408
                } else {
                    400
                };
                return self.deny(record, incomplete(status), None).await;
            }
        };

        // Stage 4: policy. Shadow denials continue with their own decision.
        let verdict = match verdict {
            Decision::Allow { ref rule_id, .. }
                if self.large_body() == LargeBodyAction::Reject413
                    && preflight.exceeds(scan_limit) =>
            {
                Decision::Deny {
                    rule_id: rule_id.clone(),
                    reason: DecisionReason::RequestBodyTooLarge,
                    status_code: 413,
                }
            }
            other => other,
        };
        if !matches!(verdict, Decision::Allow { .. } | Decision::WouldDeny { .. }) {
            return self.deny(record, verdict, preflight.rest.take()).await;
        }
        let Some(target) = self.canonical.target else {
            return self
                .deny(record, unmatched_prefix(), preflight.rest.take())
                .await;
        };

        // The address floor is part of Stage 4: an origin that resolves to a
        // blocked address must not consume budget. Stage 7 dials exactly the
        // addresses validated here.
        let addrs = match shared.upstream.pin(&target.origin).await {
            Err(UpstreamError::Blocked {
                rule,
                detail,
                metadata,
            }) => {
                let rest = preflight.rest.take();
                if metadata {
                    let tripwire = Decision::Tripwire {
                        kind: TripwireKind::MetadataSsrf,
                        rule_id: rule,
                        detail,
                    };
                    return self.contain(record, tripwire, rest).await;
                }
                let denied = Decision::Deny {
                    rule_id: rule,
                    reason: DecisionReason::PolicyDenied,
                    status_code: 403,
                };
                return self.deny(record, denied, rest).await;
            }
            Err(UpstreamError::Revoked) => return revoked_response(shared, self.conn),
            Err(err) => {
                // Policy allowed the request; the upstream is what failed.
                let status = gateway_status(&err);
                record.admit(verdict);
                return self
                    .bad_gateway(record, status, "upstream_unavailable", false)
                    .await;
            }
            Ok(addrs) => addrs,
        };

        // Stage 5: budgets.
        self.forward(record, verdict, target, &addrs, preflight)
            .await
    }

    async fn forward(
        &self,
        mut record: RequestRecord,
        verdict: Decision,
        target: &Target,
        addrs: &Arc<[SocketAddr]>,
        mut preflight: Preflight,
    ) -> Response<ProxyBody> {
        let shared = self.shared;
        if let Err(hit) = self.inject_stream_usage(&mut preflight) {
            let tripwire = placeholder_tripwire(&hit.slot, "the request body");
            return self.contain(record, tripwire, None).await;
        }
        let class = self.canonical.meta.traffic_class;
        let declared_len = self.canonical.meta.content_length;
        let outcome = shared.budgets.check_and_reserve(&BudgetCheckRequest {
            traffic_class: class,
            endpoint_role: self.canonical.meta.endpoint_role,
            host: &self.canonical.meta.host,
            method: &self.canonical.meta.method,
            normalized_path: &self.canonical.meta.path,
            content_length: preflight.complete_len().or(declared_len),
            mode: shared.mode,
        });
        let reservation = match outcome {
            BudgetOutcome::Admitted(reservation) => {
                if matches!(verdict, Decision::WouldDeny { .. }) {
                    shared.metrics.would_deny(class);
                }
                record.admit(verdict);
                reservation
            }
            BudgetOutcome::WouldExceed {
                scope,
                dimension,
                reservation,
            } => {
                // One decision fits a record; a shadow policy denial is the
                // more fundamental of the two.
                if matches!(verdict, Decision::WouldDeny { .. }) {
                    shared.metrics.would_deny(class);
                    record.admit(verdict);
                } else {
                    record.admit(Decision::WouldExceedBudget { scope, dimension });
                }
                reservation
            }
            BudgetOutcome::Rejected(decision) => {
                let rest = preflight.rest.take();
                return if decision.requires_hard_kill() {
                    self.contain(record, decision, rest).await
                } else {
                    self.deny(record, decision, rest).await
                };
            }
        };

        // Stage 6: swap the placeholder for the real credential.
        let injected = match &target.credential {
            Some(cred) => match shared.credential_header(cred).await {
                Ok(value) => {
                    record.inject_slot(&cred.slot);
                    Some(value)
                }
                Err(CredentialUnavailable::Revoked) => {
                    return revoked_response(shared, self.conn);
                }
                Err(CredentialUnavailable::Provider) => {
                    let refunded = reservation.refund_on_transport_error();
                    return self
                        .bad_gateway(record, 502, "credential_unavailable", refunded)
                        .await;
                }
            },
            None => None,
        };

        // The upstream must see the method that was judged: parsing ignores case.
        let method = Method::from_bytes(self.canonical.meta.method.as_str().as_bytes());
        let uri = upstream_uri(&self.canonical.meta.path, &self.parts.uri);
        let (Ok(method), Ok(uri)) = (method, uri) else {
            let refunded = reservation.refund_on_transport_error();
            return self
                .bad_gateway(record, 502, "upstream_unavailable", refunded)
                .await;
        };
        let upload = UploadBody::new(
            Arc::clone(shared),
            Arc::clone(&record.flags),
            class,
            preflight,
            declared_len,
        );
        let mut request = Request::new(upload);
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        *request.headers_mut() = upstream_headers(
            self.parts.headers.clone(),
            target,
            injected,
            self.taps_usage(),
        );
        // Without this, `hyper` sends a `GET` or `HEAD` body of unknown length as
        // an empty one.
        if request.body().size_hint().exact().is_none() {
            request.headers_mut().insert(
                http::header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }

        // Stage 7: forward. The connection task races this whole future against
        // revocation; dropping it commits `record` and retains `reservation`.
        record.mark_sent();
        match shared.upstream.send(&target.origin, addrs, request).await {
            Ok((response, sender)) => {
                self.relay(record, reservation, target, response, sender)
                    .await
            }
            Err(err) => self.failed(record, reservation, &err).await,
        }
    }

    async fn relay(
        &self,
        mut record: RequestRecord,
        reservation: CallReservation,
        target: &Target,
        response: Response<Incoming>,
        sender: SendRequest<UploadBody>,
    ) -> Response<ProxyBody> {
        let shared = self.shared;
        let status = response.status();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            // `Upgrade` is never forwarded, so this is an upstream fault.
            reservation.commit();
            return self
                .bad_gateway(record, 502, "upstream_unavailable", false)
                .await;
        }
        let refunded = reservation.settle_for_status(status.as_u16(), true);
        record.mark_response(status.as_u16(), refunded);

        let (mut head, body) = response.into_parts();
        let format = self
            .canonical
            .route
            .map_or(UsageFormat::None, |r| r.usage_format);
        let tee = usage_tee(
            shared,
            format,
            status.as_u16(),
            &head.headers,
            &self.canonical.meta.path,
        );
        strip_connection_headers(&mut head.headers);
        // `hyper` requires an explicit length to match the body it is given,
        // which only a `HEAD` response may legitimately contradict. It goes by the
        // client's spelling of the method, and so must this.
        if self.parts.method != Method::HEAD {
            if let Some(len) = declared_length(&head.headers) {
                if body.size_hint().exact() != Some(len) {
                    head.headers.remove(http::header::CONTENT_LENGTH);
                }
            }
        }
        let metered = MeteredBody::new(
            Arc::clone(shared),
            body,
            record,
            tee,
            (target.origin.clone(), sender),
            self.conn.unflushed().clone(),
        );
        let mut relayed = Response::new(ProxyBody::Metered(Box::new(metered)));
        *relayed.status_mut() = head.status;
        *relayed.headers_mut() = head.headers;
        relayed
    }

    /// Resolves an exchange that ended before upstream response headers.
    async fn failed(
        &self,
        record: RequestRecord,
        reservation: CallReservation,
        err: &UpstreamError,
    ) -> Response<ProxyBody> {
        let shared = self.shared;
        // Causes on our side of the boundary retain the charge: the upstream
        // may already have accepted the partial request.
        if shared.lease.is_revoked() {
            return revoked_response(shared, self.conn);
        }
        if let Some(cutoff) = record.flags.cutoff().cloned() {
            return self.deny(record, cutoff, None).await;
        }
        if record.flags.client_failed() {
            return self.deny(record, incomplete(400), None).await;
        }
        let refunded = !err.dispatched() && reservation.refund_on_transport_error();
        self.bad_gateway(
            record,
            gateway_status(err),
            "upstream_unavailable",
            refunded,
        )
        .await
    }

    /// Evaluates policy over the canonical request, failing closed.
    fn evaluate(&self) -> Decision {
        let shared = self.shared;
        // The engine has no origin to judge for an unmatched prefix.
        if self.canonical.meta.host_valid && self.canonical.target.is_none() {
            return unmatched_prefix();
        }
        let state = SessionState {
            session_id: shared.session_id.clone(),
            mode: shared.mode,
            revoked: shared.lease.is_revoked(),
            policy_denied_calls: shared.metrics.policy_denied_total(),
            budget_rejected_calls: shared.metrics.budget_rejected_total(&shared.budgets),
        };
        let verdict = shared
            .policy
            .evaluate(&self.canonical.meta, &state)
            .unwrap_or_else(|_| Decision::Deny {
                rule_id: "policy.evaluation".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 403,
            });
        // `TRACE` makes the upstream echo the request, injected credential
        // included, and `CONNECT` asks for an unscanned tunnel. Neither may be
        // forwarded, even by a permissive policy or in shadow mode.
        if matches!(
            self.canonical.meta.method,
            HttpMethod::Trace | HttpMethod::Connect
        ) && matches!(verdict, Decision::Allow { .. } | Decision::WouldDeny { .. })
        {
            return Decision::Deny {
                rule_id: "broker.forbidden-method".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 405,
            };
        }
        verdict
    }

    fn taps_usage(&self) -> bool {
        self.shared.policy.config().telemetry.extract_llm_usage
            && self
                .canonical
                .route
                .is_some_and(|r| r.usage_format != UsageFormat::None)
    }

    fn large_body(&self) -> LargeBodyAction {
        self.canonical
            .route
            .map_or_else(LargeBodyAction::default, |r| r.large_body)
    }

    /// The unread body to drain before a diagnostic `403`, unless reading it would
    /// make `hyper` send `100 Continue` on a session that is already revoked.
    fn drainable(&self, body: Incoming) -> Option<Incoming> {
        (!self.parts.headers.contains_key(http::header::EXPECT)).then_some(body)
    }

    /// Reserves pre-flight buffer space so concurrent uploads cannot grow the
    /// broker's memory without bound.
    async fn reserve_buffer(
        &self,
        body: &Incoming,
        limit: u64,
    ) -> Result<Option<OwnedSemaphorePermit>, crate::lease::LeaseRevoked> {
        if body.is_end_stream() {
            return Ok(None);
        }
        let bytes = self
            .canonical
            .meta
            .content_length
            .map_or(limit, |len| len.min(limit));
        let kib = u32::try_from(bytes / 1024 + 1).unwrap_or(u32::MAX);
        let permit = self
            .shared
            .lease
            .until_revoked(Arc::clone(&self.shared.buffers).acquire_many_owned(kib))
            .await?;
        // The semaphore is never closed.
        Ok(permit.ok())
    }

    /// Opts the upstream into reporting stream usage, where the route asks for it.
    ///
    /// Re-serializing decodes JSON string escapes, so the pre-flight scan says
    /// nothing about the rewritten body and it is scanned again.
    fn inject_stream_usage(&self, preflight: &mut Preflight) -> Result<(), CanaryHit> {
        let Some(route) = self.canonical.route else {
            return Ok(());
        };
        if !route.inject_openai_stream_usage {
            return Ok(());
        }
        let Some(body) = preflight.complete_body() else {
            return Ok(());
        };
        let accounting = &self.shared.policy.config().accounting;
        let policy = OpenAiStreamUsagePolicy {
            inject_openai_stream_usage: true,
            max_buffered_scan_bytes: usize::try_from(accounting.max_buffered_scan_bytes)
                .unwrap_or(usize::MAX),
        };
        // An undecodable value could hide a signature header; leave it alone.
        let Some(headers) = self
            .parts
            .headers
            .iter()
            .map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(());
        };
        let meta = OpenAiRequestMeta::from_headers(headers);
        if let Some(rewritten) =
            maybe_inject_openai_stream_usage(policy, route.usage_format, &meta, body)
        {
            if let Some(hit) = self.shared.matcher.find(&rewritten) {
                return Err(hit);
            }
            preflight.replace(rewritten);
        }
        Ok(())
    }

    // -- Terminal responses -------------------------------------------------

    fn block(&self, decision: &Decision) -> Block {
        let shared = self.shared;
        let mut block =
            Block::from_decision(decision, self.canonical.meta.traffic_class, shared.mode);
        if let Some(budget) = &mut block.budget {
            budget.remaining = remaining(&shared.budgets.summary(), budget.scope);
        }
        block
    }

    /// Refuses the request, leaving the session running.
    async fn deny(
        &self,
        mut record: RequestRecord,
        decision: Decision,
        rest: Option<Incoming>,
    ) -> Response<ProxyBody> {
        let mut block = self.block(&decision);
        record.block(decision, block.status);
        let (seq, ()) = tokio::join!(
            record.commit_block(),
            drain(rest, DENY_DRAIN_BYTES, DENY_DRAIN_TIME)
        );
        match seq {
            Ok(seq) => {
                block.event_id = Some(seq);
                block.into_response()
            }
            Err(err) => audit_fault(
                self.shared,
                self.conn,
                &err,
                self.canonical.meta.traffic_class,
            ),
        }
    }

    /// Terminates the session: Phase 1 revocation, then the `DiskBarrier`
    /// record, then a best-effort diagnostic `403` (RFC-004 §2 invariant 4).
    async fn contain(
        &self,
        mut record: RequestRecord,
        decision: Decision,
        rest: Option<Incoming>,
    ) -> Response<ProxyBody> {
        let mut block = self.block(&decision);
        let reason = match &decision {
            Decision::Tripwire { kind, .. } => RevocationReason::Tripwire(*kind),
            Decision::BudgetExceeded {
                exhaustion: ExhaustionMode::HardStop,
                ..
            } => RevocationReason::BudgetHardStop,
            _ => RevocationReason::RuntimeError,
        };
        record.block(decision, block.status);
        self.shared
            .lease
            .revoke_except_caller(reason, self.conn.id());
        let (seq, ()) = tokio::join!(
            record.commit_block(),
            drain(rest, DENY_DRAIN_BYTES, FLUSH_GRACE)
        );
        match seq {
            Ok(seq) => {
                block.event_id = Some(seq);
                block.close = true;
                start_grace(self.shared, self.conn);
                block.into_response()
            }
            Err(err) => audit_fault(
                self.shared,
                self.conn,
                &err,
                self.canonical.meta.traffic_class,
            ),
        }
    }

    async fn bad_gateway(
        &self,
        record: RequestRecord,
        status: u16,
        reason: &'static str,
        refunded: bool,
    ) -> Response<ProxyBody> {
        let class = self.canonical.meta.traffic_class;
        match record.commit_upstream_failure(status, refunded).await {
            Ok(seq) => {
                let mut block = Block::fault(
                    status,
                    self.canonical
                        .meta
                        .route_id
                        .as_deref()
                        .unwrap_or("default-deny-route"),
                    reason,
                    "the upstream could not be reached",
                    class,
                    self.shared.mode,
                );
                block.event_id = Some(seq);
                block.into_response()
            }
            Err(err) => audit_fault(self.shared, self.conn, &err, class),
        }
    }
}

/// Why no credential could be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialUnavailable {
    Revoked,
    Provider,
}

/// Formats `[scheme ]secret` as a sensitive header value.
pub(crate) fn credential_value(
    cred: &TargetCredential,
    secret: &str,
) -> Result<HeaderValue, CredentialUnavailable> {
    let raw = Zeroizing::new(match &cred.config.scheme {
        Some(scheme) => format!("{scheme} {secret}"),
        None => secret.to_owned(),
    });
    let mut value = HeaderValue::from_str(&raw).map_err(|_| CredentialUnavailable::Provider)?;
    value.set_sensitive(true);
    Ok(value)
}

const fn gateway_status(err: &UpstreamError) -> u16 {
    if err.timed_out() { 504 } else { 502 }
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

fn unmatched_prefix() -> Decision {
    Decision::Deny {
        rule_id: "default-deny-prefix".to_owned(),
        reason: DecisionReason::UnmatchedPrefix,
        status_code: 404,
    }
}

fn incomplete(status_code: u16) -> Decision {
    Decision::Deny {
        rule_id: "broker.request-incomplete".to_owned(),
        reason: DecisionReason::ClientDisconnectedMidStream,
        status_code,
    }
}

/// Closes the caller's connection once its diagnostic had a chance to flush.
fn start_grace(shared: &Arc<Shared>, conn: &Arc<ConnectionLease>) {
    let token = conn.token().clone();
    shared.tasks.spawn(async move {
        tokio::time::sleep(FLUSH_GRACE).await;
        token.cancel();
    });
}

/// Stage 1 refusal. An audit fault keeps reporting itself as the cause.
fn revoked_response(shared: &Arc<Shared>, conn: &Arc<ConnectionLease>) -> Response<ProxyBody> {
    let mut block = if shared.lease.revocation_reason() == Some(RevocationReason::AuditFailed) {
        audit_block(
            shared,
            DecisionReason::AuditSinkFaulted,
            TrafficClass::Unknown,
        )
    } else {
        Block::fault(
            403,
            "session.revoked",
            DecisionReason::SessionRevoked.as_str(),
            "session revoked",
            TrafficClass::Unknown,
            shared.mode,
        )
    };
    block.close = true;
    start_grace(shared, conn);
    block.into_response()
}

fn audit_block(shared: &Shared, reason: DecisionReason, class: TrafficClass) -> Block {
    Block::fault(
        503,
        "audit.sink",
        reason.as_str(),
        "audit sink unavailable; outbound requests are blocked",
        class,
        shared.mode,
    )
}

/// Fails closed on an audit error. Saturation is transient backpressure; any
/// other error means records can no longer be trusted, so the session ends.
fn audit_fault(
    shared: &Arc<Shared>,
    conn: &Arc<ConnectionLease>,
    err: &AuditError,
    class: TrafficClass,
) -> Response<ProxyBody> {
    if *err == AuditError::BufferSaturated {
        return audit_block(shared, DecisionReason::AuditBufferSaturated, class).into_response();
    }
    shared
        .lease
        .revoke_except_caller(RevocationReason::AuditFailed, conn.id());
    let mut block = audit_block(shared, DecisionReason::AuditSinkFaulted, class);
    block.close = true;
    start_grace(shared, conn);
    block.into_response()
}
