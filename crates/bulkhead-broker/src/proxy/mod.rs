//! Path-prefixed `*_BASE_URL` reverse proxy (Pattern A, `docs/ARCHITECTURE.md`
//! §5.1).
//!
//! [`ReverseProxy::start`] binds a loopback listener and serves one session.
//! Every request crosses the pipeline of RFC-004 §2: lease check, audit slot
//! reservation, placeholder and metadata floor, policy, budget, credential swap,
//! then a forward that is raced against revocation.
//!
//! Both sides of the proxy speak HTTP/1.1 only, so a connection carries at most
//! one request and the diagnostic `403` after an in-band revocation has no
//! sibling streams to leak. HTTP/2 arrives with the Pattern B work.

mod body;
mod canonical;
mod metrics;
mod pipeline;
mod record;
mod respond;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditSink, CredentialError, CredentialProvider,
    CredentialRequest, CredentialSlot, Durability, FrictionSummary, PlaceholderToken, PolicyMode,
    RevocationReason, RunId, SessionId, TrafficClass, TrafficClassSummary,
};
use bulkhead_policy::{BudgetManager, CompiledPolicy, CredentialConfig};
use bulkhead_watch::audit::utc_timestamp_ms;
use http::HeaderValue;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ClientConfig;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use self::body::UploadBody;
use self::canonical::{Target, TargetCredential, TargetError, targets};
use self::metrics::Metrics;
use self::pipeline::{CredentialUnavailable, credential_value};
use crate::canary::{MatcherBuildError, PlaceholderMatcher};
use crate::lease::{ConnectionLease, LeaseRevoked, SessionLease};
use crate::upstream::{
    Origin, SystemResolver, UpstreamClient, UpstreamResolver, UpstreamTimeouts, default_tls_config,
};
use crate::usage::UsageTapLimits;

/// Largest request head, and largest single read, accepted from a client.
const MAX_HEAD_BYTES: usize = 128 * 1024;
/// How often an idle session checks that its audit sink still accepts writes.
const AUDIT_HEALTH_INTERVAL: Duration = Duration::from_millis(50);
/// Floor for the memory shared by all concurrent pre-flight buffers.
const MIN_BUFFER_POOL_BYTES: u64 = 64 * 1024 * 1024;
/// Dynamic credentials are renewed this long before they expire.
const CREDENTIAL_RENEWAL_MARGIN_MS: u64 = 30_000;

/// Resource bounds and timeouts for one proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyLimits {
    /// Maximum concurrent downstream connections; further clients wait.
    pub max_connections: usize,
    /// Maximum wait for a complete request head, including keep-alive idle time.
    pub header_read_timeout: Duration,
    /// Maximum gap between chunks while buffering a request body pre-flight.
    pub body_idle_timeout: Duration,
    /// Deadline for resolving, and for each TCP/TLS connection attempt.
    pub connect_timeout: Duration,
    /// Deadline from dispatch to upstream response headers. Non-streaming
    /// inference can legitimately take minutes.
    pub response_header_timeout: Duration,
    /// Deadline for resolving a credential from its provider.
    pub credential_timeout: Duration,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            header_read_timeout: Duration::from_secs(60),
            body_idle_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            response_header_timeout: Duration::from_secs(600),
            credential_timeout: Duration::from_secs(10),
        }
    }
}

/// Inputs for [`ReverseProxy::start`].
pub struct ReverseProxyConfig {
    /// Full run identifier recorded in audit events. Must belong to `lease`.
    pub run_id: RunId,
    /// Session lease. Created first so it can also be bound to the audit sink
    /// with [`SessionLease::bind_audit_faults`].
    pub lease: SessionLease,
    /// Compiled policy to enforce.
    pub policy: Arc<CompiledPolicy>,
    /// Session enforcement mode override; defaults to the policy's own mode.
    pub mode: Option<PolicyMode>,
    /// Fail-closed audit sink.
    pub audit: Arc<dyn AuditSink>,
    /// Credential providers, selected by source URI scheme.
    pub providers: Vec<Arc<dyn CredentialProvider>>,
    /// DNS resolver for upstream origins.
    pub resolver: Arc<dyn UpstreamResolver>,
    /// Client TLS configuration, or `None` for [`default_tls_config`].
    pub tls: Option<ClientConfig>,
    /// Loopback port to listen on; `0` picks a free one.
    pub port: u16,
    /// Resource bounds and timeouts.
    pub limits: ProxyLimits,
}

impl ReverseProxyConfig {
    /// Creates a configuration with default DNS, TLS, port, and limits.
    #[must_use]
    pub fn new(
        run_id: RunId,
        lease: SessionLease,
        policy: Arc<CompiledPolicy>,
        audit: Arc<dyn AuditSink>,
        providers: Vec<Arc<dyn CredentialProvider>>,
    ) -> Self {
        Self {
            run_id,
            lease,
            policy,
            mode: None,
            audit,
            providers,
            resolver: Arc::new(SystemResolver),
            tls: None,
            port: 0,
            limits: ProxyLimits::default(),
        }
    }
}

impl fmt::Debug for ReverseProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseProxyConfig")
            .field("run_id", &self.run_id)
            .field("lease", &self.lease)
            .field("mode", &self.mode)
            .field("port", &self.port)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Failure to start a [`ReverseProxy`]. No traffic has been served.
#[derive(Debug, Error)]
pub enum ProxyStartError {
    /// The run does not belong to the lease's session.
    #[error("run id does not belong to the lease's session")]
    SessionMismatch,
    /// A policy route cannot be served.
    #[error("unusable policy route: {0}")]
    Policy(String),
    /// No provider handles a credential source's URI scheme.
    #[error("no credential provider for slot '{0}'")]
    MissingProvider(CredentialSlot),
    /// A credential could not be resolved.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// The TLS client or random source could not be initialized.
    #[error("crypto initialization failed: {0}")]
    Crypto(String),
    /// The placeholder matcher could not be built.
    #[error(transparent)]
    Matcher(#[from] MatcherBuildError),
    /// The loopback listener could not be bound.
    #[error("failed to bind loopback listener: {0}")]
    Bind(#[from] io::Error),
    /// The lease was revoked during startup.
    #[error(transparent)]
    Revoked(#[from] LeaseRevoked),
}

impl From<TargetError> for ProxyStartError {
    fn from(err: TargetError) -> Self {
        Self::Policy(err.to_string())
    }
}

/// State shared by every connection of one session.
pub(crate) struct Shared {
    session_id: SessionId,
    run_id: RunId,
    lease: SessionLease,
    policy: Arc<CompiledPolicy>,
    mode: PolicyMode,
    budgets: BudgetManager,
    audit: Arc<dyn AuditSink>,
    providers: Vec<Arc<dyn CredentialProvider>>,
    targets: Vec<Target>,
    matcher: Arc<PlaceholderMatcher>,
    upstream: UpstreamClient<UploadBody>,
    metrics: Metrics,
    limits: ProxyLimits,
    tap_limits: UsageTapLimits,
    buffers: Arc<Semaphore>,
    local_addr: SocketAddr,
    epoch: Instant,
    tasks: TaskTracker,
    shutdown: CancellationToken,
    /// Set by whoever runs [`Shared::close_session`].
    closed: AtomicBool,
}

impl Shared {
    fn now_us(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// Builds the real credential header for `cred`, renewing it first if it is
    /// about to expire.
    async fn credential_header(
        &self,
        cred: &TargetCredential,
    ) -> Result<HeaderValue, CredentialUnavailable> {
        let now = utc_timestamp_ms();
        let expiry = self
            .lease
            .with_credential(&cred.slot, |c| c.and_then(|c| c.expires_at_ms))
            .map_err(|_| CredentialUnavailable::Revoked)?;
        if expiry.is_some_and(|at| at <= now.saturating_add(CREDENTIAL_RENEWAL_MARGIN_MS)) {
            let renewal = resolve_credential(
                &self.providers,
                &self.session_id,
                &cred.slot,
                &cred.config,
                self.limits.credential_timeout,
            );
            match self.lease.until_revoked(renewal).await {
                Err(_) => return Err(CredentialUnavailable::Revoked),
                Ok(Ok(fresh)) => self
                    .lease
                    .insert_credential(fresh)
                    .map_err(|_| CredentialUnavailable::Revoked)?,
                // A credential inside its renewal margin is still usable.
                Ok(Err(_)) if expiry.is_some_and(|at| at > now) => {}
                Ok(Err(_)) => return Err(CredentialUnavailable::Provider),
            }
        }
        self.lease
            .with_credential(&cred.slot, |c| {
                c.map_or(Err(CredentialUnavailable::Provider), |c| {
                    credential_value(cred, c.secret.expose())
                })
            })
            .map_err(|_| CredentialUnavailable::Revoked)?
    }

    /// Persists the `SessionRevoked` record if the lease is revoked, returning
    /// whether it was. Waits for Phase 1 to finish first.
    async fn record_if_revoked(&self) -> bool {
        if !self.lease.is_revoked() {
            return false;
        }
        let revocation = self.lease.revoked().await;
        let event = AuditEvent {
            session_id: self.session_id.clone(),
            run_id: self.run_id.clone(),
            timestamp_ms: utc_timestamp_ms(),
            durability: Durability::DiskBarrier,
            kind: AuditEventKind::SessionRevoked {
                reason: revocation.reason,
                phase1_us: u64::try_from(revocation.phase1.as_micros()).unwrap_or(u64::MAX),
            },
        };
        // Fails only if the sink itself is the reason for the revocation.
        let _ = self.audit.record_and_wait(event).await;
        true
    }

    /// Records a revocation and releases provider leases, once per session.
    async fn close_session(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // Concurrent, so a stalled audit disk cannot keep credentials alive.
        let (recorded, ()) =
            tokio::join!(self.record_if_revoked(), self.revoke_provider_sessions());
        if !recorded {
            // A revocation may have arrived during the release.
            self.record_if_revoked().await;
        }
    }

    async fn revoke_provider_sessions(&self) {
        revoke_sessions(
            &self.providers,
            &self.session_id,
            self.limits.credential_timeout,
        )
        .await;
    }
}

async fn revoke_sessions(
    providers: &[Arc<dyn CredentialProvider>],
    session_id: &SessionId,
    timeout: Duration,
) {
    for provider in providers {
        let revoke = provider.revoke_session(session_id.clone());
        let _ = tokio::time::timeout(timeout, revoke).await;
    }
}

async fn resolve_credential(
    providers: &[Arc<dyn CredentialProvider>],
    session_id: &SessionId,
    slot: &CredentialSlot,
    config: &CredentialConfig,
    timeout: Duration,
) -> Result<bulkhead_core::ResolvedCredential, ProxyStartError> {
    let scheme = config.source.split_once("://").map_or("", |(s, _)| s);
    let provider = providers
        .iter()
        .find(|p| p.scheme() == scheme)
        .ok_or_else(|| ProxyStartError::MissingProvider(slot.clone()))?;
    let request = CredentialRequest {
        slot: slot.clone(),
        source_uri: config.source.clone(),
        session_id: session_id.clone(),
    };
    let unavailable = |detail: &str| CredentialError::ProviderUnavailable {
        slot: slot.to_string(),
        detail: detail.to_owned(),
    };
    let mut resolved = tokio::time::timeout(timeout, provider.resolve(request))
        .await
        .map_err(|_| unavailable("timed out"))??;
    if resolved.secret.is_empty() {
        return Err(unavailable("resolved to an empty value").into());
    }
    // The lease is keyed by the slot that was asked for.
    resolved.slot = slot.clone();
    Ok(resolved)
}

/// A running per-session reverse proxy.
///
/// Dropping it stops the listener and closes every connection. Prefer
/// [`ReverseProxy::shutdown`], which also releases vended credentials and
/// flushes the audit sink.
pub struct ReverseProxy {
    shared: Arc<Shared>,
}

impl fmt::Debug for ReverseProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseProxy")
            .field("local_addr", &self.shared.local_addr)
            .field("mode", &self.shared.mode)
            .field("lease", &self.shared.lease)
            .finish_non_exhaustive()
    }
}

impl ReverseProxy {
    /// Resolves credentials, mints placeholders, binds a loopback listener, and
    /// starts serving on the current Tokio runtime.
    ///
    /// If startup fails, provider leases vended along the way are released.
    pub async fn start(config: ReverseProxyConfig) -> Result<Self, ProxyStartError> {
        let session_id = config.lease.session_id().clone();
        if config.run_id.session_id() != session_id {
            return Err(ProxyStartError::SessionMismatch);
        }
        let providers = config.providers.clone();
        let timeout = config.limits.credential_timeout;
        let started = Self::launch(config, session_id.clone()).await;
        if started.is_err() {
            revoke_sessions(&providers, &session_id, timeout).await;
        }
        started
    }

    async fn launch(
        config: ReverseProxyConfig,
        session_id: SessionId,
    ) -> Result<Self, ProxyStartError> {
        let ReverseProxyConfig {
            run_id,
            lease,
            policy,
            mode,
            audit,
            providers,
            resolver,
            tls,
            port,
            limits,
        } = config;
        let crypto = |e: rustls::Error| ProxyStartError::Crypto(e.to_string());
        let tls = match tls {
            Some(tls) => tls,
            None => default_tls_config().map_err(crypto)?,
        };
        let targets = targets(policy.config())?;
        let credentials: BTreeMap<&CredentialSlot, &CredentialConfig> = targets
            .iter()
            .filter_map(|t| t.credential.as_ref())
            .map(|c| (&c.slot, &c.config))
            .collect();

        let mut placeholders = BTreeMap::new();
        for (slot, credential) in credentials {
            let resolved = resolve_credential(
                &providers,
                &session_id,
                slot,
                credential,
                limits.credential_timeout,
            )
            .await?;
            lease.insert_credential(resolved)?;
            placeholders.insert(slot.clone(), mint_placeholder(&session_id)?);
        }
        let matcher = Arc::new(PlaceholderMatcher::new(&placeholders)?);
        for (slot, token) in placeholders {
            lease.insert_placeholder(slot, token)?;
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let local_addr = listener.local_addr()?;
        let tasks = TaskTracker::new();
        let shutdown = CancellationToken::new();
        let accounting = &policy.config().accounting;
        let buffer_pool =
            MIN_BUFFER_POOL_BYTES.max(accounting.max_buffered_scan_bytes.saturating_mul(2));
        let tap_limits = usize::try_from(accounting.max_decompressed_tap_bytes)
            .ok()
            .and_then(|cap| UsageTapLimits::with_decompressed_cap(cap).ok())
            .unwrap_or_default();
        let upstream = UpstreamClient::new(
            lease.clone(),
            resolver,
            tls,
            policy.config().sandbox.allow_loopback_upstream,
            UpstreamTimeouts {
                connect: limits.connect_timeout,
                response_headers: limits.response_header_timeout,
            },
            targets
                .iter()
                .map(|t| t.origin.clone())
                .collect::<Vec<Origin>>(),
            tasks.clone(),
            shutdown.clone(),
        );
        let shared = Arc::new(Shared {
            session_id,
            run_id,
            mode: mode.unwrap_or(policy.config().policy.mode),
            budgets: policy.budget_manager(),
            lease,
            policy,
            audit,
            providers,
            targets,
            matcher,
            upstream,
            metrics: Metrics::default(),
            limits,
            tap_limits,
            buffers: Arc::new(Semaphore::new(
                usize::try_from(buffer_pool / 1024).unwrap_or(Semaphore::MAX_PERMITS),
            )),
            local_addr,
            epoch: Instant::now(),
            tasks,
            shutdown,
            closed: AtomicBool::new(false),
        });
        shared
            .tasks
            .spawn(accept_loop(Arc::clone(&shared), listener));
        shared.tasks.spawn(watch_revocation(Arc::clone(&shared)));
        shared.tasks.spawn(watch_audit_health(Arc::clone(&shared)));
        Ok(Self { shared })
    }

    /// Address of the loopback listener.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local_addr
    }

    /// `*_BASE_URL` value for a Pattern A `local_prefix`, if the policy has it.
    #[must_use]
    pub fn base_url(&self, local_prefix: &str) -> Option<String> {
        self.shared
            .targets
            .iter()
            .any(|t| t.prefix == local_prefix)
            .then(|| format!("http://{}{local_prefix}", self.shared.local_addr))
    }

    /// The session lease; also the source of placeholders for the sandbox
    /// environment ([`SessionLease::placeholder`]).
    #[must_use]
    pub fn lease(&self) -> &SessionLease {
        &self.shared.lease
    }

    /// Live budget state.
    #[must_use]
    pub fn budgets(&self) -> &BudgetManager {
        &self.shared.budgets
    }

    /// Per-class call and byte counters.
    #[must_use]
    pub fn traffic_summary(&self) -> BTreeMap<TrafficClass, TrafficClassSummary> {
        self.shared.metrics.traffic(&self.shared.budgets)
    }

    /// Denial and retry-amplification telemetry.
    #[must_use]
    pub fn friction_summary(&self) -> FrictionSummary {
        self.shared.metrics.friction(&self.shared.budgets)
    }

    /// Closes the listener and every connection, releases provider leases, and
    /// flushes the audit sink.
    pub async fn shutdown(self) -> Result<(), AuditError> {
        self.shared.shutdown.cancel();
        self.shared.tasks.close();
        self.shared.tasks.wait().await;
        // Closing the connections may itself have revoked the session, so this
        // runs last. It is a no-op if `watch_revocation` got there first.
        self.shared.close_session().await;
        self.shared.audit.flush().await
    }
}

impl Drop for ReverseProxy {
    fn drop(&mut self) {
        self.shared.shutdown.cancel();
    }
}

/// Mints a session placeholder from the TLS provider's CSPRNG.
fn mint_placeholder(session_id: &SessionId) -> Result<PlaceholderToken, ProxyStartError> {
    let mut entropy = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut entropy)
        .map_err(|_| ProxyStartError::Crypto("random source unavailable".to_owned()))?;
    Ok(PlaceholderToken::from_entropy(session_id, entropy))
}

async fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    let slots = Arc::new(Semaphore::new(
        shared
            .limits
            .max_connections
            .clamp(1, Semaphore::MAX_PERMITS),
    ));
    let serve = async {
        loop {
            let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            match listener.accept().await {
                Ok((socket, _)) => match shared.lease.register_connection() {
                    Ok(conn) => {
                        let task = serve_connection(Arc::clone(&shared), conn, socket, slot);
                        shared.tasks.spawn(task);
                    }
                    Err(LeaseRevoked) => return,
                },
                // Typically descriptor exhaustion; back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    };
    tokio::select! {
        biased;
        () = shared.shutdown.cancelled() => {}
        _ = shared.lease.until_revoked(serve) => {}
    }
}

async fn serve_connection(
    shared: Arc<Shared>,
    conn: ConnectionLease,
    socket: TcpStream,
    _slot: OwnedSemaphorePermit,
) {
    let _ = socket.set_nodelay(true);
    let io = TokioIo::new(conn.gate(socket));
    let token = conn.token().clone();
    let conn = Arc::new(conn);
    let service = {
        let shared = Arc::clone(&shared);
        service_fn(move |request| {
            let (shared, conn) = (Arc::clone(&shared), Arc::clone(&conn));
            async move { Ok::<_, Infallible>(pipeline::handle(shared, conn, request).await) }
        })
    };
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(shared.limits.header_read_timeout)
        .max_buf_size(MAX_HEAD_BYTES)
        .serve_connection(io, service);
    // Dropping the connection closes the socket at once. `graceful_shutdown`
    // would wait for the active stream (RFC-004 §3.1).
    tokio::select! {
        biased;
        () = token.cancelled() => {}
        () = shared.shutdown.cancelled() => {}
        _ = connection => {}
    }
}

/// Revokes the session if the audit sink faults while no request is there to
/// notice. [`SessionLease::bind_audit_faults`] reacts without this delay, but a
/// caller-supplied sink cannot be checked for it.
async fn watch_audit_health(shared: Arc<Shared>) {
    let watch = async {
        while shared.audit.is_healthy() {
            tokio::time::sleep(AUDIT_HEALTH_INTERVAL).await;
        }
        shared.lease.revoke_now(RevocationReason::AuditFailed);
    };
    tokio::select! {
        biased;
        () = shared.shutdown.cancelled() => {}
        _ = shared.lease.until_revoked(watch) => {}
    }
}

/// Closes the session as soon as it is revoked. Once shutdown has begun,
/// [`ReverseProxy::shutdown`] does so instead, after every connection is gone.
async fn watch_revocation(shared: Arc<Shared>) {
    tokio::select! {
        biased;
        _ = shared.lease.revoked() => shared.close_session().await,
        () = shared.shutdown.cancelled() => {}
    }
}
