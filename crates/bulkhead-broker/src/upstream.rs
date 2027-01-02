//! Session-pooled upstream HTTP/1.1 client pinned to validated addresses
//! (`OQ-09`).
//!
//! An origin is resolved once per session. *Every* address in the answer must
//! pass `bulkhead-policy`'s non-overridable IP safety floor or the whole answer
//! is refused, and the TCP dial targets those exact addresses, so nothing is
//! resolved again between the check and the connect. If every pinned address
//! stops accepting connections the pin is dropped, and the next request
//! resolves and validates afresh. Callers pass the addresses they validated to
//! the send, which never resolves by itself.
//!
//! Pooled connections run behind `GatedIo` and are driven by tasks bound to
//! the lease's `stream_token`: revocation closes them and refuses any write
//! still in flight.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bulkhead_core::{BoxFuture, PolicyError};
use bulkhead_policy::{
    is_loopback_host, is_loopback_ip, is_metadata_ip, parse_and_validate_origin,
    validate_ip_safety_floor,
};
use bytes::Bytes;
use http::{HeaderValue, Request, Response};
use http_body::Body;
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::lease::{GatedIo, SessionLease};

/// Idle connections kept per origin.
const MAX_IDLE_PER_ORIGIN: usize = 16;
/// Idle connections older than this are not reused.
const MAX_IDLE_AGE: Duration = Duration::from_secs(55);
/// How long a returned connection may take to settle before it is discarded.
const POOL_READY_TIMEOUT: Duration = Duration::from_millis(50);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// DNS seam used by the upstream client.
///
/// Answers are untrusted: the client validates every returned address.
pub trait UpstreamResolver: fmt::Debug + Send + Sync {
    /// Resolves `host` to candidate addresses.
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

/// Host resolver (`getaddrinfo`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl UpstreamResolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, 0))
                .await?
                .map(|addr| addr.ip())
                .collect())
        })
    }
}

/// Failure to reach an upstream origin.
#[derive(Debug, Error)]
pub enum UpstreamError {
    /// A resolved address violated the IP safety floor.
    #[error("{detail}")]
    Blocked {
        /// Violated safety-floor rule identifier.
        rule: String,
        /// Sanitized diagnostic detail.
        detail: String,
        /// Whether the address is a cloud metadata endpoint.
        metadata: bool,
    },
    /// The origin could not be resolved.
    #[error("upstream name resolution failed: {0}")]
    Resolve(String),
    /// No pinned address accepted a connection.
    #[error("upstream connection failed: {0}")]
    Connect(String),
    /// The connection failed after the request was dispatched, before response
    /// headers arrived.
    #[error("upstream request failed: {0}")]
    Exchange(String),
    /// Resolution or connection setup took too long.
    #[error("upstream connection timed out")]
    TimedOut,
    /// The request was dispatched but no response headers arrived in time.
    #[error("upstream response timed out")]
    ResponseTimedOut,
    /// The session lease was revoked.
    #[error("session lease revoked")]
    Revoked,
}

impl UpstreamError {
    /// Whether the upstream may have received the request. Such a call keeps its
    /// charge (RFC-006 §4.1); otherwise an upstream that never answers would
    /// serve unlimited calls.
    pub(crate) const fn dispatched(&self) -> bool {
        matches!(self, Self::Exchange(_) | Self::ResponseTimedOut)
    }

    pub(crate) const fn timed_out(&self) -> bool {
        matches!(self, Self::TimedOut | Self::ResponseTimedOut)
    }
}

/// Canonical upstream origin of a Pattern A route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    tls: bool,
    host: String,
    port: u16,
}

impl Origin {
    /// Parses a policy origin URL using the policy crate's own validator.
    pub fn parse(origin: &str, allow_loopback: bool) -> Result<Self, PolicyError> {
        let parsed = parse_and_validate_origin(origin, allow_loopback)?;
        Ok(Self {
            tls: parsed.scheme == "https",
            host: parsed.host,
            port: parsed.port,
        })
    }

    /// Canonical host (IPv6 literals unbracketed).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Effective TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// `Host` header value for requests to this origin.
    pub(crate) fn host_header(&self) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.tls { 443 } else { 80 } {
            HeaderValue::from_str(&host)
        } else {
            HeaderValue::from_str(&format!("{host}:{}", self.port))
        }
    }
}

/// Returns the default client TLS configuration: `aws-lc-rs`, Mozilla roots.
pub fn default_tls_config() -> Result<ClientConfig, rustls::Error> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    tls_config_with_roots(roots)
}

/// Returns a client TLS configuration trusting exactly `roots`.
pub fn tls_config_with_roots(roots: RootCertStore) -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Validates a DNS answer, returning the addresses only if all are permitted.
///
/// `allow_loopback` is the policy's `sandbox.allow_loopback_upstream`. It admits
/// loopback only for origins that are themselves loopback names, so a public
/// hostname rebinding to `127.0.0.1` stays blocked even when it is set. As
/// RFC-006 §3.2 specifies, it also admits RFC 1918 and ULA addresses, for any
/// origin.
///
/// A metadata address is reported in preference to any other blocked one, so the
/// verdict does not depend on the order of the answer.
pub fn validate_candidates(
    host: &str,
    candidates: &[IpAddr],
    allow_loopback: bool,
) -> Result<(), UpstreamError> {
    if candidates.is_empty() {
        return Err(UpstreamError::Resolve(format!("no addresses for '{host}'")));
    }
    let metadata_first = candidates
        .iter()
        .filter(|ip| is_metadata_ip(**ip))
        .chain(candidates);
    for &ip in metadata_first {
        let verdict = validate_ip_safety_floor(ip, allow_loopback);
        let (rule, detail) = match verdict {
            Ok(()) if is_loopback_ip(ip) && !is_loopback_host(host) => (
                "safety-floor.loopback".to_owned(),
                format!("loopback address '{ip}' is blocked"),
            ),
            Ok(()) => continue,
            Err(PolicyError::SafetyFloorViolation { rule, detail }) => (rule, detail),
            Err(other) => ("safety-floor.ip-range".to_owned(), other.to_string()),
        };
        return Err(UpstreamError::Blocked {
            rule,
            detail: format!("upstream host '{host}' resolved to a blocked address: {detail}"),
            metadata: is_metadata_ip(ip),
        });
    }
    Ok(())
}

/// Timeouts applied to upstream I/O.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UpstreamTimeouts {
    pub(crate) connect: Duration,
    pub(crate) response_headers: Duration,
}

struct Idle<B> {
    sender: SendRequest<B>,
    since: Instant,
}

/// Per-origin pin and idle pool.
struct OriginState<B> {
    pinned: tokio::sync::Mutex<Option<Arc<[SocketAddr]>>>,
    idle: Mutex<Vec<Idle<B>>>,
}

/// Pooled, pinned upstream client shared by one session.
pub(crate) struct UpstreamClient<B> {
    lease: SessionLease,
    resolver: Arc<dyn UpstreamResolver>,
    tls: TlsConnector,
    allow_loopback: bool,
    timeouts: UpstreamTimeouts,
    origins: BTreeMap<Origin, OriginState<B>>,
    tasks: TaskTracker,
    shutdown: CancellationToken,
}

impl<B> fmt::Debug for UpstreamClient<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamClient")
            .field("resolver", &self.resolver)
            .field("allow_loopback", &self.allow_loopback)
            .field("origins", &self.origins.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<B> UpstreamClient<B>
where
    B: Body<Data = Bytes, Error: Into<BoxError>> + Send + Unpin + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        lease: SessionLease,
        resolver: Arc<dyn UpstreamResolver>,
        mut tls: ClientConfig,
        allow_loopback: bool,
        timeouts: UpstreamTimeouts,
        origins: impl IntoIterator<Item = Origin>,
        tasks: TaskTracker,
        shutdown: CancellationToken,
    ) -> Self {
        // This client only speaks HTTP/1.1.
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            lease,
            resolver,
            tls: TlsConnector::from(Arc::new(tls)),
            allow_loopback,
            timeouts,
            origins: origins
                .into_iter()
                .map(|origin| {
                    let state = OriginState {
                        pinned: tokio::sync::Mutex::new(None),
                        idle: Mutex::new(Vec::new()),
                    };
                    (origin, state)
                })
                .collect(),
            tasks,
            shutdown,
        }
    }

    fn origin_state(&self, origin: &Origin) -> Result<&OriginState<B>, UpstreamError> {
        self.origins
            .get(origin)
            .ok_or_else(|| UpstreamError::Resolve("origin is not in the policy".to_owned()))
    }

    /// Resolves and validates `origin`, pinning the answer for the session.
    pub(crate) async fn pin(&self, origin: &Origin) -> Result<Arc<[SocketAddr]>, UpstreamError> {
        let state = self.origin_state(origin)?;
        let work = async {
            let mut pinned = state.pinned.lock().await;
            if let Some(addrs) = pinned.as_ref() {
                return Ok(Arc::clone(addrs));
            }
            let candidates = match origin.host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => self
                    .resolver
                    .resolve(&origin.host)
                    .await
                    .map_err(|e| UpstreamError::Resolve(e.kind().to_string()))?,
            };
            validate_candidates(&origin.host, &candidates, self.allow_loopback)?;
            let addrs: Arc<[SocketAddr]> = candidates
                .into_iter()
                .map(|ip| SocketAddr::new(ip, origin.port))
                .collect();
            *pinned = Some(Arc::clone(&addrs));
            Ok(addrs)
        };
        self.bounded(self.timeouts.connect, work).await?
    }

    /// Sends `request` to `origin` over a pooled connection, or one dialed to
    /// `addrs` as returned by [`Self::pin`].
    ///
    /// The returned sender must be handed back through [`Self::check_in`] once
    /// the exchange has fully completed, or dropped to close the connection.
    pub(crate) async fn send(
        &self,
        origin: &Origin,
        addrs: &Arc<[SocketAddr]>,
        mut request: Request<B>,
    ) -> Result<(Response<Incoming>, SendRequest<B>), UpstreamError> {
        let mut pooled = self.check_out(origin).await?;
        loop {
            let reused = pooled.is_some();
            let mut sender = match pooled.take() {
                Some(sender) => sender,
                None => self.dial(origin, addrs).await?,
            };
            let attempt = self
                .bounded(
                    self.timeouts.response_headers,
                    sender.try_send_request(request),
                )
                .await
                .map_err(|err| match err {
                    UpstreamError::TimedOut => UpstreamError::ResponseTimedOut,
                    other => other,
                })?;
            match attempt {
                Ok(response) => return Ok((response, sender)),
                // The upstream closed an idle connection before any byte of
                // this request was written; only then is a resend safe.
                Err(mut err) => match err.take_message() {
                    Some(unsent) if reused => request = unsent,
                    Some(_) => return Err(UpstreamError::Connect(err.into_error().to_string())),
                    None => return Err(UpstreamError::Exchange(err.into_error().to_string())),
                },
            }
        }
    }

    /// Returns a connection whose request and response have both completed.
    pub(crate) fn check_in(&self, origin: &Origin, sender: SendRequest<B>) {
        if sender.is_closed() || self.lease.is_revoked() {
            return;
        }
        if let Some(state) = self.origins.get(origin) {
            let mut idle = state.idle.lock().unwrap_or_else(PoisonError::into_inner);
            if idle.len() < MAX_IDLE_PER_ORIGIN {
                idle.push(Idle {
                    sender,
                    since: Instant::now(),
                });
            }
        }
    }

    async fn check_out(&self, origin: &Origin) -> Result<Option<SendRequest<B>>, UpstreamError> {
        let state = self.origin_state(origin)?;
        loop {
            let candidate = state
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop();
            let Some(Idle { mut sender, since }) = candidate else {
                return Ok(None);
            };
            if since.elapsed() > MAX_IDLE_AGE || sender.is_closed() {
                continue;
            }
            match self.bounded(POOL_READY_TIMEOUT, sender.ready()).await {
                Ok(Ok(())) => return Ok(Some(sender)),
                Err(UpstreamError::Revoked) => return Err(UpstreamError::Revoked),
                Ok(Err(_)) | Err(_) => {}
            }
        }
    }

    async fn dial(
        &self,
        origin: &Origin,
        addrs: &Arc<[SocketAddr]>,
    ) -> Result<SendRequest<B>, UpstreamError> {
        let mut last = UpstreamError::Connect("no pinned address".to_owned());
        for &addr in addrs.iter() {
            match self
                .bounded(self.timeouts.connect, self.connect(origin, addr))
                .await
            {
                Ok(Ok(sender)) => return Ok(sender),
                Err(UpstreamError::Revoked) => return Err(UpstreamError::Revoked),
                Ok(Err(err)) | Err(err) => last = err,
            }
        }
        // Every pinned address failed; allow a fresh, re-validated resolution.
        let mut pinned = self.origin_state(origin)?.pinned.lock().await;
        if pinned.as_ref().is_some_and(|p| Arc::ptr_eq(p, addrs)) {
            *pinned = None;
        }
        Err(last)
    }

    async fn connect(
        &self,
        origin: &Origin,
        addr: SocketAddr,
    ) -> Result<SendRequest<B>, UpstreamError> {
        let connect_error = |e: io::Error| UpstreamError::Connect(e.to_string());
        let tcp = TcpStream::connect(addr).await.map_err(connect_error)?;
        tcp.set_nodelay(true).map_err(connect_error)?;
        let io = GatedIo::upstream(tcp, self.lease.clone());
        if origin.tls {
            let name = ServerName::try_from(origin.host.clone())
                .map_err(|e| UpstreamError::Connect(e.to_string()))?;
            let tls = self.tls.connect(name, io).await.map_err(connect_error)?;
            self.handshake(tls).await
        } else {
            self.handshake(io).await
        }
    }

    async fn handshake<S>(&self, io: S) -> Result<SendRequest<B>, UpstreamError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (sender, connection) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| UpstreamError::Connect(e.to_string()))?;
        let revoked = self.lease.cancelled_owned();
        let shutdown = self.shutdown.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                biased;
                () = revoked => {}
                () = shutdown.cancelled() => {}
                _ = connection => {}
            }
        });
        Ok(sender)
    }

    /// Bounds `fut` by both a deadline and the session lease.
    async fn bounded<F: Future>(
        &self,
        limit: Duration,
        fut: F,
    ) -> Result<F::Output, UpstreamError> {
        match self
            .lease
            .until_revoked(tokio::time::timeout(limit, fut))
            .await
        {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(_)) => Err(UpstreamError::TimedOut),
            Err(_) => Err(UpstreamError::Revoked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_core::{RevocationReason, SessionId};
    use http_body::Frame;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncReadExt;

    fn blocked(host: &str, ips: &[&str], allow_loopback: bool) -> Option<(String, bool)> {
        let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        match validate_candidates(host, &ips, allow_loopback) {
            Ok(()) => None,
            Err(UpstreamError::Blocked { rule, metadata, .. }) => Some((rule, metadata)),
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn rejects_every_blocked_range_and_ipv6_embedding_after_dns() {
        for ip in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::",
            "fd00:ec2::254",
        ] {
            for allow in [false, true] {
                let (_, metadata) = blocked("api.example.com", &[ip], allow).expect(ip);
                assert!(metadata, "{ip} must be classified as metadata");
            }
        }
        for order in [
            ["169.254.1.1", "169.254.169.254"],
            ["169.254.169.254", "169.254.1.1"],
        ] {
            let (_, metadata) = blocked("api.example.com", &order, false).unwrap();
            assert!(metadata, "verdict must not depend on answer order");
        }
        for ip in [
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2002:a00:1::",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            for allow in [false, true] {
                assert!(blocked("api.example.com", &[ip], allow).is_some(), "{ip}");
            }
        }
        for ip in ["10.0.0.1", "192.168.1.1", "fd12::1", "::ffff:10.0.0.1"] {
            assert!(blocked("api.example.com", &[ip], false).is_some(), "{ip}");
        }
    }

    #[test]
    fn one_blocked_address_poisons_the_whole_answer() {
        assert!(blocked("api.example.com", &["1.1.1.1"], false).is_none());
        assert_eq!(
            blocked("api.example.com", &["1.1.1.1", "169.254.169.254"], false),
            Some(("safety-floor.metadata".to_owned(), true))
        );
        // Metadata addresses are examined first; the others must be reached too.
        for bad in ["10.0.0.1", "169.254.1.1", "127.0.0.1", "::ffff:10.0.0.1"] {
            for answer in [[bad, "1.1.1.1"], ["1.1.1.1", bad]] {
                let verdict = blocked("api.example.com", &answer, false);
                assert!(matches!(verdict, Some((_, false))), "{answer:?}");
            }
        }
    }

    #[test]
    fn loopback_needs_both_the_opt_in_and_a_loopback_origin() {
        assert!(blocked("localhost", &["127.0.0.1", "::1"], true).is_none());
        assert!(blocked("localhost", &["127.0.0.1"], false).is_some());
        assert!(blocked("api.example.com", &["127.0.0.1"], true).is_some());
        assert!(matches!(
            validate_candidates("api.example.com", &[], true),
            Err(UpstreamError::Resolve(_))
        ));
    }

    #[test]
    fn host_header_omits_default_ports_and_brackets_ipv6() {
        let host = |o: &str| {
            let origin = Origin::parse(o, true).unwrap();
            origin.host_header().unwrap().to_str().unwrap().to_owned()
        };
        assert_eq!(host("https://api.example.com"), "api.example.com");
        assert_eq!(host("https://api.example.com:8443"), "api.example.com:8443");
        assert_eq!(host("http://[::1]:9000"), "[::1]:9000");
    }

    /// Revokes the session while `hyper` is polling it, then yields a chunk, which
    /// is the one moment cancellation alone cannot stop it from being written.
    struct RevokingBody(Option<SessionLease>);

    impl Body for RevokingBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            let Some(lease) = self.0.take() else {
                return Poll::Pending;
            };
            lease.revoke_now(RevocationReason::OperatorCancel);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"late")))))
        }
    }

    #[tokio::test]
    async fn upstream_writes_pass_through_the_revocation_gate() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let origin = Origin::parse(&origin, true).unwrap();
        let received = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let _ = tcp.read_to_end(&mut received).await;
            received
        });
        let lease = SessionLease::new(SessionId::parse("cafebabe").unwrap());
        let timeout = Duration::from_secs(5);
        let client = UpstreamClient::new(
            lease.clone(),
            Arc::new(SystemResolver),
            default_tls_config().unwrap(),
            true,
            UpstreamTimeouts {
                connect: timeout,
                response_headers: timeout,
            },
            [origin.clone()],
            TaskTracker::new(),
            CancellationToken::new(),
        );
        let addrs = client.pin(&origin).await.unwrap();
        let request = Request::post("/")
            .body(RevokingBody(Some(lease.clone())))
            .unwrap();
        let sent = client.send(&origin, &addrs, request).await;
        assert!(matches!(sent, Err(UpstreamError::Revoked)));
        assert!(lease.refused_writes() > 0);
        let received = String::from_utf8(received.await.unwrap()).unwrap();
        assert!(!received.contains("late"), "{received}");
    }
}
