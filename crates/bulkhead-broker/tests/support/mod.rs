//! Loopback harness: a scriptable upstream that records raw socket bytes, a
//! minimal HTTP/1.1 client, and a broker session wired to a real audit sink.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bulkhead_broker::upstream::UpstreamResolver;
use bulkhead_broker::{ReverseProxy, ReverseProxyConfig, SessionLease};
use bulkhead_core::{
    AuditEvent, AuditEventKind, BoxFuture, CredentialError, CredentialProvider, CredentialRequest,
    CredentialSlot, HttpRequestAudit, ResolvedCredential, RevocationReason, RunId, SecretValue,
    SessionId,
};
use bulkhead_policy::CompiledPolicy;
use bulkhead_watch::audit::{AuditSinkConfig, JsonlAuditSink, verify_audit_log};
use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub const SECRET: &str = "sk-real-upstream-secret-7f3a";

// -- Bodies -----------------------------------------------------------------

/// Body fed chunk by chunk from a channel.
pub struct ChannelBody(mpsc::Receiver<Frame<Bytes>>);

pub fn channel_body() -> (mpsc::Sender<Frame<Bytes>>, ChannelBody) {
    let (tx, rx) = mpsc::channel(64);
    (tx, ChannelBody(rx))
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

pub enum TestBody {
    Full(Full<Bytes>),
    Channel(ChannelBody),
}

impl From<&'static str> for TestBody {
    fn from(s: &'static str) -> Self {
        Self::Full(Full::new(Bytes::from_static(s.as_bytes())))
    }
}

impl From<Vec<u8>> for TestBody {
    fn from(v: Vec<u8>) -> Self {
        Self::Full(Full::new(Bytes::from(v)))
    }
}

impl From<ChannelBody> for TestBody {
    fn from(c: ChannelBody) -> Self {
        Self::Channel(c)
    }
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Full(b) => Pin::new(b).poll_frame(cx),
            Self::Channel(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(b) if b.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Full(b) => b.size_hint(),
            Self::Channel(_) => http_body::SizeHint::default(),
        }
    }
}

// -- Upstream ---------------------------------------------------------------

/// Records every byte read from the wrapped socket.
struct Recorded<S> {
    io: S,
    log: Arc<Mutex<Vec<u8>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Recorded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, buf);
        self.log
            .lock()
            .unwrap()
            .extend_from_slice(&buf.filled()[before..]);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recorded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

type Handler =
    dyn Fn(Request<Incoming>) -> BoxFuture<'static, Response<TestBody>> + Send + Sync + 'static;

/// Scriptable loopback upstream.
pub struct Upstream {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    pub connections: Arc<AtomicUsize>,
    /// Connections currently open.
    pub open: Arc<AtomicUsize>,
    pub wire: Arc<Mutex<Vec<u8>>>,
}

impl Upstream {
    pub async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<TestBody>> + Send + 'static,
    {
        Self::start_with(handler, None).await
    }

    pub async fn start_with<F, Fut>(handler: F, tls: Option<tokio_rustls::TlsAcceptor>) -> Self
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<TestBody>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self {
            addr: listener.local_addr().unwrap(),
            hits: Arc::default(),
            connections: Arc::default(),
            open: Arc::default(),
            wire: Arc::default(),
        };
        let handler: Arc<Handler> = Arc::new(move |req| Box::pin(handler(req)));
        let (hits, connections) = (upstream.hits.clone(), upstream.connections.clone());
        let (open, wire) = (upstream.open.clone(), upstream.wire.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                let (handler, hits) = (handler.clone(), hits.clone());
                let (open, log, tls) = (open.clone(), wire.clone(), tls.clone());
                tokio::spawn(async move {
                    let service = service_fn(move |req| {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let response = handler(req);
                        async move { Ok::<_, Infallible>(response.await) }
                    });
                    let http = hyper::server::conn::http1::Builder::new();
                    match tls {
                        Some(tls) => {
                            if let Ok(io) = tls.accept(tcp).await {
                                let io = TokioIo::new(Recorded { io, log });
                                let _ = http.serve_connection(io, service).await;
                            }
                        }
                        None => {
                            let io = TokioIo::new(Recorded { io: tcp, log });
                            let _ = http.serve_connection(io, service).await;
                        }
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        upstream
    }

    /// Upstream that reads the whole request body and answers `200 ok`.
    pub async fn echo_ok() -> Self {
        Self::start(|req| async move {
            let _ = req.into_body().collect().await;
            Response::new("ok".into())
        })
        .await
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn saw(&self, needle: &str) -> bool {
        let wire = self.wire.lock().unwrap();
        wire.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    }
}

// -- Client -----------------------------------------------------------------

/// One client connection to the broker.
pub struct Client {
    sender: SendRequest<TestBody>,
    host: String,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(conn);
        Self {
            sender,
            host: addr.to_string(),
        }
    }

    pub async fn send(
        &mut self,
        builder: http::request::Builder,
        body: impl Into<TestBody>,
    ) -> Result<Response<Incoming>, hyper::Error> {
        self.sender.ready().await?;
        let mut req = builder.body(body.into()).unwrap();
        if !req.headers().contains_key("host") {
            req.headers_mut().insert("host", self.host.parse().unwrap());
        }
        self.sender.send_request(req).await
    }

    pub async fn closed(&mut self) -> bool {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !self.sender.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .is_ok()
    }
}

pub fn header<'r>(response: &'r Response<Incoming>, name: &str) -> &'r str {
    response
        .headers()
        .get(name)
        .map_or("<absent>", |v| v.to_str().unwrap())
}

pub async fn text(response: Response<Incoming>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

// -- Seams ------------------------------------------------------------------

/// Provider vending short-lived numbered secrets and counting releases.
#[derive(Debug, Default)]
pub struct VendingProvider {
    pub resolved: AtomicUsize,
    pub released: AtomicUsize,
    /// Slot that always fails to resolve.
    pub broken: Option<&'static str>,
    /// Fails every resolution once set.
    pub down: AtomicBool,
    /// Lease to revoke while the session is being released.
    pub revokes: Mutex<Option<SessionLease>>,
}

impl CredentialProvider for VendingProvider {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            if self.broken == Some(req.slot.as_str()) || self.down.load(Ordering::SeqCst) {
                return Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: "scripted failure".to_owned(),
                });
            }
            let n = self.resolved.fetch_add(1, Ordering::SeqCst);
            Ok(ResolvedCredential {
                slot: req.slot,
                secret: SecretValue::new(format!("vended-{n}")),
                // Already expired, so every use has to renew.
                expires_at_ms: Some(1),
            })
        })
    }

    fn revoke_session(&self, _session_id: SessionId) -> BoxFuture<'_, Result<(), CredentialError>> {
        self.released.fetch_add(1, Ordering::SeqCst);
        if let Some(lease) = self.revokes.lock().unwrap().take() {
            lease.revoke_now(RevocationReason::OperatorCancel);
        }
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
pub struct StaticProvider;

impl CredentialProvider for StaticProvider {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            Ok(ResolvedCredential {
                slot: req.slot,
                secret: SecretValue::new(SECRET),
                expires_at_ms: None,
            })
        })
    }
}

/// Resolver returning scripted answers in order, repeating the last.
#[derive(Debug)]
pub struct ScriptedResolver {
    /// An empty answer is reported as a lookup failure.
    answers: Vec<Vec<IpAddr>>,
    pub calls: AtomicUsize,
}

impl ScriptedResolver {
    pub fn new(answers: &[&[&str]]) -> Arc<Self> {
        Arc::new(Self {
            answers: answers
                .iter()
                .map(|ips| ips.iter().map(|ip| ip.parse().unwrap()).collect())
                .collect(),
            calls: AtomicUsize::new(0),
        })
    }
}

impl UpstreamResolver for ScriptedResolver {
    fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers[call.min(self.answers.len() - 1)].clone();
        Box::pin(async move {
            if answer.is_empty() {
                return Err(io::Error::other("SERVFAIL"));
            }
            Ok(answer)
        })
    }
}

// -- Session ----------------------------------------------------------------

/// Standard policy: credentialed `/llm` and `/scm`, uncredentialed `/open`, all
/// on `origin`. `extra` is appended verbatim.
pub fn policy(origin: &str, extra: &str) -> String {
    format!(
        r#"
[policy]
schema_version = 1
id = "conformance"
version = "1.0.0"
{extra}

[sandbox]
allow_loopback_upstream = true

[credentials.llm]
source = "env://LLM_KEY"
inject_header = "x-api-key"

[credentials.scm]
source = "env://SCM_TOKEN"
inject_header = "authorization"
scheme = "Bearer"

[[routes]]
id = "llm-messages"
transport = "pattern_a"
target = {{ local_prefix = "/llm", origin = "{origin}" }}
match = {{ methods = ["GET", "POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }}
usage_format = "anthropic_messages"
credential = "llm"

[[routes]]
id = "scm-api"
transport = "pattern_a"
target = {{ local_prefix = "/scm", origin = "{origin}" }}
match = {{ methods = ["GET", "POST"], paths = ["/repos/**"], class = "scm" }}
credential = "scm"

[[routes]]
id = "open-api"
transport = "pattern_a"
target = {{ local_prefix = "/open", origin = "{origin}" }}
match = {{ methods = ["GET", "HEAD", "POST"], paths = ["/**"], class = "internal" }}

[[routes]]
id = "strict-upload"
transport = "pattern_a"
target = {{ local_prefix = "/strict", origin = "{origin}" }}
match = {{ methods = ["POST"], paths = ["/**"], class = "registry" }}
large_body = "reject_413"
"#
    )
}

static NEXT: AtomicU64 = AtomicU64::new(1);

pub struct Session {
    pub proxy: ReverseProxy,
    pub sink: JsonlAuditSink,
    path: PathBuf,
}

pub fn lease() -> SessionLease {
    let n = NEXT.fetch_add(1, Ordering::SeqCst) as u32;
    SessionLease::new(SessionId::from_bytes(
        (n ^ std::process::id() << 12).to_be_bytes(),
    ))
}

pub fn config(lease: SessionLease, toml: &str, sink: &JsonlAuditSink) -> ReverseProxyConfig {
    let run = RunId::new("20270101T000000Z", lease.session_id()).unwrap();
    ReverseProxyConfig::new(
        run,
        lease,
        Arc::new(CompiledPolicy::from_toml_str(toml).unwrap()),
        Arc::new(sink.clone()),
        vec![Arc::new(StaticProvider)],
    )
}

impl Session {
    pub async fn start(toml: &str) -> Self {
        Self::start_with(toml, |_| {}).await
    }

    pub async fn start_with(toml: &str, tweak: impl FnOnce(&mut ReverseProxyConfig)) -> Self {
        let lease = lease();
        let path = std::env::temp_dir().join(format!(
            "bulkhead-proxy-{}-{}.jsonl",
            std::process::id(),
            lease.session_id()
        ));
        let _ = std::fs::remove_file(&path);
        let sink = JsonlAuditSink::open(&path, lease.bind_audit_faults(AuditSinkConfig::default()))
            .unwrap();
        let mut config = config(lease, toml, &sink);
        tweak(&mut config);
        Self {
            proxy: ReverseProxy::start(config).await.unwrap(),
            sink,
            path,
        }
    }

    pub async fn client(&self) -> Client {
        Client::connect(self.proxy.local_addr()).await
    }

    pub fn placeholder(&self, slot: &str) -> String {
        let slot = CredentialSlot::parse(slot).unwrap();
        let value = self.proxy.lease().placeholder(&slot).unwrap();
        value.expose().to_owned()
    }

    /// Authenticated `/llm/v1/messages` request.
    pub fn llm(&self) -> http::request::Builder {
        Request::post("/llm/v1/messages").header("x-api-key", self.placeholder("llm"))
    }

    /// Stops the proxy, verifies the hash chain, and returns all events.
    pub async fn finish(self) -> Vec<AuditEvent> {
        self.proxy.shutdown().await.unwrap();
        drop(self.sink);
        let raw = std::fs::read_to_string(&self.path).unwrap();
        if !raw.is_empty() {
            verify_audit_log(&self.path).expect("audit chain must verify");
        }
        assert!(!raw.contains(SECRET), "real secret reached the audit log");
        let lowered = raw.to_ascii_lowercase();
        assert!(!lowered.contains("bk_ph_v1_"), "placeholder in the log");
        let _ = std::fs::remove_file(&self.path);
        raw.lines()
            .map(|line| {
                let envelope: BTreeMap<String, serde_json::Value> =
                    serde_json::from_str(line).unwrap();
                serde_json::from_value(envelope["payload"].clone()).unwrap()
            })
            .collect()
    }
}

pub fn requests(events: &[AuditEvent]) -> Vec<&HttpRequestAudit> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            AuditEventKind::HttpRequest(r) => Some(r.as_ref()),
            _ => None,
        })
        .collect()
}

pub async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..2_000 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("timed out waiting for: {what}");
}
