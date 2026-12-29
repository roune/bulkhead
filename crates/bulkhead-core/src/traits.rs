//! Narrow, `dyn`-compatible extension traits forming Bulkhead's architectural
//! boundaries (`docs/ARCHITECTURE.md` §9).
//!
//! Async trait methods return [`BoxFuture`] using only `std::pin::Pin` and
//! `std::future::Future`, keeping `bulkhead-core` completely free of async
//! runtime (`tokio`) or proc-macro (`async-trait`) dependencies while allowing
//! downstream crates to store `Arc<dyn Runtime>`, `Arc<dyn CredentialProvider>`,
//! and `Arc<dyn AuditSink>`.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::audit::AuditEvent;
use crate::error::{AuditError, CredentialError, PolicyError, RuntimeError};
use crate::id::{PolicyIdentity, PolicyMode, RunId, SessionId};
use crate::request::{Decision, RequestMeta, SessionState};
use crate::secret::{CredentialSlot, SecretValue};
use crate::usage::{TokenUsage, UsageFormat, UsageResponseMeta};

/// Heap-allocated, `Send` future alias used by `dyn`-compatible async traits
/// without pulling an async runtime into `bulkhead-core`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Callback seam allowing interactive PTY runtimes to notify `bulkhead-watch`'s
/// `TurnActivity` state machine of human submit events (Enter outside bracketed
/// paste, RFC-006 §6.2) without coupling `bulkhead-runtime` to `bulkhead-watch`.
pub trait TurnActivityObserver: Send + Sync {
    /// Called when a human submit event is observed on the proxied PTY input.
    fn on_human_submit(&self);
}

/// Pure-data specification passed to [`Runtime::spawn`].
///
/// Separates non-secret allowlisted environment variables (`env`) from secret
/// sandbox environment values (`secret_env`, such as session placeholders and
/// loopback `Proxy-Authorization` URIs) so `Debug` always redacts secret values
/// and `RuntimeSpec` intentionally does not implement `Serialize`.
pub struct RuntimeSpec {
    /// Session short ID.
    pub session_id: SessionId,
    /// Full run ID.
    pub run_id: RunId,
    /// Program executable or path to launch inside the sandbox.
    pub program: String,
    /// Command-line arguments forwarded to `program`.
    pub args: Vec<String>,
    /// Workspace directory granted read-write access.
    pub workspace_dir: PathBuf,
    /// Additional narrowly scoped read-only paths.
    pub extra_reads: Vec<PathBuf>,
    /// Additional narrowly scoped read-write paths.
    pub extra_writes: Vec<PathBuf>,
    /// Host audit state directory that must remain strictly unreachable inside
    /// the sandbox.
    pub audit_state_dir: PathBuf,
    /// Non-secret scrubbed environment variables injected into the sandbox
    /// (e.g., `TERM`, `LANG`, `SSL_CERT_FILE`, `NODE_USE_ENV_PROXY`).
    ///
    /// Keys in `env` and `secret_env` must be disjoint; [`Runtime::spawn`]
    /// implementations should fail closed with [`RuntimeError::InvalidSpec`] if
    /// the same key appears in both maps.
    pub env: BTreeMap<String, String>,
    /// Zeroizing secret environment variables injected into the sandbox
    /// (e.g., session `bk_ph_v1_*` placeholders and loopback `HTTPS_PROXY`
    /// Basic auth). Never contains real upstream host credentials.
    pub secret_env: BTreeMap<String, SecretValue>,
    /// Loopback TCP port of the trusted Bulkhead boundary proxy.
    pub proxy_port: u16,
    /// Whether to attach an interactive PTY proxy (`true`) or non-TTY stdio
    /// pipes (`false`).
    pub interactive: bool,
    /// Optional observer notified on interactive PTY human-submit events.
    pub activity_observer: Option<Arc<dyn TurnActivityObserver>>,
}

impl fmt::Debug for RuntimeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_keys: Vec<&str> = self.secret_env.keys().map(String::as_str).collect();
        f.debug_struct("RuntimeSpec")
            .field("session_id", &self.session_id)
            .field("run_id", &self.run_id)
            .field("program", &self.program)
            .field("args", &self.args)
            .field("workspace_dir", &self.workspace_dir)
            .field("extra_reads", &self.extra_reads)
            .field("extra_writes", &self.extra_writes)
            .field("audit_state_dir", &self.audit_state_dir)
            .field("env", &self.env)
            .field("secret_env_keys", &redacted_keys)
            .field("proxy_port", &self.proxy_port)
            .field("interactive", &self.interactive)
            .field("has_activity_observer", &self.activity_observer.is_some())
            .finish()
    }
}

/// Exit outcome reported by [`SandboxHandle::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExit {
    /// Process exit code if terminated normally.
    pub exit_code: Option<i32>,
    /// Raw POSIX signal number if terminated by a signal (e.g., `9` for `SIGKILL`).
    pub signal: Option<i32>,
}

/// Handle to a running isolated sandbox (OS process tree, container, or microVM).
pub trait SandboxHandle: Send + Sync {
    /// Returns the host OS root PID if applicable (`None` for remote/cloud VMs).
    fn pid(&self) -> Option<u32>;

    /// Executes Phase 2 hard termination of the entire sandbox execution unit.
    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>>;

    /// Awaits sandbox termination and returns its exit status.
    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>>;
}

/// Isolation backend adapter (`nono`, `microsandbox`, Docker/`OpenSandbox`,
/// cloud microVMs, or internal runners).
pub trait Runtime: Send + Sync {
    /// Short stable runtime adapter name (e.g., `"nono"`, `"microsandbox"`).
    fn name(&self) -> &'static str;

    /// Prepares the isolation boundary and launches the command described by
    /// `spec`.
    fn spawn(
        &self,
        spec: RuntimeSpec,
    ) -> BoxFuture<'_, Result<Box<dyn SandboxHandle>, RuntimeError>>;
}

/// Input parameters for resolving a real credential inside the trusted broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    /// Logical credential slot name.
    pub slot: CredentialSlot,
    /// Declarative credential source URI from policy (e.g.,
    /// `"env://ANTHROPIC_API_KEY"`, `"keychain://bulkhead/github-ro"`).
    /// Policies never accept raw literal secrets here.
    pub source_uri: String,
    /// Active session identifier (used for lease binding and audit attribution).
    pub session_id: SessionId,
}

/// Resolved credential returned by [`CredentialProvider::resolve`].
///
/// Safe to format with `Debug` because [`SecretValue`] always prints
/// `"[REDACTED]"`.
#[derive(Debug)]
pub struct ResolvedCredential {
    /// Logical credential slot name.
    pub slot: CredentialSlot,
    /// Zeroizing real credential value.
    pub secret: SecretValue,
    /// Optional UTC epoch millisecond expiry for short-lived/leased credentials.
    pub expires_at_ms: Option<u64>,
}

/// Pluggable backend resolving named credential slots into zeroizing
/// [`SecretValue`] handles (`env://`, `keychain://`, Vault, AWS STS, OIDC).
pub trait CredentialProvider: Send + Sync {
    /// URI scheme handled by this provider (e.g., `"env"`, `"keychain"`, `"vault"`).
    fn scheme(&self) -> &'static str;

    /// Resolves a logical credential slot for an active session.
    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>>;

    /// Revokes any dynamic upstream leases associated with `session_id`.
    ///
    /// Static providers (such as `env://` or Keychain) inherit this default
    /// no-op; dynamic providers (Vault, STS) override it.
    fn revoke_session(&self, _session_id: SessionId) -> BoxFuture<'_, Result<(), CredentialError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Synchronous L7 policy evaluator (`bulkhead-policy`, Cedar, or Rego).
pub trait PolicyEngine: Send + Sync {
    /// Returns the loaded policy's canonical identity and digests.
    fn identity(&self) -> &PolicyIdentity;

    /// Returns the policy's configured enforcement mode (`audit` or `enforce`).
    ///
    /// During evaluation, [`SessionState::mode`] takes precedence so CLI
    /// `--mode` overrides apply consistently without mutating the compiled
    /// policy.
    fn mode(&self) -> PolicyMode {
        self.identity().mode
    }

    /// Evaluates canonical Pre-Stage-3 request metadata against the active
    /// policy and read-only session snapshot.
    fn evaluate(&self, req: &RequestMeta, state: &SessionState) -> Result<Decision, PolicyError>;
}

/// Stateless factory creating per-response passive LLM usage taps (RFC-006 §5.3).
pub trait LlmUsageExtractor: Send + Sync {
    /// Wire format parsed by this extractor.
    fn format(&self) -> UsageFormat;

    /// Allocates a fresh stateful tap for a single HTTP response stream.
    fn new_tap(&self) -> Box<dyn LlmUsageTap>;
}

/// Stateful per-response passive stream tap inspecting decompressed wire chunks
/// without buffering or mutating client traffic (RFC-006 §5.3).
pub trait LlmUsageTap: Send {
    /// Inspects upstream response headers; returns `true` if this tap wants to
    /// receive decompressed body chunks.
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool;

    /// Feeds already-decompressed response bytes into the incremental parser.
    fn on_chunk(&mut self, decompressed_bytes: &[u8]);

    /// Finalizes extraction when the response stream ends or is cancelled.
    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage;
}

/// Pre-reserved audit queue slot guaranteeing infallible, non-blocking commit
/// inside `Drop` / `PinnedDrop` and deadlock-free synchronous/barrier commit
/// when reusing Stage 2 permits (RFC-004 §2, §6.2).
pub trait AuditPermit: Send {
    /// Commits an event into the reserved slot without awaiting or failing
    /// (safe inside `Drop` / `PinnedDrop`).
    fn commit(self: Box<Self>, event: AuditEvent);

    /// Consumes this already-reserved slot, submits `event`, and awaits writer
    /// completion (honoring [`AuditEvent::effective_durability`]), returning
    /// the assigned monotonic `seq` / `event_id` without acquiring a second
    /// channel slot.
    fn commit_and_wait(
        self: Box<Self>,
        event: AuditEvent,
    ) -> BoxFuture<'static, Result<u64, AuditError>>;
}

/// Out-of-band, fail-closed tamper-evident audit sink (`JsonlAuditSink`, OTel,
/// or SIEM exporters).
pub trait AuditSink: Send + Sync {
    /// Lock-free health probe checked during Stage 2 fail-closed pre-flight.
    fn is_healthy(&self) -> bool;

    /// Non-blocking Stage 2 pre-flight reservation returning an [`AuditPermit`]
    /// or immediately failing closed with [`AuditError::SinkFaulted`] /
    /// [`AuditError::BufferSaturated`].
    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError>;

    /// Submits an event (e.g., genesis or shutdown lifecycle records outside
    /// the HTTP request pipeline) and awaits persistence, returning the
    /// assigned monotonic `seq` / `event_id`.
    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>>;

    /// Flushes and fsyncs all pending audit entries during graceful shutdown.
    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>>;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::audit::{AuditEventKind, Durability};
    use crate::id::{PolicyDigests, PolicyId, PolicyVersion, Sha256Digest};
    use crate::request::{HttpMethod, TrafficClass, TransportMode};
    use crate::secret::PlaceholderToken;
    use crate::usage::UsageExtractionStatus;

    /// Minimal zero-dependency executor for polling immediately-ready futures
    /// in unit tests using Rust 1.85+ `Waker::noop()`.
    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let pinned = std::pin::pin!(fut);
        match pinned.poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("mock future unexpectedly returned Poll::Pending"),
        }
    }

    struct MockObserver {
        submits: AtomicU64,
    }

    impl TurnActivityObserver for MockObserver {
        fn on_human_submit(&self) {
            self.submits.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct MockHandle {
        killed: Arc<AtomicBool>,
    }

    impl SandboxHandle for MockHandle {
        fn pid(&self) -> Option<u32> {
            Some(4242)
        }

        fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
            let killed = Arc::clone(&self.killed);
            Box::pin(async move {
                killed.store(true, Ordering::Release);
                Ok(())
            })
        }

        fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
            let killed = Arc::clone(&self.killed);
            Box::pin(async move {
                let exit = if killed.load(Ordering::Acquire) {
                    SandboxExit {
                        exit_code: None,
                        signal: Some(9),
                    }
                } else {
                    SandboxExit {
                        exit_code: Some(0),
                        signal: None,
                    }
                };
                Ok(exit)
            })
        }
    }

    struct MockRuntime {
        killed: Arc<AtomicBool>,
    }

    impl Runtime for MockRuntime {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn spawn(
            &self,
            spec: RuntimeSpec,
        ) -> BoxFuture<'_, Result<Box<dyn SandboxHandle>, RuntimeError>> {
            let killed = Arc::clone(&self.killed);
            if let Some(obs) = spec.activity_observer {
                obs.on_human_submit();
            }
            Box::pin(async move { Ok(Box::new(MockHandle { killed }) as Box<dyn SandboxHandle>) })
        }
    }

    struct MockCredProvider;

    impl CredentialProvider for MockCredProvider {
        fn scheme(&self) -> &'static str {
            "env"
        }

        fn resolve(
            &self,
            req: CredentialRequest,
        ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
            Box::pin(async move {
                if !req.source_uri.starts_with("env://") {
                    let scheme = req
                        .source_uri
                        .split_once("://")
                        .map_or("<missing>", |(s, _)| s);
                    return Err(CredentialError::UnsupportedScheme(scheme.to_owned()));
                }
                Ok(ResolvedCredential {
                    slot: req.slot,
                    secret: SecretValue::new("real-provider-secret-do-not-log"),
                    expires_at_ms: Some(1_800_000_000_000),
                })
            })
        }
    }

    struct MockPolicy {
        identity: PolicyIdentity,
    }

    impl PolicyEngine for MockPolicy {
        fn identity(&self) -> &PolicyIdentity {
            &self.identity
        }

        fn evaluate(
            &self,
            req: &RequestMeta,
            _state: &SessionState,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::Allow {
                rule_id: req
                    .route_id
                    .clone()
                    .unwrap_or_else(|| "mock-allow".to_owned()),
                traffic_class: req.traffic_class,
            })
        }
    }

    struct MockTap {
        seen_bytes: usize,
    }

    impl LlmUsageTap for MockTap {
        fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool {
            meta.status_code == 200
        }

        fn on_chunk(&mut self, decompressed_bytes: &[u8]) {
            self.seen_bytes += decompressed_bytes.len();
        }

        fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage {
            TokenUsage {
                input_tokens: self.seen_bytes as u64,
                output_tokens: 10,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
                model_id: Some("mock-model".to_owned()),
                status: if stream_completed {
                    UsageExtractionStatus::Ok
                } else {
                    UsageExtractionStatus::Partial
                },
            }
        }
    }

    struct MockExtractor;

    impl LlmUsageExtractor for MockExtractor {
        fn format(&self) -> UsageFormat {
            UsageFormat::AnthropicMessages
        }

        fn new_tap(&self) -> Box<dyn LlmUsageTap> {
            Box::new(MockTap { seen_bytes: 0 })
        }
    }

    struct MockPermit {
        next_seq: Arc<AtomicU64>,
        events: Arc<Mutex<Vec<AuditEvent>>>,
    }

    impl AuditPermit for MockPermit {
        fn commit(self: Box<Self>, event: AuditEvent) {
            self.next_seq.fetch_add(1, Ordering::AcqRel);
            self.events.lock().unwrap().push(event);
        }

        fn commit_and_wait(
            self: Box<Self>,
            event: AuditEvent,
        ) -> BoxFuture<'static, Result<u64, AuditError>> {
            Box::pin(async move {
                let seq = self.next_seq.fetch_add(1, Ordering::AcqRel) + 1;
                self.events.lock().unwrap().push(event);
                Ok(seq)
            })
        }
    }

    struct MockAuditSink {
        healthy: AtomicBool,
        next_seq: Arc<AtomicU64>,
        events: Arc<Mutex<Vec<AuditEvent>>>,
    }

    impl AuditSink for MockAuditSink {
        fn is_healthy(&self) -> bool {
            self.healthy.load(Ordering::Acquire)
        }

        fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
            if !self.is_healthy() {
                return Err(AuditError::SinkFaulted("simulated EIO".to_owned()));
            }
            Ok(Box::new(MockPermit {
                next_seq: Arc::clone(&self.next_seq),
                events: Arc::clone(&self.events),
            }))
        }

        fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
            Box::pin(async move {
                if !self.is_healthy() {
                    return Err(AuditError::SinkFaulted("simulated EIO".to_owned()));
                }
                let seq = self.next_seq.fetch_add(1, Ordering::AcqRel) + 1;
                self.events.lock().unwrap().push(event);
                Ok(seq)
            })
        }

        fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn runtime_spec_redacts_secret_env_in_debug() {
        let sid = SessionId::parse("cafebabe").unwrap();
        let run = RunId::new("20261229T220000Z", &sid).unwrap();
        let ph = PlaceholderToken::from_entropy(&sid, [0x42; 16]);
        let ph_raw = ph.expose().to_owned();

        let mut secret_env = BTreeMap::new();
        secret_env.insert("ANTHROPIC_API_KEY".to_owned(), ph.into_secret_value());
        secret_env.insert(
            "HTTPS_PROXY".to_owned(),
            SecretValue::new("http://bulkhead:secret-proxy-pass@127.0.0.1:8443"),
        );

        let spec = RuntimeSpec {
            session_id: sid,
            run_id: run,
            program: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            workspace_dir: PathBuf::from("/workspace"),
            extra_reads: Vec::new(),
            extra_writes: Vec::new(),
            audit_state_dir: PathBuf::from("/state/bulkhead"),
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
            secret_env,
            proxy_port: 8443,
            interactive: false,
            activity_observer: None,
        };

        let dbg = format!("{spec:?}");
        assert!(dbg.contains("ANTHROPIC_API_KEY"));
        assert!(dbg.contains("HTTPS_PROXY"));
        assert!(!dbg.contains(&ph_raw));
        assert!(!dbg.contains("secret-proxy-pass"));
    }

    #[test]
    fn all_five_traits_are_dyn_compatible_and_operable() {
        let sid = SessionId::parse("cafebabe").unwrap();
        let run = RunId::new("20261229T220000Z", &sid).unwrap();

        // 1. Runtime (+ TurnActivityObserver)
        let observer = Arc::new(MockObserver {
            submits: AtomicU64::new(0),
        });
        let runtime: Box<dyn Runtime> = Box::new(MockRuntime {
            killed: Arc::new(AtomicBool::new(false)),
        });
        assert_eq!(runtime.name(), "mock");
        let spec = RuntimeSpec {
            session_id: sid.clone(),
            run_id: run.clone(),
            program: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            workspace_dir: PathBuf::from("/workspace"),
            extra_reads: Vec::new(),
            extra_writes: Vec::new(),
            audit_state_dir: PathBuf::from("/state/bulkhead"),
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            proxy_port: 8443,
            interactive: true,
            activity_observer: Some(Arc::clone(&observer) as Arc<dyn TurnActivityObserver>),
        };
        let handle = block_on_ready(runtime.spawn(spec)).unwrap();
        assert_eq!(observer.submits.load(Ordering::Acquire), 1);
        assert_eq!(handle.pid(), Some(4242));
        block_on_ready(handle.kill()).unwrap();
        assert_eq!(
            block_on_ready(handle.wait()).unwrap(),
            SandboxExit {
                exit_code: None,
                signal: Some(9),
            }
        );

        // 2. CredentialProvider (with source_uri + Debug redaction)
        let creds: Box<dyn CredentialProvider> = Box::new(MockCredProvider);
        assert_eq!(creds.scheme(), "env");
        let cred_req = CredentialRequest {
            slot: CredentialSlot::parse("anthropic").unwrap(),
            source_uri: "env://ANTHROPIC_API_KEY".to_owned(),
            session_id: sid.clone(),
        };
        let resolved = block_on_ready(creds.resolve(cred_req)).unwrap();
        let dbg = format!("{resolved:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("real-provider-secret-do-not-log"));
        block_on_ready(creds.revoke_session(sid.clone())).unwrap();

        // 3. PolicyEngine
        let policy: Box<dyn PolicyEngine> = Box::new(MockPolicy {
            identity: PolicyIdentity {
                id: PolicyId::parse("eng-dev-ro-scm").unwrap(),
                version: PolicyVersion::parse("0.1.0").unwrap(),
                mode: PolicyMode::Enforce,
                digests: PolicyDigests {
                    policy_digest: Sha256Digest::from_bytes([1; 32]),
                    structural_digest: Sha256Digest::from_bytes([2; 32]),
                    raw_file_sha256: Sha256Digest::from_bytes([3; 32]),
                },
            },
        });
        assert_eq!(policy.mode(), PolicyMode::Enforce);
        let req_meta = RequestMeta {
            transport: TransportMode::PatternA,
            method: HttpMethod::Post,
            host: "api.anthropic.com".to_owned(),
            port: Some(443),
            path: "/v1/messages".to_owned(),
            local_prefix: Some("/anthropic".to_owned()),
            host_valid: true,
            route_id: Some("anthropic-inference".to_owned()),
            traffic_class: TrafficClass::Llm,
            endpoint_role: None,
            credential_slot: None,
            placeholder_valid: None,
            content_length: None,
        };
        let state = SessionState {
            session_id: sid.clone(),
            mode: PolicyMode::Enforce,
            revoked: false,
            policy_denied_calls: 0,
            budget_rejected_calls: 0,
        };
        assert_eq!(
            policy.evaluate(&req_meta, &state).unwrap(),
            Decision::Allow {
                rule_id: "anthropic-inference".to_owned(),
                traffic_class: TrafficClass::Llm,
            }
        );

        // 4. LlmUsageExtractor
        let extractor: Box<dyn LlmUsageExtractor> = Box::new(MockExtractor);
        assert_eq!(extractor.format(), UsageFormat::AnthropicMessages);
        let mut tap = extractor.new_tap();
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream"),
            content_encoding: Some("gzip"),
            request_path: "/v1/messages",
        };
        assert!(tap.on_headers(&meta));
        tap.on_chunk(b"hello");
        let usage = tap.finish(true);
        assert_eq!(usage.input_tokens, 5);
        assert_eq!(usage.output_tokens, 10);
        assert_eq!(usage.status, UsageExtractionStatus::Ok);

        // 5. AuditSink (commit, commit_and_wait, record_and_wait, fail-closed)
        let sink: Box<dyn AuditSink> = Box::new(MockAuditSink {
            healthy: AtomicBool::new(true),
            next_seq: Arc::new(AtomicU64::new(0)),
            events: Arc::new(Mutex::new(Vec::new())),
        });
        assert!(sink.is_healthy());
        let event = AuditEvent {
            session_id: sid,
            run_id: run,
            timestamp_ms: 1_798_340_625_000,
            durability: Durability::PageCache,
            kind: AuditEventKind::DnsQuery {
                fqdn: "api.anthropic.com".to_owned(),
                allowed: true,
                rule_id: Some("dns-allow".to_owned()),
            },
        };
        let permit1 = sink.reserve().unwrap();
        permit1.commit(event.clone());
        let permit2 = sink.reserve().unwrap();
        let seq2 = block_on_ready(permit2.commit_and_wait(event.clone())).unwrap();
        assert_eq!(seq2, 2);
        let seq3 = block_on_ready(sink.record_and_wait(event)).unwrap();
        assert_eq!(seq3, 3);
        block_on_ready(sink.flush()).unwrap();

        let faulted_sink: Box<dyn AuditSink> = Box::new(MockAuditSink {
            healthy: AtomicBool::new(false),
            next_seq: Arc::new(AtomicU64::new(0)),
            events: Arc::new(Mutex::new(Vec::new())),
        });
        assert!(!faulted_sink.is_healthy());
        assert!(matches!(
            faulted_sink.reserve(),
            Err(AuditError::SinkFaulted(_))
        ));
    }
}
