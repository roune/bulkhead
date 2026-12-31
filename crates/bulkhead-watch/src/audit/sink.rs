//! Fail-closed, bounded, hash-chained JSONL [`AuditSink`] implementation
//! (RFC-004 §6.1–6.2, RFC-006 §3.1, `docs/ARCHITECTURE.md` §6.1–6.2).

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use bulkhead_core::{
    AuditEnvelope, AuditError, AuditEvent, AuditPermit, AuditSink, BoxFuture, Durability,
    Sha256Digest,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::sync::{mpsc, oneshot};

use crate::audit::backend::{AuditWriterBackend, FileAuditBackend};
use crate::audit::compute_entry_hash;

/// Default bounded ring-buffer capacity for [`JsonlAuditSink`] (RFC-006 §3.1).
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

/// Maximum buffer capacity retained across lines inside the writer thread so a
/// single unusually large event does not pin heap memory indefinitely.
const MAX_RETAINED_LINE_BUF_BYTES: usize = 64 * 1024;

/// Callback invoked synchronously by the writer thread the first time an I/O,
/// serialization, or backend-panic fault latches the sink unhealthy (allowing
/// callers such as a supervisor or broker lease to execute
/// `revoke_now(AuditFailed)` + Phase 2 kill immediately per RFC-004 §6.2).
type FaultCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Failure policy when the audit ring buffer saturates or the underlying writer
/// errors (`docs/ARCHITECTURE.md` §6.2).
///
/// v0.1 strictly enforces `fail_closed` (degraded buffering modes are deferred
/// past v0.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFailureMode {
    /// Block new outbound requests (`AuditError::BufferSaturated`) when the
    /// bounded ring buffer is full, and latch permanently unhealthy
    /// (`AuditError::SinkFaulted`) on any write/flush/sync fault.
    #[default]
    FailClosed,
}

/// Configuration for constructing a [`JsonlAuditSink`].
#[derive(Clone)]
pub struct AuditSinkConfig {
    /// Maximum number of queued audit commands / reserved permits before
    /// [`AuditSink::reserve`] fails closed with [`AuditError::BufferSaturated`].
    /// Must be `>= 1`.
    pub channel_capacity: usize,
    /// Failure handling mode (`fail_closed`).
    pub failure_mode: AuditFailureMode,
    /// Minimum per-record durability floor applied to all events (RFC-006 §3.1).
    ///
    /// Critical events (`SessionStarted`, `SessionRevoked`, `ProcessKilled`,
    /// `SessionFinished`, `Decision::Tripwire`, and `hard_stop` budget caps)
    /// always upgrade to [`Durability::DiskBarrier`] regardless of this setting.
    pub durability_default: Durability,
    /// Optional one-shot callback fired when a writer fault latches the sink
    /// unhealthy.
    on_fault: Option<FaultCallback>,
}

impl AuditSinkConfig {
    /// Creates a fail-closed configuration with the given bounded ring buffer
    /// capacity (`>= 1`) and [`Durability::PageCache`] default floor.
    #[must_use]
    pub fn new(channel_capacity: usize) -> Self {
        Self {
            channel_capacity,
            failure_mode: AuditFailureMode::FailClosed,
            durability_default: Durability::PageCache,
            on_fault: None,
        }
    }

    /// Sets the minimum per-record durability barrier (`page_cache` or
    /// `disk_barrier`, RFC-006 §3.1).
    #[must_use]
    pub const fn with_durability_default(mut self, durability: Durability) -> Self {
        self.durability_default = durability;
        self
    }

    /// Registers a one-shot callback invoked synchronously on the dedicated
    /// writer thread the first time a persistence error or backend panic
    /// latches the sink unhealthy.
    ///
    /// The callback should execute quickly without blocking on sink operations
    /// (for example, triggering an atomic Phase 1 lease revocation) and should
    /// avoid retaining an owned [`JsonlAuditSink`] clone unless teardown is
    /// intentional.
    #[must_use]
    pub fn with_on_fault<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_fault = Some(Arc::new(callback));
        self
    }
}

impl Default for AuditSinkConfig {
    fn default() -> Self {
        Self::new(DEFAULT_CHANNEL_CAPACITY)
    }
}

impl fmt::Debug for AuditSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditSinkConfig")
            .field("channel_capacity", &self.channel_capacity)
            .field("failure_mode", &self.failure_mode)
            .field("durability_default", &self.durability_default)
            .field("has_on_fault", &self.on_fault.is_some())
            .finish()
    }
}

enum AuditCommand {
    Record {
        event: Box<AuditEvent>,
        ack: Option<oneshot::Sender<Result<u64, AuditError>>>,
    },
    Flush {
        ack: oneshot::Sender<Result<(), AuditError>>,
    },
}

struct FaultState {
    reason: Option<String>,
    on_fault: Option<FaultCallback>,
}

struct SinkShared {
    healthy: AtomicBool,
    fault: Mutex<FaultState>,
}

impl SinkShared {
    fn new(on_fault: Option<FaultCallback>) -> Self {
        Self {
            healthy: AtomicBool::new(true),
            fault: Mutex::new(FaultState {
                reason: None,
                on_fault,
            }),
        }
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// Atomically records the first fault reason, flips `healthy` to `false`
    /// under the same mutex, and takes the one-shot `on_fault` callback so
    /// callers can drop the receiver and invoke the hook outside the lock.
    fn latch_fault_and_take_hook(
        &self,
        reason: impl Into<String>,
    ) -> (String, Option<FaultCallback>) {
        let mut guard = self
            .fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg = if let Some(existing) = guard.reason.as_ref() {
            existing.clone()
        } else {
            let msg = reason.into();
            guard.reason = Some(msg.clone());
            msg
        };
        let first_transition = self.healthy.swap(false, Ordering::AcqRel);
        let hook = if first_transition {
            guard.on_fault.take()
        } else {
            None
        };
        drop(guard);
        (msg, hook)
    }

    fn current_fault_reason(&self) -> Option<String> {
        self.fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reason
            .clone()
    }

    fn fault_error(&self) -> AuditError {
        let reason = self
            .current_fault_reason()
            .unwrap_or_else(|| "audit writer closed".to_owned());
        AuditError::SinkFaulted(reason)
    }
}

struct SinkInner {
    path: Option<PathBuf>,
    channel_capacity: usize,
    failure_mode: AuditFailureMode,
    durability_default: Durability,
    shared: Arc<SinkShared>,
    tx: Option<mpsc::Sender<AuditCommand>>,
    writer_thread: Option<JoinHandle<()>>,
}

impl SinkInner {
    fn sender(&self) -> Option<&mpsc::Sender<AuditCommand>> {
        self.tx.as_ref()
    }
}

impl Drop for SinkInner {
    fn drop(&mut self) {
        // Closing `tx` signals the writer thread to drain remaining queued
        // entries, sync if dirty, and exit. All `JsonlAuditPermit` values hold
        // an `Arc<SinkInner>` whose `OwnedPermit` drops *before* `Arc<SinkInner>`,
        // so `self.tx` is guaranteed to be the final sender when `SinkInner`
        // drops.
        drop(self.tx.take());
        if let Some(handle) = self.writer_thread.take() {
            // Avoid self-join panic/EDEADLK if an `on_fault` callback drops
            // the final `JsonlAuditSink` handle on the writer thread itself.
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

/// Out-of-band, append-only, SHA-256 hash-chained JSONL [`AuditSink`].
///
/// Cloning [`JsonlAuditSink`] creates a lightweight handle sharing the same
/// bounded queue, health latch, and single serialized writer thread.
///
/// Async callers should await [`AuditSink::flush`] before dropping the final
/// [`JsonlAuditSink`] handle so final disk durability completes asynchronously
/// rather than blocking inside `Drop`.
#[derive(Clone)]
pub struct JsonlAuditSink {
    inner: Arc<SinkInner>,
}

impl JsonlAuditSink {
    /// Opens a brand-new append-only JSONL audit log at `path` using
    /// `.create_new(true)` (`0600` on Unix) plus parent-directory `sync_all()`,
    /// and starts the dedicated serialized writer thread.
    pub fn open(path: impl AsRef<Path>, config: AuditSinkConfig) -> Result<Self, AuditError> {
        validate_config(&config)?;
        let path = path.as_ref();
        let backend = FileAuditBackend::create_new(path)?;
        match Self::spawn_with_backend(Some(path.to_path_buf()), backend, config) {
            Ok(sink) => Ok(sink),
            Err(err) => {
                // Best-effort cleanup of the newly created 0-byte file if
                // spawning the writer thread fails.
                let _ = std::fs::remove_file(path);
                Err(err)
            }
        }
    }

    /// Constructs a [`JsonlAuditSink`] backed by a caller-provided
    /// [`AuditWriterBackend`] (primarily for fault-injection and durability
    /// instrumentation tests).
    pub fn with_backend<B: AuditWriterBackend>(
        backend: B,
        config: AuditSinkConfig,
    ) -> Result<Self, AuditError> {
        validate_config(&config)?;
        Self::spawn_with_backend(None, backend, config)
    }

    fn spawn_with_backend<B: AuditWriterBackend>(
        path: Option<PathBuf>,
        backend: B,
        config: AuditSinkConfig,
    ) -> Result<Self, AuditError> {
        let (tx, rx) = mpsc::channel(config.channel_capacity);
        let shared = Arc::new(SinkShared::new(config.on_fault));
        let writer_shared = Arc::clone(&shared);
        let durability_default = config.durability_default;

        let writer_thread = thread::Builder::new()
            .name("bulkhead-audit-writer".to_owned())
            .spawn(move || {
                run_writer_loop(backend, rx, writer_shared, durability_default);
            })
            .map_err(|err| {
                AuditError::IoFailed(format!("failed to spawn audit writer thread: {err}"))
            })?;

        Ok(Self {
            inner: Arc::new(SinkInner {
                path,
                channel_capacity: config.channel_capacity,
                failure_mode: config.failure_mode,
                durability_default,
                shared,
                tx: Some(tx),
                writer_thread: Some(writer_thread),
            }),
        })
    }

    /// Returns the filesystem path when opened via [`JsonlAuditSink::open`].
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.inner.path.as_deref()
    }

    /// Returns the configured bounded ring-buffer capacity.
    #[must_use]
    pub fn channel_capacity(&self) -> usize {
        self.inner.channel_capacity
    }

    /// Returns the configured failure policy (`fail_closed`).
    #[must_use]
    pub fn failure_mode(&self) -> AuditFailureMode {
        self.inner.failure_mode
    }

    /// Returns the configured minimum per-record durability floor.
    #[must_use]
    pub fn durability_default(&self) -> Durability {
        self.inner.durability_default
    }

    /// Returns the latched fault message if the sink has faulted.
    #[must_use]
    pub fn fault_reason(&self) -> Option<String> {
        self.inner.shared.current_fault_reason()
    }
}

impl fmt::Debug for JsonlAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlAuditSink")
            .field("path", &self.inner.path)
            .field("channel_capacity", &self.inner.channel_capacity)
            .field("failure_mode", &self.inner.failure_mode)
            .field("durability_default", &self.inner.durability_default)
            .field("healthy", &self.is_healthy())
            .finish()
    }
}

impl AuditSink for JsonlAuditSink {
    fn is_healthy(&self) -> bool {
        self.inner.shared.is_healthy()
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        if !self.inner.shared.is_healthy() {
            return Err(self.inner.shared.fault_error());
        }
        let Some(tx) = self.inner.sender() else {
            return Err(self.inner.shared.fault_error());
        };
        match tx.clone().try_reserve_owned() {
            Ok(permit) => {
                // Re-check health after acquiring the permit so a concurrent
                // writer fault cannot admit a new request past Stage 2.
                if !self.inner.shared.is_healthy() {
                    drop(permit);
                    return Err(self.inner.shared.fault_error());
                }
                Ok(Box::new(JsonlAuditPermit {
                    permit: Some(permit),
                    inner: Arc::clone(&self.inner),
                }))
            }
            Err(mpsc::error::TrySendError::Full(_)) => Err(AuditError::BufferSaturated),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(self.inner.shared.fault_error()),
        }
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        Box::pin(async move {
            if !self.inner.shared.is_healthy() {
                return Err(self.inner.shared.fault_error());
            }
            let Some(tx) = self.inner.sender() else {
                return Err(self.inner.shared.fault_error());
            };
            let permit = tx
                .clone()
                .reserve_owned()
                .await
                .map_err(|_| self.inner.shared.fault_error())?;

            // Re-check after awaiting capacity so a concurrent fault cannot
            // proceed past the latch.
            if !self.inner.shared.is_healthy() {
                drop(permit);
                return Err(self.inner.shared.fault_error());
            }

            let (ack_tx, ack_rx) = oneshot::channel();
            permit.send(AuditCommand::Record {
                event: Box::new(event),
                ack: Some(ack_tx),
            });

            match ack_rx.await {
                Ok(res) => res,
                Err(_) => Err(self.inner.shared.fault_error()),
            }
        })
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        Box::pin(async move {
            if !self.inner.shared.is_healthy() {
                return Err(self.inner.shared.fault_error());
            }
            let Some(tx) = self.inner.sender() else {
                return Err(self.inner.shared.fault_error());
            };
            let permit = tx
                .clone()
                .reserve_owned()
                .await
                .map_err(|_| self.inner.shared.fault_error())?;

            if !self.inner.shared.is_healthy() {
                drop(permit);
                return Err(self.inner.shared.fault_error());
            }

            let (ack_tx, ack_rx) = oneshot::channel();
            permit.send(AuditCommand::Flush { ack: ack_tx });

            match ack_rx.await {
                Ok(res) => res,
                Err(_) => Err(self.inner.shared.fault_error()),
            }
        })
    }
}

/// Pre-reserved bounded queue slot returned by [`AuditSink::reserve`].
///
/// Field drop order is significant: `permit` MUST be declared before `inner` so
/// dropping an unused permit releases its `OwnedPermit` before decrementing the
/// `Arc<SinkInner>` strong count.
struct JsonlAuditPermit {
    permit: Option<mpsc::OwnedPermit<AuditCommand>>,
    inner: Arc<SinkInner>,
}

impl AuditPermit for JsonlAuditPermit {
    fn commit(mut self: Box<Self>, event: AuditEvent) {
        if let Some(permit) = self.permit.take() {
            if !self.inner.shared.is_healthy() {
                drop(permit);
                return;
            }
            permit.send(AuditCommand::Record {
                event: Box::new(event),
                ack: None,
            });
        }
    }

    fn commit_and_wait(
        mut self: Box<Self>,
        event: AuditEvent,
    ) -> BoxFuture<'static, Result<u64, AuditError>> {
        let inner = Arc::clone(&self.inner);
        let permit = self.permit.take();

        if !inner.shared.is_healthy() {
            drop(permit);
            let err = inner.shared.fault_error();
            return Box::pin(async move { Err(err) });
        }

        let (ack_tx, ack_rx) = oneshot::channel();
        if let Some(permit) = permit {
            permit.send(AuditCommand::Record {
                event: Box::new(event),
                ack: Some(ack_tx),
            });
        } else {
            return Box::pin(async move {
                Err(AuditError::SinkFaulted(
                    "audit permit already consumed".to_owned(),
                ))
            });
        }

        Box::pin(async move {
            match ack_rx.await {
                Ok(res) => res,
                Err(_) => Err(inner.shared.fault_error()),
            }
        })
    }
}

fn validate_config(config: &AuditSinkConfig) -> Result<(), AuditError> {
    if config.channel_capacity == 0 {
        return Err(AuditError::IoFailed(
            "audit channel_capacity must be >= 1".to_owned(),
        ));
    }
    Ok(())
}

/// Belt-and-suspenders guard ensuring the sink latches unhealthy if any
/// unexpected unwind escapes the writer thread outside `catch_unwind`.
struct WriterPanicGuard {
    shared: Arc<SinkShared>,
    clean_exit: bool,
}

impl Drop for WriterPanicGuard {
    fn drop(&mut self) {
        if !self.clean_exit {
            let (msg, hook) = self
                .shared
                .latch_fault_and_take_hook("audit writer thread terminated unexpectedly");
            if let Some(hook) = hook {
                hook(&msg);
            }
        }
    }
}

struct WriterState<B: AuditWriterBackend> {
    backend: B,
    durability_default: Durability,
    last_seq: u64,
    prev_hash: Sha256Digest,
    dirty_since_sync: bool,
    line_buf: Vec<u8>,
}

impl<B: AuditWriterBackend> WriterState<B> {
    fn new(backend: B, durability_default: Durability) -> Self {
        Self {
            backend,
            durability_default,
            last_seq: 0,
            prev_hash: Sha256Digest::genesis(),
            dirty_since_sync: false,
            line_buf: Vec::with_capacity(1024),
        }
    }

    fn write_record(&mut self, mut event: Box<AuditEvent>) -> Result<u64, String> {
        let Some(seq) = self.last_seq.checked_add(1) else {
            return Err("audit sequence number overflow".to_owned());
        };

        // Normalize durability before serializing so the persisted payload
        // reflects the actual barrier enforced (RFC-004 §6.2, RFC-006 §3.1).
        let durability = match (self.durability_default, event.effective_durability()) {
            (Durability::DiskBarrier, _) | (_, Durability::DiskBarrier) => Durability::DiskBarrier,
            (Durability::PageCache, Durability::PageCache) => Durability::PageCache,
        };
        event.durability = durability;

        let payload_json = serde_json::to_string(&*event)
            .map_err(|err| format!("failed to serialize audit event at seq {seq}: {err}"))?;
        let raw_payload = RawValue::from_string(payload_json)
            .map_err(|err| format!("failed to wrap canonical payload json at seq {seq}: {err}"))?;

        let entry_hash = compute_entry_hash(seq, &self.prev_hash, raw_payload.get().as_bytes());
        let envelope = AuditEnvelope {
            seq,
            prev_hash: self.prev_hash.clone(),
            entry_hash: entry_hash.clone(),
            payload: raw_payload,
        };

        self.line_buf.clear();
        serde_json::to_writer(&mut self.line_buf, &envelope)
            .map_err(|err| format!("failed to serialize audit envelope at seq {seq}: {err}"))?;
        if self.line_buf.contains(&b'\n') || self.line_buf.contains(&b'\r') {
            return Err(format!(
                "serialized audit envelope at seq {seq} contained raw line terminator"
            ));
        }
        self.line_buf.push(b'\n');

        self.backend
            .write_all(&self.line_buf)
            .map_err(|err| format!("audit write failed at seq {seq}: {err}"))?;
        self.backend
            .flush()
            .map_err(|err| format!("audit flush failed at seq {seq}: {err}"))?;

        if durability == Durability::DiskBarrier {
            self.backend
                .sync_data()
                .map_err(|err| format!("audit DiskBarrier sync_data failed at seq {seq}: {err}"))?;
            self.dirty_since_sync = false;
        } else {
            self.dirty_since_sync = true;
        }

        self.last_seq = seq;
        self.prev_hash = entry_hash;

        if self.line_buf.capacity() > MAX_RETAINED_LINE_BUF_BYTES {
            self.line_buf = Vec::with_capacity(1024);
        }

        Ok(seq)
    }

    fn flush_and_sync(&mut self) -> Result<(), String> {
        self.backend
            .flush()
            .map_err(|err| format!("audit flush failed: {err}"))?;
        self.backend
            .sync_data()
            .map_err(|err| format!("audit sync_data failed: {err}"))?;
        self.dirty_since_sync = false;
        Ok(())
    }
}

/// Latches a terminal fault in strict fail-closed order:
/// 1. Atomically record `fault_reason`, flip `healthy = false`, and take `on_fault`.
/// 2. Drop `rx` immediately so no further permits can be reserved and parked
///    waiters wake only after `healthy == false`.
/// 3. Invoke the one-shot `on_fault` callback (e.g., Phase 1 revocation).
/// 4. Reply to the offending command's `ack` channel (if any).
fn fail_closed_and_abort<T>(
    shared: &SinkShared,
    rx: mpsc::Receiver<AuditCommand>,
    reason: String,
    ack: Option<oneshot::Sender<Result<T, AuditError>>>,
) {
    let (msg, hook) = shared.latch_fault_and_take_hook(reason);
    drop(rx);
    if let Some(hook) = hook {
        hook(&msg);
    }
    if let Some(ack) = ack {
        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
    }
}

fn run_writer_loop<B: AuditWriterBackend>(
    backend: B,
    mut rx: mpsc::Receiver<AuditCommand>,
    shared: Arc<SinkShared>,
    durability_default: Durability,
) {
    let mut panic_guard = WriterPanicGuard {
        shared: Arc::clone(&shared),
        clean_exit: false,
    };
    let mut state = WriterState::new(backend, durability_default);

    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            AuditCommand::Record { event, ack } => {
                let outcome = panic::catch_unwind(AssertUnwindSafe(|| state.write_record(event)));
                match outcome {
                    Ok(Ok(seq)) => {
                        if let Some(ack) = ack {
                            let _ = ack.send(Ok(seq));
                        }
                    }
                    Ok(Err(reason)) => {
                        panic_guard.clean_exit = true;
                        fail_closed_and_abort(&shared, rx, reason, ack);
                        return;
                    }
                    Err(_) => {
                        panic_guard.clean_exit = true;
                        fail_closed_and_abort(
                            &shared,
                            rx,
                            "audit writer thread panicked while writing record".to_owned(),
                            ack,
                        );
                        return;
                    }
                }
            }
            AuditCommand::Flush { ack } => {
                let outcome = panic::catch_unwind(AssertUnwindSafe(|| state.flush_and_sync()));
                match outcome {
                    Ok(Ok(())) => {
                        let _ = ack.send(Ok(()));
                    }
                    Ok(Err(reason)) => {
                        panic_guard.clean_exit = true;
                        fail_closed_and_abort(&shared, rx, reason, Some(ack));
                        return;
                    }
                    Err(_) => {
                        panic_guard.clean_exit = true;
                        fail_closed_and_abort(
                            &shared,
                            rx,
                            "audit writer thread panicked while flushing".to_owned(),
                            Some(ack),
                        );
                        return;
                    }
                }
            }
        }
    }

    // Channel closed cleanly: ensure any remaining PageCache records reach disk
    // before the writer thread exits.
    if state.dirty_since_sync {
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| state.flush_and_sync()));
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => {
                let (msg, hook) = shared
                    .latch_fault_and_take_hook(format!("audit final shutdown sync: {reason}"));
                if let Some(hook) = hook {
                    hook(&msg);
                }
            }
            Err(_) => {
                let (msg, hook) = shared
                    .latch_fault_and_take_hook("audit writer thread panicked during shutdown sync");
                if let Some(hook) = hook {
                    hook(&msg);
                }
            }
        }
    }

    panic_guard.clean_exit = true;
}
