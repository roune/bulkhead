//! Fail-closed, bounded, hash-chained JSONL [`AuditSink`] implementation
//! (RFC-004 §6.1–6.2, `docs/ARCHITECTURE.md` §6.1–6.2).

use std::fmt;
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

/// Default bounded ring-buffer capacity for [`JsonlAuditSink`] (RFC-004 §7).
pub const DEFAULT_CHANNEL_CAPACITY: usize = 128;

/// Maximum buffer capacity retained across lines inside the writer thread so a
/// single unusually large event does not pin heap memory indefinitely.
const MAX_RETAINED_LINE_BUF_BYTES: usize = 64 * 1024;

/// Callback invoked synchronously by the writer thread the first time an I/O or
/// serialization fault latches the sink unhealthy (allowing callers such as a
/// supervisor or broker lease to execute `revoke_now(AuditFailed)` + Phase 2
/// kill immediately per RFC-004 §6.2).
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
    /// Optional one-shot callback fired when a writer fault latches the sink
    /// unhealthy.
    on_fault: Option<FaultCallback>,
}

impl AuditSinkConfig {
    /// Creates a fail-closed configuration with the given bounded ring buffer
    /// capacity (`>= 1`).
    #[must_use]
    pub fn new(channel_capacity: usize) -> Self {
        Self {
            channel_capacity,
            failure_mode: AuditFailureMode::FailClosed,
            on_fault: None,
        }
    }

    /// Registers a callback invoked once when the writer latches unhealthy on
    /// an underlying persistence error.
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

struct SinkShared {
    healthy: AtomicBool,
    fault_reason: Mutex<Option<String>>,
    on_fault: Option<FaultCallback>,
}

impl SinkShared {
    fn new(on_fault: Option<FaultCallback>) -> Self {
        Self {
            healthy: AtomicBool::new(true),
            fault_reason: Mutex::new(None),
            on_fault,
        }
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// Latches the sink unhealthy on the first fault, preserving the original
    /// reason and firing `on_fault` at most once without holding any lock.
    fn latch_fault(&self, reason: impl Into<String>) -> String {
        let mut guard = self
            .fault_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            let msg = existing.clone();
            drop(guard);
            self.healthy.store(false, Ordering::Release);
            return msg;
        }
        let msg = reason.into();
        *guard = Some(msg.clone());
        drop(guard);

        if self.healthy.swap(false, Ordering::AcqRel) {
            if let Some(hook) = &self.on_fault {
                hook(&msg);
            }
        }
        msg
    }

    fn current_fault_reason(&self) -> Option<String> {
        self.fault_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
            let _ = handle.join();
        }
    }
}

/// Out-of-band, append-only, SHA-256 hash-chained JSONL [`AuditSink`].
///
/// Cloning [`JsonlAuditSink`] creates a lightweight handle sharing the same
/// bounded queue, health latch, and single serialized writer thread.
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
        Self::spawn_with_backend(Some(path.to_path_buf()), backend, config)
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

        let writer_thread = thread::Builder::new()
            .name("bulkhead-audit-writer".to_owned())
            .spawn(move || {
                run_writer_loop(backend, rx, writer_shared);
            })
            .map_err(|err| {
                AuditError::IoFailed(format!("failed to spawn audit writer thread: {err}"))
            })?;

        Ok(Self {
            inner: Arc::new(SinkInner {
                path,
                channel_capacity: config.channel_capacity,
                failure_mode: config.failure_mode,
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
            Ok(permit) => Ok(Box::new(JsonlAuditPermit {
                permit: Some(permit),
                inner: Arc::clone(&self.inner),
            })),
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

/// Pre-reserved bounded queue slot returned by [`JsonlAuditSink::reserve`].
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

/// RAII guard ensuring the sink latches unhealthy if a custom backend panics
/// inside the writer thread.
struct WriterPanicGuard {
    shared: Arc<SinkShared>,
    clean_exit: bool,
}

impl Drop for WriterPanicGuard {
    fn drop(&mut self) {
        if !self.clean_exit {
            self.shared
                .latch_fault("audit writer thread terminated unexpectedly");
        }
    }
}

fn run_writer_loop<B: AuditWriterBackend>(
    mut backend: B,
    mut rx: mpsc::Receiver<AuditCommand>,
    shared: Arc<SinkShared>,
) {
    let mut panic_guard = WriterPanicGuard {
        shared: Arc::clone(&shared),
        clean_exit: false,
    };

    let mut last_seq: u64 = 0;
    let mut prev_hash = Sha256Digest::genesis();
    let mut dirty_since_sync = false;
    let mut line_buf: Vec<u8> = Vec::with_capacity(1024);

    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            AuditCommand::Record { mut event, ack } => {
                let Some(seq) = last_seq.checked_add(1) else {
                    let msg = shared.latch_fault("audit sequence number overflow");
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    }
                    panic_guard.clean_exit = true;
                    return;
                };

                // Normalize durability before serializing so the persisted
                // payload reflects the actual barrier enforced (RFC-004 §6.2).
                let durability = event.effective_durability();
                event.durability = durability;

                let payload_json = match serde_json::to_string(&event) {
                    Ok(json) => json,
                    Err(err) => {
                        let msg = shared.latch_fault(format!(
                            "failed to serialize audit event at seq {seq}: {err}"
                        ));
                        if let Some(ack) = ack {
                            let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                        }
                        panic_guard.clean_exit = true;
                        return;
                    }
                };

                let raw_payload = match RawValue::from_string(payload_json) {
                    Ok(raw) => raw,
                    Err(err) => {
                        let msg = shared.latch_fault(format!(
                            "failed to wrap canonical payload json at seq {seq}: {err}"
                        ));
                        if let Some(ack) = ack {
                            let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                        }
                        panic_guard.clean_exit = true;
                        return;
                    }
                };

                let entry_hash = compute_entry_hash(seq, &prev_hash, raw_payload.get().as_bytes());
                let envelope = AuditEnvelope {
                    seq,
                    prev_hash: prev_hash.clone(),
                    entry_hash: entry_hash.clone(),
                    payload: raw_payload,
                };

                line_buf.clear();
                if let Err(err) = serde_json::to_writer(&mut line_buf, &envelope) {
                    let msg = shared.latch_fault(format!(
                        "failed to serialize audit envelope at seq {seq}: {err}"
                    ));
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    }
                    panic_guard.clean_exit = true;
                    return;
                }
                if line_buf.contains(&b'\n') {
                    let msg = shared.latch_fault(format!(
                        "serialized audit envelope at seq {seq} contained raw newline"
                    ));
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    }
                    panic_guard.clean_exit = true;
                    return;
                }
                line_buf.push(b'\n');

                if let Err(err) = backend.write_all(&line_buf) {
                    let msg = shared.latch_fault(format!("audit write failed at seq {seq}: {err}"));
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    }
                    panic_guard.clean_exit = true;
                    return;
                }

                if let Err(err) = backend.flush() {
                    let msg = shared.latch_fault(format!("audit flush failed at seq {seq}: {err}"));
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    }
                    panic_guard.clean_exit = true;
                    return;
                }

                if durability == Durability::DiskBarrier {
                    if let Err(err) = backend.sync_data() {
                        let msg = shared.latch_fault(format!(
                            "audit DiskBarrier sync_data failed at seq {seq}: {err}"
                        ));
                        if let Some(ack) = ack {
                            let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                        }
                        panic_guard.clean_exit = true;
                        return;
                    }
                    dirty_since_sync = false;
                } else {
                    dirty_since_sync = true;
                }

                last_seq = seq;
                prev_hash = entry_hash;

                if line_buf.capacity() > MAX_RETAINED_LINE_BUF_BYTES {
                    line_buf = Vec::with_capacity(1024);
                }

                if let Some(ack) = ack {
                    let _ = ack.send(Ok(seq));
                }
            }
            AuditCommand::Flush { ack } => {
                if let Err(err) = backend.flush() {
                    let msg = shared.latch_fault(format!("audit flush failed: {err}"));
                    let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    panic_guard.clean_exit = true;
                    return;
                }
                if let Err(err) = backend.sync_data() {
                    let msg = shared.latch_fault(format!("audit sync_data failed: {err}"));
                    let _ = ack.send(Err(AuditError::SinkFaulted(msg)));
                    panic_guard.clean_exit = true;
                    return;
                }
                dirty_since_sync = false;
                let _ = ack.send(Ok(()));
            }
        }
    }

    // Channel closed cleanly: ensure any remaining PageCache records reach disk
    // before the writer thread exits.
    if dirty_since_sync {
        if let Err(err) = backend.flush() {
            shared.latch_fault(format!("audit final flush failed on shutdown: {err}"));
        } else if let Err(err) = backend.sync_data() {
            shared.latch_fault(format!("audit final sync_data failed on shutdown: {err}"));
        }
    }

    panic_guard.clean_exit = true;
}
