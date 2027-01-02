//! Phase 1 atomic session revocation (RFC-004 §3.1–3.2, `docs/ARCHITECTURE.md`
//! §6.3).
//!
//! [`SessionLease`] is the single source of truth for "may this session still
//! move bytes?". [`SessionLease::revoke_now`] performs no I/O and, in order:
//!
//! 1. latches `revoked` and drains the connection map under one mutex, so a
//!    socket accepted concurrently can never register after the drain;
//! 2. passes through the write gate, after which no gated socket (downstream or
//!    upstream) can complete another `write(2)`;
//! 3. drops the credential table, zeroizing every real secret it holds (the
//!    canary automaton keeps its own copy of the placeholders, which are
//!    worthless outside the session);
//! 4. cancels `stream_token`, waking every stream, dial, and pooled connection;
//! 5. cancels the drained per-connection tokens, closing their sockets.
//!
//! Step 2 is what turns "checked before polling" into "zero post-revocation
//! chunks": a chunk that already passed the `is_revoked` check but was not yet
//! written is refused by `GatedIo` rather than racing the revocation.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bulkhead_core::{
    CredentialSlot, PlaceholderToken, ResolvedCredential, RevocationReason, SecretValue, SessionId,
};
use bulkhead_watch::audit::AuditSinkConfig;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// Returned when an operation is refused because the session lease is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("session lease revoked")]
pub struct LeaseRevoked;

/// Outcome of the one revocation that latched a [`SessionLease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// Root cause supplied by the first revoker.
    pub reason: RevocationReason,
    /// Measured duration of the whole Phase 1 sequence.
    pub phase1: Duration,
}

/// Session credentials and placeholders held only while the lease is live.
///
/// Every value zeroizes on drop, so taking the table out of the lease evicts it.
#[derive(Debug, Default)]
struct CredentialTable {
    placeholders: BTreeMap<CredentialSlot, PlaceholderToken>,
    credentials: BTreeMap<CredentialSlot, ResolvedCredential>,
}

#[derive(Debug)]
struct ConnectionEntry {
    token: CancellationToken,
    grace: Arc<AtomicBool>,
    unflushed: Unflushed,
}

/// Whether response bytes handed to a connection may not have reached its socket
/// yet. Set by whoever produces them and cleared by [`GatedIo`], which `hyper`
/// flushes only once its own write buffer is empty.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unflushed(Arc<AtomicBool>);

impl Unflushed {
    pub(crate) fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn clear(&self) {
        self.0.store(false, Ordering::Release);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug, Default)]
struct LeaseState {
    revoked: Option<RevocationReason>,
    next_conn_id: u64,
    connections: HashMap<u64, ConnectionEntry>,
}

struct LeaseInner {
    session_id: SessionId,
    revoked_fast: AtomicBool,
    state: Mutex<LeaseState>,
    write_gate: RwLock<()>,
    credentials: RwLock<Option<CredentialTable>>,
    stream_token: CancellationToken,
    completed: OnceLock<Revocation>,
    completed_token: CancellationToken,
    refused_writes: AtomicU64,
}

/// Cheaply cloneable handle to one session's revocable lease.
#[derive(Clone)]
pub struct SessionLease {
    inner: Arc<LeaseInner>,
}

impl fmt::Debug for SessionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLease")
            .field("session_id", &self.inner.session_id)
            .field("revoked", &self.is_revoked())
            .field("active_connections", &self.active_connections())
            .finish_non_exhaustive()
    }
}

impl SessionLease {
    /// Creates a live lease with no credentials loaded.
    #[must_use]
    pub fn new(session_id: SessionId) -> Self {
        Self {
            inner: Arc::new(LeaseInner {
                session_id,
                revoked_fast: AtomicBool::new(false),
                state: Mutex::new(LeaseState::default()),
                write_gate: RwLock::new(()),
                credentials: RwLock::new(Some(CredentialTable::default())),
                stream_token: CancellationToken::new(),
                completed: OnceLock::new(),
                completed_token: CancellationToken::new(),
                refused_writes: AtomicU64::new(0),
            }),
        }
    }

    /// Session this lease belongs to.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.inner.session_id
    }

    /// Lock-free revocation check used on ingress and on every body poll.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.inner.revoked_fast.load(Ordering::Acquire)
    }

    /// Reason the lease was revoked, if it was.
    #[must_use]
    pub fn revocation_reason(&self) -> Option<RevocationReason> {
        self.state().revoked
    }

    /// Number of currently registered downstream connections.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.state().connections.len()
    }

    /// Socket writes refused by the gate because they lost the race with a
    /// revocation.
    #[must_use]
    pub fn refused_writes(&self) -> u64 {
        self.inner.refused_writes.load(Ordering::Acquire)
    }

    /// Revokes the session immediately, closing every connection.
    ///
    /// Idempotent: only the first call performs Phase 1 and returns `Some`.
    /// `None` means another call won, and its Phase 1 may still be running;
    /// await [`Self::revoked`] to know that it has finished.
    /// Safe to call from any thread, including outside a Tokio runtime.
    pub fn revoke_now(&self, reason: RevocationReason) -> Option<Revocation> {
        self.revoke(reason, None)
    }

    /// Revokes the session but leaves the calling connection open so it can
    /// flush one diagnostic `403` (RFC-004 §3.2).
    ///
    /// Only valid on HTTP/1.1, where no sibling stream can keep draining. A
    /// pipelined request may still be running while the previous response sits in
    /// the write buffer; the grace would deliver that too, so such a caller is
    /// closed like any other connection and gets no `403`.
    pub(crate) fn revoke_except_caller(
        &self,
        reason: RevocationReason,
        caller: u64,
    ) -> Option<Revocation> {
        self.revoke(reason, Some(caller))
    }

    fn revoke(&self, reason: RevocationReason, caller: Option<u64>) -> Option<Revocation> {
        let started = Instant::now();
        let drained = {
            let mut state = self.state();
            if state.revoked.is_some() {
                return None;
            }
            state.revoked = Some(reason);
            let mut drained = std::mem::take(&mut state.connections);
            if let Some(id) = caller {
                if drained.get(&id).is_some_and(|e| !e.unflushed.is_set()) {
                    if let Some(entry) = drained.remove(&id) {
                        entry.grace.store(true, Ordering::Release);
                        state.connections.insert(id, entry);
                    }
                }
            }
            self.inner.revoked_fast.store(true, Ordering::Release);
            drained
        };

        // Writers hold the read side only across one non-blocking `write(2)`.
        // Once this acquisition succeeds, every earlier write has finished and
        // every later one observes `revoked_fast`.
        drop(
            self.inner
                .write_gate
                .write()
                .unwrap_or_else(PoisonError::into_inner),
        );

        let table = self
            .inner
            .credentials
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(table);

        self.inner.stream_token.cancel();
        for entry in drained.into_values() {
            entry.token.cancel();
        }

        let revocation = Revocation {
            reason,
            phase1: started.elapsed(),
        };
        let _ = self.inner.completed.set(revocation);
        self.inner.completed_token.cancel();
        Some(revocation)
    }

    /// Resolves once Phase 1 has fully completed.
    ///
    /// This is the kill signal a supervisor awaits before Phase 2 teardown.
    pub async fn revoked(&self) -> Revocation {
        self.inner.completed_token.cancelled().await;
        // `completed` is always set before `completed_token` is cancelled.
        self.inner.completed.get().copied().unwrap_or(Revocation {
            reason: RevocationReason::RuntimeError,
            phase1: Duration::ZERO,
        })
    }

    /// Runs `fut`, abandoning it the moment the lease is revoked.
    pub async fn until_revoked<F: Future>(&self, fut: F) -> Result<F::Output, LeaseRevoked> {
        tokio::select! {
            biased;
            () = self.inner.stream_token.cancelled() => Err(LeaseRevoked),
            out = fut => if self.is_revoked() { Err(LeaseRevoked) } else { Ok(out) },
        }
    }

    /// Wires this lease to an audit sink so a writer fault (`EIO`, `ENOSPC`, or
    /// a backend panic) revokes the session from the writer thread (RFC-004
    /// §6.2).
    #[must_use]
    pub fn bind_audit_faults(&self, config: AuditSinkConfig) -> AuditSinkConfig {
        let lease = self.clone();
        config.with_on_fault(move |_| {
            lease.revoke_now(RevocationReason::AuditFailed);
        })
    }

    pub(crate) fn cancelled_owned(&self) -> Pin<Box<WaitForCancellationFutureOwned>> {
        Box::pin(self.inner.stream_token.clone().cancelled_owned())
    }

    /// Registers an accepted socket, or refuses it if the lease is revoked.
    pub(crate) fn register_connection(&self) -> Result<ConnectionLease, LeaseRevoked> {
        let token = CancellationToken::new();
        let grace = Arc::new(AtomicBool::new(false));
        let unflushed = Unflushed::default();
        let mut state = self.state();
        if state.revoked.is_some() {
            return Err(LeaseRevoked);
        }
        let id = state.next_conn_id;
        state.next_conn_id += 1;
        state.connections.insert(
            id,
            ConnectionEntry {
                token: token.clone(),
                grace: Arc::clone(&grace),
                unflushed: unflushed.clone(),
            },
        );
        drop(state);
        Ok(ConnectionLease {
            lease: self.clone(),
            id,
            token,
            grace,
            unflushed,
        })
    }

    pub(crate) fn insert_placeholder(
        &self,
        slot: CredentialSlot,
        token: PlaceholderToken,
    ) -> Result<(), LeaseRevoked> {
        self.with_table_mut(|t| {
            t.placeholders.insert(slot, token);
        })
    }

    pub(crate) fn insert_credential(
        &self,
        credential: ResolvedCredential,
    ) -> Result<(), LeaseRevoked> {
        self.with_table_mut(|t| {
            t.credentials.insert(credential.slot.clone(), credential);
        })
    }

    /// Returns a zeroizing copy of the placeholder minted for `slot`, for
    /// injection into the sandbox environment.
    #[must_use]
    pub fn placeholder(&self, slot: &CredentialSlot) -> Option<SecretValue> {
        self.with_table(|t| {
            t.placeholders
                .get(slot)
                .map(|ph| SecretValue::new(ph.expose()))
        })
        .ok()
        .flatten()
    }

    /// Constant-time check of `candidate` against the placeholder for `slot`.
    pub(crate) fn placeholder_matches(
        &self,
        slot: &CredentialSlot,
        candidate: &str,
    ) -> Result<bool, LeaseRevoked> {
        self.with_table(|t| {
            t.placeholders
                .get(slot)
                .is_some_and(|ph| ph.ct_eq(candidate))
        })
    }

    /// Runs `f` over the live credential for `slot` while holding the table
    /// lock. `f` must not retain the secret beyond the header value it builds.
    pub(crate) fn with_credential<T>(
        &self,
        slot: &CredentialSlot,
        f: impl FnOnce(Option<&ResolvedCredential>) -> T,
    ) -> Result<T, LeaseRevoked> {
        self.with_table(|t| f(t.credentials.get(slot)))
    }

    /// Whether the credential table has been evicted.
    #[must_use]
    pub fn credentials_evicted(&self) -> bool {
        self.with_table(|_| ()).is_err()
    }

    fn with_table<T>(&self, f: impl FnOnce(&CredentialTable) -> T) -> Result<T, LeaseRevoked> {
        self.inner
            .credentials
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(f)
            .ok_or(LeaseRevoked)
    }

    fn with_table_mut<T>(
        &self,
        f: impl FnOnce(&mut CredentialTable) -> T,
    ) -> Result<T, LeaseRevoked> {
        self.inner
            .credentials
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .map(f)
            .ok_or(LeaseRevoked)
    }

    fn state(&self) -> MutexGuard<'_, LeaseState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs one non-blocking socket write under the gate, or refuses it.
    fn gated_write<T>(
        &self,
        grace: Option<&AtomicBool>,
        write: impl FnOnce() -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let _gate = self
            .inner
            .write_gate
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if self.is_revoked() && !grace.is_some_and(|g| g.load(Ordering::Acquire)) {
            self.inner.refused_writes.fetch_add(1, Ordering::AcqRel);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                LeaseRevoked,
            )));
        }
        write()
    }
}

/// Registration of one downstream connection; deregisters on drop.
#[derive(Debug)]
pub(crate) struct ConnectionLease {
    lease: SessionLease,
    id: u64,
    token: CancellationToken,
    grace: Arc<AtomicBool>,
    unflushed: Unflushed,
}

impl ConnectionLease {
    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    pub(crate) const fn token(&self) -> &CancellationToken {
        &self.token
    }

    /// Must be marked for every piece of a response handed to the connection.
    pub(crate) const fn unflushed(&self) -> &Unflushed {
        &self.unflushed
    }

    /// Wraps the accepted socket so its writes obey the lease.
    pub(crate) fn gate<S>(&self, io: S) -> GatedIo<S> {
        GatedIo {
            io,
            lease: self.lease.clone(),
            grace: Some(Arc::clone(&self.grace)),
            unflushed: Some(self.unflushed.clone()),
        }
    }
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        self.lease.state().connections.remove(&self.id);
    }
}

/// Socket wrapper that refuses writes once the session lease is revoked.
#[derive(Debug)]
pub(crate) struct GatedIo<S> {
    io: S,
    lease: SessionLease,
    grace: Option<Arc<AtomicBool>>,
    unflushed: Option<Unflushed>,
}

impl<S> GatedIo<S> {
    /// Gates an upstream socket, which never receives a diagnostic grace.
    pub(crate) const fn upstream(io: S, lease: SessionLease) -> Self {
        Self {
            io,
            lease,
            grace: None,
            unflushed: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GatedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GatedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            io, lease, grace, ..
        } = self.get_mut();
        lease.gated_write(grace.as_deref(), || Pin::new(io).poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Self {
            io, lease, grace, ..
        } = self.get_mut();
        lease.gated_write(grace.as_deref(), || {
            Pin::new(io).poll_write_vectored(cx, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.io).poll_flush(cx);
        if let (Poll::Ready(Ok(())), Some(unflushed)) = (&flushed, &self.unflushed) {
            unflushed.clear();
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_core::TripwireKind;
    use tokio::io::AsyncWriteExt;

    fn lease() -> SessionLease {
        SessionLease::new(SessionId::parse("cafebabe").unwrap())
    }

    #[test]
    fn revocation_is_once_only_and_evicts_credentials() {
        let lease = lease();
        let slot = CredentialSlot::parse("llm").unwrap();
        lease
            .insert_credential(ResolvedCredential {
                slot: slot.clone(),
                secret: SecretValue::new("real"),
                expires_at_ms: None,
            })
            .unwrap();
        assert!(!lease.credentials_evicted());

        let first = lease.revoke_now(RevocationReason::OperatorCancel).unwrap();
        assert_eq!(first.reason, RevocationReason::OperatorCancel);
        assert!(lease.revoke_now(RevocationReason::Timeout).is_none());
        assert_eq!(
            lease.revocation_reason(),
            Some(RevocationReason::OperatorCancel)
        );
        assert!(lease.credentials_evicted());
        assert!(lease.with_credential(&slot, |_| ()).is_err());
        assert!(
            lease
                .insert_credential(ResolvedCredential {
                    slot,
                    secret: SecretValue::new("late"),
                    expires_at_ms: None,
                })
                .is_err(),
            "a credential refresh racing revocation must not repopulate the table"
        );
    }

    #[test]
    fn registration_racing_revocation_is_either_cancelled_or_refused() {
        for _ in 0..200 {
            let lease = lease();
            let racer = lease.clone();
            let handle = std::thread::spawn(move || racer.register_connection());
            lease.revoke_now(RevocationReason::OperatorCancel);
            if let Ok(conn) = handle.join().unwrap() {
                assert!(conn.token().is_cancelled(), "registered but never drained");
            }
        }
    }

    #[tokio::test]
    async fn gate_refuses_writes_after_revocation_except_for_the_caller() {
        let lease = lease();
        let caller = lease.register_connection().unwrap();
        let sibling = lease.register_connection().unwrap();
        let mut caller_io = caller.gate(Vec::new());
        let mut sibling_io = sibling.gate(Vec::new());
        let mut upstream_io = GatedIo::upstream(Vec::new(), lease.clone());
        for io in [&mut caller_io, &mut sibling_io] {
            io.write_all(b"a").await.unwrap();
        }
        upstream_io.write_all(b"a").await.unwrap();

        lease.revoke_except_caller(
            RevocationReason::Tripwire(TripwireKind::PlaceholderExfil),
            caller.id(),
        );

        caller_io.write_all(b"403").await.unwrap();
        assert!(sibling_io.write_all(b"b").await.is_err());
        assert!(upstream_io.write_all(b"b").await.is_err());
        assert_eq!(caller_io.io, b"a403");
        assert_eq!(sibling_io.io, b"a");
        assert_eq!(upstream_io.io, b"a");
        assert!(sibling.token().is_cancelled());
        assert!(!caller.token().is_cancelled());
        assert_eq!(lease.refused_writes(), 2);
    }

    /// A write that passed the `revoked` check just before it was set must finish
    /// before `revoke_now` returns, or its bytes would be post-revocation ones.
    #[test]
    fn revocation_waits_for_a_write_already_in_flight() {
        use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};

        struct SlowWriter {
            entered: Sender<()>,
            resume: Receiver<()>,
        }

        impl AsyncWrite for SlowWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.entered.send(()).unwrap();
                self.resume.recv().unwrap();
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let lease = lease();
        let (entered_tx, entered) = channel();
        let (resume, resume_rx) = channel();
        let mut io = GatedIo::upstream(
            SlowWriter {
                entered: entered_tx,
                resume: resume_rx,
            },
            lease.clone(),
        );
        let writer = std::thread::spawn(move || {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            Pin::new(&mut io).poll_write(&mut cx, b"x").is_ready()
        });
        entered.recv().unwrap();

        let (returned_tx, returned) = channel();
        let revoker = {
            let lease = lease.clone();
            std::thread::spawn(move || {
                lease.revoke_now(RevocationReason::OperatorCancel);
                returned_tx.send(()).unwrap();
            })
        };
        while !lease.is_revoked() {
            std::thread::yield_now();
        }
        assert_eq!(
            returned.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout),
            "revoke_now returned while a write was in flight"
        );
        resume.send(()).unwrap();
        returned.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(writer.join().unwrap());
        revoker.join().unwrap();
    }

    #[tokio::test]
    async fn until_revoked_abandons_pending_work() {
        let lease = lease();
        assert_eq!(lease.until_revoked(async { 7 }).await, Ok(7));
        let waiter = {
            let lease = lease.clone();
            tokio::spawn(async move { lease.until_revoked(std::future::pending::<()>()).await })
        };
        tokio::task::yield_now().await;
        lease.revoke_now(RevocationReason::Timeout);
        assert_eq!(waiter.await.unwrap(), Err(LeaseRevoked));
        assert_eq!(lease.revoked().await.reason, RevocationReason::Timeout);
        assert_eq!(lease.until_revoked(async { 7 }).await, Err(LeaseRevoked));
    }
}
