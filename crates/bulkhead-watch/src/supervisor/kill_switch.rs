//! Phase 1 of the two-phase kill switch: once-only logical revocation
//! (`docs/ARCHITECTURE.md` §6.3, RFC-004 §3).

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use bulkhead_core::RevocationReason;
use tokio::sync::watch;

/// How long a losing [`KillSwitch::trigger`] call waits for the winning call's
/// hook. Bounds the damage of a hook that never returns.
const CONCURRENT_TRIGGER_WAIT: Duration = Duration::from_millis(50);

type RevocationHook = Box<dyn Fn(RevocationReason) + Send + Sync>;

/// The revocation that ended, or is ending, a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// First cause to claim the switch. Later causes are ignored.
    pub reason: RevocationReason,
    /// Signal behind an operator cancellation, for the `128 + sig` exit code.
    pub operator_signal: Option<i32>,
    /// When the switch was claimed.
    pub triggered_at: Instant,
    /// Hook duration. `None` while the hook is running or if it panicked, in
    /// which case logical revocation is not confirmed.
    pub phase1: Option<Duration>,
}

enum Phase {
    Armed,
    Revoking(Revocation, ThreadId),
    Done(Revocation),
}

struct Inner {
    hook: RevocationHook,
    phase: Mutex<Phase>,
    done: Condvar,
    /// Wakes the supervisor on every phase change.
    changed: watch::Sender<()>,
}

/// Session kill switch shared by the broker, audit sink, and supervisor.
///
/// [`KillSwitch::trigger`] is synchronous and runs the revocation hook on the
/// calling thread, so Phase 1 does not wait for the async scheduler. The
/// supervisor only starts Phase 2 after observing the trigger.
#[derive(Clone)]
pub struct KillSwitch {
    inner: Arc<Inner>,
}

impl fmt::Debug for KillSwitch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KillSwitch")
            .field("revocation", &self.revocation())
            .finish_non_exhaustive()
    }
}

impl KillSwitch {
    /// Creates an armed switch around the Phase 1 hook.
    ///
    /// The hook must do no I/O and should finish in under 1 ms, such as the
    /// broker's `SessionLease::revoke_now`. It runs at most once. If it panics
    /// or overruns, Phase 2 still goes ahead.
    #[must_use]
    pub fn new<F>(revoke: F) -> Self
    where
        F: Fn(RevocationReason) + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(Inner {
                hook: Box::new(revoke),
                phase: Mutex::new(Phase::Armed),
                done: Condvar::new(),
                changed: watch::Sender::new(()),
            }),
        }
    }

    /// Revokes the session and requests Phase 2. Callable from any thread.
    ///
    /// Returns `true` if this call ran the hook. Otherwise another cause got
    /// there first, and the call waits briefly for that hook to finish so that
    /// the session is revoked on return.
    pub fn trigger(&self, reason: RevocationReason) -> bool {
        self.claim(reason, None)
    }

    /// Triggers the switch from its own thread, so a hook that hangs blocks
    /// neither the caller nor an async runtime's shutdown.
    pub(crate) fn trigger_detached(&self, reason: RevocationReason) {
        let switch = self.clone();
        let spawned = thread::Builder::new()
            .name("bulkhead-revoke".to_owned())
            .spawn(move || switch.trigger(reason));
        if spawned.is_err() {
            // Out of threads, possibly because of the agent being killed.
            self.trigger(reason);
        }
    }

    /// Triggers an operator cancellation caused by `signal` (`SIGINT`,
    /// `SIGTERM`), which sets the exit code to `128 + signal`.
    pub fn cancel_with_signal(&self, signal: i32) -> bool {
        self.claim(RevocationReason::OperatorCancel, Some(signal))
    }

    /// Returns a callback for [`crate::AuditSinkConfig::with_on_fault`] that
    /// triggers this switch as soon as the audit writer fails.
    pub fn audit_fault_hook(&self) -> impl Fn(&str) + Send + Sync + 'static {
        let switch = self.clone();
        move |_| {
            switch.trigger(RevocationReason::AuditFailed);
        }
    }

    /// Returns the revocation, if the switch has been triggered.
    #[must_use]
    pub fn revocation(&self) -> Option<Revocation> {
        match &*self.lock() {
            Phase::Armed => None,
            Phase::Revoking(revocation, _) | Phase::Done(revocation) => Some(*revocation),
        }
    }

    /// Resolves once the switch has been claimed.
    pub(crate) async fn triggered(&self) -> Revocation {
        self.wait_until(|phase| match phase {
            Phase::Armed => None,
            Phase::Revoking(revocation, _) | Phase::Done(revocation) => Some(*revocation),
        })
        .await
    }

    /// Resolves once the hook has returned or panicked.
    pub(crate) async fn phase1_done(&self) -> Revocation {
        self.wait_until(|phase| match phase {
            Phase::Done(revocation) => Some(*revocation),
            Phase::Armed | Phase::Revoking(..) => None,
        })
        .await
    }

    async fn wait_until(&self, ready: impl Fn(&Phase) -> Option<Revocation>) -> Revocation {
        let mut changed = self.inner.changed.subscribe();
        loop {
            // Mark seen before checking, so a change in between is not lost.
            changed.borrow_and_update();
            if let Some(revocation) = ready(&self.lock()) {
                return revocation;
            }
            if changed.changed().await.is_err() {
                // Unreachable: `self` keeps the sender alive.
                std::future::pending::<()>().await;
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.inner
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, reason: RevocationReason, operator_signal: Option<i32>) -> bool {
        let triggered_at = Instant::now();
        let mut revocation = Revocation {
            reason,
            operator_signal,
            triggered_at,
            phase1: None,
        };
        {
            let mut phase = self.lock();
            match &*phase {
                Phase::Armed => {
                    *phase = Phase::Revoking(revocation, thread::current().id());
                }
                Phase::Done(_) => return false,
                // The hook itself re-entered `trigger`; waiting would deadlock.
                Phase::Revoking(_, owner) if *owner == thread::current().id() => return false,
                Phase::Revoking(..) => {
                    let _ = self
                        .inner
                        .done
                        .wait_timeout_while(phase, CONCURRENT_TRIGGER_WAIT, |phase| {
                            matches!(phase, Phase::Revoking(..))
                        })
                        .unwrap_or_else(PoisonError::into_inner);
                    return false;
                }
            }
        }
        self.inner.changed.send_replace(());

        let outcome = catch_unwind(AssertUnwindSafe(|| (self.inner.hook)(reason)));
        revocation.phase1 = outcome.is_ok().then(|| triggered_at.elapsed());

        *self.lock() = Phase::Done(revocation);
        self.inner.done.notify_all();
        self.inner.changed.send_replace(());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn concurrent_triggers_run_the_hook_once_and_return_revoked() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let switch = KillSwitch::new(move |_| {
            thread::sleep(Duration::from_millis(5));
            hook_calls.fetch_add(1, Ordering::SeqCst);
        });
        let winners: usize = thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let won = switch.trigger(RevocationReason::Timeout);
                        assert_eq!(calls.load(Ordering::SeqCst), 1, "returned before Phase 1");
                        usize::from(won)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(winners, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn first_cause_wins() {
        let switch = KillSwitch::new(|_| {});
        assert!(switch.trigger(RevocationReason::BudgetHardStop));
        assert!(!switch.trigger(RevocationReason::Timeout));
        assert!(!switch.cancel_with_signal(2));
        let revocation = switch.revocation().unwrap();
        assert_eq!(revocation.reason, RevocationReason::BudgetHardStop);
        assert_eq!(revocation.operator_signal, None);
        assert!(revocation.phase1.is_some());
    }

    #[test]
    fn reentrant_trigger_does_not_deadlock() {
        let slot: Arc<OnceLock<KillSwitch>> = Arc::new(OnceLock::new());
        let hook_slot = Arc::clone(&slot);
        let switch = KillSwitch::new(move |_| {
            let inner = hook_slot.get().expect("switch installed");
            assert!(!inner.trigger(RevocationReason::RuntimeError));
        });
        slot.set(switch.clone()).unwrap();
        assert!(switch.trigger(RevocationReason::Timeout));
        assert_eq!(
            switch.revocation().unwrap().reason,
            RevocationReason::Timeout
        );
    }

    #[test]
    fn panicking_hook_is_reported_as_unconfirmed() {
        let switch = KillSwitch::new(|_| panic!("hook failure"));
        assert!(switch.trigger(RevocationReason::Timeout));
        assert_eq!(switch.revocation().unwrap().phase1, None);
    }
}
