//! Session supervisor and two-phase kill coordination
//! (`docs/ARCHITECTURE.md` §6.3, RFC-004 §3, RFC-006 §8.2).
//!
//! Every kill, whatever its cause, runs in the same order:
//!
//! 1. **Phase 1:** [`KillSwitch::trigger`] runs the revocation hook on the
//!    thread that detected the problem.
//! 2. **Audit barrier:** `SessionRevoked` is written with a disk barrier.
//! 3. **Phase 2:** the process tree is killed and reaped, then `ProcessKilled`
//!    is written.
//!
//! Steps 1 and 2 are time-bounded. A stuck hook or disk delays Phase 2 by at
//! most [`PHASE1_GRACE`] + [`AUDIT_GRACE`]; it never prevents it.
//!
//! Each session runs on its own thread, so this sequence also completes when
//! the caller drops the supervising future or shuts its async runtime down.
//!
//! If a cause fires after the agent has exited but before the outcome is
//! settled, all steps still run and `ProcessKilled` carries the agent's own
//! exit status.
//!
//! An agent that exits by itself is not a kill. Background processes it left
//! in its group are swept without Phase 1 or a `ProcessKilled` record, and the
//! switch stays armed. Callers should revoke the lease once the run returns.

pub mod cgroup;
pub mod kill_switch;
pub mod process;

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditSink, Durability, PolicyIdentity,
    RevocationReason, RunId, RuntimeError, SandboxExit, SandboxHandle, SessionId,
    TerminationReason,
};
use tokio::sync::oneshot;
use tokio::time::{MissedTickBehavior, interval, sleep, sleep_until, timeout};

use crate::audit::utc_timestamp_ms;
use crate::autonomy::{TurnActivity, TurnActivitySnapshot};

pub use cgroup::CgroupV2;
pub use kill_switch::{KillSwitch, Revocation};
pub use process::{ChildCommand, LaunchError, SupervisedChild};

/// Longest Phase 2 will wait for the revocation hook to return.
pub const PHASE1_GRACE: Duration = Duration::from_millis(50);

/// Longest Phase 2 will wait for the `SessionRevoked` disk barrier.
pub const AUDIT_GRACE: Duration = Duration::from_millis(75);

/// Bound on audit writes that no longer hold up containment.
const AUDIT_DEADLINE: Duration = Duration::from_secs(5);

/// Longest a dropped supervising future blocks while the tree is torn down.
const ABORT_WAIT: Duration = Duration::from_millis(250);

/// Longest the closing records wait for a revocation hook that overran
/// [`PHASE1_GRACE`]. The tree is already dead by then.
const LATE_HOOK_DEADLINE: Duration = Duration::from_secs(1);

/// Interval between audit sink health checks. This backs up
/// [`KillSwitch::audit_fault_hook`], which reacts immediately.
const HEALTH_POLL: Duration = Duration::from_millis(25);

/// Interval between repeated kills while a tree has not exited.
const KILL_RETRY: Duration = Duration::from_millis(20);

/// Bound on the group emptying after the adapter reports the root's exit.
const GROUP_EXIT_DEADLINE: Duration = Duration::from_millis(500);

/// Bound on Phase 2 before the tree is reported as not terminated.
const TEARDOWN_DEADLINE: Duration = Duration::from_secs(2);

/// Session metadata for the genesis `SessionStarted` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStart {
    /// Active policy identity and digests.
    pub policy: PolicyIdentity,
    /// Runtime adapter name.
    pub runtime: String,
    /// Agent harness identifier.
    pub harness: Option<String>,
    /// Experiment identifier.
    pub experiment_id: Option<String>,
    /// Experiment arm.
    pub experiment_arm: Option<String>,
    /// Session tags.
    pub tags: BTreeMap<String, String>,
}

/// Outcome of a supervised session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisionReport {
    /// Terminal outcome, as recorded in `SessionFinished`.
    pub termination_reason: TerminationReason,
    /// CLI exit code (RFC-006 §8.2).
    pub exit_code: i32,
    /// Exit status of the root process, if it was launched and reaped.
    pub sandbox_exit: Option<SandboxExit>,
    /// Phase 1 outcome, if the session was revoked. If `phase1` is `None`, the
    /// hook panicked or had not returned about a second after the kill, and
    /// the log has no `SessionRevoked`.
    ///
    /// A trigger that arrives after the outcome was decided, just before the
    /// final record is queued, is visible only through
    /// [`KillSwitch::revocation`].
    pub revocation: Option<Revocation>,
    /// Duration of Phase 2: first kill until the tree was gone.
    pub phase2: Option<Duration>,
    /// Time from the trigger until the tree was gone.
    pub teardown: Option<Duration>,
    /// Final turn-activity totals.
    pub activity: TurnActivitySnapshot,
    /// First audit failure. When set, the log is incomplete.
    pub audit_error: Option<AuditError>,
    /// Launch, wait, or termination failure.
    pub runtime_error: Option<RuntimeError>,
}

/// Runs one session from genesis record to final record.
#[derive(Clone)]
pub struct Supervisor {
    session_id: SessionId,
    run_id: RunId,
    sink: Arc<dyn AuditSink>,
    kill_switch: KillSwitch,
    activity: Arc<TurnActivity>,
    wall_timeout: Option<Duration>,
}

impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor")
            .field("run_id", &self.run_id)
            .field("kill_switch", &self.kill_switch)
            .field("wall_timeout", &self.wall_timeout)
            .finish_non_exhaustive()
    }
}

impl Supervisor {
    /// Creates a supervisor without a wall-clock timeout.
    ///
    /// Tripwires, `hard_stop` budgets, and operator signals reach it through
    /// clones of `kill_switch`.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        run_id: RunId,
        sink: Arc<dyn AuditSink>,
        kill_switch: KillSwitch,
        activity: Arc<TurnActivity>,
    ) -> Self {
        Self {
            session_id,
            run_id,
            sink,
            kill_switch,
            activity,
            wall_timeout: None,
        }
    }

    /// Kills the session once `timeout` has passed since launch.
    #[must_use]
    pub const fn with_wall_timeout(mut self, timeout: Duration) -> Self {
        self.wall_timeout = Some(timeout);
        self
    }

    /// Runs `command` as a supervised process group.
    pub async fn run_command(
        self,
        start: SessionStart,
        command: ChildCommand,
    ) -> SupervisionReport {
        self.run(start, || async move {
            let child = command.spawn()?;
            Ok(Box::new(child) as Box<dyn SandboxHandle>)
        })
        .await
    }

    /// Runs the sandbox produced by `launch`, for example from a
    /// [`bulkhead_core::Runtime`] adapter.
    ///
    /// `launch` is called only after the genesis record is on disk, and not at
    /// all if the session was already revoked. It is never cancelled by a kill,
    /// because abandoning a half-launched sandbox could orphan it, so it must
    /// bound its own run time. It runs on the session's own thread and async
    /// runtime, as do any tasks it spawns. If it panics, whatever it had
    /// started is its own to clean up; the session is revoked and closed.
    ///
    /// An adapter's exit status is not taken as proof that the tree is gone. If
    /// [`SandboxHandle::pid`] still names a populated process group, the run
    /// ends as [`TerminationReason::RuntimeError`] with no `ProcessKilled`. For
    /// a sandbox without a host PID, the exit status is the only evidence.
    ///
    /// Those survivors keep running, without their lease. They cannot be killed
    /// from here, because their group ID may be recycled once the adapter has
    /// reaped the root. Emptying the group before reaping is the adapter's job.
    ///
    /// Nothing stops other holders of the sink from logging after the final
    /// `SessionFinished` record. When an agent exits by itself, requests still
    /// in flight in the broker can do so.
    ///
    /// Dropping the returned future cancels the session: it is revoked, killed,
    /// and audited like any other. The drop blocks until that is done, for at
    /// most 250 ms, after which teardown carries on in the background.
    pub async fn run<F, Fut>(self, start: SessionStart, launch: F) -> SupervisionReport
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Box<dyn SandboxHandle>, LaunchError>>,
    {
        let (report_tx, report_rx) = oneshot::channel();
        let (finished_tx, finished_rx) = mpsc::channel::<()>();
        let (sup_tx, sup_rx) = mpsc::channel::<Self>();
        let spawned = std::thread::Builder::new()
            .name("bulkhead-supervisor".to_owned())
            .spawn(move || {
                let Ok(sup) = sup_rx.recv() else { return };
                let _ = report_tx.send(sup.run_blocking(start, launch));
                drop(finished_tx);
                // This can be the last reference to the sink, whose drop joins
                // its writer and never returns if the disk hangs. It must come
                // after the report and stay off the caller's thread.
                drop(sup);
            });
        if let Err(err) = spawned {
            return self.internal_failure(TerminationReason::ConfigError, &err);
        }
        let guard = AbortGuard {
            kill_switch: self.kill_switch.clone(),
            finished: finished_rx,
            armed: true,
        };
        // Moving `self` leaves the caller without a sink reference to drop.
        let _ = sup_tx.send(self);
        let report = report_rx.await;
        guard.disarm();
        report.expect("session thread always reports")
    }

    /// Runs the session to completion on the current thread.
    fn run_blocking<F, Fut>(&self, start: SessionStart, launch: F) -> SupervisionReport
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Box<dyn SandboxHandle>, LaunchError>>,
    {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => return self.internal_failure(TerminationReason::ConfigError, &err),
        };
        // Adapter and sink panics are handled where they occur. This is the
        // backstop that keeps any other panic from losing the report.
        let report = catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(self.run_session(start, launch))
        }));
        runtime.shutdown_background();
        report.unwrap_or_else(|_| {
            self.kill_switch
                .trigger_detached(RevocationReason::RuntimeError);
            self.internal_failure(TerminationReason::RuntimeError, &"panicked")
        })
    }

    /// Report for a supervisor that could not run, or did not survive.
    fn internal_failure(
        &self,
        reason: TerminationReason,
        detail: &dyn std::fmt::Display,
    ) -> SupervisionReport {
        let message = format!("session supervisor failed: {detail}");
        SupervisionReport {
            termination_reason: reason,
            exit_code: reason.exit_code(None),
            sandbox_exit: None,
            revocation: self.kill_switch.revocation(),
            phase2: None,
            teardown: None,
            activity: self.activity.finish(),
            audit_error: Some(AuditError::IoFailed(message.clone())),
            runtime_error: Some(RuntimeError::LaunchFailed(message)),
        }
    }

    async fn run_session<F, Fut>(&self, start: SessionStart, launch: F) -> SupervisionReport
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Box<dyn SandboxHandle>, LaunchError>>,
    {
        let mut session = Session {
            sup: self,
            audit_error: None,
            runtime_error: None,
            wait_error: None,
            sandbox_exit: None,
            phase2: None,
            teardown: None,
            logged_phase1: None,
            root_pid: None,
        };

        session
            .record(AuditEventKind::SessionStarted {
                policy: start.policy,
                runtime: start.runtime,
                harness: start.harness,
                autonomous_accounting_source: self.activity.source(),
                experiment_id: start.experiment_id,
                experiment_arm: start.experiment_arm,
                tags: start.tags,
            })
            .await;
        if session.audit_error.is_some() {
            let revocation = self.settled_revocation().await;
            return session.report(TerminationReason::ConfigError, None, revocation);
        }

        if self.kill_switch.revocation().is_some() {
            return session.conclude(None).await;
        }

        let deadline = self
            .wall_timeout
            .and_then(|limit| tokio::time::Instant::now().checked_add(limit));
        // The async block also covers a panic in calling `launch` itself.
        let handle = match no_panic(async { launch().await }).await {
            Some(Ok(handle)) => handle,
            Some(Err(failure)) => return session.conclude_unlaunched(failure).await,
            None => {
                self.revoke(RevocationReason::RuntimeError).await;
                let failure = RuntimeError::LaunchFailed("launch panicked".to_owned());
                return session.conclude_unlaunched(failure.into()).await;
            }
        };
        let handle = handle.as_ref();
        // Read now: an adapter may forget the PID once it has reaped the root.
        match no_panic(async { handle.pid() }).await {
            Some(pid) => session.root_pid = pid,
            None => {
                session.runtime_error = Some(adapter_panicked());
                self.revoke(RevocationReason::RuntimeError).await;
            }
        }

        let exited = match no_panic(self.watch(handle, deadline)).await {
            Some(None) => None,
            Some(Some(Ok(exit))) => {
                session.sandbox_exit = Some(exit);
                let gone = group_gone(session.root_pid).await;
                // Kept even if the survivors exit later: they were not killed.
                session.runtime_error = gone.clone().err();
                Some(gone)
            }
            Some(Some(Err(err))) => Some(Err(err)),
            None => Some(Err(adapter_panicked())),
        };
        // Without a reliable exit the tree may still be alive.
        if let Some(Err(err)) = exited {
            session.wait_error = Some(err);
            self.revoke(RevocationReason::RuntimeError).await;
        }
        session.conclude(Some(handle)).await
    }

    /// Triggers the switch and waits until it has been claimed.
    async fn revoke(&self, reason: RevocationReason) {
        self.kill_switch.trigger_detached(reason);
        self.kill_switch.triggered().await;
    }

    /// The revocation, if any, once its hook has had time to return.
    async fn settled_revocation(&self) -> Option<Revocation> {
        self.kill_switch.revocation()?;
        let _ = timeout(LATE_HOOK_DEADLINE, self.kill_switch.phase1_done()).await;
        self.kill_switch.revocation()
    }

    /// Waits for the sandbox to exit by itself (`Some`) or for the kill switch
    /// (`None`), triggering the switch on timeout or audit failure.
    async fn watch(
        &self,
        handle: &dyn SandboxHandle,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<Result<SandboxExit, RuntimeError>> {
        let mut triggered = pin!(self.kill_switch.triggered());
        let mut exited = handle.wait();
        let mut health = interval(HEALTH_POLL);
        health.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let far_future = tokio::time::Instant::now() + Duration::from_secs(86_400 * 365 * 30);
        let mut expired = pin!(sleep_until(deadline.unwrap_or(far_future)));
        let mut requested = false;
        loop {
            tokio::select! {
                // A kill that races with the exit it caused must win.
                biased;
                _ = &mut triggered => return None,
                exit = &mut exited => return Some(exit),
                () = &mut expired, if !requested => {
                    requested = true;
                    self.kill_switch.trigger_detached(RevocationReason::Timeout);
                }
                _ = health.tick(), if !requested => {
                    if !self.sink.is_healthy() {
                        requested = true;
                        self.kill_switch.trigger_detached(RevocationReason::AuditFailed);
                    }
                }
            }
        }
    }

    fn event(&self, kind: AuditEventKind) -> AuditEvent {
        AuditEvent {
            session_id: self.session_id.clone(),
            run_id: self.run_id.clone(),
            timestamp_ms: utc_timestamp_ms(),
            durability: Durability::DiskBarrier,
            kind,
        }
    }
}

/// Mutable bookkeeping for one [`Supervisor::run`] call.
struct Session<'a> {
    sup: &'a Supervisor,
    audit_error: Option<AuditError>,
    runtime_error: Option<RuntimeError>,
    /// Failure that led to the kill. Unlike `runtime_error`, it does not stop
    /// the kill from being confirmed.
    wait_error: Option<RuntimeError>,
    sandbox_exit: Option<SandboxExit>,
    phase2: Option<Duration>,
    teardown: Option<Duration>,
    /// Phase 1 duration as submitted in `SessionRevoked`.
    logged_phase1: Option<Duration>,
    /// Host PID of the sandbox root, as of launch.
    root_pid: Option<u32>,
}

impl Session<'_> {
    /// Shuts the session down and writes the final record.
    async fn conclude(mut self, handle: Option<&dyn SandboxHandle>) -> SupervisionReport {
        if self.sup.kill_switch.revocation().is_none() {
            self.close_activity().await;
            self.revoke_on_audit_failure().await;
        }
        // Checked again because the broker can still trip on the agent's last
        // requests after the agent itself has exited. This is the cutoff: a
        // later cause no longer changes the outcome.
        let cause = self.sup.kill_switch.revocation();
        if cause.is_some() {
            self.tear_down(handle).await;
            self.close_activity().await;
        }
        let (reason, exit) = self.classify(cause);
        self.finish(reason, exit, cause).await
    }

    async fn conclude_unlaunched(mut self, failure: LaunchError) -> SupervisionReport {
        if self.sup.kill_switch.revocation().is_none() {
            self.close_activity().await;
        }
        if self.sup.kill_switch.revocation().is_some() {
            // Nothing is running, so the kill cause stands.
            let mut report = self.conclude(None).await;
            report.runtime_error.get_or_insert(failure.error);
            return report;
        }
        let reason = match failure.error {
            RuntimeError::InvalidSpec(_) | RuntimeError::Unsupported(_) => {
                TerminationReason::ConfigError
            }
            _ => TerminationReason::RuntimeError,
        };
        self.runtime_error = Some(failure.error);
        self.finish(reason, failure.exit_code, None).await
    }

    /// Writes the final record. `cause` is the revocation that `reason` was
    /// derived from, if any.
    async fn finish(
        mut self,
        reason: TerminationReason,
        exit: Option<i32>,
        cause: Option<Revocation>,
    ) -> SupervisionReport {
        self.record(AuditEventKind::SessionFinished {
            termination_reason: reason,
            exit_code: reason.exit_code(exit),
        })
        .await;
        // A session with missing records is not a clean one. A kill cause
        // already is the stronger signal, so it is kept. The live switch cannot
        // decide this: a wired sink has triggered it by now.
        if self.audit_error.is_some() && cause.is_none() {
            self.revoke_on_audit_failure().await;
            let revocation = self.sup.settled_revocation().await;
            return self.report(TerminationReason::AuditFailClosed, None, revocation);
        }
        // Report Phase 1 exactly as logged, even if the hook returned since.
        let revocation = cause.map(|cause| Revocation {
            phase1: self.logged_phase1,
            ..cause
        });
        self.report(reason, exit, revocation)
    }

    /// Runs the audit barrier and Phase 2. Phase 1 has already been triggered.
    async fn tear_down(&mut self, handle: Option<&dyn SandboxHandle>) {
        let switch = &self.sup.kill_switch;
        let _ = timeout(PHASE1_GRACE, switch.phase1_done()).await;

        // `SessionRevoked` asserts that Phase 1 completed, so it is withheld
        // until the hook has actually returned.
        let mut barrier = self.revoked_event().map(|event| {
            let sink = Arc::clone(&self.sup.sink);
            Box::pin(audited(async move { sink.record_and_wait(event).await }))
        });
        let recorded = barrier.is_some();
        if let Some(write) = barrier.as_mut() {
            if let Ok(result) = timeout(AUDIT_GRACE, write).await {
                self.note_audit(result);
                barrier = None;
            }
        }

        let mut killed = false;
        if let Some(handle) = handle {
            let phase2_start = Instant::now();
            let gone = match kill_until_gone(handle).await {
                Ok(exit) => {
                    self.sandbox_exit = Some(exit);
                    group_gone(self.root_pid).await
                }
                Err(err) => Err(err),
            };
            match gone {
                Ok(()) => {
                    killed = self.runtime_error.is_none();
                    self.phase2 = Some(phase2_start.elapsed());
                    self.teardown = switch
                        .revocation()
                        .map(|revocation| revocation.triggered_at.elapsed());
                }
                Err(err) => {
                    self.runtime_error.get_or_insert(err);
                }
            }
        }
        // Stop the session clock here: audit waits below are not agent time.
        self.sup.activity.finish();

        if let Some(write) = barrier {
            let result = timeout(AUDIT_DEADLINE, write).await;
            self.note_audit(result.unwrap_or_else(|_| Err(audit_timeout())));
        }
        if !recorded {
            let _ = timeout(LATE_HOOK_DEADLINE, switch.phase1_done()).await;
            if let Some(event) = self.revoked_event() {
                self.record(event.kind).await;
            }
        }
        if killed {
            self.record(AuditEventKind::ProcessKilled {
                phase2_us: as_us(self.phase2.unwrap_or_default()),
                exit_status: self.sandbox_exit.and_then(encode_exit),
            })
            .await;
        }
    }

    /// `SessionRevoked`, once the hook has returned normally.
    fn revoked_event(&mut self) -> Option<AuditEvent> {
        let revocation = self.sup.kill_switch.revocation()?;
        self.logged_phase1 = revocation.phase1;
        Some(self.sup.event(AuditEventKind::SessionRevoked {
            reason: revocation.reason,
            phase1_us: as_us(revocation.phase1?),
        }))
    }

    async fn close_activity(&mut self) {
        self.sup.activity.finish();
        if self.audit_error.is_some() {
            return;
        }
        let flush = audited(self.sup.activity.flush_transitions());
        let result = timeout(AUDIT_DEADLINE, flush).await;
        self.note_audit(result.unwrap_or_else(|_| Err(audit_timeout())));
    }

    async fn revoke_on_audit_failure(&self) {
        if self.audit_error.is_some() {
            self.sup.revoke(RevocationReason::AuditFailed).await;
        }
    }

    /// Writes a lifecycle record. After a failure the sink is not tried again.
    async fn record(&mut self, kind: AuditEventKind) {
        if self.audit_error.is_some() {
            return;
        }
        let event = self.sup.event(kind);
        let write = audited(async { self.sup.sink.record_and_wait(event).await });
        let result = timeout(AUDIT_DEADLINE, write).await;
        self.note_audit(result.unwrap_or_else(|_| Err(audit_timeout())));
    }

    fn note_audit(&mut self, result: Result<(), AuditError>) {
        if let Err(err) = result {
            self.audit_error.get_or_insert(err);
        }
    }

    /// Maps the session's end to a termination reason and agent exit code.
    fn classify(&self, cause: Option<Revocation>) -> (TerminationReason, Option<i32>) {
        // An unconfirmed kill outranks its cause, which `SessionRevoked` keeps.
        if self.runtime_error.is_some() {
            return (TerminationReason::RuntimeError, None);
        }
        if let Some(revocation) = cause {
            return match revocation.reason {
                RevocationReason::Tripwire(_) => (TerminationReason::TripwireKilled, None),
                RevocationReason::BudgetHardStop => (TerminationReason::BudgetExceeded, None),
                RevocationReason::AuditFailed => (TerminationReason::AuditFailClosed, None),
                RevocationReason::Timeout => (TerminationReason::Timeout, None),
                RevocationReason::RuntimeError => (TerminationReason::RuntimeError, None),
                // Not the sandbox's own status: that is always our SIGKILL.
                RevocationReason::OperatorCancel => (
                    TerminationReason::SignalTerminated,
                    revocation.operator_signal.and_then(encode_signal),
                ),
            };
        }
        self.sandbox_exit
            .map_or((TerminationReason::RuntimeError, None), classify_exit)
    }

    fn report(
        self,
        reason: TerminationReason,
        exit: Option<i32>,
        revocation: Option<Revocation>,
    ) -> SupervisionReport {
        SupervisionReport {
            termination_reason: reason,
            exit_code: reason.exit_code(exit),
            sandbox_exit: self.sandbox_exit,
            revocation,
            phase2: self.phase2,
            teardown: self.teardown,
            activity: self.sup.activity.finish(),
            audit_error: self.audit_error,
            runtime_error: self.runtime_error.or(self.wait_error),
        }
    }
}

/// Confirms that the root's process group is empty.
///
/// An adapter may stop tracking the tree once the root has exited, and then
/// report success while background children are still running.
async fn group_gone(root_pid: Option<u32>) -> Result<(), RuntimeError> {
    let Some(pid) = root_pid else {
        return Ok(());
    };
    let deadline = Instant::now() + GROUP_EXIT_DEADLINE;
    while process::pid_group_has_live_members(pid) {
        if Instant::now() >= deadline {
            // Not signalled from here: the root is reaped, so its ID is only
            // safe to probe.
            return Err(RuntimeError::TerminationFailed(format!(
                "process group {pid} outlived the sandbox root"
            )));
        }
        sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

/// Resolves to `None` if `future` panics.
async fn no_panic<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Some),
            Err(_) => std::task::Poll::Ready(None),
        },
    )
    .await
}

/// Runs an audit write, turning a sink panic into an error.
async fn audited<T>(write: impl Future<Output = Result<T, AuditError>>) -> Result<(), AuditError> {
    no_panic(write)
        .await
        .unwrap_or_else(|| Err(AuditError::SinkFaulted("audit sink panicked".to_owned())))
        .map(|_| ())
}

fn adapter_panicked() -> RuntimeError {
    RuntimeError::TerminationFailed("sandbox adapter panicked".to_owned())
}

/// Maps an unforced exit to RFC-006 §8.2.
fn classify_exit(exit: SandboxExit) -> (TerminationReason, Option<i32>) {
    if let Some(signal) = exit.signal {
        return (TerminationReason::SignalTerminated, encode_signal(signal));
    }
    match exit.exit_code {
        Some(0) => (TerminationReason::Completed, None),
        code @ Some(126 | 127) => (TerminationReason::RuntimeError, code),
        // `128 + sig`, as reported by shells and launchers for their child.
        code @ Some(129..=192) => (TerminationReason::SignalTerminated, code),
        // Includes `120..=125`: `exit_code` turns those into `1`, so an agent
        // cannot pass itself off as a Bulkhead outcome.
        code => (TerminationReason::AgentError, code),
    }
}

/// Kills repeatedly until the sandbox reports its exit.
///
/// If `wait` fails or panics there is no exit to hear of, so the kill is driven
/// until one attempt succeeds. That still returns the `wait` failure: a kill
/// that was delivered is not a confirmed one.
///
/// A [`RuntimeError::TerminationFailed`] from `wait` is different: the adapter
/// has finished its own teardown without success. Once `kill` repeats it, trying
/// again cannot help.
async fn kill_until_gone(handle: &dyn SandboxHandle) -> Result<SandboxExit, RuntimeError> {
    let attempt = || no_panic(async { handle.kill().await });
    let deadline = Instant::now() + TEARDOWN_DEADLINE;
    let mut exited = pin!(no_panic(async { handle.wait().await }));
    let mut kill = pin!(attempt());
    let mut kill_pending = true;
    let mut delivered = false;
    let mut kill_error = None;
    let mut wait_error = None;
    loop {
        if let Some(err) = &wait_error {
            // A panic is not the adapter's verdict, so it does not count as one.
            let gave_up = matches!(err, RuntimeError::TerminationFailed(_))
                && *err != adapter_panicked()
                && kill_error.as_ref() == Some(err);
            if delivered || gave_up {
                return Err(err.clone());
            }
        }
        tokio::select! {
            biased;
            result = &mut kill, if kill_pending => {
                kill_pending = false;
                match result.unwrap_or_else(|| Err(adapter_panicked())) {
                    Ok(()) => delivered = true,
                    Err(err) => kill_error = Some(err),
                }
            }
            exit = &mut exited, if wait_error.is_none() => {
                match exit.unwrap_or_else(|| Err(adapter_panicked())) {
                    Ok(exit) => return Ok(exit),
                    Err(err) => wait_error = Some(err),
                }
            }
            () = sleep(KILL_RETRY) => {
                if Instant::now() >= deadline {
                    return Err(kill_error.or(wait_error).unwrap_or_else(|| {
                        RuntimeError::TerminationFailed(format!(
                            "sandbox still running {TEARDOWN_DEADLINE:?} after SIGKILL"
                        ))
                    }));
                }
                if !kill_pending {
                    kill.set(attempt());
                    kill_pending = true;
                }
            }
        }
    }
}

/// Cancels the session if the supervising future is dropped while it runs.
struct AbortGuard {
    kill_switch: KillSwitch,
    /// Disconnects when the session thread ends.
    finished: mpsc::Receiver<()>,
    armed: bool,
}

impl AbortGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for AbortGuard {
    fn drop(&mut self) {
        if self.armed {
            self.kill_switch
                .trigger_detached(RevocationReason::OperatorCancel);
            // Callers often exit right after dropping the future, which would
            // end the session thread before it has killed anything.
            let _ = self.finished.recv_timeout(ABORT_WAIT);
        }
    }
}

fn audit_timeout() -> AuditError {
    AuditError::IoFailed(format!("audit write not durable after {AUDIT_DEADLINE:?}"))
}

fn encode_signal(signal: i32) -> Option<i32> {
    (1..=127).contains(&signal).then(|| 128 + signal)
}

fn encode_exit(exit: SandboxExit) -> Option<i32> {
    exit.exit_code
        .or_else(|| exit.signal.and_then(encode_signal))
}

fn as_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
