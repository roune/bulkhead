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

pub mod cgroup;
pub mod kill_switch;
pub mod process;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditSink, Durability, PolicyIdentity,
    RevocationReason, RunId, RuntimeError, SandboxExit, SandboxHandle, SessionId,
    TerminationReason,
};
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

/// Interval between audit sink health checks. This backs up
/// [`KillSwitch::audit_fault_hook`], which reacts immediately.
const HEALTH_POLL: Duration = Duration::from_millis(25);

/// Interval between repeated kills while a tree has not exited.
const KILL_RETRY: Duration = Duration::from_millis(20);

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
    /// Phase 1 outcome, if the session was revoked.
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
    /// bound its own run time.
    ///
    /// Dropping the returned future revokes the session, then kills the tree.
    pub async fn run<F, Fut>(self, start: SessionStart, launch: F) -> SupervisionReport
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Box<dyn SandboxHandle>, LaunchError>>,
    {
        let mut session = Session {
            sup: &self,
            audit_error: None,
            runtime_error: None,
            sandbox_exit: None,
            phase2: None,
            teardown: None,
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
            return session.report(TerminationReason::ConfigError, None);
        }

        if self.kill_switch.revocation().is_some() {
            return session.conclude(None).await;
        }

        let deadline = self
            .wall_timeout
            .and_then(|limit| tokio::time::Instant::now().checked_add(limit));
        let launched = {
            let launching = pin!(launch());
            // Declared after the launch future so that it drops first.
            let guard = AbortGuard::new(&self);
            let launched = launching.await;
            guard.disarm();
            launched
        };
        let handle = match launched {
            Ok(handle) => handle,
            Err(failure) => return session.conclude_unlaunched(failure).await,
        };
        // Declared after `handle`: on cancellation Phase 1 runs before the
        // handle's drop kills the tree.
        let guard = AbortGuard::new(&self);

        match self.watch(handle.as_ref(), deadline).await {
            Some(Ok(exit)) => session.sandbox_exit = Some(exit),
            // Without a wait status the tree may still be alive.
            Some(Err(_)) => {
                self.trigger_detached(RevocationReason::RuntimeError);
                self.kill_switch.triggered().await;
            }
            None => {}
        }
        let report = session.conclude(Some(handle.as_ref())).await;
        guard.disarm();
        report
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
                    self.trigger_detached(RevocationReason::Timeout);
                }
                _ = health.tick(), if !requested => {
                    if !self.sink.is_healthy() {
                        requested = true;
                        self.trigger_detached(RevocationReason::AuditFailed);
                    }
                }
            }
        }
    }

    /// Triggers the switch from its own thread, so a hook that hangs can block
    /// neither the supervisor nor the async runtime's shutdown.
    fn trigger_detached(&self, reason: RevocationReason) {
        let switch = self.kill_switch.clone();
        let spawned = std::thread::Builder::new()
            .name("bulkhead-revoke".to_owned())
            .spawn(move || switch.trigger(reason));
        if spawned.is_err() {
            // Out of threads, possibly because of the agent being killed.
            self.kill_switch.trigger(reason);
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
    sandbox_exit: Option<SandboxExit>,
    phase2: Option<Duration>,
    teardown: Option<Duration>,
}

impl Session<'_> {
    /// Shuts the session down and writes the final record.
    async fn conclude(mut self, handle: Option<&dyn SandboxHandle>) -> SupervisionReport {
        if self.sup.kill_switch.revocation().is_none() {
            self.close_activity().await;
            self.revoke_on_audit_failure().await;
        }
        // Checked again because the broker can still trip on the agent's last
        // requests after the agent itself has exited.
        if self.sup.kill_switch.revocation().is_some() {
            self.tear_down(handle).await;
            self.close_activity().await;
        }
        let (reason, exit) = self.classify();
        self.finish(reason, exit).await
    }

    async fn conclude_unlaunched(mut self, failure: LaunchError) -> SupervisionReport {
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
        self.close_activity().await;
        self.finish(reason, failure.exit_code).await
    }

    async fn finish(
        mut self,
        mut reason: TerminationReason,
        mut exit: Option<i32>,
    ) -> SupervisionReport {
        self.record(AuditEventKind::SessionFinished {
            termination_reason: reason,
            exit_code: reason.exit_code(exit),
        })
        .await;
        // A session whose last record is missing is not a clean one. A kill
        // cause already is the stronger signal, so it is kept.
        if self.audit_error.is_some() && self.sup.kill_switch.revocation().is_none() {
            self.revoke_on_audit_failure().await;
            reason = TerminationReason::AuditFailClosed;
            exit = None;
        }
        self.report(reason, exit)
    }

    /// Runs the audit barrier and Phase 2. Phase 1 has already been triggered.
    async fn tear_down(&mut self, handle: Option<&dyn SandboxHandle>) {
        let switch = &self.sup.kill_switch;
        let _ = timeout(PHASE1_GRACE, switch.phase1_done()).await;

        // `SessionRevoked` asserts that Phase 1 completed, so it is withheld
        // until the hook has actually returned.
        let mut barrier = self.revoked_event().map(|event| {
            let sink = Arc::clone(&self.sup.sink);
            Box::pin(async move { sink.record_and_wait(event).await })
        });
        let recorded = barrier.is_some();
        if let Some(write) = barrier.as_mut() {
            if let Ok(result) = timeout(AUDIT_GRACE, write).await {
                self.note_audit(result.map(|_| ()));
                barrier = None;
            }
        }

        let mut killed = false;
        if let Some(handle) = handle {
            let phase2_start = Instant::now();
            match kill_until_gone(handle).await {
                Ok(exit) => {
                    killed = true;
                    self.sandbox_exit = Some(exit);
                    self.phase2 = Some(phase2_start.elapsed());
                    self.teardown = switch
                        .revocation()
                        .map(|revocation| revocation.triggered_at.elapsed());
                }
                Err(err) => self.runtime_error = Some(err),
            }
        }

        if let Some(write) = barrier {
            let result = timeout(AUDIT_DEADLINE, write).await;
            self.note_audit(result.map_or_else(|_| Err(audit_timeout()), |r| r.map(|_| ())));
        }
        if !recorded {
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
    fn revoked_event(&self) -> Option<AuditEvent> {
        let revocation = self.sup.kill_switch.revocation()?;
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
        let result = timeout(AUDIT_DEADLINE, self.sup.activity.flush_transitions()).await;
        self.note_audit(result.unwrap_or_else(|_| Err(audit_timeout())));
    }

    async fn revoke_on_audit_failure(&self) {
        if self.audit_error.is_some() {
            self.sup.trigger_detached(RevocationReason::AuditFailed);
            self.sup.kill_switch.triggered().await;
        }
    }

    /// Writes a lifecycle record. After a failure the sink is not tried again.
    async fn record(&mut self, kind: AuditEventKind) {
        if self.audit_error.is_some() {
            return;
        }
        let write = self.sup.sink.record_and_wait(self.sup.event(kind));
        let result = timeout(AUDIT_DEADLINE, write).await;
        self.note_audit(result.map_or_else(|_| Err(audit_timeout()), |r| r.map(|_| ())));
    }

    fn note_audit(&mut self, result: Result<(), AuditError>) {
        if let Err(err) = result {
            self.audit_error.get_or_insert(err);
        }
    }

    /// Maps the session's end to a termination reason and agent exit code.
    fn classify(&self) -> (TerminationReason, Option<i32>) {
        // An unconfirmed kill outranks its cause, which `SessionRevoked` keeps.
        if self.runtime_error.is_some() {
            return (TerminationReason::RuntimeError, None);
        }
        if let Some(revocation) = self.sup.kill_switch.revocation() {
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

    fn report(self, reason: TerminationReason, exit: Option<i32>) -> SupervisionReport {
        SupervisionReport {
            termination_reason: reason,
            exit_code: reason.exit_code(exit),
            sandbox_exit: self.sandbox_exit,
            revocation: self.sup.kill_switch.revocation(),
            phase2: self.phase2,
            teardown: self.teardown,
            activity: self.sup.activity.finish(),
            audit_error: self.audit_error,
            runtime_error: self.runtime_error,
        }
    }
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
async fn kill_until_gone(handle: &dyn SandboxHandle) -> Result<SandboxExit, RuntimeError> {
    let deadline = Instant::now() + TEARDOWN_DEADLINE;
    let mut exited = handle.wait();
    let mut kill = handle.kill();
    let mut kill_pending = true;
    let mut last_error = None;
    loop {
        tokio::select! {
            biased;
            result = &mut kill, if kill_pending => {
                kill_pending = false;
                last_error = result.err();
            }
            exit = &mut exited => return exit,
            () = sleep(KILL_RETRY) => {
                if Instant::now() >= deadline {
                    return Err(last_error.unwrap_or_else(|| {
                        RuntimeError::TerminationFailed(format!(
                            "sandbox still running {TEARDOWN_DEADLINE:?} after SIGKILL"
                        ))
                    }));
                }
                if !kill_pending {
                    kill = handle.kill();
                    kill_pending = true;
                }
            }
        }
    }
}

/// Revokes the session if the supervising future is dropped mid-run.
struct AbortGuard<'a> {
    sup: &'a Supervisor,
    armed: bool,
}

impl<'a> AbortGuard<'a> {
    const fn new(sup: &'a Supervisor) -> Self {
        Self { sup, armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for AbortGuard<'_> {
    fn drop(&mut self) {
        if !self.armed
            || !self
                .sup
                .kill_switch
                .trigger(RevocationReason::OperatorCancel)
        {
            return;
        }
        // Nothing can be awaited here; a reserved slot still gets the record
        // queued ahead of the kill.
        let phase1 = self.sup.kill_switch.revocation().and_then(|r| r.phase1);
        if let (Some(phase1), Ok(permit)) = (phase1, self.sup.sink.reserve()) {
            permit.commit(self.sup.event(AuditEventKind::SessionRevoked {
                reason: RevocationReason::OperatorCancel,
                phase1_us: as_us(phase1),
            }));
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
