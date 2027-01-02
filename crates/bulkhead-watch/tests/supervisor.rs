//! Termination causes, fail-closed audit handling, and fault tolerance of the
//! supervisor.
#![cfg(unix)]

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditPermit, AuditSink, AutonomousAccountingSource,
    BoxFuture, RevocationReason, RuntimeError, SandboxExit, SandboxHandle, TerminationReason,
    TripwireKind, TurnActivityObserver,
};
use bulkhead_watch::{
    AuditSinkConfig, ChildCommand, JsonlAuditSink, KillSwitch, LaunchError, RequestActivity,
    SupervisedChild, SupervisionReport, TurnMode,
};
use common::{
    HookedBackend, TestDir, event_names, events_once_finished, is_alive, open_sink, parse_events,
    read_pid, session_start, shell, supervisor, supervisor_in, verified_events,
};

async fn run_script(script: &str) -> (SupervisionReport, Vec<AuditEventKind>) {
    let dir = TestDir::new("script");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run_command(session_start(), shell(script, &dir))
        .await;
    (report, verified_events(&log))
}

/// Runs an endless agent and calls `trigger` once it is up.
async fn run_until(
    trigger: impl FnOnce(&KillSwitch) + Send + 'static,
) -> (SupervisionReport, Vec<AuditEventKind>) {
    let dir = TestDir::new("until");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let ready = dir.file("agent");
    let remote = switch.clone();
    let trigger = tokio::task::spawn_blocking(move || {
        read_pid(&ready);
        trigger(&remote);
    });
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run_command(
            session_start(),
            shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir),
        )
        .await;
    trigger.await.unwrap();
    (report, verified_events(&log))
}

fn finished(events: &[AuditEventKind]) -> (TerminationReason, i32) {
    match events.last() {
        Some(AuditEventKind::SessionFinished {
            termination_reason,
            exit_code,
        }) => (*termination_reason, *exit_code),
        other => panic!("last event is {other:?}"),
    }
}

#[tokio::test]
async fn natural_exits_map_to_the_exit_code_contract() {
    for (script, reason, code) in [
        ("exit 0", TerminationReason::Completed, 0),
        ("exit 7", TerminationReason::AgentError, 7),
        // Reserved codes are not passed through from the agent.
        ("exit 123", TerminationReason::AgentError, 1),
        ("exit 255", TerminationReason::AgentError, 1),
        ("exit 127", TerminationReason::RuntimeError, 127),
        ("exit 143", TerminationReason::SignalTerminated, 143),
        ("kill -TERM $$", TerminationReason::SignalTerminated, 143),
    ] {
        let (report, events) = run_script(script).await;
        assert_eq!(
            (report.termination_reason, report.exit_code),
            (reason, code),
            "{script}"
        );
        assert_eq!(finished(&events), (reason, code), "{script}");
        assert_eq!(event_names(&events), ["started", "finished"], "{script}");
        assert_eq!(report.revocation, None, "{script}");
    }
}

#[tokio::test]
async fn kill_causes_map_to_termination_reasons() {
    type Trigger = fn(&KillSwitch);
    let cases: [(Trigger, TerminationReason, i32); 5] = [
        (
            |s| {
                s.trigger(RevocationReason::Tripwire(TripwireKind::MetadataSsrf));
            },
            TerminationReason::TripwireKilled,
            123,
        ),
        (
            |s| {
                s.trigger(RevocationReason::BudgetHardStop);
            },
            TerminationReason::BudgetExceeded,
            122,
        ),
        (
            |s| {
                s.cancel_with_signal(2);
            },
            TerminationReason::SignalTerminated,
            130,
        ),
        (
            |s| {
                s.trigger(RevocationReason::OperatorCancel);
            },
            TerminationReason::SignalTerminated,
            143,
        ),
        (
            |s| {
                s.trigger(RevocationReason::RuntimeError);
            },
            TerminationReason::RuntimeError,
            125,
        ),
    ];
    for (trigger, reason, code) in cases {
        let (report, events) = run_until(trigger).await;
        assert_eq!(
            (report.termination_reason, report.exit_code),
            (reason, code)
        );
        assert_eq!(finished(&events), (reason, code));
        assert_eq!(
            event_names(&events),
            ["started", "revoked", "killed", "finished"]
        );
        assert!(report.teardown.unwrap() < Duration::from_millis(200));
    }
}

#[tokio::test]
async fn wall_timeout_revokes_then_kills() {
    let dir = TestDir::new("timeout");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let limit = Duration::from_millis(150);
    let started = Instant::now();
    let report = supervisor(open_sink(&log, &switch), &switch)
        .with_wall_timeout(limit)
        .run_command(session_start(), shell("exec sleep 300", &dir))
        .await;
    assert!(started.elapsed() >= limit);
    assert_eq!(report.termination_reason, TerminationReason::Timeout);
    assert_eq!(report.exit_code, 124);
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "killed", "finished"]
    );
}

/// An agent that exits because Phase 1 cut it off is still a tripwire kill.
#[tokio::test]
async fn exit_caused_by_revocation_keeps_the_kill_cause() {
    for _ in 0..10 {
        let dir = TestDir::new("exit-race");
        let log = dir.file("audit.jsonl");
        let cutoff = dir.file("cutoff");
        let switch = KillSwitch::new(move |_| {
            std::fs::write(&cutoff, "").unwrap();
            std::thread::sleep(Duration::from_millis(20));
        });
        let ready = dir.file("agent");
        let remote = switch.clone();
        let trigger = std::thread::spawn(move || {
            read_pid(&ready);
            remote.trigger(RevocationReason::Tripwire(TripwireKind::DeniedBurst));
        });
        let script = r#"echo $$ > "$1/agent"; until [ -e "$1/cutoff" ]; do :; done; exit 0"#;
        let report = supervisor(open_sink(&log, &switch), &switch)
            .run_command(session_start(), shell(script, &dir))
            .await;
        trigger.join().unwrap();
        assert_eq!(report.termination_reason, TerminationReason::TripwireKilled);
        assert_eq!(
            event_names(&verified_events(&log)),
            ["started", "revoked", "killed", "finished"]
        );
    }
}

#[tokio::test]
async fn revoked_session_is_never_launched() {
    let dir = TestDir::new("prelaunch");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    switch.trigger(RevocationReason::OperatorCancel);
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run_command(session_start(), shell(r#"echo ran > "$1/ran""#, &dir))
        .await;
    assert!(!dir.file("ran").exists());
    assert_eq!(report.exit_code, 143);
    assert_eq!(report.sandbox_exit, None);
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "finished"]
    );
}

#[tokio::test]
async fn launch_failures_are_reported_and_audited() {
    let dir = TestDir::new("launch");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run_command(
            session_start(),
            ChildCommand::new("/nonexistent/bulkhead-agent"),
        )
        .await;
    assert_eq!(report.termination_reason, TerminationReason::RuntimeError);
    assert_eq!(report.exit_code, 127);
    assert!(report.runtime_error.is_some());
    assert_eq!(event_names(&verified_events(&log)), ["started", "finished"]);

    let log = dir.file("config.jsonl");
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run(session_start(), || async {
            Err::<Box<dyn SandboxHandle>, LaunchError>(
                RuntimeError::InvalidSpec("bad workspace".to_owned()).into(),
            )
        })
        .await;
    assert_eq!(report.exit_code, 120);
    assert_eq!(
        finished(&verified_events(&log)),
        (TerminationReason::ConfigError, 120)
    );
}

fn hooked_sink(
    switch: Option<&KillSwitch>,
    on_sync: impl FnMut(&str) -> io::Result<()> + Send + 'static,
) -> (Arc<dyn AuditSink>, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let backend = HookedBackend {
        log: Arc::clone(&log),
        on_sync,
    };
    let mut config = AuditSinkConfig::default();
    if let Some(switch) = switch {
        config = config.with_on_fault(switch.audit_fault_hook());
    }
    let sink = JsonlAuditSink::with_backend(backend, config).unwrap();
    (Arc::new(sink), log)
}

#[tokio::test]
async fn genesis_failure_prevents_launch() {
    let dir = TestDir::new("genesis");
    let (sink, _) = hooked_sink(None, |_| Err(io::Error::other("EIO")));
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(sink, &switch)
        .run_command(session_start(), shell(r#"echo ran > "$1/ran""#, &dir))
        .await;
    assert!(!dir.file("ran").exists());
    assert_eq!(report.termination_reason, TerminationReason::ConfigError);
    assert_eq!(report.exit_code, 120);
    assert!(report.audit_error.is_some());
}

/// A writer fault mid-run ends the session, with or without the direct hook.
#[tokio::test]
async fn audit_fault_mid_run_kills_the_session() {
    for wired in [true, false] {
        let dir = TestDir::new("audit-fault");
        let revoked = Arc::new(Mutex::new(Vec::new()));
        let hook_revoked = Arc::clone(&revoked);
        let switch = KillSwitch::new(move |reason| hook_revoked.lock().unwrap().push(reason));
        let broken = Arc::new(AtomicBool::new(false));
        let disk_broken = Arc::clone(&broken);
        let (sink, _) = hooked_sink(wired.then_some(&switch), move |_| {
            if disk_broken.load(Ordering::SeqCst) {
                return Err(io::Error::other("EIO"));
            }
            Ok(())
        });
        let flusher = Arc::clone(&sink);
        let agent = dir.file("agent");
        let fault = tokio::spawn(async move {
            let pid = tokio::task::spawn_blocking(move || read_pid(&agent))
                .await
                .unwrap();
            broken.store(true, Ordering::SeqCst);
            assert!(flusher.flush().await.is_err());
            pid
        });
        let report = supervisor(sink, &switch)
            .run_command(
                session_start(),
                shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir),
            )
            .await;
        assert_eq!(report.exit_code, 121, "wired={wired}");
        assert_eq!(
            report.termination_reason,
            TerminationReason::AuditFailClosed
        );
        assert_eq!(*revoked.lock().unwrap(), [RevocationReason::AuditFailed]);
        assert!(report.audit_error.is_some());
        assert!(!is_alive(fault.await.unwrap()));
    }
}

/// A run whose final record cannot be written is not reported as completed,
/// whether or not the sink has already triggered the switch itself.
#[tokio::test]
async fn lost_final_record_fails_closed() {
    for wired in [true, false] {
        for script in ["exit 0", "exit 7"] {
            let dir = TestDir::new("final");
            let switch = KillSwitch::new(|_| std::thread::sleep(Duration::from_millis(20)));
            let (sink, _) = hooked_sink(wired.then_some(&switch), |last| {
                if last.contains("session_finished") {
                    return Err(io::Error::other("ENOSPC"));
                }
                Ok(())
            });
            let report = supervisor(sink, &switch)
                .run_command(session_start(), shell(script, &dir))
                .await;
            assert_eq!(
                (report.termination_reason, report.exit_code),
                (TerminationReason::AuditFailClosed, 121),
                "wired={wired} {script}"
            );
            let revocation = report.revocation.unwrap();
            assert_eq!(revocation.reason, RevocationReason::AuditFailed);
            // The lease is revoked by the time the caller hears back.
            assert!(revocation.phase1.is_some(), "wired={wired} {script}");
        }
    }
}

/// A trigger during the final write changes neither the log nor the report.
#[tokio::test]
async fn trigger_during_the_final_record_is_too_late() {
    let dir = TestDir::new("late");
    let switch = KillSwitch::new(|_| {});
    let late = switch.clone();
    let (sink, log) = hooked_sink(None, move |last| {
        if last.contains("session_finished") {
            late.trigger(RevocationReason::Tripwire(TripwireKind::DeniedBurst));
        }
        Ok(())
    });
    let report = supervisor(sink, &switch)
        .run_command(session_start(), shell("exit 0", &dir))
        .await;
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.revocation, None);
    assert!(switch.revocation().is_some());
    assert_eq!(
        event_names(&parse_events(&log.lock().unwrap())),
        ["started", "finished"]
    );
}

/// Sandbox that, unlike `SupervisedChild`, does nothing when dropped.
struct LeakyHandle(Arc<SupervisedChild>);

impl SandboxHandle for LeakyHandle {
    fn pid(&self) -> Option<u32> {
        self.0.pid()
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.0.kill()
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        self.0.wait()
    }
}

/// Dropping the run never leaves the sandbox behind: not if its handle ignores
/// being dropped, not if the hook hangs, and not if it is still launching.
#[tokio::test]
async fn dropped_run_kills_the_sandbox() {
    let quick: fn(RevocationReason) = |_| {};
    let hang: fn(RevocationReason) = |_| std::thread::sleep(Duration::from_secs(3_600));
    for (hook, launch_delay) in [
        (quick, Duration::ZERO),
        (hang, Duration::ZERO),
        (quick, Duration::from_millis(100)),
    ] {
        let dir = TestDir::new("dropped");
        let log = dir.file("audit.jsonl");
        let switch = KillSwitch::new(hook);
        let child = shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir);
        // Held here so that dropping the handle cannot be what kills it.
        let keep = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&keep);
        let run = tokio::spawn(supervisor(open_sink(&log, &switch), &switch).run(
            session_start(),
            move || async move {
                let child = Arc::new(child.spawn()?);
                *kept.lock().unwrap() = Some(Arc::clone(&child));
                tokio::time::sleep(launch_delay).await;
                Ok(Box::new(LeakyHandle(child)) as Box<dyn SandboxHandle>)
            },
        ));
        let agent = dir.file("agent");
        let pid = tokio::task::spawn_blocking(move || read_pid(&agent))
            .await
            .unwrap();
        run.abort();
        assert!(run.await.unwrap_err().is_cancelled());
        assert!(!is_alive(pid), "agent outlived the dropped run");
        drop(keep);
    }
}

/// A tripwire that already fired is audited even if the run is then dropped.
#[tokio::test]
async fn dropped_run_still_audits_an_earlier_tripwire() {
    let dir = TestDir::new("drop-audit");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let run = tokio::spawn(supervisor(open_sink(&log, &switch), &switch).run_command(
        session_start(),
        shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir),
    ));
    let agent = dir.file("agent");
    tokio::task::spawn_blocking(move || read_pid(&agent))
        .await
        .unwrap();
    switch.trigger(RevocationReason::Tripwire(TripwireKind::MetadataSsrf));
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    let events = events_once_finished(&log);
    assert_eq!(
        event_names(&events),
        ["started", "revoked", "killed", "finished"]
    );
    assert_eq!(finished(&events), (TerminationReason::TripwireKilled, 123));
}

/// Shutting the caller's async runtime down goes through the same teardown.
#[test]
fn runtime_shutdown_tears_the_session_down() {
    let dir = TestDir::new("shutdown");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(supervisor(open_sink(&log, &switch), &switch).run_command(
        session_start(),
        shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir),
    ));
    let pid = read_pid(&dir.file("agent"));
    drop(runtime);
    assert!(!is_alive(pid));
    assert_eq!(
        event_names(&events_once_finished(&log)),
        ["started", "revoked", "killed", "finished"]
    );
}

#[tokio::test]
async fn panicking_launch_is_revoked_and_audited() {
    let dir = TestDir::new("launch-panic");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run(session_start(), || async { panic!("adapter bug") })
        .await;
    assert_eq!(report.exit_code, 125);
    assert!(report.runtime_error.is_some());
    assert_eq!(report.audit_error, None);
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "finished"]
    );
}

/// Adapter that loses track of its sandbox: `wait` fails or panics. The first
/// `kill` does the same, and later ones take `kill_delay`. Dropping it does
/// nothing.
struct BrokenWait {
    child: Arc<SupervisedChild>,
    panics: bool,
    kill_delay: Duration,
    kills: AtomicU32,
}

impl SandboxHandle for BrokenWait {
    fn pid(&self) -> Option<u32> {
        self.child.pid()
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async {
            if self.kills.fetch_add(1, Ordering::SeqCst) == 0 {
                assert!(!self.panics, "adapter bug");
                return Err(RuntimeError::WaitFailed("connection reset".to_owned()));
            }
            tokio::time::sleep(self.kill_delay).await;
            self.child.kill().await
        })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        assert!(!self.panics, "adapter bug");
        Box::pin(async { Err(RuntimeError::WaitFailed("connection reset".to_owned())) })
    }
}

/// Losing the exit status must not cut the kill short, however long it takes.
#[tokio::test]
async fn broken_wait_is_revoked_then_killed() {
    for (panics, delay_ms) in [(false, 0), (false, 60), (true, 0), (true, 60)] {
        let case = format!("panics={panics} delay={delay_ms}");
        let dir = TestDir::new("broken-wait");
        let log = dir.file("audit.jsonl");
        let child = Arc::new(shell("exec sleep 300", &dir).spawn().unwrap());
        let pid = i32::try_from(child.pid().unwrap()).unwrap();
        let alive_at_revocation = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&alive_at_revocation);
        let switch = KillSwitch::new(move |_| observed.store(is_alive(pid), Ordering::SeqCst));
        let handle = BrokenWait {
            child: Arc::clone(&child),
            panics,
            kill_delay: Duration::from_millis(delay_ms),
            kills: AtomicU32::new(0),
        };
        let report = supervisor(open_sink(&log, &switch), &switch)
            .run(session_start(), move || async move {
                Ok(Box::new(handle) as Box<dyn SandboxHandle>)
            })
            .await;
        assert!(alive_at_revocation.load(Ordering::SeqCst), "{case}");
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap_or_else(|_| panic!("kill never delivered: {case}"))
            .unwrap();
        assert_eq!(report.exit_code, 125, "{case}");
        // The kill was sent but never confirmed, so it is not recorded as done.
        assert_eq!(
            event_names(&verified_events(&log)),
            ["started", "revoked", "finished"],
            "{case}"
        );
    }
}

/// Adapter whose root exits by itself, but which then fails to remove the rest
/// of the tree. `kill` repeats that result, as `NonoRuntime` does.
struct GaveUp {
    root: SupervisedChild,
    kills: Arc<AtomicU32>,
}

impl GaveUp {
    fn error() -> RuntimeError {
        RuntimeError::TerminationFailed("members survived".to_owned())
    }
}

impl SandboxHandle for GaveUp {
    fn pid(&self) -> Option<u32> {
        self.root.pid()
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.kills.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(Self::error()) })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        Box::pin(async {
            self.root.wait().await?;
            Err(Self::error())
        })
    }
}

/// Repeating the kill cannot help any more, so the report must not wait for it.
#[tokio::test]
async fn final_termination_failure_is_reported_without_retries() {
    let dir = TestDir::new("gave-up");
    let log = dir.file("audit.jsonl");
    let command = shell("exit 0", &dir);
    let switch = KillSwitch::new(|_| {});
    let kills = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&kills);
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run(session_start(), move || async move {
            let root = command.spawn()?;
            Ok(Box::new(GaveUp {
                root,
                kills: counter,
            }) as Box<dyn SandboxHandle>)
        })
        .await;
    assert_eq!(kills.load(Ordering::SeqCst), 1);
    assert_eq!(report.exit_code, 125);
    assert_eq!(report.runtime_error, Some(GaveUp::error()));
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "finished"]
    );
}

/// Adapter whose first `wait` fails and whose later ones work.
struct WaitRecovers(SupervisedChild, AtomicBool);

impl SandboxHandle for WaitRecovers {
    fn pid(&self) -> Option<u32> {
        self.0.pid()
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.0.kill()
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        if self.1.swap(true, Ordering::SeqCst) {
            return self.0.wait();
        }
        Box::pin(async { Err(RuntimeError::WaitFailed("connection reset".to_owned())) })
    }
}

/// The failure that ended the session stays in the report even if the kill it
/// led to is then confirmed.
#[tokio::test]
async fn wait_failure_is_reported_after_a_confirmed_kill() {
    let dir = TestDir::new("wait-recovers");
    let log = dir.file("audit.jsonl");
    let command = shell("exec sleep 300", &dir);
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run(session_start(), move || async move {
            let handle = WaitRecovers(command.spawn()?, AtomicBool::new(false));
            Ok(Box::new(handle) as Box<dyn SandboxHandle>)
        })
        .await;
    assert_eq!(report.exit_code, 125);
    assert!(matches!(
        report.runtime_error,
        Some(RuntimeError::WaitFailed(_))
    ));
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "killed", "finished"]
    );
}

/// Adapter that, like one that only tracks its root, reports an exit while the
/// root's group still has members. Its PID is gone by then, as with
/// `tokio::process::Child::id`.
struct RootOnly(Arc<SupervisedChild>, AtomicBool);

impl SandboxHandle for RootOnly {
    fn pid(&self) -> Option<u32> {
        self.0.pid().filter(|_| !self.1.load(Ordering::SeqCst))
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async { Ok(()) })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        Box::pin(async {
            self.1.store(true, Ordering::SeqCst);
            Ok(SandboxExit {
                exit_code: Some(0),
                signal: None,
            })
        })
    }
}

/// An adapter's word is not enough: a live group means the kill is unconfirmed.
#[tokio::test]
async fn surviving_group_is_never_recorded_as_killed() {
    for trip in [true, false] {
        let dir = TestDir::new("survivor");
        let log = dir.file("audit.jsonl");
        let child = Arc::new(shell("exec sleep 300", &dir).spawn().unwrap());
        let switch = KillSwitch::new(|_| {});
        let handle = RootOnly(Arc::clone(&child), AtomicBool::new(false));
        let remote = switch.clone();
        let report = supervisor(open_sink(&log, &switch), &switch)
            .run(session_start(), move || async move {
                if trip {
                    remote.trigger(RevocationReason::Tripwire(TripwireKind::DeniedBurst));
                }
                Ok(Box::new(handle) as Box<dyn SandboxHandle>)
            })
            .await;
        child.kill().await.unwrap();
        assert_eq!(report.exit_code, 125, "trip={trip}");
        assert!(matches!(
            report.runtime_error,
            Some(RuntimeError::TerminationFailed(_))
        ));
        assert_eq!(
            event_names(&verified_events(&log)),
            ["started", "revoked", "finished"],
            "trip={trip}"
        );
    }
}

/// Survivors that exit before the second look were still not killed by us.
#[tokio::test]
async fn survivors_that_exit_later_are_not_recorded_as_killed() {
    let dir = TestDir::new("late-exit");
    let log = dir.file("audit.jsonl");
    // Outlives the first check (500 ms) but not the one after the kill. Started
    // by `launch`, so that slow session setup does not eat into its run time.
    let command = shell("exec sleep 0.75", &dir);
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run(session_start(), move || async move {
            let handle = RootOnly(Arc::new(command.spawn()?), AtomicBool::new(false));
            Ok(Box::new(handle) as Box<dyn SandboxHandle>)
        })
        .await;
    assert_eq!(report.exit_code, 125);
    assert!(report.runtime_error.is_some());
    assert_eq!(
        event_names(&verified_events(&log)),
        ["started", "revoked", "finished"]
    );
}

/// A hook that overruns its grace period but does return is still logged, and
/// the report agrees with the log.
#[tokio::test]
async fn slow_revocation_hook_is_logged_after_the_kill() {
    for delay in [60, 100, 300] {
        let dir = TestDir::new("slow-hook");
        let log = dir.file("audit.jsonl");
        let switch = KillSwitch::new(move |_| std::thread::sleep(Duration::from_millis(delay)));
        let report = supervisor(open_sink(&log, &switch), &switch)
            .with_wall_timeout(Duration::from_millis(50))
            .run_command(session_start(), shell("exec sleep 300", &dir))
            .await;
        assert_eq!(report.exit_code, 124);
        assert!(report.teardown.unwrap() < Duration::from_millis(200));
        let events = verified_events(&log);
        assert_eq!(
            event_names(&events),
            ["started", "revoked", "killed", "finished"]
        );
        let phase1 = report.revocation.unwrap().phase1.unwrap();
        assert!(matches!(
            events[1],
            AuditEventKind::SessionRevoked { phase1_us, .. }
                if u128::from(phase1_us) == phase1.as_micros()
        ));
    }
}

/// A disk that hangs for good cannot keep the report from being delivered, even
/// when the supervisor holds the only reference to the sink.
#[tokio::test]
async fn hung_disk_does_not_withhold_the_report() {
    let dir = TestDir::new("hung-disk");
    let (sink, _) = hooked_sink(None, |last| {
        if last.contains("session_finished") {
            std::thread::sleep(Duration::from_secs(3_600));
        }
        Ok(())
    });
    let switch = KillSwitch::new(|_| {});
    let run = supervisor(sink, &switch).run_command(session_start(), shell("exit 0", &dir));
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("report delivered");
    assert_eq!(report.exit_code, 121);
}

/// Interactive transitions reach the log before the final record, and losing
/// one fails the run.
#[tokio::test]
async fn interactive_transitions_are_flushed_before_the_final_record() {
    for (broken, panics) in [(false, false), (true, false), (true, true)] {
        let dir = TestDir::new("interactive");
        let (sink, log) = hooked_sink(None, |_| Ok(()));
        let fail = Arc::new(AtomicBool::new(false));
        let sink: Arc<dyn AuditSink> = if broken {
            Arc::new(FailingTransitions {
                inner: sink,
                on: Arc::clone(&fail),
                panics,
            })
        } else {
            sink
        };
        let switch = KillSwitch::new(|_| {});
        let (supervisor, activity) = supervisor_in(TurnMode::Interactive, sink, &switch);
        let (agent, go) = (dir.file("agent"), dir.file("go"));
        let tracker = Arc::clone(&activity);
        let turn = std::thread::spawn(move || {
            read_pid(&agent);
            tracker.on_human_submit();
            let span = tracker.begin_request(RequestActivity::INFERENCE).unwrap();
            fail.store(true, Ordering::SeqCst);
            std::fs::write(go, "").unwrap();
            span
        });
        let report = supervisor
            .run_command(
                session_start(),
                shell(
                    r#"echo $$ > "$1/agent"; until [ -e "$1/go" ]; do sleep 0.01; done"#,
                    &dir,
                ),
            )
            .await;
        // The span is still open, so `finish` itself emits the turn end.
        drop(turn.join().unwrap());
        assert_eq!(
            report.activity.source,
            AutonomousAccountingSource::InteractiveL7Tty
        );
        if broken {
            assert_eq!(report.exit_code, 121);
        } else {
            assert_eq!(report.exit_code, 0);
            assert_eq!(
                event_names(&parse_events(&log.lock().unwrap())),
                ["started", "turn", "turn", "turn", "finished"]
            );
        }
    }
}

/// A tripwire on the agent's last requests counts even though the agent has
/// already exited by itself.
#[tokio::test]
async fn tripwire_before_the_final_record_outranks_a_clean_exit() {
    let dir = TestDir::new("late-trip");
    let switch = KillSwitch::new(|_| {});
    let (sink, log) = hooked_sink(None, |_| Ok(()));
    let sink = Arc::new(TripOnFlush(sink, switch.clone()));
    let (supervisor, activity) = supervisor_in(TurnMode::Interactive, sink, &switch);
    activity.on_human_submit();
    let report = supervisor
        .run_command(session_start(), shell("exit 0", &dir))
        .await;
    assert_eq!(report.exit_code, 123);
    let events = parse_events(&log.lock().unwrap());
    assert_eq!(
        event_names(&events),
        ["started", "turn", "revoked", "killed", "finished"]
    );
    assert_eq!(finished(&events), (TerminationReason::TripwireKilled, 123));
}

/// Leaves transitions for the shutdown flush and trips the switch during it.
struct TripOnFlush(Arc<dyn AuditSink>, KillSwitch);

impl AuditSink for TripOnFlush {
    fn is_healthy(&self) -> bool {
        self.0.is_healthy()
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        Err(AuditError::BufferSaturated)
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        if matches!(event.kind, AuditEventKind::TurnTransition { .. }) {
            self.1
                .trigger(RevocationReason::Tripwire(TripwireKind::DeniedBurst));
        }
        self.0.record_and_wait(event)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        self.0.flush()
    }
}

/// Once `on`, has no free slots (or panics when asked for one). Never writes
/// transitions.
struct FailingTransitions {
    inner: Arc<dyn AuditSink>,
    on: Arc<AtomicBool>,
    panics: bool,
}

impl AuditSink for FailingTransitions {
    fn is_healthy(&self) -> bool {
        self.inner.is_healthy()
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        if self.on.load(Ordering::SeqCst) {
            assert!(!self.panics, "sink bug");
            return Err(AuditError::BufferSaturated);
        }
        self.inner.reserve()
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        if matches!(event.kind, AuditEventKind::TurnTransition { .. }) {
            return Box::pin(async { Err(AuditError::IoFailed("lost".to_owned())) });
        }
        self.inner.record_and_wait(event)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        self.inner.flush()
    }
}

/// A stalled disk delays Phase 2 by a bounded amount and loses no record.
#[tokio::test]
async fn stalled_audit_barrier_does_not_hold_up_the_kill() {
    let dir = TestDir::new("stall");
    let (sink, log) = hooked_sink(None, |last| {
        if last.contains("session_revoked") {
            std::thread::sleep(Duration::from_millis(600));
        }
        Ok(())
    });
    let switch = KillSwitch::new(|_| {});
    let remote = switch.clone();
    let agent = dir.file("agent");
    let trigger = std::thread::spawn(move || {
        read_pid(&agent);
        remote.trigger(RevocationReason::BudgetHardStop);
    });
    let report = supervisor(sink, &switch)
        .run_command(
            session_start(),
            shell(r#"echo $$ > "$1/agent"; exec sleep 300"#, &dir),
        )
        .await;
    trigger.join().unwrap();
    let teardown = report.teardown.unwrap();
    assert!(
        teardown < Duration::from_millis(200),
        "teardown {teardown:?}"
    );
    assert_eq!(report.exit_code, 122);
    assert_eq!(report.audit_error, None);
    assert_eq!(
        event_names(&parse_events(&log.lock().unwrap())),
        ["started", "revoked", "killed", "finished"]
    );
}

/// A hook that hangs or panics cannot prevent Phase 2, and the log does not
/// claim a revocation that was never confirmed.
#[tokio::test]
async fn broken_revocation_hook_does_not_prevent_the_kill() {
    let hang: fn(RevocationReason) = |_| std::thread::sleep(Duration::from_secs(3_600));
    let panic: fn(RevocationReason) = |_| panic!("revocation failed");
    for hook in [hang, panic] {
        let dir = TestDir::new("hook");
        let log = dir.file("audit.jsonl");
        let switch = KillSwitch::new(hook);
        let report = supervisor(open_sink(&log, &switch), &switch)
            .with_wall_timeout(Duration::from_millis(50))
            .run_command(session_start(), shell("exec sleep 300", &dir))
            .await;
        assert_eq!(report.termination_reason, TerminationReason::Timeout);
        assert_eq!(report.revocation.unwrap().phase1, None);
        assert!(report.teardown.unwrap() < Duration::from_millis(200));
        assert_eq!(
            event_names(&verified_events(&log)),
            ["started", "killed", "finished"]
        );
    }
}

#[tokio::test]
async fn child_starts_with_an_empty_environment_in_its_own_group() {
    let dir = TestDir::new("env");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let script = r#"
env > "$1/env"
ps -o pgid= -p $$ | tr -d ' ' > "$1/pgid"
echo $$ > "$1/pid"
"#;
    supervisor(open_sink(&log, &switch), &switch)
        .run_command(session_start(), shell(script, &dir))
        .await;
    let env = std::fs::read_to_string(dir.file("env")).unwrap();
    assert!(!env.contains("CARGO"), "host environment leaked: {env}");
    assert_eq!(read_pid(&dir.file("pgid")), read_pid(&dir.file("pid")));
}
