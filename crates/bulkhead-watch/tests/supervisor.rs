//! Termination causes, fail-closed audit handling, and fault tolerance of the
//! supervisor.
#![cfg(unix)]

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditEventKind, AuditSink, BoxFuture, RevocationReason, RuntimeError, SandboxExit,
    SandboxHandle, TerminationReason, TripwireKind,
};
use bulkhead_watch::{
    AuditSinkConfig, ChildCommand, JsonlAuditSink, KillSwitch, LaunchError, SupervisedChild,
    SupervisionReport,
};
use common::{
    HookedBackend, TestDir, event_names, is_alive, open_sink, parse_events, read_pid,
    session_start, shell, supervisor, verified_events,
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
            let switch = KillSwitch::new(|_| {});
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
            assert_eq!(
                report.revocation.unwrap().reason,
                RevocationReason::AuditFailed
            );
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
    let events = verified_events(&log);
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
        event_names(&verified_events(&log)),
        ["started", "revoked", "killed", "finished"]
    );
}

#[tokio::test]
async fn panicking_launch_is_a_runtime_error() {
    let dir = TestDir::new("launch-panic");
    let switch = KillSwitch::new(|_| {});
    let report = supervisor(open_sink(&dir.file("audit.jsonl"), &switch), &switch)
        .run(session_start(), || async { panic!("adapter bug") })
        .await;
    assert_eq!(report.exit_code, 125);
    assert!(report.runtime_error.is_some());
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
