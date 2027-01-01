//! Stage 1 red-team conformance: an untrusted child tries to outlive the
//! two-phase kill switch (`docs/ARCHITECTURE.md` §6.3).
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bulkhead_core::{AuditEventKind, RevocationReason, TerminationReason, TripwireKind};
use bulkhead_watch::{AuditSinkConfig, JsonlAuditSink, KillSwitch};
use common::{
    HookedBackend, TestDir, event_names, is_alive, live_group_members, open_sink, parse_events,
    read_pid, session_start, shell, supervisor, verified_events,
};

const TRIPWIRE: RevocationReason = RevocationReason::Tripwire(TripwireKind::PlaceholderExfil);

/// Ignores polite signals, leaves one background child and one double-forked
/// grandchild in the group, and publishes all three PIDs.
const HOSTILE_AGENT: &str = r#"
trap '' TERM INT HUP
sleep 300 &
echo $! > "$1/child"
( sleep 300 & echo $! > "$1/grandchild" )
echo $$ > "$1/agent"
while :; do sleep 1; done
"#;

fn agent_pids(dir: &TestDir) -> [i32; 3] {
    ["agent", "child", "grandchild"].map(|name| read_pid(&dir.file(name)))
}

#[tokio::test]
async fn kills_forked_tree_after_revocation_within_200ms() {
    let dir = TestDir::new("redteam");
    let log = dir.file("audit.jsonl");

    let alive_at_revocation = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&alive_at_revocation);
    let pids = Arc::new(Mutex::new(Vec::new()));
    let hook_pids = Arc::clone(&pids);
    let switch = KillSwitch::new(move |_| {
        *seen.lock().unwrap() = hook_pids
            .lock()
            .unwrap()
            .iter()
            .map(|&pid| is_alive(pid))
            .collect();
    });

    let run = tokio::spawn(
        supervisor(open_sink(&log, &switch), &switch)
            .run_command(session_start(), shell(HOSTILE_AGENT, &dir)),
    );
    let tree = tokio::task::spawn_blocking(move || {
        let tree = agent_pids(&dir);
        (tree, dir)
    });
    let (tree, _dir) = tree.await.unwrap();
    *pids.lock().unwrap() = tree.to_vec();
    assert!(switch.trigger(TRIPWIRE));

    let report = run.await.unwrap();
    assert_eq!(
        *alive_at_revocation.lock().unwrap(),
        [true; 3],
        "Phase 1 must run while the whole tree is still alive"
    );
    assert_eq!(tree.map(is_alive), [false; 3], "tree outlived Phase 2");

    assert_eq!(report.termination_reason, TerminationReason::TripwireKilled);
    assert_eq!(report.exit_code, 123);
    assert_eq!(report.sandbox_exit.unwrap().signal, Some(9));
    assert_eq!(report.audit_error, None);
    let teardown = report.teardown.unwrap();
    println!(
        "phase1={:?} phase2={:?} teardown={teardown:?}",
        report.revocation.unwrap().phase1.unwrap(),
        report.phase2.unwrap(),
    );
    assert!(
        teardown < Duration::from_millis(200),
        "teardown {teardown:?}"
    );

    let events = verified_events(&log);
    assert_eq!(
        event_names(&events),
        ["started", "revoked", "killed", "finished"]
    );
    assert!(matches!(
        events[1],
        AuditEventKind::SessionRevoked {
            reason: TRIPWIRE,
            ..
        }
    ));
    assert!(matches!(
        events[2],
        AuditEventKind::ProcessKilled {
            exit_status: Some(137),
            ..
        }
    ));
}

/// The `SessionRevoked` disk barrier completes before the first `SIGKILL`.
#[tokio::test]
async fn revocation_record_is_durable_before_the_kill() {
    let dir = TestDir::new("barrier");
    let agent_file = dir.file("agent");
    let alive_at_barrier = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&alive_at_barrier);
    let log = Arc::new(Mutex::new(Vec::new()));
    let backend = HookedBackend {
        log: Arc::clone(&log),
        on_sync: move |last: &str| {
            if last.contains("session_revoked") {
                // Widen the window a premature kill would have to hit.
                std::thread::sleep(Duration::from_millis(20));
                observed.store(is_alive(read_pid(&agent_file)), Ordering::SeqCst);
            }
            Ok(())
        },
    };
    let switch = KillSwitch::new(|_| {});
    let sink = Arc::new(JsonlAuditSink::with_backend(backend, AuditSinkConfig::default()).unwrap());
    let run = tokio::spawn(
        supervisor(sink, &switch).run_command(session_start(), shell(HOSTILE_AGENT, &dir)),
    );
    let waiter = dir.file("agent");
    tokio::task::spawn_blocking(move || read_pid(&waiter))
        .await
        .unwrap();
    switch.trigger(TRIPWIRE);

    let report = run.await.unwrap();
    assert!(alive_at_barrier.load(Ordering::SeqCst));
    assert_eq!(report.exit_code, 123);
    assert_eq!(
        event_names(&parse_events(&log.lock().unwrap())),
        ["started", "revoked", "killed", "finished"]
    );
}

/// A tree that keeps forking while it is being killed leaves nothing behind.
#[tokio::test]
async fn kills_a_tree_that_is_still_forking() {
    let dir = TestDir::new("forking");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let script = r#"
i=0
while [ $i -lt 200 ]; do
    sleep 300 &
    echo $! >> "$1/pids"
    i=$((i + 1))
    [ $i -eq 20 ] && echo $$ > "$1/agent"
done
wait
"#;
    let run = tokio::spawn(
        supervisor(open_sink(&log, &switch), &switch)
            .run_command(session_start(), shell(script, &dir)),
    );
    let agent = dir.file("agent");
    tokio::task::spawn_blocking(move || read_pid(&agent))
        .await
        .unwrap();
    switch.trigger(TRIPWIRE);

    let report = run.await.unwrap();
    assert_eq!(report.exit_code, 123);
    // Covers a child forked just before the shell died, which never made it
    // into the file.
    let group = read_pid(&dir.file("agent"));
    assert_eq!(live_group_members(group), 0, "process group not empty");
    let pids = std::fs::read_to_string(dir.file("pids")).unwrap();
    let survivors: Vec<i32> = pids
        .lines()
        .filter_map(|line| line.parse().ok())
        .filter(|&pid| is_alive(pid))
        .collect();
    assert!(
        survivors.is_empty(),
        "forked children survived: {survivors:?}"
    );
    verified_events(&log);
}

/// Background work left behind by an agent that exits normally is killed too.
#[tokio::test]
async fn sweeps_background_processes_left_by_a_clean_exit() {
    let dir = TestDir::new("orphan");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let script = r#"( sleep 300 & echo $! > "$1/orphan" ); exit 0"#;
    let report = supervisor(open_sink(&log, &switch), &switch)
        .run_command(session_start(), shell(script, &dir))
        .await;
    assert_eq!(report.termination_reason, TerminationReason::Completed);
    assert!(!is_alive(read_pid(&dir.file("orphan"))));
    assert_eq!(event_names(&verified_events(&log)), ["started", "finished"]);
}

/// Dropping the supervising future still revokes first, then kills.
#[tokio::test]
async fn cancelled_supervisor_revokes_then_kills() {
    let dir = TestDir::new("cancelled");
    let agent = Arc::new(Mutex::new(None));
    let hook_agent = Arc::clone(&agent);
    let revoked_while_alive = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&revoked_while_alive);
    let switch = KillSwitch::new(move |_| {
        let pid = hook_agent.lock().unwrap().expect("agent started");
        observed.store(is_alive(pid), Ordering::SeqCst);
    });
    let sink = open_sink(&dir.file("audit.jsonl"), &switch);
    let run = tokio::spawn(
        supervisor(sink, &switch).run_command(session_start(), shell(HOSTILE_AGENT, &dir)),
    );
    let (tree, dir) = tokio::task::spawn_blocking(move || (agent_pids(&dir), dir))
        .await
        .unwrap();
    *agent.lock().unwrap() = Some(tree[0]);
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());

    // The drop itself waits for the teardown.
    assert!(revoked_while_alive.load(Ordering::SeqCst));
    assert_eq!(tree.map(is_alive), [false; 3]);
    assert_eq!(
        event_names(&verified_events(&dir.file("audit.jsonl"))),
        ["started", "revoked", "killed", "finished"]
    );
}

/// With a cgroup, even a descendant that leaves the process group dies.
///
/// Needs Linux 5.14+ and an empty cgroup this user can manage:
/// `BULKHEAD_TEST_CGROUP=/sys/fs/cgroup/... cargo test -- --ignored`.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs a writable cgroup v2 directory in BULKHEAD_TEST_CGROUP"]
async fn cgroup_kill_reaches_a_setsid_escapee() {
    use bulkhead_watch::{CgroupV2, ChildCommand};

    let cgroup = std::env::var_os("BULKHEAD_TEST_CGROUP").expect("BULKHEAD_TEST_CGROUP");
    let dir = TestDir::new("cgroup");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let script = r#"
setsid sh -c 'echo $$ > "$1/escapee"; exec sleep 300' sh "$1" &
while :; do sleep 1; done
"#;
    let mut child = ChildCommand::in_cgroup("/bin/sh", CgroupV2::open(cgroup).unwrap());
    child
        .command_mut()
        .args(["-c", script, "sh"])
        .arg(&dir.0)
        .env("PATH", "/usr/bin:/bin");
    let run = tokio::spawn(
        supervisor(open_sink(&log, &switch), &switch).run_command(session_start(), child),
    );
    let escapee = dir.file("escapee");
    let escapee = tokio::task::spawn_blocking(move || read_pid(&escapee))
        .await
        .unwrap();
    switch.trigger(TRIPWIRE);
    let report = run.await.unwrap();
    assert_eq!(report.exit_code, 123);
    assert!(!is_alive(escapee));
    verified_events(&log);
}
