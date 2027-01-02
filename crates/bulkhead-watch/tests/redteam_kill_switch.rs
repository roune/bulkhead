//! Stage 1 red-team conformance: an untrusted child tries to outlive the
//! two-phase kill switch (`docs/ARCHITECTURE.md` §6.3).
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bulkhead_core::{AuditEventKind, RevocationReason, TerminationReason, TripwireKind};
use bulkhead_watch::supervisor::{AUDIT_GRACE, PHASE1_GRACE};
use bulkhead_watch::{AuditSinkConfig, JsonlAuditSink, KillSwitch};
use common::{
    HookedBackend, TestDir, event_names, events_once_finished, is_alive, live_group_members,
    open_sink, parse_events, read_pid, session_start, shell, supervisor, verified_events,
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

/// The first `SIGKILL` waits for the revocation hook to return and then for the
/// `SessionRevoked` disk barrier.
#[tokio::test]
async fn kill_waits_for_the_hook_and_the_revocation_record() {
    // The supervisor stops waiting when its grace periods end. An agent found
    // dead after that, on a slow machine, proves nothing.
    for _ in 0..20 {
        if kill_waits_within_the_grace_periods().await {
            return;
        }
    }
    panic!("machine too slow: every agent was seen only after a grace period");
}

/// Returns `false` if the agent was dead, but a grace period may have ended.
async fn kill_waits_within_the_grace_periods() -> bool {
    let dir = TestDir::new("barrier");
    let agent_file = dir.file("agent");
    let hook_agent = dir.file("agent");
    // When the hook was about to return, and whether the agent was alive then.
    let after_hook = Arc::new(Mutex::new(None));
    let hook_observed = Arc::clone(&after_hook);
    let at_barrier = Arc::new(Mutex::new(None));
    let observed = Arc::clone(&at_barrier);
    let log = Arc::new(Mutex::new(Vec::new()));
    let backend = HookedBackend {
        log: Arc::clone(&log),
        on_sync: move |last: &str| {
            if last.contains("session_revoked") {
                // Widen the window a premature kill would have to hit.
                std::thread::sleep(Duration::from_millis(20));
                let alive = is_alive(read_pid(&agent_file));
                *observed.lock().unwrap() = Some((alive, Instant::now()));
            }
            Ok(())
        },
    };
    let switch = KillSwitch::new(move |_| {
        // Well inside the grace period, but ample time for a premature kill.
        std::thread::sleep(Duration::from_millis(10));
        let alive = is_alive(read_pid(&hook_agent));
        *hook_observed.lock().unwrap() = Some((alive, Instant::now()));
    });
    let sink = Arc::new(JsonlAuditSink::with_backend(backend, AuditSinkConfig::default()).unwrap());
    let run = tokio::spawn(
        supervisor(sink, &switch).run_command(session_start(), shell(HOSTILE_AGENT, &dir)),
    );
    let waiter = dir.file("agent");
    tokio::task::spawn_blocking(move || read_pid(&waiter))
        .await
        .unwrap();
    // Both starting points are no later than those of the supervisor's timers.
    let triggered = Instant::now();
    switch.trigger(TRIPWIRE);

    let report = run.await.unwrap();
    assert_eq!(report.exit_code, 123);
    let (alive, hook_done) = after_hook.lock().unwrap().expect("hook ran");
    if !alive {
        let took = hook_done - triggered;
        assert!(took >= PHASE1_GRACE, "killed before Phase 1 finished");
        return false;
    }
    let (alive, seen) = at_barrier.lock().unwrap().expect("revocation recorded");
    if !alive {
        // A hook that overran its own grace period also ends the wait early.
        let in_time = seen - hook_done < AUDIT_GRACE && hook_done - triggered < PHASE1_GRACE;
        assert!(!in_time, "killed before the revocation was on disk");
        return false;
    }
    assert_eq!(
        event_names(&parse_events(&log.lock().unwrap())),
        ["started", "revoked", "killed", "finished"]
    );
    true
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

/// A leader that moves into another group is still killed. The child that lends
/// its group escapes (`OQ-01`), so it watches a pipe and exits with the leader.
#[tokio::test]
async fn kills_a_leader_that_left_its_group() {
    let dir = TestDir::new("moved");
    let log = dir.file("audit.jsonl");
    let switch = KillSwitch::new(|_| {});
    let script = r#"
exec perl -e '
    pipe(my $ready, my $set_ready);
    pipe(my $leader_gone, my $held_by_leader);
    my $child = fork;
    if (!$child) {
        setpgrp(0, 0);
        close $set_ready; close $held_by_leader;
        <$leader_gone>;
        exit;
    }
    close $set_ready; <$ready>;
    setpgrp(0, $child) or die "setpgrp: $!";
    open(my $f, ">", "$ARGV[0]/agent"); print $f "$$\n"; close $f;
    sleep 5;
' "$1"
"#;
    let run = tokio::spawn(
        supervisor(open_sink(&log, &switch), &switch)
            .run_command(session_start(), shell(script, &dir)),
    );
    let agent = dir.file("agent");
    let leader = tokio::task::spawn_blocking(move || read_pid(&agent))
        .await
        .unwrap();
    switch.trigger(TRIPWIRE);
    let report = run.await.unwrap();
    assert!(!is_alive(leader));
    assert_eq!(report.exit_code, 123);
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
    let aborted = Instant::now();
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());

    // The drop itself waits for the teardown, but for 250 ms at most.
    if aborted.elapsed() < Duration::from_millis(250) {
        assert_eq!(tree.map(is_alive), [false; 3]);
    }
    let events = events_once_finished(&dir.file("audit.jsonl"));
    assert_eq!(
        event_names(&events),
        ["started", "revoked", "killed", "finished"]
    );
    assert!(revoked_while_alive.load(Ordering::SeqCst));
    assert_eq!(tree.map(is_alive), [false; 3]);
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
