//! Helpers shared by the supervisor and turn-activity suites.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bulkhead_core::{
    AuditEnvelope, AuditEvent, AuditEventKind, AuditSink, PolicyDigests, PolicyId, PolicyIdentity,
    PolicyMode, PolicyVersion, RunId, SessionId, Sha256Digest,
};
use bulkhead_watch::{
    AuditSinkConfig, AuditVerifyOptions, AuditWriterBackend, ChildCommand, JsonlAuditSink,
    KillSwitch, SessionStart, Supervisor, SystemClock, TurnActivity, TurnActivityConfig, TurnMode,
    verify_audit_log_with_options,
};
use rustix::process::{Pid, test_kill_process};

static SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct TestDir(pub PathBuf);

impl TestDir {
    pub fn new(label: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bulkhead-watch-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        Self(dir)
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn ids() -> (SessionId, RunId) {
    let session = SessionId::parse("a1b2c3d4").expect("session id");
    let run = RunId::new("20270101T070000Z", &session).expect("run id");
    (session, run)
}

pub fn session_start() -> SessionStart {
    SessionStart {
        policy: PolicyIdentity {
            id: PolicyId::parse("redteam").expect("policy id"),
            version: PolicyVersion::parse("0.1.0").expect("policy version"),
            mode: PolicyMode::Enforce,
            digests: PolicyDigests {
                policy_digest: Sha256Digest::from_bytes([1; 32]),
                structural_digest: Sha256Digest::from_bytes([2; 32]),
                raw_file_sha256: Sha256Digest::from_bytes([3; 32]),
            },
        },
        runtime: "process-group".to_owned(),
        harness: None,
        experiment_id: None,
        experiment_arm: None,
        tags: BTreeMap::new(),
    }
}

pub fn open_sink(path: &Path, switch: &KillSwitch) -> Arc<dyn AuditSink> {
    let config = AuditSinkConfig::default().with_on_fault(switch.audit_fault_hook());
    Arc::new(JsonlAuditSink::open(path, config).expect("open audit sink"))
}

pub fn supervisor(sink: Arc<dyn AuditSink>, switch: &KillSwitch) -> Supervisor {
    supervisor_in(TurnMode::Headless, sink, switch).0
}

pub fn supervisor_in(
    mode: TurnMode,
    sink: Arc<dyn AuditSink>,
    switch: &KillSwitch,
) -> (Supervisor, Arc<TurnActivity>) {
    let (session, run) = ids();
    let activity = TurnActivity::new(
        TurnActivityConfig::new(session.clone(), run.clone(), mode),
        Arc::new(SystemClock::new()),
        Arc::clone(&sink),
    );
    let supervisor = Supervisor::new(session, run, sink, switch.clone(), Arc::clone(&activity));
    (supervisor, activity)
}

/// `/bin/sh -c script sh <dir>`, so scripts refer to the test directory as `$1`.
pub fn shell(script: &str, dir: &TestDir) -> ChildCommand {
    let mut child = ChildCommand::new("/bin/sh");
    child
        .command_mut()
        .args(["-c", script, "sh"])
        .arg(&dir.0)
        .env("PATH", "/usr/bin:/bin");
    child
}

/// Verifies the chain, requires `session_finished` last, returns the events.
pub fn verified_events(path: &Path) -> Vec<AuditEventKind> {
    verify_audit_log_with_options(
        path,
        &AuditVerifyOptions {
            require_session_finished: true,
            ..AuditVerifyOptions::default()
        },
    )
    .expect("audit chain verifies");
    parse_events(&fs::read(path).expect("read audit log"))
}

pub fn parse_events(log: &[u8]) -> Vec<AuditEventKind> {
    String::from_utf8_lossy(log)
        .lines()
        .map(|line| {
            serde_json::from_str::<AuditEnvelope<AuditEvent>>(line)
                .expect("parse audit line")
                .payload
                .kind
        })
        .collect()
}

pub fn event_names(events: &[AuditEventKind]) -> Vec<&'static str> {
    events
        .iter()
        .map(|event| match event {
            AuditEventKind::SessionStarted { .. } => "started",
            AuditEventKind::SessionRevoked { .. } => "revoked",
            AuditEventKind::ProcessKilled { .. } => "killed",
            AuditEventKind::SessionFinished { .. } => "finished",
            AuditEventKind::TurnTransition { .. } => "turn",
            _ => "other",
        })
        .collect()
}

pub fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Events of a session whose future was dropped. The drop waits for the kill but
/// not for a slow disk to take the closing records.
pub fn events_once_finished(log: &Path) -> Vec<AuditEventKind> {
    wait_for("final record", || {
        fs::read_to_string(log).is_ok_and(|text| text.contains("session_finished"))
    });
    verified_events(log)
}

pub fn read_pid(path: &Path) -> i32 {
    let mut pid = None;
    wait_for("pid file", || {
        pid = fs::read_to_string(path)
            .ok()
            .filter(|text| text.ends_with('\n'))
            .and_then(|text| text.trim().parse().ok());
        pid.is_some()
    });
    pid.expect("pid")
}

/// Whether `pid` exists and is not a zombie awaiting its parent.
pub fn is_alive(pid: i32) -> bool {
    let target = Pid::from_raw(pid).expect("positive pid");
    if test_kill_process(target).is_err() {
        return false;
    }
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with(['Z', 'X'])),
        Err(_) => !Path::new("/proc/self/stat").exists(),
    }
}

/// Counts non-zombie members of a process group, independently of the crate.
pub fn live_group_members(pgid: i32) -> usize {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pgid=,stat="])
        .output()
        .expect("run ps");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().split_once(char::is_whitespace))
        .filter(|(group, stat)| {
            group.parse() == Ok(pgid) && !stat.trim_start().starts_with(['Z', 'X'])
        })
        .count()
}

/// In-memory audit backend with a hook that runs before each disk barrier and
/// can stall it or fail it.
pub struct HookedBackend<F> {
    pub log: Arc<Mutex<Vec<u8>>>,
    pub on_sync: F,
}

impl<F> AuditWriterBackend for HookedBackend<F>
where
    F: FnMut(&str) -> io::Result<()> + Send + 'static,
{
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.log.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn sync_data(&mut self) -> io::Result<()> {
        let last = {
            let log = self.log.lock().unwrap();
            String::from_utf8_lossy(&log)
                .lines()
                .last()
                .unwrap_or_default()
                .to_owned()
        };
        (self.on_sync)(&last)
    }
}
