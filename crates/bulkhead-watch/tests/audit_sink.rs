//! Integration, tamper-detection, durability-barrier, and fault-injection tests
//! for `bulkhead-watch`'s fail-closed hash-chained JSONL `AuditSink` and verifier.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use bulkhead_core::{
    AuditEnvelope, AuditError, AuditEvent, AuditEventKind, AuditSink, AutonomousAccountingSource,
    BudgetDimension, BudgetScope, CredentialSlot, Decision, DecisionReason, Durability,
    EndpointRole, ExhaustionMode, HttpMethod, HttpRequestAudit, PhaseTimings, PolicyDigests,
    PolicyId, PolicyIdentity, PolicyMode, PolicyVersion, RevocationReason, RunId, SessionId,
    Sha256Digest, TerminationReason, TrafficClass, TransportMode, TripwireKind, TurnTransitionKind,
};
use bulkhead_watch::{
    AuditFailureMode, AuditSinkConfig, AuditVerifyError, AuditVerifyOptions, AuditWriterBackend,
    JsonlAuditSink, compute_entry_hash, utc_timestamp_ms, verify_audit_log,
    verify_audit_log_with_options, verify_audit_reader,
};

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("bulkhead-watch-test-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_ids() -> (SessionId, RunId) {
    let sid = SessionId::parse("a1b2c3d4").expect("valid session id");
    let run = RunId::new("20261230T070000Z", &sid).expect("valid run id");
    (sid, run)
}

fn sample_policy_identity() -> PolicyIdentity {
    PolicyIdentity {
        id: PolicyId::parse("eng-dev-ro-scm").expect("valid policy id"),
        version: PolicyVersion::parse("0.1.0").expect("valid version"),
        mode: PolicyMode::Enforce,
        digests: PolicyDigests {
            policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            structural_digest: Sha256Digest::from_bytes([0x22; 32]),
            raw_file_sha256: Sha256Digest::from_bytes([0x33; 32]),
        },
    }
}

fn make_event(durability: Durability, kind: AuditEventKind) -> AuditEvent {
    let (session_id, run_id) = sample_ids();
    AuditEvent {
        session_id,
        run_id,
        timestamp_ms: utc_timestamp_ms(),
        durability,
        kind,
    }
}

fn make_http_event(durability: Durability, decision: Decision, status_code: u16) -> AuditEvent {
    make_event(
        durability,
        AuditEventKind::HttpRequest(Box::new(HttpRequestAudit {
            transport: TransportMode::PatternA,
            method: HttpMethod::Post,
            host: "api.anthropic.com".to_owned(),
            path: "/v1/messages".to_owned(),
            traffic_class: TrafficClass::Llm,
            endpoint_role: Some(EndpointRole::Inference),
            route_id: Some("anthropic-inference".to_owned()),
            decision,
            stream_outcome: Some(DecisionReason::UpstreamCompleted),
            status_code,
            upstream_5xx_refunded: false,
            credential_slot: Some(CredentialSlot::parse("anthropic").expect("valid slot")),
            bytes_egress: 256,
            bytes_ingress: 1024,
            timings: PhaseTimings {
                t_recv_us: 10,
                t_send_upstream_us: Some(15),
                t_first_byte_us: Some(200),
                t_finish_us: 350,
            },
            token_usage: None,
        })),
    )
}

fn make_session_started(durability: Durability) -> AuditEvent {
    make_event(
        durability,
        AuditEventKind::SessionStarted {
            policy: sample_policy_identity(),
            runtime: "nono".to_owned(),
            harness: Some("claude".to_owned()),
            autonomous_accounting_source: AutonomousAccountingSource::HeadlessWall,
            experiment_id: None,
            experiment_arm: None,
            tags: BTreeMap::new(),
        },
    )
}

fn make_session_finished(durability: Durability) -> AuditEvent {
    make_event(
        durability,
        AuditEventKind::SessionFinished {
            termination_reason: TerminationReason::Completed,
            exit_code: 0,
        },
    )
}

fn make_dns_event(fqdn: &str, allowed: bool) -> AuditEvent {
    make_event(
        Durability::PageCache,
        AuditEventKind::DnsQuery {
            fqdn: fqdn.to_owned(),
            allowed,
            rule_id: Some("dns-policy".to_owned()),
        },
    )
}

// ---------------------------------------------------------------------------
// Controllable in-memory backend for durability & fault-injection tests
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct BackendState {
    bytes: Vec<u8>,
    write_calls: usize,
    flush_calls: usize,
    sync_data_calls: usize,
    fail_write_on_call: Option<usize>,
    fail_flush_on_call: Option<usize>,
    fail_sync_on_call: Option<usize>,
    panic_on_write_call: Option<usize>,
    stall_write_on_call: Option<usize>,
    stalled_now: bool,
    released: bool,
    fail_after_release: bool,
}

#[derive(Clone)]
struct MockBackendHandle {
    state: Arc<(Mutex<BackendState>, Condvar)>,
}

impl MockBackendHandle {
    fn new() -> (Self, MockBackend) {
        let state = Arc::new((Mutex::new(BackendState::default()), Condvar::new()));
        (
            Self {
                state: Arc::clone(&state),
            },
            MockBackend { state },
        )
    }

    fn snapshot_bytes(&self) -> Vec<u8> {
        self.state.0.lock().unwrap().bytes.clone()
    }

    fn counts(&self) -> (usize, usize, usize) {
        let s = self.state.0.lock().unwrap();
        (s.write_calls, s.flush_calls, s.sync_data_calls)
    }

    fn set_fail_write_on(&self, call_index: usize) {
        self.state.0.lock().unwrap().fail_write_on_call = Some(call_index);
    }

    fn set_fail_flush_on(&self, call_index: usize) {
        self.state.0.lock().unwrap().fail_flush_on_call = Some(call_index);
    }

    fn set_fail_sync_on(&self, call_index: usize) {
        self.state.0.lock().unwrap().fail_sync_on_call = Some(call_index);
    }

    fn set_panic_write_on(&self, call_index: usize) {
        self.state.0.lock().unwrap().panic_on_write_call = Some(call_index);
    }

    fn set_stall_write_on(&self, call_index: usize) {
        self.state.0.lock().unwrap().stall_write_on_call = Some(call_index);
    }

    fn wait_until_stalled(&self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        while !guard.stalled_now {
            let (g, res) = cvar.wait_timeout(guard, Duration::from_secs(5)).unwrap();
            guard = g;
            assert!(!res.timed_out(), "timed out waiting for writer to stall");
        }
    }

    fn release_stall(&self, fail_with_eio: bool) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        guard.fail_after_release = fail_with_eio;
        guard.released = true;
        cvar.notify_all();
    }
}

/// Ensures a stalled writer thread is always unblocked even if a test assertion
/// panics before `release_stall` is called.
struct UnblockGuard {
    handle: MockBackendHandle,
}

impl Drop for UnblockGuard {
    fn drop(&mut self) {
        self.handle.release_stall(false);
    }
}

struct MockBackend {
    state: Arc<(Mutex<BackendState>, Condvar)>,
}

impl AuditWriterBackend for MockBackend {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        guard.write_calls += 1;
        let call = guard.write_calls;

        if guard.panic_on_write_call == Some(call) {
            drop(guard);
            panic!("simulated backend panic on write call {call}");
        }

        if guard.stall_write_on_call == Some(call) {
            guard.stalled_now = true;
            cvar.notify_all();
            while !guard.released {
                guard = cvar.wait(guard).unwrap();
            }
            if guard.fail_after_release {
                return Err(io::Error::other("simulated EIO after stall release"));
            }
        }

        if guard.fail_write_on_call == Some(call) {
            return Err(io::Error::other(format!("simulated EIO on write {call}")));
        }

        guard.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.state.0.lock().unwrap();
        guard.flush_calls += 1;
        let call = guard.flush_calls;
        if guard.fail_flush_on_call == Some(call) {
            return Err(io::Error::other(format!("simulated EIO on flush {call}")));
        }
        Ok(())
    }

    fn sync_data(&mut self) -> io::Result<()> {
        let mut guard = self.state.0.lock().unwrap();
        guard.sync_data_calls += 1;
        let call = guard.sync_data_calls;
        if guard.fail_sync_on_call == Some(call) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("simulated ENOTSUP/EIO on sync_data {call}"),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 1. Happy-path lifecycle, hash-chain integrity, and clean drop draining
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_session_chain_verifies_cleanly_and_preserves_metadata() {
    let dir = TestDir::new("e2e");
    let log_path = dir.file("audit.jsonl");

    let sink = JsonlAuditSink::open(&log_path, AuditSinkConfig::default()).expect("open sink");
    assert_eq!(sink.path(), Some(log_path.as_path()));
    assert_eq!(sink.failure_mode(), AuditFailureMode::FailClosed);
    assert!(sink.is_healthy());
    assert!(sink.fault_reason().is_none());

    // Exercise through the dyn-compatible AuditSink trait object.
    let dyn_sink: Arc<dyn AuditSink> = Arc::new(sink.clone());

    let seq1 = dyn_sink
        .record_and_wait(make_session_started(Durability::PageCache))
        .await
        .expect("record genesis");
    assert_eq!(seq1, 1);

    let p2 = dyn_sink.reserve().expect("reserve 2");
    p2.commit(make_http_event(
        Durability::PageCache,
        Decision::Allow {
            rule_id: "anthropic-inference".to_owned(),
            traffic_class: TrafficClass::Llm,
        },
        200,
    ));

    let p3 = dyn_sink.reserve().expect("reserve 3");
    let seq3 = p3
        .commit_and_wait(make_http_event(
            Durability::PageCache,
            Decision::Deny {
                rule_id: "default-deny-route".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 403,
            },
            403,
        ))
        .await
        .expect("commit_and_wait 3");
    assert_eq!(seq3, 3);

    let seq4 = dyn_sink
        .record_and_wait(make_dns_event("api.anthropic.com", true))
        .await
        .expect("record dns");
    assert_eq!(seq4, 4);

    let seq5 = dyn_sink
        .record_and_wait(make_event(
            Durability::PageCache,
            AuditEventKind::TurnTransition {
                kind: TurnTransitionKind::TurnStart,
                monotonic_ms: 42,
            },
        ))
        .await
        .expect("record turn transition");
    assert_eq!(seq5, 5);

    let seq6 = dyn_sink
        .record_and_wait(make_http_event(
            Durability::PageCache,
            Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: "placeholder leaked to unapproved host".to_owned(),
            },
            403,
        ))
        .await
        .expect("record tripwire");
    assert_eq!(seq6, 6);

    let seq7 = dyn_sink
        .record_and_wait(make_event(
            Durability::PageCache,
            AuditEventKind::SessionRevoked {
                reason: RevocationReason::Tripwire(TripwireKind::PlaceholderExfil),
                phase1_us: 8,
            },
        ))
        .await
        .expect("record revoked");
    assert_eq!(seq7, 7);

    let seq8 = dyn_sink
        .record_and_wait(make_event(
            Durability::PageCache,
            AuditEventKind::ProcessKilled {
                phase2_us: 950,
                exit_status: None,
            },
        ))
        .await
        .expect("record killed");
    assert_eq!(seq8, 8);

    let seq9 = dyn_sink
        .record_and_wait(make_session_finished(Durability::PageCache))
        .await
        .expect("record finished");
    assert_eq!(seq9, 9);

    dyn_sink.flush().await.expect("flush");
    drop(dyn_sink);
    drop(sink);

    let report = verify_audit_log(&log_path).expect("chain should verify");
    assert_eq!(report.entries, 9);
    assert_eq!(report.last_seq, 9);
    assert!(report.session_finished);

    // Verify with strict options pinning count, tail hash, and session_finished.
    let strict_opts = AuditVerifyOptions {
        expected_entries: Some(9),
        expected_tail_hash: Some(report.tail_hash.clone()),
        require_session_finished: true,
        ..Default::default()
    };
    let strict_report =
        verify_audit_log_with_options(&log_path, &strict_opts).expect("strict verification");
    assert_eq!(strict_report, report);

    // Confirm persisted durability normalization on disk.
    let contents = fs::read_to_string(&log_path).expect("read log");
    let envelopes: Vec<AuditEnvelope<AuditEvent>> = contents
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse envelope"))
        .collect();
    assert_eq!(envelopes.len(), 9);
    assert_eq!(envelopes[0].prev_hash, Sha256Digest::genesis());
    assert_eq!(envelopes[0].payload.durability, Durability::DiskBarrier);
    assert_eq!(envelopes[1].payload.durability, Durability::PageCache);
    assert_eq!(envelopes[2].payload.durability, Durability::PageCache);
    assert_eq!(envelopes[5].payload.durability, Durability::DiskBarrier);
    assert_eq!(envelopes[6].payload.durability, Durability::DiskBarrier);
    assert_eq!(envelopes[7].payload.durability, Durability::DiskBarrier);
    assert_eq!(envelopes[8].payload.durability, Durability::DiskBarrier);
    assert!(envelopes[0].payload.timestamp_ms > 0);
}

#[test]
fn dropping_sink_drains_and_syncs_pending_page_cache_records() {
    let dir = TestDir::new("drop-drain");
    let log_path = dir.file("audit.jsonl");

    {
        let sink = JsonlAuditSink::open(&log_path, AuditSinkConfig::default()).expect("open");
        for i in 0..5 {
            let permit = sink.reserve().expect("reserve");
            permit.commit(make_dns_event(&format!("host-{i}.example"), true));
        }
    } // SinkInner::drop must close channel and join writer thread cleanly.

    let report = verify_audit_log(&log_path).expect("chain should verify after drop");
    assert_eq!(report.entries, 5);
    assert!(!report.session_finished);
}

// ---------------------------------------------------------------------------
// 2. Exclusive creation (.create_new), symlink-hijack resistance, permissions
// ---------------------------------------------------------------------------

#[test]
fn open_rejects_preexisting_file_and_invalid_config() {
    let dir = TestDir::new("create-new");

    // Zero capacity must fail closed before creating any file.
    let zero_cap_path = dir.file("zero-cap.jsonl");
    let err = JsonlAuditSink::open(&zero_cap_path, AuditSinkConfig::new(0)).unwrap_err();
    assert!(matches!(err, AuditError::IoFailed(_)));
    assert!(!zero_cap_path.exists());

    // Pre-existing regular file must never be overwritten or appended to.
    let existing_path = dir.file("existing.jsonl");
    fs::write(&existing_path, b"pre-existing sentinel\n").expect("write sentinel");
    let err = JsonlAuditSink::open(&existing_path, AuditSinkConfig::default()).unwrap_err();
    assert!(matches!(err, AuditError::IoFailed(_)));
    assert_eq!(
        fs::read(&existing_path).expect("read sentinel"),
        b"pre-existing sentinel\n"
    );
}

#[cfg(unix)]
#[test]
fn open_rejects_valid_and_dangling_symlinks_and_sets_0600_mode() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = TestDir::new("symlinks");

    // 1. Pre-created symlink pointing to an existing victim file.
    let victim = dir.file("victim.txt");
    fs::write(&victim, b"do not touch").expect("write victim");
    let link_to_existing = dir.file("audit-link.jsonl");
    symlink(&victim, &link_to_existing).expect("create symlink");

    let err = JsonlAuditSink::open(&link_to_existing, AuditSinkConfig::default()).unwrap_err();
    assert!(matches!(err, AuditError::IoFailed(_)));
    assert_eq!(fs::read(&victim).expect("read victim"), b"do not touch");

    // 2. Pre-created dangling symlink pointing to a non-existent path.
    let dangling_target = dir.file("should-not-exist.txt");
    let dangling_link = dir.file("dangling-audit.jsonl");
    symlink(&dangling_target, &dangling_link).expect("create dangling symlink");

    let err = JsonlAuditSink::open(&dangling_link, AuditSinkConfig::default()).unwrap_err();
    assert!(matches!(err, AuditError::IoFailed(_)));
    assert!(
        !dangling_target.exists(),
        "O_CREAT|O_EXCL must not create target of dangling symlink"
    );

    // 3. Clean creation sets 0600 permissions (no group/other access).
    let clean_path = dir.file("clean.jsonl");
    let sink = JsonlAuditSink::open(&clean_path, AuditSinkConfig::default()).expect("open clean");
    drop(sink);
    let mode = fs::metadata(&clean_path).expect("stat").mode() & 0o777;
    assert_eq!(mode, 0o600, "audit.jsonl must be created with 0600 mode");
}

// ---------------------------------------------------------------------------
// 3. Per-record durability control (PageCache vs DiskBarrier)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn durability_barriers_fsync_only_critical_and_explicit_barrier_records() {
    let (handle, backend) = MockBackendHandle::new();
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::default()).expect("sink");

    // Normal PageCache events must flush() without invoking sync_data().
    sink.record_and_wait(make_http_event(
        Durability::PageCache,
        Decision::Allow {
            rule_id: "r1".to_owned(),
            traffic_class: TrafficClass::Llm,
        },
        200,
    ))
    .await
    .expect("allow");
    sink.record_and_wait(make_http_event(
        Durability::PageCache,
        Decision::Deny {
            rule_id: "r2".to_owned(),
            reason: DecisionReason::PolicyDenied,
            status_code: 403,
        },
        403,
    ))
    .await
    .expect("deny");
    sink.record_and_wait(make_http_event(
        Durability::PageCache,
        Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Scm),
            dimension: BudgetDimension::Calls,
            exhaustion: ExhaustionMode::SoftDeny403,
        },
        403,
    ))
    .await
    .expect("soft budget deny");
    sink.record_and_wait(make_dns_event("api.github.com", true))
        .await
        .expect("dns");

    assert_eq!(handle.counts(), (4, 4, 0));

    // Critical events must auto-upgrade to DiskBarrier even if caller passed PageCache.
    sink.record_and_wait(make_session_started(Durability::PageCache))
        .await
        .expect("session started");
    assert_eq!(handle.counts(), (5, 5, 1));

    sink.record_and_wait(make_http_event(
        Durability::PageCache,
        Decision::Tripwire {
            kind: TripwireKind::MetadataSsrf,
            rule_id: "safety-floor.metadata".to_owned(),
            detail: "169.254.169.254 blocked".to_owned(),
        },
        403,
    ))
    .await
    .expect("tripwire");
    assert_eq!(handle.counts(), (6, 6, 2));

    sink.record_and_wait(make_http_event(
        Durability::PageCache,
        Decision::BudgetExceeded {
            scope: BudgetScope::Global,
            dimension: BudgetDimension::TotalTokens,
            exhaustion: ExhaustionMode::HardStop,
        },
        403,
    ))
    .await
    .expect("hard stop");
    assert_eq!(handle.counts(), (7, 7, 3));

    sink.record_and_wait(make_event(
        Durability::PageCache,
        AuditEventKind::SessionRevoked {
            reason: RevocationReason::BudgetHardStop,
            phase1_us: 5,
        },
    ))
    .await
    .expect("revoked");
    assert_eq!(handle.counts(), (8, 8, 4));

    sink.record_and_wait(make_event(
        Durability::PageCache,
        AuditEventKind::ProcessKilled {
            phase2_us: 800,
            exit_status: Some(137),
        },
    ))
    .await
    .expect("killed");
    assert_eq!(handle.counts(), (9, 9, 5));

    sink.record_and_wait(make_session_finished(Durability::PageCache))
        .await
        .expect("finished");
    assert_eq!(handle.counts(), (10, 10, 6));

    // Explicit DiskBarrier on a normal Allow record also syncs.
    sink.record_and_wait(make_http_event(
        Durability::DiskBarrier,
        Decision::Allow {
            rule_id: "explicit-barrier".to_owned(),
            traffic_class: TrafficClass::Scm,
        },
        200,
    ))
    .await
    .expect("explicit disk barrier");
    assert_eq!(handle.counts(), (11, 11, 7));

    // Explicit flush() executes sync_data().
    sink.flush().await.expect("flush");
    assert_eq!(handle.counts(), (11, 12, 8));

    // Verify all 11 lines form a valid hash chain.
    let bytes = handle.snapshot_bytes();
    let report =
        verify_audit_reader(Cursor::new(bytes), &AuditVerifyOptions::default()).expect("verify");
    assert_eq!(report.entries, 11);
}

// ---------------------------------------------------------------------------
// 4. Standalone verify_audit_log tamper-detection tests
// ---------------------------------------------------------------------------

async fn build_sample_log(path: &Path, count: usize) -> Vec<String> {
    let sink = JsonlAuditSink::open(path, AuditSinkConfig::default()).expect("open");
    sink.record_and_wait(make_session_started(Durability::DiskBarrier))
        .await
        .expect("genesis");
    for i in 1..count.saturating_sub(1) {
        sink.record_and_wait(make_dns_event(&format!("svc-{i}.example.com"), true))
            .await
            .expect("dns");
    }
    if count >= 2 {
        sink.record_and_wait(make_session_finished(Durability::DiskBarrier))
            .await
            .expect("finished");
    }
    sink.flush().await.expect("flush");
    drop(sink);

    fs::read_to_string(path)
        .expect("read log")
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

#[tokio::test]
async fn verifier_detects_modified_deleted_reordered_and_truncated_records() {
    let dir = TestDir::new("tamper");
    let orig_path = dir.file("valid.jsonl");
    let lines = build_sample_log(&orig_path, 5).await;
    assert_eq!(lines.len(), 5);

    let baseline = verify_audit_log(&orig_path).expect("baseline valid");
    assert_eq!(baseline.entries, 5);

    // 1. 1-byte payload mutation at seq 2 -> EntryHashMismatch { seq: 2 }.
    let mut mutated = lines.clone();
    mutated[1] = mutated[1].replacen("svc-1.example.com", "svc-X.example.com", 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", mutated.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::EntryHashMismatch { seq: 2, .. }
    ));

    // 2. Whitespace mutation inside payload JSON -> EntryHashMismatch { seq: 2 }.
    let mut ws_mutated = lines.clone();
    ws_mutated[1] = ws_mutated[1].replacen("\"allowed\":true", "\"allowed\": true", 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", ws_mutated.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::EntryHashMismatch { seq: 2, .. }
    ));

    // 3. Modified entry_hash at seq 1 -> EntryHashMismatch { seq: 1 }.
    let mut hash_mutated = lines.clone();
    let env1: AuditEnvelope<serde_json::Value> = serde_json::from_str(&hash_mutated[0]).unwrap();
    let bad_hash = if env1.entry_hash.as_str().starts_with('a') {
        format!("b{}", &env1.entry_hash.as_str()[1..])
    } else {
        format!("a{}", &env1.entry_hash.as_str()[1..])
    };
    hash_mutated[0] = hash_mutated[0].replacen(env1.entry_hash.as_str(), &bad_hash, 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", hash_mutated.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::EntryHashMismatch { seq: 1, .. }
    ));

    // 4. Modified prev_hash at seq 3 -> PrevHashMismatch { seq: 3 }.
    let mut prev_mutated = lines.clone();
    let env3: AuditEnvelope<serde_json::Value> = serde_json::from_str(&prev_mutated[2]).unwrap();
    let bad_prev = Sha256Digest::from_bytes([0xff; 32]);
    prev_mutated[2] = prev_mutated[2].replacen(env3.prev_hash.as_str(), bad_prev.as_str(), 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", prev_mutated.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::PrevHashMismatch { seq: 3, .. }
    ));

    // 5. Deleted genesis line -> SeqMismatch { line: 1, expected: 1, actual: 2 }.
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", lines[1..].join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        AuditVerifyError::SeqMismatch {
            line: 1,
            expected: 1,
            actual: 2,
        }
    );

    // 6. Deleted middle line (seq 3) -> SeqMismatch { line: 3, expected: 3, actual: 4 }.
    let mut deleted_mid = lines.clone();
    deleted_mid.remove(2);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", deleted_mid.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        AuditVerifyError::SeqMismatch {
            line: 3,
            expected: 3,
            actual: 4,
        }
    );

    // 7. Deleted middle line + rewritten seq -> caught by PrevHashMismatch at seq 3.
    let mut deleted_renumbered = lines.clone();
    deleted_renumbered.remove(2);
    deleted_renumbered[2] = deleted_renumbered[2].replacen("\"seq\":4", "\"seq\":3", 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", deleted_renumbered.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::PrevHashMismatch { seq: 3, .. }
    ));

    // 8. Reordered lines (swap seq 2 and seq 3) -> SeqMismatch.
    let mut reordered = lines.clone();
    reordered.swap(1, 2);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", reordered.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        AuditVerifyError::SeqMismatch {
            line: 2,
            expected: 2,
            actual: 3,
        }
    );

    // 9. Truncated final line mid-JSON (no trailing newline) -> TruncatedTail { seq: 5 }.
    let mut truncated_mid = lines[..4].join("\n");
    truncated_mid.push('\n');
    truncated_mid.push_str(&lines[4][..25]);
    let err = verify_audit_reader(Cursor::new(truncated_mid), &AuditVerifyOptions::default())
        .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::TruncatedTail {
            seq: 5,
            line: 5,
            ..
        }
    ));

    // 10. Valid final JSON line missing trailing newline -> TruncatedTail { seq: 5 }.
    let missing_nl = lines.join("\n");
    let err =
        verify_audit_reader(Cursor::new(missing_nl), &AuditVerifyOptions::default()).unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::TruncatedTail {
            seq: 5,
            line: 5,
            ..
        }
    ));

    // 11. Incomplete JSON at EOF even with trailing newline -> TruncatedTail { seq: 5 }.
    let mut truncated_with_nl = lines[..4].join("\n");
    truncated_with_nl.push('\n');
    truncated_with_nl.push_str(&lines[4][..25]);
    truncated_with_nl.push('\n');
    let err = verify_audit_reader(
        Cursor::new(truncated_with_nl),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::TruncatedTail {
            seq: 5,
            line: 5,
            ..
        }
    ));

    // 12. Truncated to 0 bytes -> EmptyLog.
    let err = verify_audit_reader(Cursor::new(b""), &AuditVerifyOptions::default()).unwrap_err();
    assert_eq!(err, AuditVerifyError::EmptyLog);

    // 13. Whole-line tail truncation (line 5 dropped) caught by TailAnchorMismatch
    //     when verifying with expected_entries, expected_tail_hash, or require_session_finished.
    let dropped_tail = format!("{}\n", lines[..4].join("\n"));
    assert!(matches!(
        verify_audit_reader(
            Cursor::new(&dropped_tail),
            &AuditVerifyOptions {
                expected_entries: Some(5),
                ..Default::default()
            }
        ),
        Err(AuditVerifyError::TailAnchorMismatch { seq: 4, .. })
    ));
    assert!(matches!(
        verify_audit_reader(
            Cursor::new(&dropped_tail),
            &AuditVerifyOptions {
                expected_tail_hash: Some(baseline.tail_hash.clone()),
                ..Default::default()
            }
        ),
        Err(AuditVerifyError::TailAnchorMismatch { seq: 4, .. })
    ));
    assert!(matches!(
        verify_audit_reader(
            Cursor::new(&dropped_tail),
            &AuditVerifyOptions {
                require_session_finished: true,
                ..Default::default()
            }
        ),
        Err(AuditVerifyError::TailAnchorMismatch { seq: 4, .. })
    ));

    // 14. Injected unknown top-level envelope field -> MalformedRecord.
    let mut unknown_field = lines.clone();
    unknown_field[0] = unknown_field[0].replacen('{', "{\"injected\":true,", 1);
    let err = verify_audit_reader(
        Cursor::new(format!("{}\n", unknown_field.join("\n"))),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        }
    ));

    // 15. Blank line injected -> MalformedRecord.
    let with_blank = format!("{}\n\n{}\n", lines[0], lines[1]);
    let err =
        verify_audit_reader(Cursor::new(with_blank), &AuditVerifyOptions::default()).unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::MalformedRecord {
            seq: 2,
            line: 2,
            ..
        }
    ));

    // 16. Invalid UTF-8 bytes -> MalformedRecord.
    let invalid_utf8: &[u8] = b"\xff\xfe\xfd\n";
    let err =
        verify_audit_reader(Cursor::new(invalid_utf8), &AuditVerifyOptions::default()).unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        }
    ));

    // 17. AuditVerifyError converts cleanly into bulkhead_core::AuditError.
    let core_err: AuditError = AuditVerifyError::EntryHashMismatch {
        seq: 7,
        expected: Sha256Digest::genesis(),
        actual: Sha256Digest::from_bytes([1; 32]),
    }
    .into();
    assert!(matches!(
        core_err,
        AuditError::ChainCorrupted { seq: 7, .. }
    ));

    let io_err: AuditError = AuditVerifyError::Io("not found".to_owned()).into();
    assert!(matches!(io_err, AuditError::IoFailed(_)));
}

#[test]
fn verifier_is_forward_compatible_via_raw_value_payload_hashing() {
    // Future telemetry payload with unknown fields and arbitrary key order must
    // still verify cleanly without re-serializing through AuditEvent.
    let prev1 = Sha256Digest::genesis();
    let payload1 = r#"{"future_schema":2,"z_field":1,"a_field":"hello","nested":[true,null]}"#;
    let hash1 = compute_entry_hash(1, &prev1, payload1.as_bytes());
    let line1 =
        format!(r#"{{"seq":1,"prev_hash":"{prev1}","entry_hash":"{hash1}","payload":{payload1}}}"#);

    let payload2 = r#"{"kind":{"event":"session_finished"},"extra_v2":"ok"}"#;
    let hash2 = compute_entry_hash(2, &hash1, payload2.as_bytes());
    let line2 =
        format!(r#"{{"seq":2,"prev_hash":"{hash1}","entry_hash":"{hash2}","payload":{payload2}}}"#);

    let log = format!("{line1}\n{line2}\n");
    let report = verify_audit_reader(Cursor::new(log), &AuditVerifyOptions::default())
        .expect("future raw payload must verify cleanly");
    assert_eq!(report.entries, 2);
    assert_eq!(report.tail_hash, hash2);
    assert!(report.session_finished);
}

#[test]
fn verifier_rejects_non_object_payload() {
    let prev1 = Sha256Digest::genesis();
    let payload1 = "12345";
    let hash1 = compute_entry_hash(1, &prev1, payload1.as_bytes());
    let line1 =
        format!(r#"{{"seq":1,"prev_hash":"{prev1}","entry_hash":"{hash1}","payload":{payload1}}}"#);
    let err = verify_audit_reader(
        Cursor::new(format!("{line1}\n")),
        &AuditVerifyOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// 5. Fault-injection tests: EIO latch, on_fault hook, and fail-closed buffer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn write_eio_latches_unhealthy_fires_fault_hook_and_blocks_subsequent_requests() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_fail_write_on(2);

    let fault_calls = Arc::new(AtomicUsize::new(0));
    let last_fault = Arc::new(Mutex::new(None::<String>));
    let fc = Arc::clone(&fault_calls);
    let lf = Arc::clone(&last_fault);

    let config = AuditSinkConfig::new(8).with_on_fault(move |reason| {
        fc.fetch_add(1, Ordering::AcqRel);
        *lf.lock().unwrap() = Some(reason.to_owned());
    });

    let sink = JsonlAuditSink::with_backend(backend, config).expect("sink");

    // Pre-reserve an extra permit before the fault occurs to verify post-fault
    // commit_and_wait also propagates SinkFaulted.
    let pre_reserved = sink.reserve().expect("pre-reserve");

    let seq1 = sink
        .record_and_wait(make_dns_event("ok.example.com", true))
        .await
        .expect("record 1 succeeds");
    assert_eq!(seq1, 1);
    assert!(sink.is_healthy());

    // Record #2 triggers simulated EIO.
    let err = sink
        .record_and_wait(make_dns_event("fail.example.com", true))
        .await
        .unwrap_err();
    assert!(matches!(err, AuditError::SinkFaulted(_)));
    assert!(!sink.is_healthy());
    assert!(sink.fault_reason().is_some());
    assert_eq!(fault_calls.load(Ordering::Acquire), 1);
    assert!(
        last_fault
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|m| m.contains("simulated EIO on write 2"))
    );

    // All subsequent reserve(), record_and_wait(), flush(), and pre-reserved
    // commit_and_wait() calls must fail closed with SinkFaulted.
    for _ in 0..3 {
        assert!(matches!(sink.reserve(), Err(AuditError::SinkFaulted(_))));
    }
    assert!(matches!(
        sink.record_and_wait(make_dns_event("blocked.example.com", true))
            .await,
        Err(AuditError::SinkFaulted(_))
    ));
    assert!(matches!(
        sink.flush().await,
        Err(AuditError::SinkFaulted(_))
    ));
    assert!(matches!(
        pre_reserved
            .commit_and_wait(make_dns_event("late.example.com", true))
            .await,
        Err(AuditError::SinkFaulted(_))
    ));

    // on_fault hook fired strictly once.
    assert_eq!(fault_calls.load(Ordering::Acquire), 1);

    // Only record #1 hit the backend and remains a valid 1-entry chain.
    let report = verify_audit_reader(
        Cursor::new(handle.snapshot_bytes()),
        &AuditVerifyOptions::default(),
    )
    .expect("pre-fault prefix valid");
    assert_eq!(report.entries, 1);
}

#[tokio::test]
async fn disk_barrier_sync_failure_latches_fail_closed() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_fail_sync_on(1);

    let fault_triggered = Arc::new(AtomicBool::new(false));
    let ft = Arc::clone(&fault_triggered);
    let config = AuditSinkConfig::new(4).with_on_fault(move |_| {
        ft.store(true, Ordering::Release);
    });

    let sink = JsonlAuditSink::with_backend(backend, config).expect("sink");

    // PageCache event succeeds (no sync_data called yet).
    let seq1 = sink
        .record_and_wait(make_dns_event("page-cache.example", true))
        .await
        .expect("page cache ok");
    assert_eq!(seq1, 1);
    assert!(sink.is_healthy());

    // Critical event triggers DiskBarrier -> sync_data fails -> sink latches unhealthy.
    let err = sink
        .record_and_wait(make_session_started(Durability::PageCache))
        .await
        .unwrap_err();
    assert!(matches!(err, AuditError::SinkFaulted(_)));
    assert!(!sink.is_healthy());
    assert!(fault_triggered.load(Ordering::Acquire));
    assert!(matches!(sink.reserve(), Err(AuditError::SinkFaulted(_))));
}

#[tokio::test]
async fn flush_failure_latches_fail_closed() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_fail_flush_on(1);

    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).expect("sink");
    let err = sink
        .record_and_wait(make_dns_event("flush-fail.example", true))
        .await
        .unwrap_err();
    assert!(matches!(err, AuditError::SinkFaulted(_)));
    assert!(!sink.is_healthy());
    assert!(matches!(sink.reserve(), Err(AuditError::SinkFaulted(_))));
}

#[tokio::test]
async fn bounded_buffer_saturation_blocks_fail_closed_and_drains_cleanly_after_unstall() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_stall_write_on(1);

    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(2)).expect("sink");
    // Declared after `sink` so if an assertion fails, `UnblockGuard` drops
    // first and releases the stalled writer before `SinkInner::drop` joins it.
    let _unblock = UnblockGuard {
        handle: handle.clone(),
    };

    // 1. Commit record #1; writer thread dequeues it and stalls inside write_all().
    sink.reserve()
        .expect("reserve 1")
        .commit(make_dns_event("in-flight-1.example", true));
    handle.wait_until_stalled();

    // 2. Fill the 2-slot bounded queue with records #2 and #3.
    let p2 = sink.reserve().expect("reserve 2");
    let p3 = sink.reserve().expect("reserve 3");

    // 3. Buffer is now full -> reserve() MUST fail closed with BufferSaturated.
    assert!(
        matches!(sink.reserve(), Err(AuditError::BufferSaturated)),
        "full buffer must fail closed"
    );

    // 4. Dropping an unused permit immediately frees its slot (no slot leak).
    drop(p3);
    let p3_again = sink.reserve().expect("slot freed after unused permit drop");
    assert!(matches!(sink.reserve(), Err(AuditError::BufferSaturated)));

    // Commit both queued permits (non-blocking, infallible).
    p2.commit(make_dns_event("queued-2.example", true));
    p3_again.commit(make_dns_event("queued-3.example", true));
    assert!(matches!(sink.reserve(), Err(AuditError::BufferSaturated)));

    // 5. Unstall writer and flush: all 3 admitted records must drain into a
    //    contiguous, valid SHA-256 chain.
    handle.release_stall(false);
    sink.flush().await.expect("flush after unstall");
    assert!(sink.is_healthy());

    let report = verify_audit_reader(
        Cursor::new(handle.snapshot_bytes()),
        &AuditVerifyOptions::default(),
    )
    .expect("drained chain valid");
    assert_eq!(report.entries, 3);
    assert_eq!(report.last_seq, 3);
}

#[tokio::test]
async fn blocked_record_and_wait_wakes_with_sink_faulted_when_stalled_writer_errors() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_stall_write_on(1);

    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(1)).expect("sink");
    let _unblock = UnblockGuard {
        handle: handle.clone(),
    };

    // Stall writer on record #1.
    sink.reserve()
        .expect("reserve 1")
        .commit(make_dns_event("stalled-1.example", true));
    handle.wait_until_stalled();

    // Fill the single queue slot with record #2.
    sink.reserve()
        .expect("reserve 2")
        .commit(make_dns_event("queued-2.example", true));
    assert!(matches!(sink.reserve(), Err(AuditError::BufferSaturated)));

    // Spawn a task awaiting record_and_wait() under backpressure.
    let sink_clone = sink.clone();
    let waiter = tokio::spawn(async move {
        sink_clone
            .record_and_wait(make_dns_event("waiting-3.example", true))
            .await
    });

    // Yield briefly so `waiter` parks on `reserve_owned().await`.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Fail the stalled write with EIO: writer must latch unhealthy, drop rx,
    // and wake `waiter` immediately with SinkFaulted (zero hang).
    handle.release_stall(true);

    let res = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must not hang")
        .expect("task join");
    assert!(matches!(res, Err(AuditError::SinkFaulted(_))));
    assert!(!sink.is_healthy());
}

#[tokio::test]
async fn writer_backend_panic_latches_unhealthy_and_fires_fault_hook() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_panic_write_on(1);

    let fault_seen = Arc::new(AtomicBool::new(false));
    let fs_flag = Arc::clone(&fault_seen);
    let config = AuditSinkConfig::new(4).with_on_fault(move |_| {
        fs_flag.store(true, Ordering::Release);
    });

    let sink = JsonlAuditSink::with_backend(backend, config).expect("sink");
    let err = sink
        .record_and_wait(make_dns_event("panic.example", true))
        .await
        .unwrap_err();
    assert!(matches!(err, AuditError::SinkFaulted(_)));
    assert!(!sink.is_healthy());
    assert!(fault_seen.load(Ordering::Acquire));
}

#[tokio::test]
async fn concurrent_tasks_produce_strictly_monotonic_verified_chain() {
    let dir = TestDir::new("concurrent");
    let log_path = dir.file("audit.jsonl");

    let sink: Arc<dyn AuditSink> = Arc::new(
        JsonlAuditSink::open(&log_path, AuditSinkConfig::new(64)).expect("open concurrent sink"),
    );

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let sink = Arc::clone(&sink);
        handles.push(tokio::spawn(async move {
            for i in 0..25usize {
                let ev = make_dns_event(&format!("w{worker}-req{i}.example"), true);
                let seq = sink.record_and_wait(ev).await.expect("concurrent record");
                assert!(seq >= 1);
            }
        }));
    }

    for h in handles {
        h.await.expect("worker task");
    }
    sink.flush().await.expect("final flush");
    drop(sink);

    let report = verify_audit_log(&log_path).expect("concurrent chain valid");
    assert_eq!(report.entries, 200);
    assert_eq!(report.last_seq, 200);
}

#[tokio::test]
async fn mid_queue_writer_fault_aborts_queued_commands_without_corrupting_log() {
    let (handle, backend) = MockBackendHandle::new();
    handle.set_stall_write_on(1);

    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).expect("sink");
    let _unblock = UnblockGuard {
        handle: handle.clone(),
    };

    // Record #1 enters write_all and stalls.
    sink.reserve()
        .expect("reserve 1")
        .commit(make_dns_event("stalled-fail-1.example", true));
    handle.wait_until_stalled();

    // Enqueue record #2 (via commit_and_wait) and an explicit flush() behind it
    // while record #1 is still stalled in the writer.
    let p2 = sink.reserve().expect("reserve 2");
    let wait_rec2 = p2.commit_and_wait(make_dns_event("queued-never-written-2.example", true));

    let sink_for_flush = sink.clone();
    let wait_flush = tokio::spawn(async move { sink_for_flush.flush().await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Release record #1 with EIO.
    handle.release_stall(true);

    let rec2_res = tokio::time::timeout(Duration::from_secs(2), wait_rec2)
        .await
        .expect("queued commit_and_wait must not hang");
    assert!(matches!(rec2_res, Err(AuditError::SinkFaulted(_))));

    let flush_res = tokio::time::timeout(Duration::from_secs(2), wait_flush)
        .await
        .expect("queued flush must not hang")
        .expect("flush task join");
    assert!(matches!(flush_res, Err(AuditError::SinkFaulted(_))));

    // Record #2 must NEVER have been written after record #1 failed.
    assert_eq!(handle.counts(), (1, 0, 0));
    assert!(handle.snapshot_bytes().is_empty());
    assert!(!sink.is_healthy());
}

#[tokio::test]
async fn post_fault_permit_commit_is_dropped_and_on_fault_self_drop_does_not_deadlock() {
    // Part A: pre-reserved permit.commit() called after fault must not panic or write.
    {
        let (handle, backend) = MockBackendHandle::new();
        handle.set_fail_write_on(1);
        let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).expect("sink");
        let pre_reserved = sink.reserve().expect("pre-reserve");

        let err = sink
            .record_and_wait(make_dns_event("trigger-eio.example", true))
            .await
            .unwrap_err();
        assert!(matches!(err, AuditError::SinkFaulted(_)));

        pre_reserved.commit(make_dns_event("post-fault-commit.example", true));
        drop(sink);
        assert_eq!(handle.counts(), (1, 0, 0));
        assert!(handle.snapshot_bytes().is_empty());
    }

    // Part B: dropping the sole remaining JsonlAuditSink from inside on_fault
    // executes SinkInner::drop on the writer thread itself without self-joining
    // or deadlocking.
    {
        let (handle, backend) = MockBackendHandle::new();
        handle.set_stall_write_on(1);

        let sink_slot: Arc<Mutex<Option<JsonlAuditSink>>> = Arc::new(Mutex::new(None));
        let slot_in_hook = Arc::clone(&sink_slot);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_slot = Arc::new(Mutex::new(Some(done_tx)));

        let config = AuditSinkConfig::new(4).with_on_fault(move |_| {
            let final_sink = slot_in_hook.lock().unwrap().take();
            drop(final_sink);
            if let Some(tx) = done_slot.lock().unwrap().take() {
                let _ = tx.send(());
            }
        });

        let sink = JsonlAuditSink::with_backend(backend, config).expect("sink");
        let _unblock = UnblockGuard {
            handle: handle.clone(),
        };

        // Enqueue record #1 and wait until the writer thread is stalled in write_all.
        sink.reserve()
            .expect("reserve 1")
            .commit(make_dns_event("self-drop-eio.example", true));
        handle.wait_until_stalled();

        // Move the ONLY remaining JsonlAuditSink handle into `sink_slot` so
        // `on_fault` holds strong count == 1 when it drops it on the writer thread.
        *sink_slot.lock().unwrap() = Some(sink);

        // Release stall with EIO -> writer thread runs on_fault -> SinkInner::drop
        // runs on the writer thread and must skip self-join cleanly.
        handle.release_stall(true);

        tokio::time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("on_fault self-drop must not deadlock")
            .expect("on_fault must complete without panicking");
    }
}

#[tokio::test]
async fn drop_durability_syncs_only_when_dirty() {
    // 1. Dirty drop (PageCache records committed without flush) executes 1 sync_data.
    let (dirty_handle, dirty_backend) = MockBackendHandle::new();
    {
        let sink =
            JsonlAuditSink::with_backend(dirty_backend, AuditSinkConfig::default()).expect("sink");
        assert_eq!(sink.channel_capacity(), 256);
        assert_eq!(sink.durability_default(), Durability::PageCache);

        sink.record_and_wait(make_dns_event("dirty-1.example", true))
            .await
            .expect("record 1");
        sink.record_and_wait(make_dns_event("dirty-2.example", true))
            .await
            .expect("record 2");
        assert_eq!(dirty_handle.counts(), (2, 2, 0));
    }
    // Writer thread closed cleanly and performed final flush + sync_data.
    assert_eq!(dirty_handle.counts(), (2, 3, 1));

    // 2. Clean drop (already flushed) performs zero redundant sync_data on drop.
    let (clean_handle, clean_backend) = MockBackendHandle::new();
    {
        let sink =
            JsonlAuditSink::with_backend(clean_backend, AuditSinkConfig::default()).expect("sink");
        sink.record_and_wait(make_dns_event("clean-1.example", true))
            .await
            .expect("record 1");
        sink.flush().await.expect("flush");
        assert_eq!(clean_handle.counts(), (1, 2, 1));
    }
    assert_eq!(clean_handle.counts(), (1, 2, 1));
}

#[tokio::test]
async fn durability_default_disk_barrier_upgrades_all_records() {
    let (handle, backend) = MockBackendHandle::new();
    let config = AuditSinkConfig::default().with_durability_default(Durability::DiskBarrier);
    let sink = JsonlAuditSink::with_backend(backend, config).expect("sink");
    assert_eq!(sink.durability_default(), Durability::DiskBarrier);

    sink.record_and_wait(make_dns_event("forced-barrier.example", true))
        .await
        .expect("record");
    assert_eq!(handle.counts(), (1, 1, 1));

    let bytes = handle.snapshot_bytes();
    let line = std::str::from_utf8(&bytes).expect("utf8").trim_end();
    let env: AuditEnvelope<AuditEvent> = serde_json::from_str(line).expect("parse envelope");
    assert_eq!(env.payload.durability, Durability::DiskBarrier);
}

#[test]
fn open_rejects_preexisting_directory() {
    let dir = TestDir::new("existing-dir");
    let sub = dir.file("already-a-dir");
    fs::create_dir(&sub).expect("create subdir");

    let err = JsonlAuditSink::open(&sub, AuditSinkConfig::default()).unwrap_err();
    assert!(matches!(err, AuditError::IoFailed(_)));
    assert!(sub.is_dir());
}

#[test]
fn verifier_rejects_duplicate_keys_trailing_garbage_seq0_bad_genesis_and_post_finished_records() {
    let genesis = Sha256Digest::genesis();
    let payload = r#"{"kind":{"event":"session_finished"}}"#;
    let hash1 = compute_entry_hash(1, &genesis, payload.as_bytes());
    let valid_line1 = format!(
        r#"{{"seq":1,"prev_hash":"{genesis}","entry_hash":"{hash1}","payload":{payload}}}"#
    );

    // 1. Duplicate top-level envelope key -> MalformedRecord.
    let dup_key = format!(
        r#"{{"seq":1,"seq":1,"prev_hash":"{genesis}","entry_hash":"{hash1}","payload":{payload}}}"#
    );
    assert!(matches!(
        verify_audit_reader(
            Cursor::new(format!("{dup_key}\n")),
            &AuditVerifyOptions::default()
        ),
        Err(AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        })
    ));

    // 2. Trailing garbage after valid JSON object -> MalformedRecord.
    let trailing = format!("{valid_line1} trailing\n");
    assert!(matches!(
        verify_audit_reader(Cursor::new(trailing), &AuditVerifyOptions::default()),
        Err(AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        })
    ));

    // 3. seq == 0 at line 1 -> SeqMismatch { line: 1, expected: 1, actual: 0 }.
    let hash0 = compute_entry_hash(0, &genesis, payload.as_bytes());
    let seq0 = format!(
        r#"{{"seq":0,"prev_hash":"{genesis}","entry_hash":"{hash0}","payload":{payload}}}"#
    );
    assert_eq!(
        verify_audit_reader(
            Cursor::new(format!("{seq0}\n")),
            &AuditVerifyOptions::default()
        ),
        Err(AuditVerifyError::SeqMismatch {
            line: 1,
            expected: 1,
            actual: 0,
        })
    );

    // 4. Non-genesis prev_hash at seq == 1 -> PrevHashMismatch { seq: 1, .. }.
    let bad_genesis = Sha256Digest::from_bytes([0xaa; 32]);
    let bad_hash = compute_entry_hash(1, &bad_genesis, payload.as_bytes());
    let non_genesis = format!(
        r#"{{"seq":1,"prev_hash":"{bad_genesis}","entry_hash":"{bad_hash}","payload":{payload}}}"#
    );
    assert!(matches!(
        verify_audit_reader(
            Cursor::new(format!("{non_genesis}\n")),
            &AuditVerifyOptions::default()
        ),
        Err(AuditVerifyError::PrevHashMismatch { seq: 1, .. })
    ));

    // 5. session_finished followed by another record -> report.session_finished == false
    //    and rejected when require_session_finished == true.
    let payload2 = r#"{"kind":{"event":"dns_query"}}"#;
    let hash2 = compute_entry_hash(2, &hash1, payload2.as_bytes());
    let line2 =
        format!(r#"{{"seq":2,"prev_hash":"{hash1}","entry_hash":"{hash2}","payload":{payload2}}}"#);
    let post_finished = format!("{valid_line1}\n{line2}\n");

    let report = verify_audit_reader(Cursor::new(&post_finished), &AuditVerifyOptions::default())
        .expect("chain itself is cryptographically valid");
    assert_eq!(report.entries, 2);
    assert!(!report.session_finished);

    assert!(matches!(
        verify_audit_reader(
            Cursor::new(&post_finished),
            &AuditVerifyOptions {
                require_session_finished: true,
                ..Default::default()
            }
        ),
        Err(AuditVerifyError::TailAnchorMismatch { seq: 2, .. })
    ));

    // 6. Oversized line exceeding max_line_bytes -> MalformedRecord without unbounded allocation.
    let oversized_opts = AuditVerifyOptions {
        max_line_bytes: Some(64),
        ..Default::default()
    };
    assert!(matches!(
        verify_audit_reader(Cursor::new(format!("{valid_line1}\n")), &oversized_opts),
        Err(AuditVerifyError::MalformedRecord {
            seq: 1,
            line: 1,
            ..
        })
    ));
}
