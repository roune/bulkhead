//! Deterministic `MockClock` tests for RFC-006 §6 autonomous-minute accounting.
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditPermit, AuditSink, AutonomousAccountingSource,
    BoxFuture, EndpointRole, TurnActivityObserver, TurnTransitionKind,
};
use bulkhead_watch::{
    ActivitySpan, AuditSinkConfig, JsonlAuditSink, MockClock, RequestActivity, TurnActivity,
    TurnActivityConfig, TurnActivityError, TurnActivitySnapshot, TurnActivityState, TurnMode,
};
use common::{HookedBackend, ids, parse_events};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

struct Fixture {
    clock: MockClock,
    activity: Arc<TurnActivity>,
    sink: Arc<dyn AuditSink>,
    log: Arc<Mutex<Vec<u8>>>,
}

impl Fixture {
    fn new(mode: TurnMode) -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let backend = HookedBackend {
            log: Arc::clone(&log),
            on_sync: |_: &str| Ok(()),
        };
        let sink: Arc<dyn AuditSink> =
            Arc::new(JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4_096)).unwrap());
        let clock = MockClock::new();
        // A nonzero origin catches readings that are not made session-relative.
        clock.set(Duration::from_secs(1_000));
        let (session, run) = ids();
        let activity = TurnActivity::new(
            TurnActivityConfig::new(session, run, mode),
            Arc::new(clock.clone()),
            Arc::clone(&sink),
        );
        Self {
            clock,
            activity,
            sink,
            log,
        }
    }

    fn secs(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    /// Opens a request already dispatched upstream.
    fn open(&self, request: RequestActivity) -> ActivitySpan {
        let mut span = self.activity.begin_request(request).unwrap();
        span.upstream_dispatched();
        span
    }

    fn request(&self, request: RequestActivity, secs: u64) {
        let span = self.open(request);
        self.secs(secs);
        drop(span);
    }

    /// Finishes the session, checks the log replays to the same totals, and
    /// returns them.
    async fn finish(self) -> TurnActivitySnapshot {
        let done = self.activity.finish();
        check_identities(&done);
        self.activity.flush_transitions().await.unwrap();
        self.sink.flush().await.unwrap();
        let transitions = self.transitions();
        if done.source == AutonomousAccountingSource::InteractiveL7Tty {
            assert_eq!(
                replay(&transitions, done.session_wall_ms),
                done.autonomous_wall_ms,
                "audit replay diverged: {transitions:?}"
            );
        } else {
            assert_eq!(transitions, []);
        }
        done
    }

    fn transitions(&self) -> Vec<(TurnTransitionKind, u64)> {
        parse_events(&self.log.lock().unwrap())
            .into_iter()
            .filter_map(|event| match event {
                AuditEventKind::TurnTransition { kind, monotonic_ms } => Some((kind, monotonic_ms)),
                _ => None,
            })
            .collect()
    }
}

fn check_identities(s: &TurnActivitySnapshot) {
    assert_eq!(s.session_wall_ms, s.autonomous_wall_ms + s.human_idle_ms);
    assert_eq!(
        s.autonomous_wall_ms,
        s.proxy_overhead_ms + s.llm_inference_wait_ms + s.tool_and_local_exec_ms
    );
}

/// Recomputes autonomous time from the log alone, as `bulkhead report` would.
fn replay(transitions: &[(TurnTransitionKind, u64)], end_ms: u64) -> u64 {
    let idle_timeout = u64::try_from(IDLE_TIMEOUT.as_millis()).unwrap();
    let mut total = 0;
    let mut turn_start = None;
    let mut gap_start = 0;
    let mut grace_from = None;
    for &(kind, at) in transitions {
        match kind {
            TurnTransitionKind::TurnStart => {
                total += at - gap_start;
                turn_start = Some(at);
            }
            TurnTransitionKind::TurnEnd => {
                total += at - turn_start.take().expect("turn is open");
                gap_start = at;
                grace_from = Some(at);
            }
            TurnTransitionKind::HumanSubmit if turn_start.is_none() => {
                gap_start = at;
                grace_from = Some(at);
            }
            TurnTransitionKind::HumanSubmit | TurnTransitionKind::GapReclassified => {}
        }
    }
    assert_eq!(turn_start, None, "log ends inside a turn");
    match grace_from {
        Some(from) if end_ms - from < idle_timeout => total + (end_ms - gap_start),
        _ => total,
    }
}

#[tokio::test]
async fn headless_session_is_entirely_autonomous() {
    let f = Fixture::new(TurnMode::Headless);
    f.secs(10);
    f.request(RequestActivity::INFERENCE, 20);
    f.secs(600);
    f.request(RequestActivity::TOOL, 5);
    f.activity.on_human_submit();
    f.secs(100);
    let done = f.finish().await;
    assert_eq!(done.source, AutonomousAccountingSource::HeadlessWall);
    assert_eq!(done.session_wall_ms, 735_000);
    assert_eq!(done.autonomous_wall_ms, 735_000);
    assert_eq!(done.human_idle_ms, 0);
    assert_eq!(done.llm_inference_wait_ms, 20_000);
    assert_eq!(done.tool_and_local_exec_ms, 715_000);
}

/// RFC-006's motivating case: a silent 3-minute `cargo test`.
#[tokio::test]
async fn gap_without_human_submit_is_reclassified_as_local_exec() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 10);
    f.secs(180);
    let waiting = f.activity.snapshot();
    assert_eq!(waiting.state, TurnActivityState::WaitingForHuman);
    assert_eq!(waiting.human_idle_ms, 180_000);
    assert_eq!(waiting.autonomous_wall_ms, 10_000);

    let span = f.open(RequestActivity::INFERENCE);
    let resumed = f.activity.snapshot();
    assert_eq!(resumed.human_idle_ms, 0);
    assert_eq!(resumed.settled_autonomous_ms, 190_000);
    assert_eq!(resumed.tool_and_local_exec_ms, 180_000);
    drop(span);

    f.sink.flush().await.unwrap();
    assert_eq!(
        f.transitions().iter().map(|t| t.0).collect::<Vec<_>>(),
        [
            TurnTransitionKind::HumanSubmit,
            TurnTransitionKind::TurnStart,
            TurnTransitionKind::TurnEnd,
            TurnTransitionKind::GapReclassified,
            TurnTransitionKind::TurnStart,
            TurnTransitionKind::TurnEnd,
        ]
    );
    f.finish().await;
}

#[tokio::test]
async fn human_submit_splits_the_gap() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 10);
    f.secs(300);
    f.activity.on_human_submit();
    f.secs(40);
    f.request(RequestActivity::INFERENCE, 5);
    let done = f.finish().await;
    assert_eq!(done.human_idle_ms, 300_000);
    assert_eq!(done.tool_and_local_exec_ms, 40_000);
    assert_eq!(done.llm_inference_wait_ms, 15_000);
}

#[tokio::test]
async fn last_of_several_submits_ends_the_idle_period() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 1);
    f.secs(20);
    f.activity.on_human_submit();
    f.secs(20);
    f.activity.on_human_submit();
    f.secs(3);
    f.request(RequestActivity::INFERENCE, 1);
    let done = f.finish().await;
    assert_eq!(done.human_idle_ms, 40_000);
    assert_eq!(done.autonomous_wall_ms, 5_000);
}

#[tokio::test]
async fn submit_during_an_open_turn_does_not_make_the_next_gap_idle() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    let span = f.open(RequestActivity::INFERENCE);
    f.secs(5);
    f.activity.on_human_submit();
    f.secs(5);
    drop(span);
    f.secs(60);
    f.request(RequestActivity::TOOL, 1);
    let done = f.finish().await;
    assert_eq!(done.human_idle_ms, 0);
    assert_eq!(done.autonomous_wall_ms, 71_000);
}

#[tokio::test]
async fn grace_period_boundary_is_inclusive() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 1);
    f.clock.advance(IDLE_TIMEOUT - Duration::from_nanos(1));
    let inside = f.activity.snapshot();
    assert_eq!(inside.state, TurnActivityState::AgentActiveLocalGrace);
    assert_eq!(inside.human_idle_ms, 0);
    assert_eq!(inside.settled_autonomous_ms, 1_000);

    f.clock.advance(Duration::from_nanos(1));
    let expired = f.activity.snapshot();
    assert_eq!(expired.state, TurnActivityState::WaitingForHuman);
    assert_eq!(expired.human_idle_ms, 30_000);
    assert_eq!(expired.autonomous_wall_ms, 1_000);
    f.finish().await;
}

/// Under 30 s in nanoseconds but exactly 30 s as logged. `Fixture::finish`
/// checks that the live total agrees with the replay.
#[tokio::test]
async fn grace_period_is_measured_on_the_logged_timeline() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    let span = f.open(RequestActivity::INFERENCE);
    f.clock.advance(Duration::from_micros(1_000_900));
    drop(span);
    f.clock.advance(Duration::from_micros(29_999_600));
    let done = f.finish().await;
    assert_eq!(done.autonomous_wall_ms, 1_000);
    assert_eq!(done.human_idle_ms, 30_000);
}

#[tokio::test]
async fn exit_while_waiting_for_human_stays_idle() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 10);
    f.secs(600);
    let done = f.finish().await;
    assert_eq!(done.state, TurnActivityState::WaitingForHuman);
    assert_eq!(done.human_idle_ms, 600_000);
    assert_eq!(done.autonomous_wall_ms, 10_000);
}

#[tokio::test]
async fn exit_inside_grace_or_an_open_turn_is_autonomous() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 10);
    f.secs(29);
    assert_eq!(f.finish().await.autonomous_wall_ms, 39_000);

    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    let span = f.open(RequestActivity::INFERENCE);
    f.secs(90);
    let activity = Arc::clone(&f.activity);
    let clock = f.clock.clone();
    let done = f.finish().await;
    assert_eq!(done.llm_inference_wait_ms, 90_000);
    // Closing the request after the session ended changes nothing.
    clock.advance(Duration::from_secs(5));
    drop(span);
    assert_eq!(activity.snapshot(), done);
    assert_eq!(activity.finish(), done);
    assert_eq!(
        activity.begin_request(RequestActivity::TOOL).unwrap_err(),
        TurnActivityError::Finished
    );
}

#[tokio::test]
async fn startup_before_the_first_request() {
    // Never submitted: nobody was being waited on.
    let f = Fixture::new(TurnMode::Interactive);
    assert_eq!(
        f.activity.snapshot().state,
        TurnActivityState::WaitingForHuman
    );
    f.secs(4);
    f.request(RequestActivity::INFERENCE, 1);
    assert_eq!(f.finish().await.human_idle_ms, 0);

    // Submitted: the time spent typing the first prompt is idle.
    let f = Fixture::new(TurnMode::Interactive);
    f.secs(50);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 1);
    assert_eq!(f.finish().await.human_idle_ms, 50_000);

    // Nothing ever happened.
    let f = Fixture::new(TurnMode::Interactive);
    f.secs(50);
    assert_eq!(f.finish().await.human_idle_ms, 50_000);
}

#[tokio::test]
async fn overlapping_requests_are_counted_once() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    let llm_a = f.open(RequestActivity::INFERENCE);
    f.secs(10);
    let tool = f.open(RequestActivity::TOOL);
    let llm_b = f.open(RequestActivity::INFERENCE);
    f.secs(10);
    drop(llm_a);
    f.secs(10);
    drop(llm_b);
    assert_eq!(
        f.activity.snapshot().state,
        TurnActivityState::AgentActiveTool
    );
    f.secs(10);
    drop(tool);
    let done = f.finish().await;
    assert_eq!(done.session_wall_ms, 40_000);
    assert_eq!(done.llm_inference_wait_ms, 30_000);
    assert_eq!(done.tool_and_local_exec_ms, 10_000);
}

#[tokio::test]
async fn broker_stages_take_precedence_and_keep_sub_millisecond_time() {
    let f = Fixture::new(TurnMode::Headless);
    for _ in 0..100 {
        let mut span = f
            .activity
            .begin_request(RequestActivity::INFERENCE)
            .unwrap();
        f.clock.advance(Duration::from_micros(50));
        span.upstream_dispatched();
        span.upstream_dispatched();
        f.clock.advance(Duration::from_micros(950));
    }
    // A request still in the broker hides a concurrent inference wait.
    let llm = f.open(RequestActivity::INFERENCE);
    let queued = f.activity.begin_request(RequestActivity::TOOL).unwrap();
    f.secs(1);
    drop(queued);
    drop(llm);
    let done = f.finish().await;
    assert_eq!(done.session_wall_ms, 1_100);
    assert_eq!(done.proxy_overhead_ms, 1_005);
    assert_eq!(done.llm_inference_wait_ms, 95);
    assert_eq!(done.tool_and_local_exec_ms, 0);
}

#[tokio::test]
async fn uncounted_requests_do_not_open_turns_or_reconcile_gaps() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    f.request(RequestActivity::INFERENCE, 1);
    for _ in 0..10 {
        f.secs(60);
        f.request(RequestActivity::AUXILIARY, 1);
    }
    let heartbeat = RequestActivity {
        role: EndpointRole::Inference,
        counts_as_autonomous_activity: false,
    };
    f.request(heartbeat, 10);
    let done = f.finish().await;
    assert_eq!(done.autonomous_wall_ms, 1_000);
    assert_eq!(done.llm_inference_wait_ms, 1_000);
    assert_eq!(done.human_idle_ms, 620_000);
}

#[tokio::test]
async fn backwards_and_extreme_clock_readings_are_harmless() {
    let f = Fixture::new(TurnMode::Interactive);
    f.activity.on_human_submit();
    let span = f.open(RequestActivity::INFERENCE);
    f.secs(10);
    let before = f.activity.snapshot();
    f.clock.set(Duration::ZERO);
    assert_eq!(f.activity.snapshot(), before);
    drop(span);
    f.activity.on_human_submit();
    f.clock.set(Duration::from_secs(1_015));
    let after = f.activity.snapshot();
    check_identities(&after);
    assert_eq!(after.session_wall_ms, 15_000);

    f.clock.set(Duration::MAX);
    check_identities(&f.activity.snapshot());
    f.request(RequestActivity::TOOL, 1);
    check_identities(&f.activity.finish());
}

/// Settled time never decreases, and the log always replays to the same total.
#[tokio::test]
async fn random_sessions_keep_every_invariant() {
    for seed in 1..=200_u64 {
        let f = Fixture::new(TurnMode::Interactive);
        let mut rng = seed;
        let mut next = |bound: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % bound
        };
        let mut spans = Vec::new();
        let mut settled = 0;
        for _ in 0..60 {
            f.clock.advance(Duration::from_micros(next(20_000_000)));
            match next(6) {
                0 => f.activity.on_human_submit(),
                1 => spans.push(f.open(RequestActivity::INFERENCE)),
                2 => spans.push(f.activity.begin_request(RequestActivity::TOOL).unwrap()),
                3 => spans.push(f.open(RequestActivity::AUXILIARY)),
                _ if spans.is_empty() => {}
                _ => {
                    let index = usize::try_from(next(spans.len() as u64)).unwrap();
                    drop(spans.swap_remove(index));
                }
            }
            let now = f.activity.snapshot();
            check_identities(&now);
            assert!(now.settled_autonomous_ms >= settled, "seed {seed}");
            settled = now.settled_autonomous_ms;
        }
        f.finish().await;
    }
}

/// Audit sink whose free capacity is switched on and off by the test.
#[derive(Default)]
struct GatedSink {
    saturated: AtomicBool,
    kinds: Arc<Mutex<Vec<TurnTransitionKind>>>,
}

struct GatedPermit(Arc<Mutex<Vec<TurnTransitionKind>>>);

impl AuditPermit for GatedPermit {
    fn commit(self: Box<Self>, event: AuditEvent) {
        if let AuditEventKind::TurnTransition { kind, .. } = event.kind {
            self.0.lock().unwrap().push(kind);
        }
    }

    fn commit_and_wait(
        self: Box<Self>,
        event: AuditEvent,
    ) -> BoxFuture<'static, Result<u64, AuditError>> {
        self.commit(event);
        Box::pin(async { Ok(1) })
    }
}

impl AuditSink for GatedSink {
    fn is_healthy(&self) -> bool {
        true
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        if self.saturated.load(Ordering::SeqCst) {
            return Err(AuditError::BufferSaturated);
        }
        Ok(Box::new(GatedPermit(Arc::clone(&self.kinds))))
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        Box::new(GatedPermit(Arc::clone(&self.kinds))).commit_and_wait(event)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        Box::pin(async { Ok(()) })
    }
}

/// With the audit queue full, new turns are refused without side effects, and
/// transitions that cannot be refused are kept in order instead of dropped.
#[tokio::test]
async fn saturated_audit_queue_refuses_turns_and_loses_nothing() {
    use TurnTransitionKind::{HumanSubmit, TurnEnd, TurnStart};

    let sink = Arc::new(GatedSink::default());
    let clock = MockClock::new();
    let (session, run) = ids();
    let activity = TurnActivity::new(
        TurnActivityConfig::new(session, run, TurnMode::Interactive),
        Arc::new(clock.clone()),
        Arc::clone(&sink) as Arc<dyn AuditSink>,
    );
    let tick = || clock.advance(Duration::from_secs(1));

    activity.on_human_submit();
    let span = activity.begin_request(RequestActivity::INFERENCE).unwrap();
    tick();
    sink.saturated.store(true, Ordering::SeqCst);
    drop(span);
    tick();
    for _ in 0..1_000 {
        activity.on_human_submit();
    }
    tick();

    let before = activity.snapshot();
    assert_eq!(
        activity.begin_request(RequestActivity::TOOL).unwrap_err(),
        TurnActivityError::Audit(AuditError::BufferSaturated)
    );
    assert_eq!(activity.snapshot(), before);
    assert_eq!(*sink.kinds.lock().unwrap(), [HumanSubmit, TurnStart]);

    sink.saturated.store(false, Ordering::SeqCst);
    let span = activity.begin_request(RequestActivity::TOOL).unwrap();
    sink.saturated.store(true, Ordering::SeqCst);
    drop(span);
    activity.finish();
    activity.flush_transitions().await.unwrap();
    assert_eq!(
        *sink.kinds.lock().unwrap(),
        [
            HumanSubmit,
            TurnStart,
            TurnEnd,
            HumanSubmit,
            TurnStart,
            TurnEnd
        ]
    );
}
