//! Headless and interactive turn-activity state machine (RFC-006 §6.1–6.2).
//!
//! # Accounting model
//!
//! Session time is a single timeline cut at every observed event. Each slice
//! lands in exactly one place:
//!
//! - **Settled autonomous time.** Any slice in headless mode, or any slice with
//!   at least one counted L7 request open.
//! - **The open gap.** Interactive time with no counted request open. Its owner
//!   is unknown until the next event, so it is held separately:
//!   - the next counted request settles it as autonomous, since with no human
//!     submit in between nobody was being waited on;
//!   - a human submit discards what came before it as human idle and restarts
//!     the gap at the submit;
//!   - session end settles it only while still inside the local grace period.
//!
//! Human idle is always derived as `wall - autonomous`, so the two sum to the
//! wall clock by construction. Autonomous time is counted on a millisecond
//! timeline, the resolution of [`AuditEventKind::TurnTransition`], so replaying
//! the logged transitions reproduces it exactly, given the idle timeout and the
//! session's monotonic end, which the audit schema does not record. Proxy and inference sub-buckets keep
//! nanosecond resolution because a single broker pre-flight takes microseconds.

use std::collections::VecDeque;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditSink, AutonomousAccountingSource, Durability,
    EndpointRole, RunId, SessionId, SessionTimingSummary, TurnActivityObserver, TurnTransitionKind,
};
use thiserror::Error;

use crate::audit::utc_timestamp_ms;
use crate::autonomy::clock::Clock;

/// Default local grace period before an open gap is provisionally treated as
/// human idle (`idle_turn_timeout_secs`, RFC-006 §6.2).
pub const DEFAULT_IDLE_TURN_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a human can be present on the session's terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TurnMode {
    /// No TTY, or `--headless`. The whole session is autonomous.
    Headless,
    /// Proxied PTY. Gaps between requests may be human idle.
    Interactive,
}

/// Construction parameters for [`TurnActivity`].
#[derive(Debug, Clone)]
pub struct TurnActivityConfig {
    /// Session short ID stamped on transition events.
    pub session_id: SessionId,
    /// Run ID stamped on transition events.
    pub run_id: RunId,
    /// Headless or interactive accounting.
    pub mode: TurnMode,
    /// Grace period after which an open gap is provisionally human idle.
    pub idle_turn_timeout: Duration,
}

impl TurnActivityConfig {
    /// Creates a configuration with [`DEFAULT_IDLE_TURN_TIMEOUT`].
    #[must_use]
    pub const fn new(session_id: SessionId, run_id: RunId, mode: TurnMode) -> Self {
        Self {
            session_id,
            run_id,
            mode,
            idle_turn_timeout: DEFAULT_IDLE_TURN_TIMEOUT,
        }
    }

    /// Overrides the local grace period.
    #[must_use]
    pub const fn with_idle_turn_timeout(mut self, timeout: Duration) -> Self {
        self.idle_turn_timeout = timeout;
        self
    }
}

/// Classification of one L7 request, taken from its matched route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestActivity {
    /// Endpoint role. Only [`EndpointRole::Inference`] accrues inference wait.
    pub role: EndpointRole,
    /// Route's `counts_as_autonomous_activity`. Requests with `false`
    /// (heartbeats, model listings) never open a turn or reconcile a gap.
    pub counts_as_autonomous_activity: bool,
}

impl RequestActivity {
    /// A counted LLM inference request.
    pub const INFERENCE: Self = Self {
        role: EndpointRole::Inference,
        counts_as_autonomous_activity: true,
    };
    /// A counted non-LLM tool request.
    pub const TOOL: Self = Self {
        role: EndpointRole::Tool,
        counts_as_autonomous_activity: true,
    };
    /// An uncounted auxiliary or heartbeat request.
    pub const AUXILIARY: Self = Self {
        role: EndpointRole::Auxiliary,
        counts_as_autonomous_activity: false,
    };
}

/// Current state of the RFC-006 §6.2 state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TurnActivityState {
    /// Interactive session with no activity inside the grace period.
    WaitingForHuman,
    /// At least one counted inference request is open.
    AgentActiveLlm,
    /// Only counted non-inference requests are open.
    AgentActiveTool,
    /// No counted request is open, but the agent is presumed to be working
    /// locally. Headless sessions never leave this state while idle on L7.
    AgentActiveLocalGrace,
}

/// Point-in-time accounting totals.
///
/// Two identities always hold:
/// - `session_wall_ms == autonomous_wall_ms + human_idle_ms`
/// - `autonomous_wall_ms == proxy_overhead_ms + llm_inference_wait_ms + tool_and_local_exec_ms`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnActivitySnapshot {
    /// State at the time of the snapshot.
    pub state: TurnActivityState,
    /// Accounting method, as recorded in `summary.json`.
    pub source: AutonomousAccountingSource,
    /// Wall-clock time since the tracker was created.
    pub session_wall_ms: u64,
    /// Autonomous time (`autonomous_active_ms` in `summary.json`). Includes an
    /// open gap while it is inside the grace period, so it can drop when that
    /// gap later turns out to be idle.
    pub autonomous_wall_ms: u64,
    /// Autonomous time excluding any open gap. Never decreases, which makes it
    /// the value to enforce `max_autonomous_minutes` against.
    pub settled_autonomous_ms: u64,
    /// Time attributed to waiting for a human.
    pub human_idle_ms: u64,
    /// Union of open inference requests after upstream dispatch.
    pub llm_inference_wait_ms: u64,
    /// Autonomous time in neither of the other two buckets.
    pub tool_and_local_exec_ms: u64,
    /// Union of requests still in synchronous broker stages.
    pub proxy_overhead_ms: u64,
}

impl TurnActivitySnapshot {
    /// Builds the `summary.json` timing section, adding the per-request broker
    /// latency quantiles that only the broker can measure.
    #[must_use]
    pub const fn to_timing_summary(
        &self,
        proxy_pre_p50_us: u64,
        proxy_pre_p95_us: u64,
        proxy_pre_p99_us: u64,
    ) -> SessionTimingSummary {
        SessionTimingSummary {
            session_wall_ms: self.session_wall_ms,
            autonomous_active_ms: self.autonomous_wall_ms,
            human_idle_ms: self.human_idle_ms,
            autonomous_accounting_source: self.source,
            llm_inference_wait_ms: self.llm_inference_wait_ms,
            tool_and_local_exec_ms: self.tool_and_local_exec_ms,
            proxy_overhead_ms: self.proxy_overhead_ms,
            proxy_pre_p50_us,
            proxy_pre_p95_us,
            proxy_pre_p99_us,
        }
    }
}

/// Reasons a request cannot be admitted into turn accounting.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TurnActivityError {
    /// The session was already closed by [`TurnActivity::finish`].
    #[error("turn activity already finished")]
    Finished,
    /// The turn transition could not be queued for audit. The request must be
    /// rejected (`503`), as with any other fail-closed audit reservation.
    #[error("turn transition not auditable: {0}")]
    Audit(#[from] AuditError),
}

#[derive(Debug, Clone, Copy, Default)]
struct Buckets {
    total_ms: u64,
    proxy: Duration,
    llm: Duration,
}

impl Buckets {
    fn merge(&mut self, other: Self) {
        self.total_ms = self.total_ms.saturating_add(other.total_ms);
        self.proxy = self.proxy.saturating_add(other.proxy);
        self.llm = self.llm.saturating_add(other.llm);
    }
}

/// Interactive time since the last counted request or human submit.
#[derive(Debug, Clone, Copy, Default)]
struct Gap {
    buckets: Buckets,
    /// Start of the grace period. `None` before the first activity, because an
    /// interactive session starts out waiting for its human.
    grace_from: Option<Duration>,
    submitted: bool,
}

#[derive(Debug, Clone, Copy)]
struct Transition {
    kind: TurnTransitionKind,
    monotonic_ms: u64,
}

struct State {
    /// Latest session-relative reading; never moves backwards.
    now: Duration,
    settled: Buckets,
    gap: Gap,
    open_counted: usize,
    open_counted_inference: usize,
    open_proxy: usize,
    open_inference_upstream: usize,
    /// Transitions awaiting a free audit slot, oldest first.
    pending: VecDeque<Transition>,
    finished: Option<TurnActivitySnapshot>,
}

/// Turn-activity tracker shared by the broker, PTY proxy, and supervisor.
///
/// In interactive mode every transition is written to the audit sink in
/// order. Opening a turn fails if its transition cannot be queued. Turn ends
/// and human submits cannot be refused, so they wait in a small in-memory queue
/// that blocks new turns until it drains. Opening a turn can take two audit
/// slots at once, so the sink needs a capacity of at least 2. Headless sessions emit no
/// transitions: their autonomous time is the wall clock.
pub struct TurnActivity {
    config: TurnActivityConfig,
    clock: Arc<dyn Clock>,
    sink: Arc<dyn AuditSink>,
    origin: Duration,
    state: Mutex<State>,
}

impl fmt::Debug for TurnActivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnActivity")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TurnActivity {
    /// Starts the session timeline at the clock's current reading.
    #[must_use]
    pub fn new(
        config: TurnActivityConfig,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn AuditSink>,
    ) -> Arc<Self> {
        let origin = clock.now();
        Arc::new(Self {
            config,
            clock,
            sink,
            origin,
            state: Mutex::new(State {
                now: Duration::ZERO,
                settled: Buckets::default(),
                gap: Gap::default(),
                open_counted: 0,
                open_counted_inference: 0,
                open_proxy: 0,
                open_inference_upstream: 0,
                pending: VecDeque::new(),
                finished: None,
            }),
        })
    }

    /// Accounting label for `SessionStarted` and `summary.json`.
    #[must_use]
    pub const fn source(&self) -> AutonomousAccountingSource {
        match self.config.mode {
            TurnMode::Headless => AutonomousAccountingSource::HeadlessWall,
            TurnMode::Interactive => AutonomousAccountingSource::InteractiveL7Tty,
        }
    }

    /// Registers an L7 request, in the broker phase, until the span is dropped.
    ///
    /// A counted request settles any open gap first, so a caller enforcing
    /// `max_autonomous_minutes` should re-check
    /// [`TurnActivitySnapshot::settled_autonomous_ms`] after this returns.
    pub fn begin_request(
        self: &Arc<Self>,
        request: RequestActivity,
    ) -> Result<ActivitySpan, TurnActivityError> {
        let mut state = self.lock_advanced();
        if state.finished.is_some() {
            return Err(TurnActivityError::Finished);
        }
        if request.counts_as_autonomous_activity {
            if state.open_counted == 0 {
                self.open_turn(&mut state)?;
            }
            state.open_counted += 1;
            if request.role == EndpointRole::Inference {
                state.open_counted_inference += 1;
            }
        }
        state.open_proxy += 1;
        drop(state);
        Ok(ActivitySpan {
            activity: Arc::clone(self),
            request,
            upstream: false,
        })
    }

    /// Returns current totals.
    #[must_use]
    pub fn snapshot(&self) -> TurnActivitySnapshot {
        let state = self.lock_advanced();
        state.finished.unwrap_or_else(|| self.totals(&state))
    }

    /// Closes the timeline and returns the final totals. Idempotent.
    ///
    /// A gap past its grace period stays human idle: a session that ends while
    /// waiting for its human is never billed retroactively (RFC-006 §6.2).
    pub fn finish(&self) -> TurnActivitySnapshot {
        let mut state = self.lock_advanced();
        if let Some(done) = state.finished {
            return done;
        }
        let done = self.totals(&state);
        if state.open_counted > 0 {
            self.emit(&mut state, TurnTransitionKind::TurnEnd);
        }
        state.finished = Some(done);
        done
    }

    /// Writes transitions still queued after [`TurnActivity::finish`].
    ///
    /// Must complete before `SessionFinished` is recorded. An error means the
    /// log is missing transitions and the run must not be reported as clean.
    pub async fn flush_transitions(&self) -> Result<(), AuditError> {
        loop {
            let next = self.lock().pending.pop_front();
            let Some(transition) = next else {
                return Ok(());
            };
            self.sink.record_and_wait(self.event(transition)).await?;
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locks the state and accrues time up to the clock's current reading.
    fn lock_advanced(&self) -> MutexGuard<'_, State> {
        let mut state = self.lock();
        // Read the clock under the lock so readings are applied in lock order.
        let reading = self.clock.now().saturating_sub(self.origin);
        if state.finished.is_none() && reading > state.now {
            let elapsed = reading - state.now;
            let slice = Buckets {
                total_ms: as_ms(reading) - as_ms(state.now),
                proxy: if state.open_proxy > 0 {
                    elapsed
                } else {
                    Duration::ZERO
                },
                llm: if state.open_proxy == 0 && state.open_inference_upstream > 0 {
                    elapsed
                } else {
                    Duration::ZERO
                },
            };
            if self.config.mode == TurnMode::Headless || state.open_counted > 0 {
                state.settled.merge(slice);
            } else {
                state.gap.buckets.merge(slice);
            }
            state.now = reading;
        }
        state
    }

    /// Settles the open gap as autonomous and records the turn start.
    fn open_turn(&self, state: &mut State) -> Result<(), TurnActivityError> {
        if self.config.mode == TurnMode::Headless {
            return Ok(());
        }
        // Queue the audit records before touching the totals, so a refused
        // request leaves the accounting as it was.
        // Both slots are reserved up front so a retry cannot log a duplicate
        // reclassification.
        self.drain_pending(state)?;
        let reclassified =
            !state.gap.submitted && self.state_of(state) == TurnActivityState::WaitingForHuman;
        let reclassified_permit = if reclassified {
            Some(self.sink.reserve()?)
        } else {
            None
        };
        let start_permit = self.sink.reserve()?;
        let at = as_ms(state.now);
        if let Some(permit) = reclassified_permit {
            permit.commit(self.event(Transition {
                kind: TurnTransitionKind::GapReclassified,
                monotonic_ms: at,
            }));
        }
        start_permit.commit(self.event(Transition {
            kind: TurnTransitionKind::TurnStart,
            monotonic_ms: at,
        }));
        let gap = std::mem::take(&mut state.gap);
        state.settled.merge(gap.buckets);
        Ok(())
    }

    fn end_request(&self, request: RequestActivity, upstream: bool) {
        let mut state = self.lock_advanced();
        if state.finished.is_some() {
            return;
        }
        if upstream {
            if request.role == EndpointRole::Inference {
                state.open_inference_upstream -= 1;
            }
        } else {
            state.open_proxy -= 1;
        }
        if !request.counts_as_autonomous_activity {
            return;
        }
        if request.role == EndpointRole::Inference {
            state.open_counted_inference -= 1;
        }
        state.open_counted -= 1;
        if state.open_counted == 0 {
            state.gap = Gap {
                grace_from: Some(state.now),
                ..Gap::default()
            };
            self.emit(&mut state, TurnTransitionKind::TurnEnd);
        }
    }

    fn mark_upstream(&self, request: RequestActivity) {
        let mut state = self.lock_advanced();
        if state.finished.is_some() {
            return;
        }
        state.open_proxy -= 1;
        if request.role == EndpointRole::Inference {
            state.open_inference_upstream += 1;
        }
    }

    fn state_of(&self, state: &State) -> TurnActivityState {
        if state.open_counted_inference > 0 {
            return TurnActivityState::AgentActiveLlm;
        }
        if state.open_counted > 0 {
            return TurnActivityState::AgentActiveTool;
        }
        let in_grace = self.config.mode == TurnMode::Headless
            || state.gap.grace_from.is_some_and(
                |from| // On the logged millisecond timeline, or a replay could put the
                // whole gap on the other side of the boundary.
                as_ms(state.now).saturating_sub(as_ms(from))
                    < as_ms(self.config.idle_turn_timeout),
            );
        if in_grace {
            TurnActivityState::AgentActiveLocalGrace
        } else {
            TurnActivityState::WaitingForHuman
        }
    }

    fn totals(&self, state: &State) -> TurnActivitySnapshot {
        let current = self.state_of(state);
        let mut autonomous = state.settled;
        if current == TurnActivityState::AgentActiveLocalGrace {
            autonomous.merge(state.gap.buckets);
        }
        let session_wall_ms = as_ms(state.now);
        let autonomous_wall_ms = autonomous.total_ms;
        // The sub-buckets are finer grained than the millisecond total, so cap
        // them rather than let rounding push their sum past it.
        let proxy_overhead_ms = as_ms(autonomous.proxy).min(autonomous_wall_ms);
        let llm_inference_wait_ms =
            as_ms(autonomous.llm).min(autonomous_wall_ms - proxy_overhead_ms);
        TurnActivitySnapshot {
            state: current,
            source: self.source(),
            session_wall_ms,
            autonomous_wall_ms,
            settled_autonomous_ms: state.settled.total_ms,
            human_idle_ms: session_wall_ms.saturating_sub(autonomous_wall_ms),
            llm_inference_wait_ms,
            tool_and_local_exec_ms: autonomous_wall_ms - proxy_overhead_ms - llm_inference_wait_ms,
            proxy_overhead_ms,
        }
    }

    fn event(&self, transition: Transition) -> AuditEvent {
        AuditEvent {
            session_id: self.config.session_id.clone(),
            run_id: self.config.run_id.clone(),
            timestamp_ms: utc_timestamp_ms(),
            durability: Durability::PageCache,
            kind: AuditEventKind::TurnTransition {
                kind: transition.kind,
                monotonic_ms: transition.monotonic_ms,
            },
        }
    }

    /// Writes queued transitions, stopping at the first the sink cannot take.
    fn drain_pending(&self, state: &mut State) -> Result<(), AuditError> {
        while let Some(&transition) = state.pending.front() {
            self.sink.reserve()?.commit(self.event(transition));
            state.pending.pop_front();
        }
        Ok(())
    }

    /// Records a transition that cannot be refused, queueing it if the sink has
    /// no free slot.
    fn emit(&self, state: &mut State, kind: TurnTransitionKind) {
        if self.config.mode == TurnMode::Headless {
            return;
        }
        let transition = Transition {
            kind,
            monotonic_ms: as_ms(state.now),
        };
        // Only the last of several consecutive submits affects the accounting,
        // so collapsing them bounds the queue while someone leans on Enter.
        match state.pending.back_mut() {
            Some(last)
                if last.kind == TurnTransitionKind::HumanSubmit
                    && kind == TurnTransitionKind::HumanSubmit =>
            {
                *last = transition;
            }
            _ => state.pending.push_back(transition),
        }
        // Anything left over blocks the next turn and is written by
        // `flush_transitions` at shutdown. A sink panic must not escape either:
        // spans emit from `drop`, where it could abort the process.
        let _ = catch_unwind(AssertUnwindSafe(|| self.drain_pending(state)));
    }
}

impl TurnActivityObserver for TurnActivity {
    fn on_human_submit(&self) {
        if self.config.mode == TurnMode::Headless {
            return;
        }
        let mut state = self.lock_advanced();
        if state.finished.is_some() {
            return;
        }
        if state.open_counted == 0 {
            // Everything before the submit was spent waiting for it.
            state.gap = Gap {
                buckets: Buckets::default(),
                grace_from: Some(state.now),
                submitted: true,
            };
        }
        self.emit(&mut state, TurnTransitionKind::HumanSubmit);
    }
}

/// Guard for one open L7 request. Dropping it, on any path, closes the request.
#[must_use = "dropping the span immediately ends the request"]
pub struct ActivitySpan {
    activity: Arc<TurnActivity>,
    request: RequestActivity,
    upstream: bool,
}

impl ActivitySpan {
    /// Marks the end of the synchronous broker stages (`t_send_upstream`).
    /// Inference requests accrue `llm_inference_wait_ms` from here. Idempotent.
    pub fn upstream_dispatched(&mut self) {
        if !self.upstream {
            self.upstream = true;
            self.activity.mark_upstream(self.request);
        }
    }
}

impl fmt::Debug for ActivitySpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivitySpan")
            .field("request", &self.request)
            .field("upstream", &self.upstream)
            .finish_non_exhaustive()
    }
}

impl Drop for ActivitySpan {
    fn drop(&mut self) {
        self.activity.end_request(self.request, self.upstream);
    }
}

fn as_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
