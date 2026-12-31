//! Multi-dimensional non-refilling budget state machine, affine
//! [`CallReservation`] `5xx` refund semantics, and bounded concurrent
//! [`RetryTracker`] (RFC-004 §4.1–§4.3; RFC-006 §4.1, §8.1).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bulkhead_core::{
    BudgetBreach, BudgetDimension, BudgetScope, BudgetSummary, Decision, EndpointRole,
    ExhaustionMode, HttpMethod, PolicyError, PolicyMode, TokenUsage, TrafficClass,
};

use crate::schema::{AccountingConfig, BudgetLimitConfig, BudgetsConfig, TokenEnforcement};

/// Default bounded capacity of [`RetryTracker`]'s recent-rejection LRU set.
pub const DEFAULT_RETRY_TRACKER_CAPACITY: usize = 64;

const TRAFFIC_CLASSES: [TrafficClass; 6] = [
    TrafficClass::Llm,
    TrafficClass::Scm,
    TrafficClass::Cloud,
    TrafficClass::Registry,
    TrafficClass::Internal,
    TrafficClass::Unknown,
];

const fn class_index(class: TrafficClass) -> usize {
    match class {
        TrafficClass::Llm => 0,
        TrafficClass::Scm => 1,
        TrafficClass::Cloud => 2,
        TrafficClass::Registry => 3,
        TrafficClass::Internal => 4,
        TrafficClass::Unknown => 5,
    }
}

fn scope_prefix(scope: BudgetScope) -> &'static str {
    match scope {
        BudgetScope::Global => "global",
        BudgetScope::Class(cls) => cls.as_str(),
    }
}

// ---------------------------------------------------------------------------
// Bounded concurrent RetryTracker (RFC-004 §4.3, OQ-10)
// ---------------------------------------------------------------------------

/// Normalized key identifying a rejected request for SDK retry-amplification
/// detection (`(host, method, normalized_path)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RetryKey {
    /// Canonical lowercase destination host.
    pub host: String,
    /// Canonical HTTP method.
    pub method: HttpMethod,
    /// Canonical normalized request path.
    pub path: String,
}

impl RetryKey {
    /// Constructs a [`RetryKey`] with canonical lowercase host.
    #[must_use]
    pub fn new(
        host: impl AsRef<str>,
        method: HttpMethod,
        normalized_path: impl Into<String>,
    ) -> Self {
        let lower = host.as_ref().to_ascii_lowercase();
        let canonical = lower.strip_suffix('.').unwrap_or(&lower).to_owned();
        Self {
            host: canonical,
            method,
            path: normalized_path.into(),
        }
    }
}

/// Thread-safe, bounded-memory LRU recent-rejection tracker that accurately
/// counts interleaved concurrent SDK retries (`A, B, A, B`) without unbounded
/// memory growth (RFC-004 §4.3, OQ-10).
#[derive(Debug)]
pub struct RetryTracker {
    capacity: usize,
    recent: Mutex<VecDeque<RetryKey>>,
    amplification_count: AtomicU64,
}

impl Default for RetryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RetryTracker {
    /// Creates a [`RetryTracker`] with [`DEFAULT_RETRY_TRACKER_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_RETRY_TRACKER_CAPACITY)
    }

    /// Creates a [`RetryTracker`] with the specified bounded capacity (clamped
    /// to at least `1`).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            recent: Mutex::new(VecDeque::with_capacity(cap)),
            amplification_count: AtomicU64::new(0),
        }
    }

    /// Records a budget-rejected request key.
    ///
    /// Returns `true` if `key` was already present in the bounded recent set
    /// (incrementing [`RetryTracker::amplification_count`]), or `false` on the
    /// first observed rejection for `key`.
    pub fn record_rejection(&self, key: RetryKey) -> bool {
        let mut guard = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(pos) = guard.iter().position(|existing| existing == &key) {
            let entry = guard.remove(pos).expect("position validated within deque");
            guard.push_back(entry);
            BudgetState::saturating_add(&self.amplification_count, 1);
            return true;
        }

        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(key);
        false
    }

    /// Returns the cumulative count of detected retry amplifications.
    #[must_use]
    pub fn amplification_count(&self) -> u64 {
        self.amplification_count.load(Ordering::Acquire)
    }

    /// Returns the current number of distinct keys held in the bounded window.
    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns the maximum number of distinct keys retained.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

// ---------------------------------------------------------------------------
// Internal shared atomic budget state
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ClassCounters {
    admitted_calls: AtomicU64,
    budget_rejected_calls: AtomicU64,
    would_exceed_budget_calls: AtomicU64,
    upstream_5xx_refunded_calls: AtomicU64,
    egress_bytes: AtomicU64,
}

#[derive(Debug)]
struct BudgetState {
    budgets: BudgetsConfig,
    accounting: AccountingConfig,
    classes: [ClassCounters; 6],
    global_admitted_calls: AtomicU64,
    global_egress_bytes: AtomicU64,
    llm_auxiliary_calls: AtomicU64,
    // Raw canonical token counters (RFC-006 §5.1).
    raw_input_tokens: AtomicU64,
    raw_output_tokens: AtomicU64,
    raw_cache_read_tokens: AtomicU64,
    raw_cache_write_tokens: AtomicU64,
    raw_reasoning_tokens: AtomicU64,
    // Budget-chargeable token counters (RFC-006 §4.1).
    charged_input_tokens: AtomicU64,
    charged_output_tokens: AtomicU64,
    charged_total_tokens: AtomicU64,
    token_overshoot: AtomicU64,
    // Autonomous duration in exact milliseconds.
    autonomous_active_ms: AtomicU64,
    // Serializes call reservation & refund whenever `global.max_calls` is active,
    // preventing TOCTOU overshoot across mixed capped/uncapped classes and
    // preventing partial-refund races.
    global_call_lock: Mutex<()>,
    // Recorded breach sets for `BudgetSummary`.
    breached: Mutex<BTreeSet<BudgetBreach>>,
    would_breach: Mutex<BTreeSet<BudgetBreach>>,
    retry_tracker: RetryTracker,
}

impl BudgetState {
    fn class_counters(&self, class: TrafficClass) -> &ClassCounters {
        &self.classes[class_index(class)]
    }

    fn has_global_call_cap(&self) -> bool {
        self.budgets
            .get(BudgetScope::Global)
            .and_then(|l| l.max_calls)
            .is_some()
    }

    fn record_breaches(&self, mode: PolicyMode, hits: &[CapHit]) {
        if hits.is_empty() {
            return;
        }
        let target = match mode {
            PolicyMode::Enforce => &self.breached,
            PolicyMode::Audit => &self.would_breach,
        };
        let mut guard = target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for hit in hits {
            guard.insert(BudgetBreach {
                scope: hit.scope,
                dimension: hit.dimension,
            });
        }
    }

    /// Overflow-safe saturating atomic addition returning the new value.
    fn saturating_add(counter: &AtomicU64, delta: u64) -> u64 {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(delta);
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return next,
                Err(observed) => cur = observed,
            }
        }
    }

    fn saturating_decrement(counter: &AtomicU64) {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }

    fn try_reserve_single(counter: &AtomicU64, limit: u64) -> bool {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return false;
            }
            let Some(next) = cur.checked_add(1) else {
                return false;
            };
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Affine (move-only, non-Clone, non-Copy) CallReservation (RFC-006 §4.1)
// ---------------------------------------------------------------------------

/// Move-only affine reservation ticket for an admitted L7 call.
///
/// Intentionally does **not** implement `Clone` or `Copy` so double-refunds
/// are impossible at compile time (RFC-006 §4.1):
/// - Call [`CallReservation::commit`] on upstream `2xx`/`3xx`/`4xx` (or
///   mid-stream error after response headers).
/// - Call [`CallReservation::refund_on_upstream_5xx`] or
///   [`CallReservation::refund_on_transport_error`] on upstream `500..=599`
///   (including Anthropic `529`) or pre-response transport errors; refunds when
///   `accounting.charge_on_upstream_5xx == false`.
/// - Dropping without settling retains the charge (conservative fail-closed
///   accounting on revocation or client disconnect).
#[derive(Debug)]
pub struct CallReservation {
    state: Arc<BudgetState>,
    traffic_class: TrafficClass,
    charged_class: bool,
    charged_global: bool,
    settled: bool,
}

impl CallReservation {
    fn unbilled(state: Arc<BudgetState>, traffic_class: TrafficClass) -> Self {
        Self {
            state,
            traffic_class,
            charged_class: false,
            charged_global: false,
            settled: true,
        }
    }

    fn billed(
        state: Arc<BudgetState>,
        traffic_class: TrafficClass,
        charged_class: bool,
        charged_global: bool,
    ) -> Self {
        Self {
            state,
            traffic_class,
            charged_class,
            charged_global,
            settled: false,
        }
    }

    /// Returns the logical [`TrafficClass`] associated with this reservation.
    #[must_use]
    pub const fn traffic_class(&self) -> TrafficClass {
        self.traffic_class
    }

    /// Returns `true` if this reservation consumed a billable call slot.
    #[must_use]
    pub const fn is_billed(&self) -> bool {
        self.charged_class || self.charged_global
    }

    /// Commits the reserved call slot (upstream accepted the request).
    pub fn commit(mut self) {
        self.settled = true;
    }

    /// Refunds the reserved call slot after an upstream `5xx` status if
    /// `accounting.charge_on_upstream_5xx == false` and this call was billed.
    ///
    /// Returns `true` if a refund was applied, or `false` if the charge was
    /// retained (or the call was unbilled auxiliary).
    pub fn refund_on_upstream_5xx(mut self) -> bool {
        self.settled = true;
        if !self.is_billed() || self.state.accounting.charge_on_upstream_5xx {
            return false;
        }
        // Hold `global_call_lock` when `global.max_calls` is configured so
        // class and global counters decrement atomically with respect to
        // concurrent reservations.
        let _guard = if self.state.has_global_call_cap() {
            Some(
                self.state
                    .global_call_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        } else {
            None
        };
        if self.charged_class {
            BudgetState::saturating_decrement(
                &self.state.class_counters(self.traffic_class).admitted_calls,
            );
        }
        if self.charged_global {
            BudgetState::saturating_decrement(&self.state.global_admitted_calls);
        }
        drop(_guard);
        BudgetState::saturating_add(
            &self
                .state
                .class_counters(self.traffic_class)
                .upstream_5xx_refunded_calls,
            1,
        );
        true
    }

    /// Refunds the reserved call slot after a pre-response transport error
    /// (DNS/connect/TLS failure before upstream processed the request) using
    /// the same `charge_on_upstream_5xx` policy knob (RFC-006 §4.1 #3).
    pub fn refund_on_transport_error(self) -> bool {
        self.refund_on_upstream_5xx()
    }

    /// Settles this reservation according to RFC-006 §4.1 #3 rules:
    /// - `!headers_received` or `status_code` in `500..=599` -> refund if
    ///   `charge_on_upstream_5xx == false`.
    /// - Otherwise (`2xx`/`3xx`/`4xx`, or mid-stream failure after response
    ///   headers) -> commit.
    pub fn settle_for_status(self, status_code: u16, headers_received: bool) -> bool {
        if !headers_received || (500..=599).contains(&status_code) {
            self.refund_on_upstream_5xx()
        } else {
            self.commit();
            false
        }
    }
}

impl Drop for CallReservation {
    fn drop(&mut self) {
        // Conservative fail-closed accounting (RFC-006 §4.1 #3): dropping
        // without explicit refund retains the charge.
        let _ = self.settled;
    }
}

// ---------------------------------------------------------------------------
// Budget evaluation request & outcome types
// ---------------------------------------------------------------------------

/// Input metadata for a Stage 5 budget admission check.
#[derive(Debug, Clone, Copy)]
pub struct BudgetCheckRequest<'a> {
    /// Logical traffic class assigned by policy.
    pub traffic_class: TrafficClass,
    /// Semantic endpoint role (`inference`, `auxiliary`, or `tool`).
    pub endpoint_role: Option<EndpointRole>,
    /// Canonical lowercase destination host.
    pub host: &'a str,
    /// Canonical HTTP method.
    pub method: &'a HttpMethod,
    /// Canonical normalized request path.
    pub normalized_path: &'a str,
    /// Declared request `Content-Length`, if known.
    pub content_length: Option<u64>,
    /// Effective session enforcement mode (`audit` or `enforce`).
    pub mode: PolicyMode,
}

/// Result of a Stage 5 budget check and call reservation.
#[derive(Debug)]
pub enum BudgetOutcome {
    /// Request admitted within all configured caps.
    Admitted(CallReservation),
    /// Shadow-mode (`mode = "audit"`) cap breach: request continues with a
    /// live [`CallReservation`] for accurate shadow usage & `5xx` accounting.
    WouldExceed {
        /// Scope that would have exhausted in `enforce` mode.
        scope: BudgetScope,
        /// Dimension that would have exhausted in `enforce` mode.
        dimension: BudgetDimension,
        /// Live reservation ticket for shadow telemetry.
        reservation: CallReservation,
    },
    /// Enforce-mode cap exhaustion (`soft_deny_403`, `soft_deny_429`, or
    /// `hard_stop`).
    Rejected(Decision),
}

#[derive(Debug, Clone, Copy)]
struct CapHit {
    scope: BudgetScope,
    dimension: BudgetDimension,
    exhaustion: ExhaustionMode,
}

// ---------------------------------------------------------------------------
// Multi-dimensional BudgetManager
// ---------------------------------------------------------------------------

/// Thread-safe multi-dimensional non-refilling budget state machine
/// (`calls`, LLM `tokens`, `autonomous_minutes`, and `egress_bytes`).
#[derive(Debug, Clone)]
pub struct BudgetManager {
    state: Arc<BudgetState>,
}

impl BudgetManager {
    /// Creates a new [`BudgetManager`] from validated `[budgets]` and
    /// `[accounting]` policy sections.
    #[must_use]
    pub fn new(budgets: BudgetsConfig, accounting: AccountingConfig) -> Self {
        Self::with_retry_capacity(budgets, accounting, DEFAULT_RETRY_TRACKER_CAPACITY)
    }

    /// Creates a new [`BudgetManager`] with a custom [`RetryTracker`] window
    /// capacity.
    #[must_use]
    pub fn with_retry_capacity(
        budgets: BudgetsConfig,
        accounting: AccountingConfig,
        retry_capacity: usize,
    ) -> Self {
        Self {
            state: Arc::new(BudgetState {
                budgets,
                accounting,
                classes: std::array::from_fn(|_| ClassCounters::default()),
                global_admitted_calls: AtomicU64::new(0),
                global_egress_bytes: AtomicU64::new(0),
                llm_auxiliary_calls: AtomicU64::new(0),
                raw_input_tokens: AtomicU64::new(0),
                raw_output_tokens: AtomicU64::new(0),
                raw_cache_read_tokens: AtomicU64::new(0),
                raw_cache_write_tokens: AtomicU64::new(0),
                raw_reasoning_tokens: AtomicU64::new(0),
                charged_input_tokens: AtomicU64::new(0),
                charged_output_tokens: AtomicU64::new(0),
                charged_total_tokens: AtomicU64::new(0),
                token_overshoot: AtomicU64::new(0),
                autonomous_active_ms: AtomicU64::new(0),
                global_call_lock: Mutex::new(()),
                breached: Mutex::new(BTreeSet::new()),
                would_breach: Mutex::new(BTreeSet::new()),
                retry_tracker: RetryTracker::with_capacity(retry_capacity),
            }),
        }
    }

    /// Executes Stage 5 multi-dimensional budget checking and atomic call
    /// reservation.
    #[must_use]
    pub fn check_and_reserve(&self, req: &BudgetCheckRequest<'_>) -> BudgetOutcome {
        let is_auxiliary_exempt = req.traffic_class == TrafficClass::Llm
            && req.endpoint_role == Some(EndpointRole::Auxiliary)
            && !self.state.accounting.count_auxiliary_llm_calls;

        // 1. Collect all pre-existing non-call cap hits (autonomous minutes,
        // LLM tokens, egress bytes).
        let mut hits = self.collect_non_call_hits(req, is_auxiliary_exempt);

        // 2. If non-call caps are already breached:
        if !hits.is_empty() {
            return self.handle_non_call_hits(req, is_auxiliary_exempt, hits);
        }

        // 3. Auxiliary LLM calls skip call caps when `count_auxiliary_llm_calls = false`.
        if is_auxiliary_exempt {
            BudgetState::saturating_add(&self.state.llm_auxiliary_calls, 1);
            return BudgetOutcome::Admitted(CallReservation::unbilled(
                Arc::clone(&self.state),
                req.traffic_class,
            ));
        }

        // 4. Atomic non-refilling call slot reservation across `<class>` and `global`.
        self.reserve_call_slots(req, &mut hits)
    }

    /// Records passively extracted canonical LLM token usage after (or during)
    /// an inference response.
    ///
    /// Returns `Ok(Some(Decision))` when a configured token cap is crossed
    /// (in `enforce` or `audit` mode), or `Ok(None)` when within limits.
    pub fn record_token_usage(
        &self,
        usage: &TokenUsage,
        mode: PolicyMode,
    ) -> Result<Option<Decision>, PolicyError> {
        usage
            .validate()
            .map_err(|err| PolicyError::EvaluationFailed(err.to_string()))?;

        let chargeable_in = usage.chargeable_input_tokens(
            self.state.accounting.include_cache_read_in_budget,
            self.state.accounting.include_cache_write_in_budget,
        );
        let chargeable_out = usage.output_tokens;
        let chargeable_total = chargeable_in.saturating_add(chargeable_out);

        BudgetState::saturating_add(&self.state.raw_input_tokens, usage.input_tokens);
        BudgetState::saturating_add(&self.state.raw_output_tokens, usage.output_tokens);
        BudgetState::saturating_add(&self.state.raw_cache_read_tokens, usage.cache_read_tokens);
        BudgetState::saturating_add(&self.state.raw_cache_write_tokens, usage.cache_write_tokens);
        BudgetState::saturating_add(&self.state.raw_reasoning_tokens, usage.reasoning_tokens);

        let new_in = BudgetState::saturating_add(&self.state.charged_input_tokens, chargeable_in);
        let new_out =
            BudgetState::saturating_add(&self.state.charged_output_tokens, chargeable_out);
        let new_total =
            BudgetState::saturating_add(&self.state.charged_total_tokens, chargeable_total);

        let strict_gte =
            self.state.accounting.token_enforcement == TokenEnforcement::MidStreamCutoff;
        let mut hits = Vec::new();

        for scope in [BudgetScope::Global, BudgetScope::Class(TrafficClass::Llm)] {
            let Some(limit) = self.state.budgets.get(scope) else {
                continue;
            };
            if let Some(max_in) = limit.max_input_tokens {
                let over = new_in.saturating_sub(max_in);
                if over > 0 {
                    self.state.token_overshoot.fetch_max(over, Ordering::AcqRel);
                }
                if over > 0 || (strict_gte && new_in >= max_in) {
                    hits.push(CapHit {
                        scope,
                        dimension: BudgetDimension::InputTokens,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
            if let Some(max_out) = limit.max_output_tokens {
                let over = new_out.saturating_sub(max_out);
                if over > 0 {
                    self.state.token_overshoot.fetch_max(over, Ordering::AcqRel);
                }
                if over > 0 || (strict_gte && new_out >= max_out) {
                    hits.push(CapHit {
                        scope,
                        dimension: BudgetDimension::OutputTokens,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
            if let Some(max_tot) = limit.max_total_tokens {
                let over = new_total.saturating_sub(max_tot);
                if over > 0 {
                    self.state.token_overshoot.fetch_max(over, Ordering::AcqRel);
                }
                if over > 0 || (strict_gte && new_total >= max_tot) {
                    hits.push(CapHit {
                        scope,
                        dimension: BudgetDimension::TotalTokens,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
        }

        let Some(hit) = select_highest_priority_hit(&hits) else {
            return Ok(None);
        };
        self.state.record_breaches(mode, &hits);
        Ok(Some(hit_to_decision(hit, mode)))
    }

    /// Records metered outbound request body bytes for `class` (and `global`).
    ///
    /// Returns `Some(Decision)` when an egress byte cap is exceeded.
    pub fn record_egress_bytes(
        &self,
        class: TrafficClass,
        bytes: u64,
        mode: PolicyMode,
    ) -> Option<Decision> {
        let new_class =
            BudgetState::saturating_add(&self.state.class_counters(class).egress_bytes, bytes);
        let new_global = BudgetState::saturating_add(&self.state.global_egress_bytes, bytes);

        let mut hits = Vec::new();
        if let Some(limit) = self.state.budgets.get(BudgetScope::Global) {
            if let Some(max_b) = limit.max_egress_bytes {
                if new_global > max_b {
                    hits.push(CapHit {
                        scope: BudgetScope::Global,
                        dimension: BudgetDimension::EgressBytes,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
        }
        if let Some(limit) = self.state.budgets.get(BudgetScope::Class(class)) {
            if let Some(max_b) = limit.max_egress_bytes {
                if new_class > max_b {
                    hits.push(CapHit {
                        scope: BudgetScope::Class(class),
                        dimension: BudgetDimension::EgressBytes,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
        }

        let hit = select_highest_priority_hit(&hits)?;
        self.state.record_breaches(mode, &hits);
        Some(hit_to_decision(hit, mode))
    }

    /// Updates cumulative `autonomous_active_ms` monotonically and checks all
    /// configured `max_autonomous_minutes` caps across global and class scopes.
    ///
    /// Returns `Some(Decision)` when an autonomous-minute cap is reached.
    pub fn record_autonomous_ms(&self, elapsed_ms: u64, mode: PolicyMode) -> Option<Decision> {
        let prev = self
            .state
            .autonomous_active_ms
            .fetch_max(elapsed_ms, Ordering::AcqRel);
        let current = prev.max(elapsed_ms);

        let mut hits = Vec::new();
        for (&scope, limit) in &self.state.budgets.scopes {
            if let Some(max_ms) = limit.max_autonomous_ms {
                if current >= max_ms {
                    hits.push(CapHit {
                        scope,
                        dimension: BudgetDimension::AutonomousMinutes,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
        }

        let hit = select_highest_priority_hit(&hits)?;
        self.state.record_breaches(mode, &hits);
        Some(hit_to_decision(hit, mode))
    }

    /// Returns a reference to the bounded concurrent [`RetryTracker`].
    #[must_use]
    pub fn retry_tracker(&self) -> &RetryTracker {
        &self.state.retry_tracker
    }

    /// Returns admitted calls currently charged to `class`.
    #[must_use]
    pub fn admitted_calls(&self, class: TrafficClass) -> u64 {
        self.state
            .class_counters(class)
            .admitted_calls
            .load(Ordering::Acquire)
    }

    /// Returns aggregate admitted calls currently charged globally.
    #[must_use]
    pub fn global_admitted_calls(&self) -> u64 {
        self.state.global_admitted_calls.load(Ordering::Acquire)
    }

    /// Returns budget-rejected calls for `class` in `enforce` mode.
    #[must_use]
    pub fn budget_rejected_calls(&self, class: TrafficClass) -> u64 {
        self.state
            .class_counters(class)
            .budget_rejected_calls
            .load(Ordering::Acquire)
    }

    /// Returns shadow would-exceed calls for `class` in `audit` mode.
    #[must_use]
    pub fn would_exceed_budget_calls(&self, class: TrafficClass) -> u64 {
        self.state
            .class_counters(class)
            .would_exceed_budget_calls
            .load(Ordering::Acquire)
    }

    /// Returns calls refunded due to upstream `5xx` or pre-response transport
    /// failures for `class`.
    #[must_use]
    pub fn upstream_5xx_refunded_calls(&self, class: TrafficClass) -> u64 {
        self.state
            .class_counters(class)
            .upstream_5xx_refunded_calls
            .load(Ordering::Acquire)
    }

    /// Returns auxiliary LLM calls exempted from call budgets.
    #[must_use]
    pub fn llm_auxiliary_calls(&self) -> u64 {
        self.state.llm_auxiliary_calls.load(Ordering::Acquire)
    }

    /// Returns metered egress bytes for `class`.
    #[must_use]
    pub fn egress_bytes(&self, class: TrafficClass) -> u64 {
        self.state
            .class_counters(class)
            .egress_bytes
            .load(Ordering::Acquire)
    }

    /// Returns aggregate global metered egress bytes.
    #[must_use]
    pub fn global_egress_bytes(&self) -> u64 {
        self.state.global_egress_bytes.load(Ordering::Acquire)
    }

    /// Returns canonical raw input tokens recorded so far (inclusive of cache).
    #[must_use]
    pub fn raw_input_tokens(&self) -> u64 {
        self.state.raw_input_tokens.load(Ordering::Acquire)
    }

    /// Returns canonical raw output tokens recorded so far (inclusive of reasoning).
    #[must_use]
    pub fn raw_output_tokens(&self) -> u64 {
        self.state.raw_output_tokens.load(Ordering::Acquire)
    }

    /// Returns canonical raw cache-read prompt tokens recorded so far.
    #[must_use]
    pub fn raw_cache_read_tokens(&self) -> u64 {
        self.state.raw_cache_read_tokens.load(Ordering::Acquire)
    }

    /// Returns canonical raw cache-write prompt tokens recorded so far.
    #[must_use]
    pub fn raw_cache_write_tokens(&self) -> u64 {
        self.state.raw_cache_write_tokens.load(Ordering::Acquire)
    }

    /// Returns canonical raw reasoning output tokens recorded so far.
    #[must_use]
    pub fn raw_reasoning_tokens(&self) -> u64 {
        self.state.raw_reasoning_tokens.load(Ordering::Acquire)
    }

    /// Returns budget-chargeable input tokens recorded so far.
    #[must_use]
    pub fn charged_input_tokens(&self) -> u64 {
        self.state.charged_input_tokens.load(Ordering::Acquire)
    }

    /// Returns budget-chargeable output tokens recorded so far.
    #[must_use]
    pub fn charged_output_tokens(&self) -> u64 {
        self.state.charged_output_tokens.load(Ordering::Acquire)
    }

    /// Returns budget-chargeable total tokens recorded so far.
    #[must_use]
    pub fn charged_total_tokens(&self) -> u64 {
        self.state.charged_total_tokens.load(Ordering::Acquire)
    }

    /// Returns cumulative autonomous active milliseconds recorded so far.
    #[must_use]
    pub fn autonomous_active_ms(&self) -> u64 {
        self.state.autonomous_active_ms.load(Ordering::Acquire)
    }

    /// Exports a canonical [`BudgetSummary`] for `summary.json` (RFC-006 §8.1).
    #[must_use]
    pub fn summary(&self) -> BudgetSummary {
        let mut configured = BTreeMap::new();
        let mut remaining = BTreeMap::new();

        for (&scope, limit) in &self.state.budgets.scopes {
            let prefix = scope_prefix(scope);
            let calls_used = match scope {
                BudgetScope::Global => self.global_admitted_calls(),
                BudgetScope::Class(c) => self.admitted_calls(c),
            };
            let egress_used = match scope {
                BudgetScope::Global => self.global_egress_bytes(),
                BudgetScope::Class(c) => self.egress_bytes(c),
            };
            let auto_used = self.autonomous_active_ms();

            if let Some(cap) = limit.max_calls {
                let key = format!("{prefix}.calls");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(calls_used));
            }
            if let Some(cap) = limit.max_input_tokens {
                let key = format!("{prefix}.input_tokens");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(self.charged_input_tokens()));
            }
            if let Some(cap) = limit.max_output_tokens {
                let key = format!("{prefix}.output_tokens");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(self.charged_output_tokens()));
            }
            if let Some(cap) = limit.max_total_tokens {
                let key = format!("{prefix}.total_tokens");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(self.charged_total_tokens()));
            }
            if let Some(cap) = limit.max_autonomous_ms {
                let key = format!("{prefix}.autonomous_ms");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(auto_used));
            }
            if let Some(cap) = limit.max_egress_bytes {
                let key = format!("{prefix}.egress_bytes");
                configured.insert(key.clone(), cap);
                remaining.insert(key, cap.saturating_sub(egress_used));
            }
        }

        let breached: Vec<BudgetBreach> = self
            .state
            .breached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect();
        let would_breach: Vec<BudgetBreach> = self
            .state
            .would_breach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect();

        debug_assert_eq!(TRAFFIC_CLASSES.len(), self.state.classes.len());

        BudgetSummary {
            configured,
            remaining,
            token_overshoot: self.state.token_overshoot.load(Ordering::Acquire),
            breached,
            would_breach,
        }
    }

    fn collect_non_call_hits(
        &self,
        req: &BudgetCheckRequest<'_>,
        is_auxiliary_exempt: bool,
    ) -> Vec<CapHit> {
        let mut hits = Vec::new();
        let auto_ms = self.autonomous_active_ms();

        // Autonomous minutes (global + class if configured).
        for scope in [BudgetScope::Global, BudgetScope::Class(req.traffic_class)] {
            if let Some(limit) = self.state.budgets.get(scope) {
                if let Some(max_ms) = limit.max_autonomous_ms {
                    if auto_ms >= max_ms {
                        hits.push(CapHit {
                            scope,
                            dimension: BudgetDimension::AutonomousMinutes,
                            exhaustion: limit.on_exhausted,
                        });
                    }
                }
            }
        }

        // LLM tokens (next_request enforcement on billable LLM calls).
        if req.traffic_class == TrafficClass::Llm && !is_auxiliary_exempt {
            let used_in = self.charged_input_tokens();
            let used_out = self.charged_output_tokens();
            let used_tot = self.charged_total_tokens();

            for scope in [BudgetScope::Global, BudgetScope::Class(TrafficClass::Llm)] {
                if let Some(limit) = self.state.budgets.get(scope) {
                    if let Some(max_in) = limit.max_input_tokens {
                        if used_in >= max_in {
                            hits.push(CapHit {
                                scope,
                                dimension: BudgetDimension::InputTokens,
                                exhaustion: limit.on_exhausted,
                            });
                        }
                    }
                    if let Some(max_out) = limit.max_output_tokens {
                        if used_out >= max_out {
                            hits.push(CapHit {
                                scope,
                                dimension: BudgetDimension::OutputTokens,
                                exhaustion: limit.on_exhausted,
                            });
                        }
                    }
                    if let Some(max_tot) = limit.max_total_tokens {
                        if used_tot >= max_tot {
                            hits.push(CapHit {
                                scope,
                                dimension: BudgetDimension::TotalTokens,
                                exhaustion: limit.on_exhausted,
                            });
                        }
                    }
                }
            }
        }

        // Egress bytes (pre-flight check using declared Content-Length when known).
        let incoming = req.content_length.unwrap_or(0);
        let check_egress =
            |limit: &BudgetLimitConfig, used: u64, scope: BudgetScope, hits: &mut Vec<CapHit>| {
                if let Some(max_b) = limit.max_egress_bytes {
                    let exceeded = if incoming > 0 {
                        incoming > max_b.saturating_sub(used)
                    } else {
                        used >= max_b
                    };
                    if exceeded {
                        hits.push(CapHit {
                            scope,
                            dimension: BudgetDimension::EgressBytes,
                            exhaustion: limit.on_exhausted,
                        });
                    }
                }
            };
        if let Some(limit) = self.state.budgets.get(BudgetScope::Global) {
            check_egress(
                limit,
                self.global_egress_bytes(),
                BudgetScope::Global,
                &mut hits,
            );
        }
        if let Some(limit) = self
            .state
            .budgets
            .get(BudgetScope::Class(req.traffic_class))
        {
            check_egress(
                limit,
                self.egress_bytes(req.traffic_class),
                BudgetScope::Class(req.traffic_class),
                &mut hits,
            );
        }

        hits
    }

    fn handle_non_call_hits(
        &self,
        req: &BudgetCheckRequest<'_>,
        is_auxiliary_exempt: bool,
        mut hits: Vec<CapHit>,
    ) -> BudgetOutcome {
        let class_scope = BudgetScope::Class(req.traffic_class);
        let class_limit = self.state.budgets.get(class_scope);
        let global_limit = self.state.budgets.get(BudgetScope::Global);
        let class_counters = self.state.class_counters(req.traffic_class);

        match req.mode {
            PolicyMode::Enforce => {
                // Also inspect already-exhausted call caps so a `HardStop` call cap
                // cannot be masked by a soft non-call denial (e.g. SoftDeny403 tokens),
                // and all breached dimensions are recorded in `BudgetSummary`.
                if !is_auxiliary_exempt {
                    if let Some(limit) = global_limit {
                        if let Some(cap) = limit.max_calls {
                            if self.global_admitted_calls() >= cap {
                                hits.push(CapHit {
                                    scope: BudgetScope::Global,
                                    dimension: BudgetDimension::Calls,
                                    exhaustion: limit.on_exhausted,
                                });
                            }
                        }
                    }
                    if let Some(limit) = class_limit {
                        if let Some(cap) = limit.max_calls {
                            if self.admitted_calls(req.traffic_class) >= cap {
                                hits.push(CapHit {
                                    scope: class_scope,
                                    dimension: BudgetDimension::Calls,
                                    exhaustion: limit.on_exhausted,
                                });
                            }
                        }
                    }
                }

                let winner = select_highest_priority_hit(&hits).expect("hits is non-empty");
                self.state.record_breaches(PolicyMode::Enforce, &hits);
                BudgetState::saturating_add(&class_counters.budget_rejected_calls, 1);
                self.state.retry_tracker.record_rejection(RetryKey::new(
                    req.host,
                    req.method.clone(),
                    req.normalized_path,
                ));
                BudgetOutcome::Rejected(Decision::BudgetExceeded {
                    scope: winner.scope,
                    dimension: winner.dimension,
                    exhaustion: winner.exhaustion,
                })
            }
            PolicyMode::Audit => {
                let reservation = if is_auxiliary_exempt {
                    BudgetState::saturating_add(&self.state.llm_auxiliary_calls, 1);
                    CallReservation::unbilled(Arc::clone(&self.state), req.traffic_class)
                } else {
                    let new_class = BudgetState::saturating_add(&class_counters.admitted_calls, 1);
                    let new_global =
                        BudgetState::saturating_add(&self.state.global_admitted_calls, 1);
                    if let Some(limit) = global_limit {
                        if let Some(cap) = limit.max_calls {
                            if new_global > cap {
                                hits.push(CapHit {
                                    scope: BudgetScope::Global,
                                    dimension: BudgetDimension::Calls,
                                    exhaustion: limit.on_exhausted,
                                });
                            }
                        }
                    }
                    if let Some(limit) = class_limit {
                        if let Some(cap) = limit.max_calls {
                            if new_class > cap {
                                hits.push(CapHit {
                                    scope: class_scope,
                                    dimension: BudgetDimension::Calls,
                                    exhaustion: limit.on_exhausted,
                                });
                            }
                        }
                    }
                    CallReservation::billed(Arc::clone(&self.state), req.traffic_class, true, true)
                };

                let winner = select_highest_priority_hit(&hits).expect("hits is non-empty");
                self.state.record_breaches(PolicyMode::Audit, &hits);
                BudgetState::saturating_add(&class_counters.would_exceed_budget_calls, 1);
                BudgetOutcome::WouldExceed {
                    scope: winner.scope,
                    dimension: winner.dimension,
                    reservation,
                }
            }
        }
    }

    fn reserve_call_slots(
        &self,
        req: &BudgetCheckRequest<'_>,
        hits: &mut Vec<CapHit>,
    ) -> BudgetOutcome {
        let class_scope = BudgetScope::Class(req.traffic_class);
        let class_limit = self.state.budgets.get(class_scope);
        let global_limit = self.state.budgets.get(BudgetScope::Global);

        let class_cap = class_limit.and_then(|l| l.max_calls);
        let global_cap = global_limit.and_then(|l| l.max_calls);

        let class_counters = self.state.class_counters(req.traffic_class);

        if req.mode == PolicyMode::Audit {
            let new_class = BudgetState::saturating_add(&class_counters.admitted_calls, 1);
            let new_global = BudgetState::saturating_add(&self.state.global_admitted_calls, 1);

            if let (Some(limit), Some(cap)) = (global_limit, global_cap) {
                if new_global > cap {
                    hits.push(CapHit {
                        scope: BudgetScope::Global,
                        dimension: BudgetDimension::Calls,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }
            if let (Some(limit), Some(cap)) = (class_limit, class_cap) {
                if new_class > cap {
                    hits.push(CapHit {
                        scope: class_scope,
                        dimension: BudgetDimension::Calls,
                        exhaustion: limit.on_exhausted,
                    });
                }
            }

            let reservation =
                CallReservation::billed(Arc::clone(&self.state), req.traffic_class, true, true);
            if let Some(winner) = select_highest_priority_hit(hits) {
                self.state.record_breaches(PolicyMode::Audit, hits);
                BudgetState::saturating_add(&class_counters.would_exceed_budget_calls, 1);
                return BudgetOutcome::WouldExceed {
                    scope: winner.scope,
                    dimension: winner.dimension,
                    reservation,
                };
            }
            return BudgetOutcome::Admitted(reservation);
        }

        // Enforce mode: atomic non-refilling reservation with zero TOCTOU overshoot.
        // Whenever `global.max_calls` is configured, serialize all call reservations
        // (and dual refunds) under `global_call_lock` so mixed capped/uncapped
        // traffic classes cannot race and overshoot `global.max_calls`.
        if let Some(g_cap) = global_cap {
            let _guard = self
                .state
                .global_call_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let c_used = class_counters.admitted_calls.load(Ordering::Acquire);
            let g_used = self.state.global_admitted_calls.load(Ordering::Acquire);

            if g_used >= g_cap {
                hits.push(CapHit {
                    scope: BudgetScope::Global,
                    dimension: BudgetDimension::Calls,
                    exhaustion: global_limit.expect("cap exists").on_exhausted,
                });
            }
            if let Some(c_cap) = class_cap {
                if c_used >= c_cap {
                    hits.push(CapHit {
                        scope: class_scope,
                        dimension: BudgetDimension::Calls,
                        exhaustion: class_limit.expect("cap exists").on_exhausted,
                    });
                }
            }
            if !hits.is_empty() {
                drop(_guard);
                return self.reject_calls(req, hits);
            }

            BudgetState::saturating_add(&class_counters.admitted_calls, 1);
            BudgetState::saturating_add(&self.state.global_admitted_calls, 1);
            drop(_guard);

            return BudgetOutcome::Admitted(CallReservation::billed(
                Arc::clone(&self.state),
                req.traffic_class,
                true,
                true,
            ));
        }

        // No `global.max_calls`: pure lock-free CAS path per traffic class.
        match class_cap {
            None => {
                BudgetState::saturating_add(&class_counters.admitted_calls, 1);
                BudgetState::saturating_add(&self.state.global_admitted_calls, 1);
                BudgetOutcome::Admitted(CallReservation::billed(
                    Arc::clone(&self.state),
                    req.traffic_class,
                    true,
                    true,
                ))
            }
            Some(c_cap) => {
                if BudgetState::try_reserve_single(&class_counters.admitted_calls, c_cap) {
                    BudgetState::saturating_add(&self.state.global_admitted_calls, 1);
                    BudgetOutcome::Admitted(CallReservation::billed(
                        Arc::clone(&self.state),
                        req.traffic_class,
                        true,
                        true,
                    ))
                } else {
                    hits.push(CapHit {
                        scope: class_scope,
                        dimension: BudgetDimension::Calls,
                        exhaustion: class_limit.expect("cap exists").on_exhausted,
                    });
                    self.reject_calls(req, hits)
                }
            }
        }
    }

    fn reject_calls(&self, req: &BudgetCheckRequest<'_>, hits: &[CapHit]) -> BudgetOutcome {
        let winner = select_highest_priority_hit(hits).expect("hits is non-empty");
        self.state.record_breaches(PolicyMode::Enforce, hits);
        BudgetState::saturating_add(
            &self
                .state
                .class_counters(req.traffic_class)
                .budget_rejected_calls,
            1,
        );
        self.state.retry_tracker.record_rejection(RetryKey::new(
            req.host,
            req.method.clone(),
            req.normalized_path,
        ));
        BudgetOutcome::Rejected(Decision::BudgetExceeded {
            scope: winner.scope,
            dimension: winner.dimension,
            exhaustion: winner.exhaustion,
        })
    }
}

/// Prefers `HardStop` over soft denials when multiple budget dimensions breach
/// simultaneously so a soft denial can never mask a hard kill ceiling.
fn select_highest_priority_hit(hits: &[CapHit]) -> Option<CapHit> {
    if hits.is_empty() {
        return None;
    }
    if let Some(&hard) = hits
        .iter()
        .find(|h| matches!(h.exhaustion, ExhaustionMode::HardStop))
    {
        return Some(hard);
    }
    Some(hits[0])
}

fn hit_to_decision(hit: CapHit, mode: PolicyMode) -> Decision {
    match mode {
        PolicyMode::Audit => Decision::WouldExceedBudget {
            scope: hit.scope,
            dimension: hit.dimension,
        },
        PolicyMode::Enforce => Decision::BudgetExceeded {
            scope: hit.scope,
            dimension: hit.dimension,
            exhaustion: hit.exhaustion,
        },
    }
}
