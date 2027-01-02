//! Session traffic and friction counters (RFC-004 §4.3, RFC-006 §8.1).
//!
//! Call admission, refunds, token totals, and retry amplification stay in
//! `bulkhead-policy`'s `BudgetManager`; this module adds only what the broker
//! alone can see and joins the two into the canonical summary types.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use bulkhead_core::{FrictionSummary, TrafficClass, TrafficClassSummary};
use bulkhead_policy::BudgetManager;

const CLASSES: [TrafficClass; 6] = [
    TrafficClass::Llm,
    TrafficClass::Scm,
    TrafficClass::Cloud,
    TrafficClass::Registry,
    TrafficClass::Internal,
    TrafficClass::Unknown,
];

#[derive(Debug, Default)]
struct ClassCounters {
    raw_requests: AtomicU64,
    policy_denied: AtomicU64,
    would_deny: AtomicU64,
    upload_cutoffs: AtomicU64,
    bytes_egress: AtomicU64,
    bytes_ingress: AtomicU64,
}

/// Broker-side counters for one session.
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    classes: [ClassCounters; 6],
    friction: Mutex<FrictionSummary>,
}

fn add(counter: &AtomicU64, delta: u64) {
    counter.fetch_add(delta, Ordering::AcqRel);
}

impl Metrics {
    fn class(&self, class: TrafficClass) -> &ClassCounters {
        let index = CLASSES.iter().position(|c| *c == class).unwrap_or(5);
        &self.classes[index]
    }

    fn friction_mut(&self) -> std::sync::MutexGuard<'_, FrictionSummary> {
        self.friction.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn raw_request(&self, class: TrafficClass) {
        add(&self.class(class).raw_requests, 1);
        let mut friction = self.friction_mut();
        if friction.first_denial_rule.is_some() {
            friction.post_denial_calls += 1;
        }
    }

    pub(crate) fn policy_denied(&self, class: TrafficClass) {
        add(&self.class(class).policy_denied, 1);
    }

    pub(crate) fn would_deny(&self, class: TrafficClass) {
        add(&self.class(class).would_deny, 1);
    }

    /// An upload stopped mid-body by `max_egress_bytes`.
    pub(crate) fn upload_cutoff(&self, class: TrafficClass) {
        add(&self.class(class).upload_cutoffs, 1);
    }

    /// Adds body bytes that actually crossed the boundary in each direction.
    pub(crate) fn wire_bytes(&self, class: TrafficClass, egress: u64, ingress: u64) {
        add(&self.class(class).bytes_egress, egress);
        add(&self.class(class).bytes_ingress, ingress);
    }

    pub(crate) fn tokens(&self, total: u64) {
        let mut friction = self.friction_mut();
        if friction.first_denial_rule.is_some() {
            friction.post_denial_tokens = friction.post_denial_tokens.saturating_add(total);
        }
    }

    /// Counts a rule hit. Rule identifiers come from policy, so the map is
    /// bounded by the policy's size.
    pub(crate) fn rule_hit(&self, rule: &str) {
        let mut friction = self.friction_mut();
        *friction.top_rules.entry(rule.to_owned()).or_default() += 1;
        if rule.starts_with("safety-floor.") {
            friction.safety_floor_hits += 1;
        }
    }

    pub(crate) fn first_denial(&self, seq: u64, rule: &str) {
        let mut friction = self.friction_mut();
        if friction.first_denial_rule.is_none() {
            friction.first_denial_event_seq = Some(seq);
            friction.first_denial_rule = Some(rule.to_owned());
        }
    }

    pub(crate) fn policy_denied_total(&self) -> u64 {
        self.total(|c| &c.policy_denied)
    }

    pub(crate) fn budget_rejected(&self, budgets: &BudgetManager, class: TrafficClass) -> u64 {
        budgets
            .budget_rejected_calls(class)
            .saturating_add(self.class(class).upload_cutoffs.load(Ordering::Acquire))
    }

    pub(crate) fn budget_rejected_total(&self, budgets: &BudgetManager) -> u64 {
        CLASSES
            .iter()
            .map(|c| self.budget_rejected(budgets, *c))
            .fold(0, u64::saturating_add)
    }

    fn total(&self, pick: impl Fn(&ClassCounters) -> &AtomicU64) -> u64 {
        self.classes
            .iter()
            .map(|c| pick(c).load(Ordering::Acquire))
            .fold(0, u64::saturating_add)
    }

    pub(crate) fn traffic(
        &self,
        budgets: &BudgetManager,
    ) -> BTreeMap<TrafficClass, TrafficClassSummary> {
        CLASSES
            .iter()
            .filter_map(|&class| {
                let counters = self.class(class);
                let raw_requests = counters.raw_requests.load(Ordering::Acquire);
                (raw_requests > 0).then(|| {
                    let summary = TrafficClassSummary {
                        admitted_calls: budgets.admitted_calls(class),
                        raw_requests,
                        policy_denied_calls: counters.policy_denied.load(Ordering::Acquire),
                        would_deny_calls: counters.would_deny.load(Ordering::Acquire),
                        budget_rejected_calls: self.budget_rejected(budgets, class),
                        would_exceed_budget_calls: budgets.would_exceed_budget_calls(class),
                        upstream_5xx_refunded_calls: budgets.upstream_5xx_refunded_calls(class),
                        bytes_egress: counters.bytes_egress.load(Ordering::Acquire),
                        bytes_ingress: counters.bytes_ingress.load(Ordering::Acquire),
                    };
                    (class, summary)
                })
            })
            .collect()
    }

    pub(crate) fn friction(&self, budgets: &BudgetManager) -> FrictionSummary {
        let mut friction = self.friction_mut().clone();
        friction.retry_amplification_count = budgets.retry_tracker().amplification_count();
        friction
    }
}
