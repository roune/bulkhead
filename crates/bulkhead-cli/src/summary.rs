//! Canonical [`SessionSummary`] assembly and offline crash reconstruction from
//! `audit.jsonl` (RFC-006 §6.1, §7.1, §8.1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use bulkhead_core::{
    AuditEnvelope, AuditEvent, AuditEventKind, AutonomousAccountingSource, BudgetBreach,
    BudgetSummary, Decision, FrictionSummary, IntegritySummary, PolicyIdentity,
    SUMMARY_SCHEMA_VERSION, SessionSummary, SessionTimestamps, SessionTimingSummary,
    TerminationReason, TrafficClass, TrafficClassSummary, TurnTransitionKind,
};
use bulkhead_policy::{RetryKey, RetryTracker};
use bulkhead_watch::{
    AuditVerificationReport, SupervisionReport, TurnActivitySnapshot, verify_audit_log,
};

use crate::observer::ObservedTelemetry;
use crate::state::StateError;

/// Inputs for assembling a live [`SessionSummary`] at the end of `bulkhead run`.
#[derive(Debug)]
pub struct LiveSummaryInputs {
    /// Policy identity and canonical digests (with effective session mode).
    pub policy: PolicyIdentity,
    /// Runtime adapter name (`"nono"`, `"microsandbox"`).
    pub runtime: String,
    /// Optional harness label.
    pub harness: Option<String>,
    /// Optional experiment ID.
    pub experiment_id: Option<String>,
    /// Optional experiment arm.
    pub experiment_arm: Option<String>,
    /// Session tags (`--session-tag k=v`).
    pub tags: BTreeMap<String, String>,
    /// Session start UTC timestamp (ms).
    pub started_at_ms: u64,
    /// Session finish UTC timestamp (ms).
    pub finished_at_ms: u64,
    /// Supervision outcome report.
    pub supervision: SupervisionReport,
    /// Per-traffic-class counters from `ReverseProxy`.
    pub traffic_classes: BTreeMap<TrafficClass, TrafficClassSummary>,
    /// Friction summary from `ReverseProxy`.
    pub friction: FrictionSummary,
    /// Budget summary from `BudgetManager`.
    pub budgets: BudgetSummary,
    /// Observed telemetry from `ObservingAuditSink`.
    pub observed: ObservedTelemetry,
    /// Final audit verification result, if verification succeeded.
    pub verification: Option<AuditVerificationReport>,
}

/// Assembles the canonical `summary.json` payload for a completed run.
#[must_use]
pub fn build_live_summary(
    run_id: bulkhead_core::RunId,
    session_id: bulkhead_core::SessionId,
    inputs: LiveSummaryInputs,
) -> SessionSummary {
    let timing = build_timing_summary(&inputs.supervision.activity, &inputs.observed);
    let integrity = match inputs.verification {
        Some(rep) => IntegritySummary {
            audit_events: rep.entries,
            chain_verified: true,
            reconstructed: false,
        },
        None => IntegritySummary {
            audit_events: 0,
            chain_verified: false,
            reconstructed: false,
        },
    };

    SessionSummary {
        schema_version: SUMMARY_SCHEMA_VERSION.to_owned(),
        run_id,
        session_id,
        policy: inputs.policy,
        runtime: inputs.runtime,
        harness: inputs.harness,
        models_observed: inputs.observed.models_observed.into_iter().collect(),
        experiment_id: inputs.experiment_id,
        experiment_arm: inputs.experiment_arm,
        tags: inputs.tags,
        timestamps: SessionTimestamps {
            started_at_ms: inputs.started_at_ms,
            finished_at_ms: inputs.finished_at_ms.max(inputs.started_at_ms),
        },
        termination_reason: inputs.supervision.termination_reason,
        exit_code: inputs.supervision.exit_code,
        timing,
        llm: inputs.observed.llm,
        traffic_classes: inputs.traffic_classes,
        friction: inputs.friction,
        budgets: inputs.budgets,
        dns: inputs.observed.dns,
        integrity,
    }
}

/// Loads `summary.json` from `run_dir`, or reconstructs it offline from
/// `audit.jsonl` if `summary.json` is absent (RFC-006 §7.1).
pub fn load_or_reconstruct_summary(run_dir: &Path) -> Result<SessionSummary, StateError> {
    let summary_path = run_dir.join("summary.json");
    if summary_path.is_file() {
        let bytes = std::fs::read(&summary_path).map_err(|err| {
            StateError::Io(format!(
                "failed reading '{}': {err}",
                summary_path.display()
            ))
        })?;
        let summary: SessionSummary = serde_json::from_slice(&bytes).map_err(|err| {
            StateError::Serde(format!(
                "corrupt summary '{}': {err}",
                summary_path.display()
            ))
        })?;
        return Ok(summary);
    }
    let audit_path = run_dir.join("audit.jsonl");
    if !audit_path.is_file() {
        return Err(StateError::NotFound(format!(
            "neither summary.json nor audit.jsonl exists in '{}'",
            run_dir.display()
        )));
    }
    reconstruct_summary_from_audit_log(&audit_path)
}

/// Reconstructs a canonical [`SessionSummary`] offline from `audit.jsonl`
/// (`integrity.reconstructed = true`), verifying the hash chain alongside
/// event replay (RFC-006 §7.1).
pub fn reconstruct_summary_from_audit_log(audit_path: &Path) -> Result<SessionSummary, StateError> {
    let verification = verify_audit_log(audit_path).ok();
    let file = File::open(audit_path).map_err(|err| {
        StateError::Io(format!(
            "failed opening audit log '{}': {err}",
            audit_path.display()
        ))
    })?;
    let reader = BufReader::new(file);

    struct GenesisRecord {
        run_id: bulkhead_core::RunId,
        session_id: bulkhead_core::SessionId,
        started_at_ms: u64,
        policy: PolicyIdentity,
        runtime: String,
        harness: Option<String>,
        accounting_source: AutonomousAccountingSource,
        experiment_id: Option<String>,
        experiment_arm: Option<String>,
        tags: BTreeMap<String, String>,
    }

    let mut genesis: Option<GenesisRecord> = None;
    let mut last_ts_ms = 0u64;
    let mut finished_outcome: Option<(TerminationReason, i32, u64)> = None;
    let mut observed = ObservedTelemetry::default();
    let mut traffic_classes: BTreeMap<TrafficClass, TrafficClassSummary> = BTreeMap::new();
    let mut friction = FrictionSummary::default();
    let retry_tracker = RetryTracker::new();
    let mut breached_set = BTreeSet::<BudgetBreach>::new();
    let mut would_breach_set = BTreeSet::<BudgetBreach>::new();
    let mut transitions: Vec<(TurnTransitionKind, u64)> = Vec::new();
    let mut parsed_events = 0u64;

    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|err| {
            StateError::Io(format!(
                "failed reading '{}' line {}: {err}",
                audit_path.display(),
                idx + 1
            ))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(env) = serde_json::from_str::<AuditEnvelope<AuditEvent>>(trimmed) else {
            // Stop at a truncated/corrupt tail during crash reconstruction so
            // all earlier events remain inspectable (`chain_verified = false`).
            break;
        };
        parsed_events = parsed_events.saturating_add(1);
        last_ts_ms = last_ts_ms.max(env.payload.timestamp_ms);

        match env.payload.kind {
            AuditEventKind::SessionStarted {
                policy,
                runtime,
                harness,
                autonomous_accounting_source,
                experiment_id,
                experiment_arm,
                tags,
            } => {
                genesis = Some(GenesisRecord {
                    run_id: env.payload.run_id,
                    session_id: env.payload.session_id,
                    started_at_ms: env.payload.timestamp_ms,
                    policy,
                    runtime,
                    harness,
                    accounting_source: autonomous_accounting_source,
                    experiment_id,
                    experiment_arm,
                    tags,
                });
            }
            AuditEventKind::HttpRequest(req) => {
                observed.record_http(&req);
                let had_denial = friction.first_denial_rule.is_some();
                if had_denial {
                    friction.post_denial_calls = friction.post_denial_calls.saturating_add(1);
                    if let Some(ref usage) = req.token_usage {
                        friction.post_denial_tokens = friction
                            .post_denial_tokens
                            .saturating_add(usage.total_tokens());
                    }
                }

                let entry = traffic_classes.entry(req.traffic_class).or_default();
                entry.raw_requests = entry.raw_requests.saturating_add(1);
                entry.bytes_egress = entry.bytes_egress.saturating_add(req.bytes_egress);
                entry.bytes_ingress = entry.bytes_ingress.saturating_add(req.bytes_ingress);
                if req.upstream_5xx_refunded {
                    entry.upstream_5xx_refunded_calls =
                        entry.upstream_5xx_refunded_calls.saturating_add(1);
                }

                match &req.decision {
                    Decision::Allow { .. } => {
                        if !req.upstream_5xx_refunded
                            && req.endpoint_role != Some(bulkhead_core::EndpointRole::Auxiliary)
                        {
                            entry.admitted_calls = entry.admitted_calls.saturating_add(1);
                        }
                    }
                    Decision::WouldDeny { rule_id, .. } => {
                        entry.would_deny_calls = entry.would_deny_calls.saturating_add(1);
                        if !req.upstream_5xx_refunded
                            && req.endpoint_role != Some(bulkhead_core::EndpointRole::Auxiliary)
                        {
                            entry.admitted_calls = entry.admitted_calls.saturating_add(1);
                        }
                        record_rule_hit(&mut friction, rule_id);
                    }
                    Decision::WouldExceedBudget { scope, dimension } => {
                        entry.would_exceed_budget_calls =
                            entry.would_exceed_budget_calls.saturating_add(1);
                        if !req.upstream_5xx_refunded
                            && req.endpoint_role != Some(bulkhead_core::EndpointRole::Auxiliary)
                        {
                            entry.admitted_calls = entry.admitted_calls.saturating_add(1);
                        }
                        would_breach_set.insert(BudgetBreach {
                            scope: *scope,
                            dimension: *dimension,
                        });
                        let rule = format!(
                            "budget.{}.{}",
                            scope_label(*scope),
                            dimension_label(*dimension)
                        );
                        record_rule_hit(&mut friction, &rule);
                    }
                    Decision::Deny { rule_id, .. } => {
                        entry.policy_denied_calls = entry.policy_denied_calls.saturating_add(1);
                        record_rule_hit(&mut friction, rule_id);
                        record_first_denial(&mut friction, env.seq, rule_id);
                    }
                    Decision::BudgetExceeded {
                        scope, dimension, ..
                    } => {
                        entry.budget_rejected_calls = entry.budget_rejected_calls.saturating_add(1);
                        breached_set.insert(BudgetBreach {
                            scope: *scope,
                            dimension: *dimension,
                        });
                        let rule = format!(
                            "budget.{}.{}",
                            scope_label(*scope),
                            dimension_label(*dimension)
                        );
                        record_rule_hit(&mut friction, &rule);
                        record_first_denial(&mut friction, env.seq, &rule);
                        retry_tracker.record_rejection(RetryKey::new(
                            &req.host,
                            req.method.clone(),
                            req.path.clone(),
                        ));
                    }
                    Decision::Tripwire { rule_id, .. } => {
                        record_rule_hit(&mut friction, rule_id);
                        record_first_denial(&mut friction, env.seq, rule_id);
                    }
                    Decision::RevokedMidStream { .. } => {
                        record_rule_hit(&mut friction, "session.revoked");
                    }
                }
            }
            AuditEventKind::DnsQuery { fqdn, allowed, .. } => {
                observed.record_dns(&fqdn, allowed);
            }
            AuditEventKind::TurnTransition { kind, monotonic_ms } => {
                transitions.push((kind, monotonic_ms));
            }
            AuditEventKind::SessionFinished {
                termination_reason,
                exit_code,
            } => {
                finished_outcome = Some((termination_reason, exit_code, env.payload.timestamp_ms));
            }
            AuditEventKind::SessionRevoked { .. } | AuditEventKind::ProcessKilled { .. } => {}
        }
    }

    let Some(GenesisRecord {
        run_id,
        session_id,
        started_at_ms,
        policy,
        runtime,
        harness,
        accounting_source,
        experiment_id,
        experiment_arm,
        tags,
    }) = genesis
    else {
        return Err(StateError::Serde(format!(
            "audit log '{}' is missing genesis session_started record",
            audit_path.display()
        )));
    };

    let (termination_reason, exit_code, finished_at_ms) =
        finished_outcome.unwrap_or((TerminationReason::RuntimeError, 125, last_ts_ms));
    let session_wall_ms = finished_at_ms.saturating_sub(started_at_ms);
    let autonomous_active_ms =
        replay_autonomous_ms(accounting_source, session_wall_ms, &transitions);
    let human_idle_ms = session_wall_ms.saturating_sub(autonomous_active_ms);
    let proxy_overhead_ms =
        union_duration_ms(&observed.proxy_intervals_us).min(autonomous_active_ms);
    let llm_inference_wait_ms = union_duration_ms(&observed.llm_wait_intervals_us)
        .min(autonomous_active_ms.saturating_sub(proxy_overhead_ms));
    let tool_and_local_exec_ms = autonomous_active_ms
        .saturating_sub(proxy_overhead_ms)
        .saturating_sub(llm_inference_wait_ms);
    let (p50, p95, p99) = latency_quantiles(&observed.proxy_pre_us);

    friction.retry_amplification_count = retry_tracker.amplification_count();

    let (audit_events, chain_verified) = match verification {
        Some(rep) => (rep.entries, true),
        None => (parsed_events, false),
    };

    Ok(SessionSummary {
        schema_version: SUMMARY_SCHEMA_VERSION.to_owned(),
        run_id,
        session_id,
        policy,
        runtime,
        harness,
        models_observed: observed.models_observed.into_iter().collect(),
        experiment_id,
        experiment_arm,
        tags,
        timestamps: SessionTimestamps {
            started_at_ms,
            finished_at_ms: finished_at_ms.max(started_at_ms),
        },
        termination_reason,
        exit_code,
        timing: SessionTimingSummary {
            session_wall_ms,
            autonomous_active_ms,
            human_idle_ms,
            autonomous_accounting_source: accounting_source,
            llm_inference_wait_ms,
            tool_and_local_exec_ms,
            proxy_overhead_ms,
            proxy_pre_p50_us: p50,
            proxy_pre_p95_us: p95,
            proxy_pre_p99_us: p99,
        },
        llm: observed.llm,
        traffic_classes,
        friction,
        budgets: BudgetSummary {
            configured: BTreeMap::new(),
            remaining: BTreeMap::new(),
            token_overshoot: 0,
            breached: breached_set.into_iter().collect(),
            would_breach: would_breach_set.into_iter().collect(),
        },
        dns: observed.dns,
        integrity: IntegritySummary {
            audit_events,
            chain_verified,
            reconstructed: true,
        },
    })
}

fn build_timing_summary(
    activity: &TurnActivitySnapshot,
    observed: &ObservedTelemetry,
) -> SessionTimingSummary {
    let autonomous = activity.autonomous_wall_ms;
    let proxy_ms = union_duration_ms(&observed.proxy_intervals_us)
        .max(activity.proxy_overhead_ms)
        .min(autonomous);
    let llm_ms = union_duration_ms(&observed.llm_wait_intervals_us)
        .max(activity.llm_inference_wait_ms)
        .min(autonomous.saturating_sub(proxy_ms));
    let tool_ms = autonomous.saturating_sub(proxy_ms).saturating_sub(llm_ms);
    let (p50, p95, p99) = latency_quantiles(&observed.proxy_pre_us);

    SessionTimingSummary {
        session_wall_ms: activity.session_wall_ms,
        autonomous_active_ms: autonomous,
        human_idle_ms: activity.human_idle_ms,
        autonomous_accounting_source: activity.source,
        llm_inference_wait_ms: llm_ms,
        tool_and_local_exec_ms: tool_ms,
        proxy_overhead_ms: proxy_ms,
        proxy_pre_p50_us: p50,
        proxy_pre_p95_us: p95,
        proxy_pre_p99_us: p99,
    }
}

/// Computes the total duration in milliseconds of the union of closed
/// microsecond intervals `[start, end]`.
#[must_use]
pub fn union_duration_ms(intervals_us: &[(u64, u64)]) -> u64 {
    if intervals_us.is_empty() {
        return 0;
    }
    let mut sorted: Vec<(u64, u64)> = intervals_us
        .iter()
        .copied()
        .filter(|(s, e)| e >= s)
        .collect();
    if sorted.is_empty() {
        return 0;
    }
    sorted.sort_unstable();
    let mut total_us = 0u64;
    let (mut cur_s, mut cur_e) = sorted[0];
    for (s, e) in sorted.into_iter().skip(1) {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total_us = total_us.saturating_add(cur_e.saturating_sub(cur_s));
            cur_s = s;
            cur_e = e;
        }
    }
    total_us = total_us.saturating_add(cur_e.saturating_sub(cur_s));
    total_us / 1_000
}

/// Computes `(p50, p95, p99)` nearest-rank percentiles in microseconds.
#[must_use]
pub fn latency_quantiles(samples: &[u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    (
        nearest_rank(&sorted, 50),
        nearest_rank(&sorted, 95),
        nearest_rank(&sorted, 99),
    )
}

fn nearest_rank(sorted: &[u64], pct: usize) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let rank = (pct * n).div_ceil(100).clamp(1, n);
    sorted[rank - 1]
}

fn replay_autonomous_ms(
    source: AutonomousAccountingSource,
    wall_ms: u64,
    transitions: &[(TurnTransitionKind, u64)],
) -> u64 {
    if source == AutonomousAccountingSource::HeadlessWall {
        return wall_ms;
    }
    let mut settled = 0u64;
    let mut active_since: Option<u64> = None;
    let mut gap_start: Option<u64> = None;
    let mut submitted_in_gap = false;

    for &(kind, ts) in transitions {
        match kind {
            TurnTransitionKind::HumanSubmit => {
                if active_since.is_none() {
                    gap_start = Some(ts);
                    submitted_in_gap = true;
                }
            }
            TurnTransitionKind::GapReclassified => {
                if let Some(gs) = gap_start.take() {
                    settled = settled.saturating_add(ts.saturating_sub(gs));
                }
                submitted_in_gap = false;
            }
            TurnTransitionKind::TurnStart => {
                if let Some(gs) = gap_start.take()
                    && (submitted_in_gap || ts.saturating_sub(gs) < 30_000)
                {
                    settled = settled.saturating_add(ts.saturating_sub(gs));
                }
                submitted_in_gap = false;
                active_since = Some(ts);
            }
            TurnTransitionKind::TurnEnd => {
                if let Some(start) = active_since.take() {
                    settled = settled.saturating_add(ts.saturating_sub(start));
                }
                gap_start = Some(ts);
                submitted_in_gap = false;
            }
        }
    }
    if let Some(start) = active_since {
        settled = settled.saturating_add(wall_ms.saturating_sub(start));
    }
    settled.min(wall_ms)
}

fn record_rule_hit(friction: &mut FrictionSummary, rule: &str) {
    *friction.top_rules.entry(rule.to_owned()).or_default() += 1;
    if rule.starts_with("safety-floor.") {
        friction.safety_floor_hits = friction.safety_floor_hits.saturating_add(1);
    }
}

fn record_first_denial(friction: &mut FrictionSummary, seq: u64, rule: &str) {
    if friction.first_denial_rule.is_none() {
        friction.first_denial_event_seq = Some(seq);
        friction.first_denial_rule = Some(rule.to_owned());
    }
}

const fn scope_label(scope: bulkhead_core::BudgetScope) -> &'static str {
    match scope {
        bulkhead_core::BudgetScope::Global => "global",
        bulkhead_core::BudgetScope::Class(cls) => cls.as_str(),
    }
}

const fn dimension_label(dim: bulkhead_core::BudgetDimension) -> &'static str {
    use bulkhead_core::BudgetDimension;
    match dim {
        BudgetDimension::Calls => "calls",
        BudgetDimension::InputTokens => "input_tokens",
        BudgetDimension::OutputTokens => "output_tokens",
        BudgetDimension::TotalTokens => "total_tokens",
        BudgetDimension::AutonomousMinutes => "autonomous_minutes",
        BudgetDimension::EgressBytes => "egress_bytes",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_duration_merges_overlapping_intervals() {
        let intervals = vec![(0, 10_000), (5_000, 20_000), (30_000, 45_000)];
        assert_eq!(union_duration_ms(&intervals), 35);
    }

    #[test]
    fn latency_quantiles_computes_nearest_rank() {
        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(latency_quantiles(&samples), (50, 95, 99));
        assert_eq!(latency_quantiles(&[]), (0, 0, 0));
    }
}
