//! Tamper-evident audit events, durability policy, termination exit codes, and
//! session telemetry summaries (RFC-004 §6, RFC-006 §6–8).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{PolicyIdentity, RunId, SessionId, Sha256Digest};
use crate::request::{
    BudgetDimension, BudgetScope, Decision, DecisionReason, EndpointRole, HttpMethod,
    RevocationReason, TrafficClass, TransportMode,
};
use crate::secret::CredentialSlot;
use crate::traits::SandboxExit;
use crate::usage::TokenUsage;

/// Canonical schema version written into `summary.json` (RFC-006 §8.1).
pub const SUMMARY_SCHEMA_VERSION: &str = "bulkhead.summary.v1";

/// Per-record persistence barrier for [`crate::AuditSink`] (RFC-004 §6.2).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Durability {
    /// Flush into OS page cache (`BufWriter::flush()`).
    #[default]
    PageCache,
    /// Explicit disk durability barrier (`File::sync_data()`: `F_FULLFSYNC` on
    /// macOS, `fdatasync` on Linux). Mandatory for security/lifecycle events.
    DiskBarrier,
}

/// Terminal outcome of a supervised Bulkhead run (RFC-004 §4.3, RFC-006 §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    /// Sandboxed agent exited cleanly with status `0`.
    Completed,
    /// Sandboxed agent exited with non-zero status (`1..=119`).
    AgentError,
    /// Startup/policy/safety-floor/genesis failure before launching sandbox (`120`).
    ConfigError,
    /// Audit sink fault or saturation under `failure_mode = "fail_closed"` (`121`).
    AuditFailClosed,
    /// Policy budget exhausted under `on_exhausted = "hard_stop"` (`122`).
    BudgetExceeded,
    /// Security tripwire triggered two-phase kill (`123`).
    TripwireKilled,
    /// External supervisor wall-clock timeout (`124`).
    Timeout,
    /// Internal Bulkhead runtime/broker failure or POSIX `126`/`127` (`125`/`126`/`127`).
    RuntimeError,
    /// Terminated by external signal (`128 + sig`, clamped to `129..=255`).
    SignalTerminated,
}

impl TerminationReason {
    /// Maps a [`TerminationReason`] and optional already-encoded exit code to
    /// Bulkhead's deterministic CLI exit code contract (RFC-006 §8.2).
    ///
    /// Signal exit codes are clamped to `129..=255` so invalid values (`128` or
    /// `>= 256`) cannot truncate to `0` under POSIX `exit(code & 0xff)`.
    #[must_use]
    pub const fn exit_code(self, agent_exit_code: Option<i32>) -> i32 {
        match self {
            Self::Completed => 0,
            Self::AgentError => match agent_exit_code {
                Some(code) if code >= 1 && code <= 119 => code,
                _ => 1,
            },
            Self::ConfigError => 120,
            Self::AuditFailClosed => 121,
            Self::BudgetExceeded => 122,
            Self::TripwireKilled => 123,
            Self::Timeout => 124,
            Self::RuntimeError => match agent_exit_code {
                Some(126) => 126,
                Some(127) => 127,
                _ => 125,
            },
            Self::SignalTerminated => match agent_exit_code {
                Some(code) if code >= 129 && code <= 255 => code,
                _ => 143,
            },
        }
    }

    /// Maps a [`TerminationReason`] and [`SandboxExit`] directly to Bulkhead's
    /// CLI exit code, converting raw POSIX signal numbers (`1..=127`) to
    /// `128 + signal`.
    #[must_use]
    pub const fn exit_code_from_sandbox(self, exit: SandboxExit) -> i32 {
        match (self, exit.signal) {
            (Self::SignalTerminated, Some(sig)) if sig >= 1 && sig <= 127 => 128 + sig,
            _ => self.exit_code(exit.exit_code),
        }
    }
}

/// Monotonic microsecond timestamps for a single L7 request (RFC-004 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTimings {
    /// Monotonic microsecond timestamp when the broker received request headers.
    pub t_recv_us: u64,
    /// Monotonic microsecond timestamp when upstream dispatch began (if admitted).
    pub t_send_upstream_us: Option<u64>,
    /// Monotonic microsecond timestamp of the first upstream response byte.
    pub t_first_byte_us: Option<u64>,
    /// Monotonic microsecond timestamp when the response stream completed or closed.
    pub t_finish_us: u64,
}

impl PhaseTimings {
    /// Synchronous broker overhead in microseconds before upstream dispatch.
    #[must_use]
    pub const fn proxy_pre_us(&self) -> Option<u64> {
        match self.t_send_upstream_us {
            Some(send) => Some(send.saturating_sub(self.t_recv_us)),
            None => None,
        }
    }

    /// Total request duration observed by the broker in microseconds.
    #[must_use]
    pub const fn total_us(&self) -> u64 {
        self.t_finish_us.saturating_sub(self.t_recv_us)
    }
}

/// Method used to measure `autonomous_active_ms` (RFC-006 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomousAccountingSource {
    /// Non-TTY or `--headless` run (`human_idle_ms == 0`).
    HeadlessWall,
    /// Interactive PTY proxy + L7 turn activity state machine.
    InteractiveL7Tty,
    /// Interactive PTY + L7 turn activity + process-tree CPU sampling.
    InteractiveL7TtyCpu,
}

/// Turn-activity state transition recorded for deterministic offline replay
/// (RFC-006 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnTransitionKind {
    /// Outbound autonomous activity span started.
    TurnStart,
    /// All active L7 spans completed; local grace period started.
    TurnEnd,
    /// Human pressed Enter on the proxied PTY outside bracketed paste.
    HumanSubmit,
    /// Zero-human-submit gap retroactively reclassified from idle to local exec.
    GapReclassified,
}

/// Detailed L7 HTTP request audit payload.
///
/// Boxed inside [`AuditEventKind::HttpRequest`] to keep the enum compact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestAudit {
    /// Broker transport path (`pattern_a`, `pattern_b`, or `passthrough`).
    pub transport: TransportMode,
    /// HTTP method.
    pub method: HttpMethod,
    /// Canonical destination host.
    pub host: String,
    /// Canonical request path.
    pub path: String,
    /// Logical traffic class.
    pub traffic_class: TrafficClass,
    /// Semantic endpoint role (`inference`, `auxiliary`, or `tool`), enabling
    /// offline summary reconstruction of `llm.turns` vs `auxiliary_calls`.
    pub endpoint_role: Option<EndpointRole>,
    /// Matched route identifier, if any.
    pub route_id: Option<String>,
    /// Policy, budget, tripwire, or revocation outcome.
    pub decision: Decision,
    /// Stream finalization classification (`upstream_completed`,
    /// `client_disconnected_mid_stream`, `session_revoked_stream_dropped`, or
    /// `session_revoked_after_upstream_eof` per RFC-004 §3.3).
    pub stream_outcome: Option<DecisionReason>,
    /// HTTP status code returned to the sandboxed client.
    pub status_code: u16,
    /// Whether the reserved call slot was refunded due to upstream `5xx`
    /// (`charge_on_upstream_5xx = false`, RFC-006 §4.1).
    pub upstream_5xx_refunded: bool,
    /// Logical credential slot injected (never raw secret bytes).
    pub credential_slot: Option<CredentialSlot>,
    /// Metered outbound request body bytes.
    pub bytes_egress: u64,
    /// Metered inbound response body bytes.
    pub bytes_ingress: u64,
    /// Monotonic microsecond phase timings.
    pub timings: PhaseTimings,
    /// Passively extracted canonical LLM token usage, if applicable.
    pub token_usage: Option<TokenUsage>,
}

/// Structured audit event payload variants recorded in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Genesis event written before launching the sandbox (`DiskBarrier`).
    ///
    /// Carries all session-level metadata needed to reconstruct `summary.json`
    /// losslessly from `audit.jsonl` after an unexpected host crash (RFC-006 §7.1).
    SessionStarted {
        /// Active policy identity and canonical digests.
        policy: PolicyIdentity,
        /// Name of the selected runtime adapter (e.g., `"nono"`).
        runtime: String,
        /// Optional agent harness identifier (e.g., `"claude"`, `"codex"`).
        harness: Option<String>,
        /// Autonomous-minute accounting mode for this session.
        autonomous_accounting_source: AutonomousAccountingSource,
        /// Optional experiment identifier for controlled comparisons.
        #[serde(default)]
        experiment_id: Option<String>,
        /// Optional experiment arm label.
        #[serde(default)]
        experiment_arm: Option<String>,
        /// Deterministic user-supplied session tags (`--session-tag k=v`).
        #[serde(default)]
        tags: BTreeMap<String, String>,
    },
    /// Completed, denied, budget-rejected, or tripwired L7 request.
    HttpRequest(Box<HttpRequestAudit>),
    /// DNS query observed by an optional DNS gate (Stage 3+).
    DnsQuery {
        /// Queried fully qualified domain name.
        fqdn: String,
        /// Whether the query was allowed.
        allowed: bool,
        /// Matched rule identifier, if any.
        rule_id: Option<String>,
    },
    /// Compact turn-activity transition for offline `autonomous_active_ms` replay.
    TurnTransition {
        /// Transition kind.
        kind: TurnTransitionKind,
        /// Session-relative monotonic milliseconds.
        monotonic_ms: u64,
    },
    /// Phase 1 atomic session lease revocation completed (`DiskBarrier`).
    SessionRevoked {
        /// Cause of revocation.
        reason: RevocationReason,
        /// Measured Phase 1 revocation latency in microseconds.
        phase1_us: u64,
    },
    /// Phase 2 process-tree / VM termination completed (`DiskBarrier`).
    ProcessKilled {
        /// Measured Phase 2 teardown latency in microseconds.
        phase2_us: u64,
        /// Observed OS exit status, if reaped.
        exit_status: Option<i32>,
    },
    /// Terminal lifecycle event written during shutdown (`DiskBarrier`).
    SessionFinished {
        /// Final run outcome.
        termination_reason: TerminationReason,
        /// Final CLI exit code.
        exit_code: i32,
    },
}

/// Unchained audit event submitted to [`crate::AuditSink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Active session short ID.
    pub session_id: SessionId,
    /// Active run ID.
    pub run_id: RunId,
    /// Wall-clock UTC epoch milliseconds when the event was constructed.
    pub timestamp_ms: u64,
    /// Requested persistence barrier (upgraded automatically for critical events).
    ///
    /// [`crate::AuditSink`] writers should normalize
    /// `event.durability = event.effective_durability()` prior to serializing so
    /// persisted records reflect the actual durability barrier used.
    pub durability: Durability,
    /// Event-specific structured payload.
    pub kind: AuditEventKind,
}

impl AuditEvent {
    /// Returns the effective persistence barrier for this event, enforcing the
    /// RFC-004 §6.2 / RFC-006 §3.1 invariant that lifecycle, revocation,
    /// tripwire, and `hard_stop` events **always** require
    /// [`Durability::DiskBarrier`].
    #[must_use]
    pub const fn effective_durability(&self) -> Durability {
        match (&self.durability, &self.kind) {
            (Durability::DiskBarrier, _)
            | (
                _,
                AuditEventKind::SessionStarted { .. }
                | AuditEventKind::SessionRevoked { .. }
                | AuditEventKind::ProcessKilled { .. }
                | AuditEventKind::SessionFinished { .. },
            ) => Durability::DiskBarrier,
            (_, AuditEventKind::HttpRequest(req)) if req.decision.requires_hard_kill() => {
                Durability::DiskBarrier
            }
            (Durability::PageCache, _) => Durability::PageCache,
        }
    }
}

/// Hash-chained line envelope written to `audit.jsonl` (RFC-004 §6.1).
///
/// Parameterized over `P` (defaulting to [`AuditEvent`]) so verifiers in
/// `bulkhead-watch` can deserialize `AuditEnvelope<Box<serde_json::value::RawValue>>`
/// and hash the exact persisted payload JSON bytes without re-serializing.
///
/// Canonical hash preimage:
/// `SHA-256("{seq}:{prev_hash}:{raw_payload_json_bytes}")`
/// (authenticating monotonic `seq`, previous chain hash, and payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEnvelope<P = AuditEvent> {
    /// 1-based monotonic sequence number assigned by the serialized writer.
    pub seq: u64,
    /// Previous entry's `entry_hash` (`Sha256Digest::genesis()` for `seq == 1`).
    pub prev_hash: Sha256Digest,
    /// `SHA-256("{seq}:{prev_hash}:{raw_payload_json_bytes}")`.
    pub entry_hash: Sha256Digest,
    /// Structured audit event payload (or raw JSON slice during verification).
    pub payload: P,
}

impl<P> AuditEnvelope<P> {
    /// Formats this envelope's canonical hash-preimage prefix `"{seq}:{prev_hash}:"`.
    #[must_use]
    pub fn preimage_prefix(&self) -> String {
        AuditEnvelope::hash_preimage_prefix(self.seq, &self.prev_hash)
    }
}

impl AuditEnvelope<AuditEvent> {
    /// Formats the canonical hash-preimage prefix `"{seq}:{prev_hash}:"` shared
    /// by audit writers and chain verifiers.
    #[must_use]
    pub fn hash_preimage_prefix(seq: u64, prev_hash: &Sha256Digest) -> String {
        format!("{seq}:{prev_hash}:")
    }
}

/// Wall-clock session start and finish timestamps (RFC-006 §8.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTimestamps {
    /// Session start UTC epoch milliseconds.
    pub started_at_ms: u64,
    /// Session finish UTC epoch milliseconds.
    pub finished_at_ms: u64,
}

/// Disjoint time-accounting breakdown for a completed session (RFC-006 §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTimingSummary {
    /// Total wall-clock duration (`autonomous_active_ms + human_idle_ms`).
    pub session_wall_ms: u64,
    /// Active autonomous working duration in milliseconds.
    pub autonomous_active_ms: u64,
    /// Human prompt/approval idle wait in milliseconds.
    pub human_idle_ms: u64,
    /// Accounting method used to compute `autonomous_active_ms`.
    pub autonomous_accounting_source: AutonomousAccountingSource,
    /// Disjoint interval-union time spent waiting on LLM inference responses.
    pub llm_inference_wait_ms: u64,
    /// Remaining autonomous time spent in tools and local execution.
    pub tool_and_local_exec_ms: u64,
    /// Disjoint interval-union synchronous broker overhead in milliseconds.
    pub proxy_overhead_ms: u64,
    /// Median per-request pre-upstream broker latency in microseconds.
    pub proxy_pre_p50_us: u64,
    /// 95th-percentile per-request pre-upstream broker latency in microseconds.
    pub proxy_pre_p95_us: u64,
    /// 99th-percentile per-request pre-upstream broker latency in microseconds.
    pub proxy_pre_p99_us: u64,
}

/// Aggregate LLM token and turn telemetry for a session (RFC-006 §8.1).
///
/// `total_tokens` is computed via [`LlmSummary::total_tokens`] rather than
/// stored redundantly in JSON so serialized summaries cannot contain
/// contradictory totals.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmSummary {
    /// Cumulative canonical input tokens (inclusive of cache subsets).
    pub input_tokens: u64,
    /// Cumulative canonical output tokens (inclusive of reasoning tokens).
    pub output_tokens: u64,
    /// Cumulative cache-read prompt tokens.
    pub cache_read_tokens: u64,
    /// Cumulative cache-write prompt tokens.
    pub cache_write_tokens: u64,
    /// Cumulative reasoning output tokens.
    pub reasoning_tokens: u64,
    /// Billable inference turns completed or admitted.
    pub turns: u64,
    /// Auxiliary LLM requests (`/v1/models`, `count_tokens`).
    pub auxiliary_calls: u64,
    /// Inference streams whose usage extraction was partial, missing, or failed.
    pub usage_incomplete_streams: u64,
}

impl LlmSummary {
    /// Cumulative effective tokens (`input_tokens + output_tokens`).
    #[must_use]
    pub const fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Per-traffic-class request and byte counters for a session.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficClassSummary {
    /// Admitted calls charged to the class.
    pub admitted_calls: u64,
    /// Total inbound requests classified to this class.
    pub raw_requests: u64,
    /// Calls denied in `enforce` mode.
    pub policy_denied_calls: u64,
    /// Calls that would have been denied in `audit` mode.
    pub would_deny_calls: u64,
    /// Calls rejected by budget caps in `enforce` mode.
    pub budget_rejected_calls: u64,
    /// Calls that would have exceeded budget caps in `audit` mode.
    pub would_exceed_budget_calls: u64,
    /// Calls refunded due to upstream `5xx` when `charge_on_upstream_5xx = false`.
    pub upstream_5xx_refunded_calls: u64,
    /// Total outbound request body bytes.
    pub bytes_egress: u64,
    /// Total inbound response body bytes.
    pub bytes_ingress: u64,
}

/// Permission-friction, safety-floor, and SDK retry amplification indicators
/// (RFC-004 §4.3, RFC-006 §7.3/§8.1).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrictionSummary {
    /// Sequence number of the first policy denial or soft budget rejection.
    pub first_denial_event_seq: Option<u64>,
    /// Rule identifier associated with the first denial.
    pub first_denial_rule: Option<String>,
    /// Calls attempted after the first denial or soft budget cap.
    pub post_denial_calls: u64,
    /// LLM tokens consumed after the first denial or soft budget cap.
    pub post_denial_tokens: u64,
    /// Count of rejected requests repeating a recently rejected `(method, path)`.
    pub retry_amplification_count: u64,
    /// Hard safety-floor hits (active even in `mode = "audit"`).
    pub safety_floor_hits: u64,
    /// Hit counts per rule identifier for denial/shadow diagnostics.
    pub top_rules: BTreeMap<String, u64>,
}

impl FrictionSummary {
    /// Computes `raw_requests / max(admitted_calls, 1)` (RFC-004 §4.3).
    #[must_use]
    pub fn attempt_to_admitted_ratio(raw_requests: u64, admitted_calls: u64) -> f64 {
        raw_requests as f64 / admitted_calls.max(1) as f64
    }
}

/// Specific `(scope, dimension)` budget limit that breached or would have
/// breached during a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BudgetBreach {
    /// Budget scope (`global` or a specific [`TrafficClass`]).
    pub scope: BudgetScope,
    /// Specific budget dimension (`calls`, `input_tokens`, `autonomous_minutes`, etc.).
    pub dimension: BudgetDimension,
}

/// Budget state and breach summary embedded in `summary.json` (RFC-006 §8.1).
///
/// Integer counters in `configured` and `remaining` use exact base units keyed
/// by `"<scope>.<unit>"` (e.g., `"llm.calls"`, `"llm.input_tokens"`,
/// `"scm.egress_bytes"`, `"global.autonomous_ms"` in milliseconds so fractional
/// `max_autonomous_minutes` caps never truncate).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSummary {
    /// Configured budget caps keyed by `"<scope>.<unit>"` (duration in ms).
    pub configured: BTreeMap<String, u64>,
    /// Remaining budget headroom at session end keyed by `"<scope>.<unit>"` (duration in ms).
    pub remaining: BTreeMap<String, u64>,
    /// Bounded in-flight token overshoot under `token_enforcement = "next_request"`.
    pub token_overshoot: u64,
    /// Scoped budget limits breached in `enforce` mode.
    pub breached: Vec<BudgetBreach>,
    /// Scoped budget limits that would have breached in `audit` mode.
    pub would_breach: Vec<BudgetBreach>,
}

/// DNS gate activity summary embedded in `summary.json` (RFC-006 §8.1).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSummary {
    /// Allowed DNS queries observed by the DNS gate.
    pub queries_allowed: u64,
    /// Denied DNS queries observed by the DNS gate.
    pub queries_denied: u64,
    /// Distinct denied FQDNs (bounded and sorted).
    pub denied_fqdns: Vec<String>,
}

/// Audit-chain verification metadata embedded in `summary.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegritySummary {
    /// Total audit events written for this session.
    pub audit_events: u64,
    /// Whether the hash chain verified cleanly at shutdown.
    pub chain_verified: bool,
    /// Whether `summary.json` was reconstructed offline from `audit.jsonl`.
    pub reconstructed: bool,
}

/// Canonical session summary written to `summary.json` (RFC-006 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Fixed schema identifier (`"bulkhead.summary.v1"`).
    pub schema_version: String,
    /// Full run identifier.
    pub run_id: RunId,
    /// 8-hex session short ID.
    pub session_id: SessionId,
    /// Policy identity and canonical digests.
    pub policy: PolicyIdentity,
    /// Runtime adapter name (e.g., `"nono"`).
    pub runtime: String,
    /// Optional agent harness name (e.g., `"claude"`, `"codex"`).
    pub harness: Option<String>,
    /// Distinct model identifiers observed in LLM responses.
    pub models_observed: Vec<String>,
    /// Optional experiment identifier for controlled comparisons.
    pub experiment_id: Option<String>,
    /// Optional experiment arm label.
    pub experiment_arm: Option<String>,
    /// Deterministic user-supplied session tags (`--session-tag k=v`).
    pub tags: BTreeMap<String, String>,
    /// Wall-clock session start and finish timestamps.
    pub timestamps: SessionTimestamps,
    /// Terminal outcome.
    pub termination_reason: TerminationReason,
    /// Deterministic CLI exit code.
    pub exit_code: i32,
    /// Disjoint wall/autonomous/idle/proxy timing breakdown.
    pub timing: SessionTimingSummary,
    /// Aggregate LLM token and turn counters.
    pub llm: LlmSummary,
    /// Per-class request and byte metrics (sorted deterministically).
    pub traffic_classes: BTreeMap<TrafficClass, TrafficClassSummary>,
    /// Post-denial adaptation, safety-floor, and retry-amplification telemetry.
    pub friction: FrictionSummary,
    /// Configured/remaining budgets and breach dimensions.
    pub budgets: BudgetSummary,
    /// DNS gate query statistics.
    pub dns: DnsSummary,
    /// Audit integrity status.
    pub integrity: IntegritySummary,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{PolicyDigests, PolicyId, PolicyMode, PolicyVersion};
    use crate::request::{ExhaustionMode, TripwireKind};
    use crate::usage::UsageExtractionStatus;

    fn sample_event(durability: Durability, kind: AuditEventKind) -> AuditEvent {
        let sid = SessionId::parse("a1b2c3d4").unwrap();
        let run = RunId::new("20261227T030345Z", &sid).unwrap();
        AuditEvent {
            session_id: sid,
            run_id: run,
            timestamp_ms: 1_798_340_625_000,
            durability,
            kind,
        }
    }

    fn sample_http(decision: Decision) -> AuditEventKind {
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
            status_code: 200,
            upstream_5xx_refunded: false,
            credential_slot: Some(CredentialSlot::parse("anthropic").unwrap()),
            bytes_egress: 512,
            bytes_ingress: 2048,
            timings: PhaseTimings {
                t_recv_us: 100,
                t_send_upstream_us: Some(112),
                t_first_byte_us: Some(450),
                t_finish_us: 900,
            },
            token_usage: Some(TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                cache_read_tokens: 20,
                cache_write_tokens: 10,
                reasoning_tokens: 0,
                model_id: Some("claude-sonnet-4-5".to_owned()),
                status: UsageExtractionStatus::Ok,
            }),
        }))
    }

    #[test]
    fn critical_events_always_upgrade_to_disk_barrier() {
        let allow = sample_event(
            Durability::PageCache,
            sample_http(Decision::Allow {
                rule_id: "anthropic-inference".to_owned(),
                traffic_class: TrafficClass::Llm,
            }),
        );
        assert_eq!(allow.effective_durability(), Durability::PageCache);

        let deny = sample_event(
            Durability::PageCache,
            sample_http(Decision::Deny {
                rule_id: "default-deny-route".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 403,
            }),
        );
        assert_eq!(deny.effective_durability(), Durability::PageCache);

        let tripwire = sample_event(
            Durability::PageCache,
            sample_http(Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: "placeholder in unapproved host".to_owned(),
            }),
        );
        assert_eq!(tripwire.effective_durability(), Durability::DiskBarrier);

        let hard_stop = sample_event(
            Durability::PageCache,
            sample_http(Decision::BudgetExceeded {
                scope: BudgetScope::Global,
                dimension: BudgetDimension::AutonomousMinutes,
                exhaustion: ExhaustionMode::HardStop,
            }),
        );
        assert_eq!(hard_stop.effective_durability(), Durability::DiskBarrier);

        let revoked = sample_event(
            Durability::PageCache,
            AuditEventKind::SessionRevoked {
                reason: RevocationReason::AuditFailed,
                phase1_us: 7,
            },
        );
        assert_eq!(revoked.effective_durability(), Durability::DiskBarrier);

        let killed = sample_event(
            Durability::PageCache,
            AuditEventKind::ProcessKilled {
                phase2_us: 1020,
                exit_status: None,
            },
        );
        assert_eq!(killed.effective_durability(), Durability::DiskBarrier);

        let finished = sample_event(
            Durability::PageCache,
            AuditEventKind::SessionFinished {
                termination_reason: TerminationReason::Completed,
                exit_code: 0,
            },
        );
        assert_eq!(finished.effective_durability(), Durability::DiskBarrier);
    }

    #[test]
    fn termination_reason_exit_codes_match_rfc006_and_posix_bounds() {
        assert_eq!(TerminationReason::Completed.exit_code(Some(0)), 0);
        assert_eq!(TerminationReason::AgentError.exit_code(Some(42)), 42);
        assert_eq!(TerminationReason::AgentError.exit_code(Some(125)), 1);
        assert_eq!(TerminationReason::ConfigError.exit_code(None), 120);
        assert_eq!(TerminationReason::AuditFailClosed.exit_code(None), 121);
        assert_eq!(TerminationReason::BudgetExceeded.exit_code(None), 122);
        assert_eq!(TerminationReason::TripwireKilled.exit_code(None), 123);
        assert_eq!(TerminationReason::Timeout.exit_code(None), 124);
        assert_eq!(TerminationReason::RuntimeError.exit_code(None), 125);
        assert_eq!(TerminationReason::RuntimeError.exit_code(Some(126)), 126);
        assert_eq!(TerminationReason::RuntimeError.exit_code(Some(127)), 127);
        assert_eq!(
            TerminationReason::SignalTerminated.exit_code(Some(130)),
            130
        );
        // Guard against invalid POSIX signal codes (128 or >= 256 wrapping to 0).
        assert_eq!(
            TerminationReason::SignalTerminated.exit_code(Some(128)),
            143
        );
        assert_eq!(
            TerminationReason::SignalTerminated.exit_code(Some(256)),
            143
        );
        assert_eq!(
            TerminationReason::SignalTerminated.exit_code_from_sandbox(SandboxExit {
                exit_code: None,
                signal: Some(9),
            }),
            137
        );
        assert_eq!(
            TerminationReason::SignalTerminated.exit_code_from_sandbox(SandboxExit {
                exit_code: None,
                signal: Some(128),
            }),
            143
        );
    }

    #[test]
    fn audit_envelope_generic_raw_value_and_http_request_round_trip() {
        let genesis = Sha256Digest::genesis();
        assert_eq!(
            AuditEnvelope::hash_preimage_prefix(1, &genesis),
            format!("1:{}:", Sha256Digest::GENESIS_PREV_HASH)
        );

        let http_env = AuditEnvelope {
            seq: 2,
            prev_hash: Sha256Digest::from_bytes([0xaa; 32]),
            entry_hash: Sha256Digest::from_bytes([0xbb; 32]),
            payload: sample_event(
                Durability::PageCache,
                sample_http(Decision::Allow {
                    rule_id: "anthropic-inference".to_owned(),
                    traffic_class: TrafficClass::Llm,
                }),
            ),
        };
        let raw_json = serde_json::to_string(&http_env).unwrap();

        // Typed round-trip.
        let typed_back: AuditEnvelope<AuditEvent> = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(typed_back, http_env);

        // Zero-copy RawValue deserialization for tamper-evident chain verification.
        let raw_env: AuditEnvelope<Box<serde_json::value::RawValue>> =
            serde_json::from_str(&raw_json).unwrap();
        assert_eq!(raw_env.seq, 2);
        assert_eq!(raw_env.prev_hash, http_env.prev_hash);
        assert_eq!(
            raw_env.preimage_prefix(),
            format!("2:{}:", http_env.prev_hash)
        );
        assert!(raw_env.payload.get().contains("\"http_request\""));
        assert!(raw_env.payload.get().contains("\"upstream_completed\""));
    }

    #[test]
    fn audit_envelope_and_session_summary_serde_round_trip() {
        let sid = SessionId::parse("a1b2c3d4").unwrap();
        let run = RunId::new("20261227T030345Z", &sid).unwrap();
        let policy = PolicyIdentity {
            id: PolicyId::parse("eng-dev-ro-scm").unwrap(),
            version: PolicyVersion::parse("0.1.0").unwrap(),
            mode: PolicyMode::Audit,
            digests: PolicyDigests {
                policy_digest: Sha256Digest::from_bytes([0x11; 32]),
                structural_digest: Sha256Digest::from_bytes([0x22; 32]),
                raw_file_sha256: Sha256Digest::from_bytes([0x33; 32]),
            },
        };

        let envelope = AuditEnvelope {
            seq: 1,
            prev_hash: Sha256Digest::genesis(),
            entry_hash: Sha256Digest::from_bytes([0xaa; 32]),
            payload: sample_event(
                Durability::DiskBarrier,
                AuditEventKind::SessionStarted {
                    policy: policy.clone(),
                    runtime: "nono".to_owned(),
                    harness: Some("claude".to_owned()),
                    autonomous_accounting_source: AutonomousAccountingSource::HeadlessWall,
                    experiment_id: Some("exp-ro-scm".to_owned()),
                    experiment_arm: Some("candidate".to_owned()),
                    tags: BTreeMap::from([("team".to_owned(), "platform".to_owned())]),
                },
            ),
        };
        let env_json = serde_json::to_string(&envelope).unwrap();
        let env_back: AuditEnvelope = serde_json::from_str(&env_json).unwrap();
        assert_eq!(env_back, envelope);

        let mut traffic = BTreeMap::new();
        traffic.insert(
            TrafficClass::Llm,
            TrafficClassSummary {
                admitted_calls: 14,
                raw_requests: 14,
                ..Default::default()
            },
        );
        let summary = SessionSummary {
            schema_version: SUMMARY_SCHEMA_VERSION.to_owned(),
            run_id: run,
            session_id: sid,
            policy,
            runtime: "nono".to_owned(),
            harness: Some("claude".to_owned()),
            models_observed: vec!["claude-sonnet-4-5".to_owned()],
            experiment_id: None,
            experiment_arm: None,
            tags: BTreeMap::new(),
            timestamps: SessionTimestamps {
                started_at_ms: 1_798_340_625_000,
                finished_at_ms: 1_798_340_877_000,
            },
            termination_reason: TerminationReason::Completed,
            exit_code: 0,
            timing: SessionTimingSummary {
                session_wall_ms: 252_000,
                autonomous_active_ms: 252_000,
                human_idle_ms: 0,
                autonomous_accounting_source: AutonomousAccountingSource::HeadlessWall,
                llm_inference_wait_ms: 198_400,
                tool_and_local_exec_ms: 53_580,
                proxy_overhead_ms: 20,
                proxy_pre_p50_us: 10,
                proxy_pre_p95_us: 40,
                proxy_pre_p99_us: 80,
            },
            llm: LlmSummary {
                input_tokens: 173_510,
                output_tokens: 6_140,
                cache_read_tokens: 118_400,
                cache_write_tokens: 12_300,
                reasoning_tokens: 0,
                turns: 14,
                auxiliary_calls: 2,
                usage_incomplete_streams: 0,
            },
            traffic_classes: traffic,
            friction: FrictionSummary::default(),
            budgets: BudgetSummary {
                configured: BTreeMap::from([
                    ("global.autonomous_ms".to_owned(), 30_000),
                    ("scm.calls".to_owned(), 25),
                ]),
                remaining: BTreeMap::from([
                    ("global.autonomous_ms".to_owned(), 12_500),
                    ("scm.calls".to_owned(), 0),
                ]),
                token_overshoot: 0,
                breached: vec![BudgetBreach {
                    scope: BudgetScope::Class(TrafficClass::Scm),
                    dimension: BudgetDimension::Calls,
                }],
                would_breach: Vec::new(),
            },
            dns: DnsSummary::default(),
            integrity: IntegritySummary {
                audit_events: 23,
                chain_verified: true,
                reconstructed: false,
            },
        };

        let sum_json = serde_json::to_string(&summary).unwrap();
        let sum_back: SessionSummary = serde_json::from_str(&sum_json).unwrap();
        assert_eq!(sum_back, summary);
        assert_eq!(sum_back.llm.total_tokens(), 179_650);
        assert!((FrictionSummary::attempt_to_admitted_ratio(15, 3) - 5.0).abs() < f64::EPSILON);
        assert!((FrictionSummary::attempt_to_admitted_ratio(2, 0) - 2.0).abs() < f64::EPSILON);

        let admitted = PhaseTimings {
            t_recv_us: 100,
            t_send_upstream_us: Some(115),
            t_first_byte_us: Some(400),
            t_finish_us: 900,
        };
        assert_eq!(admitted.proxy_pre_us(), Some(15));
        assert_eq!(admitted.total_us(), 800);

        let denied = PhaseTimings {
            t_recv_us: 200,
            t_send_upstream_us: None,
            t_first_byte_us: None,
            t_finish_us: 209,
        };
        assert_eq!(denied.proxy_pre_us(), None);
        assert_eq!(denied.total_us(), 9);
    }
}
