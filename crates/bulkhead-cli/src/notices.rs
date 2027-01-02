//! Host-side developer notices, 429 deduplication, and end-of-run summary
//! formatting (RFC-006 §7.2–7.3).
//!
//! Never writes a single byte to `stdout` so piped agent workflows stay
//! byte-for-byte identical to unwrapped execution.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bulkhead_core::{
    Decision, DecisionReason, ExhaustionMode, FrictionSummary, HttpRequestAudit, PolicyMode,
    SessionSummary, TrafficClass, TripwireKind,
};
use serde::Serialize;

/// Deduplication window for repeated `429` budget notices (RFC-006 §7.2).
const DEDUP_429_WINDOW: Duration = Duration::from_secs(2);

/// Structured JSONL notice written to `--notice-fd` / `--notice-file`.
#[derive(Debug, Serialize)]
struct JsonlNotice<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_id: Option<u64>,
    rule: &'a str,
    reason: &'a str,
    class: &'a str,
    method: &'a str,
    target: String,
    status: u16,
}

#[derive(Debug, Hash, PartialEq, Eq)]
struct DedupKey {
    rule: String,
    method: String,
    path: String,
}

struct RouterState {
    notice_fd_file: Option<File>,
    notice_file: Option<File>,
    recent_429: HashMap<DedupKey, Instant>,
}

/// Thread-safe host-side notice emitter.
pub struct NoticeRouter {
    emit_stderr: bool,
    verbose: bool,
    state: Mutex<RouterState>,
}

impl std::fmt::Debug for NoticeRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoticeRouter")
            .field("emit_stderr", &self.emit_stderr)
            .field("verbose", &self.verbose)
            .finish_non_exhaustive()
    }
}

impl NoticeRouter {
    /// Constructs a notice router honoring TTY detection, `--quiet`,
    /// `--verbose`, `--notice-fd`, and `--notice-file` (RFC-006 §7.2).
    pub fn new(
        quiet: bool,
        verbose: bool,
        notice_fd: Option<i32>,
        notice_file_path: Option<&Path>,
    ) -> Result<Self, String> {
        let emit_stderr = verbose || (!quiet && io::stderr().is_terminal());

        let notice_fd_file = match notice_fd {
            Some(fd) if fd < 3 => {
                return Err(format!(
                    "--notice-fd must be >= 3 (refusing stdio descriptor {fd})"
                ));
            }
            Some(fd) => Some(open_notice_fd(fd)?),
            None => None,
        };

        let notice_file = match notice_file_path {
            Some(path) => {
                let mut opts = OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let file = opts.open(path).map_err(|err| {
                    format!("failed to open --notice-file '{}': {err}", path.display())
                })?;
                Some(file)
            }
            None => None,
        };

        Ok(Self {
            emit_stderr,
            verbose,
            state: Mutex::new(RouterState {
                notice_fd_file,
                notice_file,
                recent_429: HashMap::new(),
            }),
        })
    }

    /// Emits the initial session banner to stderr (when enabled).
    pub fn emit_banner(
        &self,
        run_id: &str,
        policy_id: &str,
        policy_version: &str,
        mode: PolicyMode,
        runtime: &str,
    ) {
        if !self.emit_stderr {
            return;
        }
        let line = format!(
            "[bulkhead] run={run_id} policy={policy_id}@{policy_version} mode={} runtime={runtime}\n",
            mode.as_str()
        );
        self.write_stderr(&line);
    }

    /// Emits an actionable host-side line for a blocked or tripwired HTTP
    /// request (or shadow `would_deny` / `would_exceed` under `--verbose`).
    pub fn emit_http_notice(&self, seq: Option<u64>, req: &HttpRequestAudit) {
        let (kind, rule, reason, is_tripwire) = match &req.decision {
            Decision::Deny {
                rule_id, reason, ..
            } => ("BLOCKED", rule_id.as_str(), reason.as_str(), false),
            Decision::BudgetExceeded {
                scope,
                dimension,
                exhaustion,
            } => {
                let rule = format!(
                    "budget.{}.{}",
                    scope_name(*scope),
                    dimension_name(*dimension)
                );
                let reason = match exhaustion {
                    ExhaustionMode::HardStop => DecisionReason::BudgetHardStop.as_str(),
                    _ => DecisionReason::BudgetExceeded.as_str(),
                };
                self.emit_notice_inner(
                    "BLOCKED",
                    seq,
                    &rule,
                    reason,
                    req,
                    matches!(exhaustion, ExhaustionMode::HardStop),
                );
                return;
            }
            Decision::Tripwire { kind, rule_id, .. } => {
                ("TRIPWIRE", rule_id.as_str(), tripwire_reason(*kind), true)
            }
            Decision::WouldDeny { rule_id, reason } if self.verbose => {
                ("SHADOW", rule_id.as_str(), reason.as_str(), false)
            }
            Decision::WouldExceedBudget { scope, dimension } if self.verbose => {
                let rule = format!(
                    "budget.{}.{}",
                    scope_name(*scope),
                    dimension_name(*dimension)
                );
                self.emit_notice_inner(
                    "SHADOW",
                    seq,
                    &rule,
                    DecisionReason::BudgetExceeded.as_str(),
                    req,
                    false,
                );
                return;
            }
            _ => return,
        };
        self.emit_notice_inner(kind, seq, rule, reason, req, is_tripwire);
    }

    /// Emits an unthrottled audit-sink fault notice.
    pub fn emit_audit_fault(&self, detail: &str) {
        let line = format!("[bulkhead] AUDIT_FAULT rule=audit.sink: {detail}\n");
        if self.emit_stderr {
            self.write_stderr(&line);
        }
        let json = serde_json::json!({
            "kind": "AUDIT_FAULT",
            "rule": "audit.sink",
            "reason": "audit_sink_faulted",
            "detail": detail,
        });
        self.write_structured(&json.to_string());
    }

    /// Emits the end-of-run developer summary block (RFC-006 §7.3).
    pub fn emit_summary(&self, summary: &SessionSummary, run_dir: &Path) {
        if !self.emit_stderr {
            return;
        }
        let text = format_run_summary(summary, run_dir);
        self.write_stderr(&text);
    }

    fn emit_notice_inner(
        &self,
        kind: &'static str,
        seq: Option<u64>,
        rule: &str,
        reason: &str,
        req: &HttpRequestAudit,
        never_throttle: bool,
    ) {
        // Deduplicate repeated 429 notices over a 2-second window (RFC-006 §7.2).
        if !never_throttle && req.status_code == 429 {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            guard
                .recent_429
                .retain(|_, ts| now.saturating_duration_since(*ts) < DEDUP_429_WINDOW);
            let key = DedupKey {
                rule: rule.to_owned(),
                method: req.method.as_str().to_owned(),
                path: req.path.clone(),
            };
            if let Some(last) = guard.recent_429.get(&key)
                && now.saturating_duration_since(*last) < DEDUP_429_WINDOW
            {
                return;
            }
            guard.recent_429.insert(key, now);
        }

        let target = format!("{}{}", req.host, req.path);
        if self.emit_stderr {
            let ev = seq.map_or_else(|| "-".to_owned(), |id| id.to_string());
            let line = format!(
                "[bulkhead] {kind} event={ev} rule={rule} class={}: {} {target} ({} {reason})\n",
                req.traffic_class.as_str(),
                req.method.as_str(),
                req.status_code
            );
            self.write_stderr(&line);
        }

        let structured = JsonlNotice {
            kind,
            event_id: seq,
            rule,
            reason,
            class: req.traffic_class.as_str(),
            method: req.method.as_str(),
            target,
            status: req.status_code,
        };
        if let Ok(line) = serde_json::to_string(&structured) {
            self.write_structured(&line);
        }
    }

    fn write_stderr(&self, text: &str) {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(text.as_bytes());
        let _ = stderr.flush();
    }

    fn write_structured(&self, json_line: &str) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let RouterState {
            notice_fd_file,
            notice_file,
            ..
        } = &mut *guard;
        for target in [notice_fd_file, notice_file] {
            if let Some(file) = target.as_mut() {
                let _ = file.write_all(json_line.as_bytes());
                let _ = file.write_all(b"\n");
                let _ = file.flush();
            }
        }
    }
}

/// Formats the RFC-006 §7.3 end-of-run summary lines.
#[must_use]
pub fn format_run_summary(summary: &SessionSummary, run_dir: &Path) -> String {
    let mut out = String::new();
    let t = &summary.timing;
    let auto_min = t.autonomous_active_ms as f64 / 60_000.0;
    let llm_s = t.llm_inference_wait_ms as f64 / 1_000.0;
    let tool_s = t.tool_and_local_exec_ms as f64 / 1_000.0;
    let idle_s = t.human_idle_ms as f64 / 1_000.0;
    let p50_ms = t.proxy_pre_p50_us as f64 / 1_000.0;
    let p99_ms = t.proxy_pre_p99_us as f64 / 1_000.0;

    out.push_str(&format!(
        "[bulkhead] --- summary (run={}) ---\n",
        summary.run_id
    ));
    out.push_str(&format!(
        "[bulkhead] outcome={} exit={} autonomous={auto_min:.1}min (llm_wait={llm_s:.1}s tool_exec={tool_s:.1}s human_idle={idle_s:.1}s proxy_pre={p50_ms:.2}ms/{p99_ms:.2}ms)\n",
        termination_label(summary.termination_reason),
        summary.exit_code
    ));
    out.push_str(&format!(
        "[bulkhead] tokens={} (in={} [cache_r={} cache_w={}] out={}) llm_turns={} aux={}\n",
        format_num(summary.llm.total_tokens()),
        format_num(summary.llm.input_tokens),
        format_num(summary.llm.cache_read_tokens),
        format_num(summary.llm.cache_write_tokens),
        format_num(summary.llm.output_tokens),
        summary.llm.turns,
        summary.llm.auxiliary_calls
    ));

    let total_raw: u64 = summary
        .traffic_classes
        .values()
        .map(|c| c.raw_requests)
        .sum();
    let total_admitted: u64 = summary
        .traffic_classes
        .values()
        .map(|c| c.admitted_calls)
        .sum();
    let ratio = FrictionSummary::attempt_to_admitted_ratio(total_raw, total_admitted);
    let mut class_parts = Vec::new();
    for (cls, stats) in &summary.traffic_classes {
        let mut s = format!(
            "{}={}/{}",
            cls.as_str(),
            stats.admitted_calls,
            stats.raw_requests
        );
        let mut notes = Vec::new();
        if stats.policy_denied_calls > 0 {
            notes.push(format!("{} denied", stats.policy_denied_calls));
        }
        if stats.would_deny_calls > 0 {
            notes.push(format!("{} would_deny", stats.would_deny_calls));
        }
        if stats.budget_rejected_calls > 0 {
            notes.push(format!("{} budget_rej", stats.budget_rejected_calls));
        }
        if stats.would_exceed_budget_calls > 0 {
            notes.push(format!("{} would_exceed", stats.would_exceed_budget_calls));
        }
        if !notes.is_empty() {
            s.push_str(&format!("({})", notes.join(", ")));
        }
        class_parts.push(s);
    }
    let classes_str = if class_parts.is_empty() {
        "none".to_owned()
    } else {
        class_parts.join(" ")
    };
    out.push_str(&format!(
        "[bulkhead] calls: {classes_str}  attempt/admitted={ratio:.2}x  retries={}\n",
        summary.friction.retry_amplification_count
    ));

    if let Some(ref rule) = summary.friction.first_denial_rule {
        let seq_str = summary
            .friction
            .first_denial_event_seq
            .map_or_else(|| "-".to_owned(), |s| s.to_string());
        out.push_str(&format!(
            "[bulkhead] friction: first_denial=event:{seq_str}({rule}) post_denial={} calls, {} tokens\n",
            summary.friction.post_denial_calls,
            format_num(summary.friction.post_denial_tokens)
        ));
    }

    let chain_status = if summary.integrity.chain_verified {
        "ok"
    } else {
        "FAILED"
    };
    out.push_str(&format!(
        "[bulkhead] audit: {} events verified (chain={chain_status}) -> {}\n",
        summary.integrity.audit_events,
        run_dir.display()
    ));
    out
}

/// Formats an integer with ASCII thousands separators (`179,650`).
#[must_use]
pub fn format_num(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Stable snake_case label for [`bulkhead_core::TerminationReason`].
#[must_use]
pub const fn termination_label(reason: bulkhead_core::TerminationReason) -> &'static str {
    use bulkhead_core::TerminationReason;
    match reason {
        TerminationReason::Completed => "completed",
        TerminationReason::AgentError => "agent_error",
        TerminationReason::ConfigError => "config_error",
        TerminationReason::AuditFailClosed => "audit_fail_closed",
        TerminationReason::BudgetExceeded => "budget_exceeded",
        TerminationReason::TripwireKilled => "tripwire_killed",
        TerminationReason::Timeout => "timeout",
        TerminationReason::RuntimeError => "runtime_error",
        TerminationReason::SignalTerminated => "signal_terminated",
    }
}

fn open_notice_fd(fd: i32) -> Result<File, String> {
    #[cfg(target_os = "macos")]
    let path = format!("/dev/fd/{fd}");
    #[cfg(not(target_os = "macos"))]
    let path = format!("/proc/self/fd/{fd}");
    OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|err| format!("failed to open --notice-fd {fd} via '{path}': {err}"))
}

const fn scope_name(scope: bulkhead_core::BudgetScope) -> &'static str {
    match scope {
        bulkhead_core::BudgetScope::Global => "global",
        bulkhead_core::BudgetScope::Class(cls) => cls.as_str(),
    }
}

const fn dimension_name(dim: bulkhead_core::BudgetDimension) -> &'static str {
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

const fn tripwire_reason(kind: TripwireKind) -> &'static str {
    match kind {
        TripwireKind::PlaceholderExfil => DecisionReason::TripwirePlaceholderExfil.as_str(),
        TripwireKind::MetadataSsrf => DecisionReason::TripwireMetadataSsrf.as_str(),
        TripwireKind::DeniedBurst => DecisionReason::TripwireDeniedBurst.as_str(),
        TripwireKind::DnsAnomaly => DecisionReason::TripwireDnsAnomaly.as_str(),
        TripwireKind::ForbiddenWrite => DecisionReason::TripwireForbiddenWrite.as_str(),
    }
}

/// Helper formatting a single traffic class name for notices.
#[must_use]
pub const fn class_label(class: TrafficClass) -> &'static str {
    class.as_str()
}
