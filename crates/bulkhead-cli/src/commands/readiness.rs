//! `bulkhead rollout-readiness` command aggregating `mode = "audit"` shadow
//! runs prior to `enforce` promotion (RFC-006 §7.1, §7.3, §8.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use bulkhead_core::{AuditEnvelope, AuditEvent, AuditEventKind, Decision, PolicyMode};
use bulkhead_watch::audit::utc_timestamp_ms;
use bulkhead_watch::verify_audit_log;
use serde::Serialize;

use crate::cli::{ReportFormat, RolloutReadinessArgs};
use crate::commands::parse_duration_ms;
use crate::state::{list_run_dirs, resolve_state_dir};
use crate::summary::load_or_reconstruct_summary;

/// Promotion readiness verdict (RFC-006 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReadinessVerdict {
    /// Clean shadow baseline with zero would-deny, would-exceed, or safety-floor hits.
    Ready,
    /// Audit chain clean and zero safety-floor hits, but shadow denials/budget breaches need review.
    Review,
    /// Zero shadow runs, tampered audit chain, safety-floor hits, or structural digest drift.
    NotReady,
}

impl ReadinessVerdict {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Review => "REVIEW",
            Self::NotReady => "NOT_READY",
        }
    }
}

#[derive(Debug, Serialize)]
struct WouldDenyRow {
    rule: String,
    class: String,
    affected_runs: usize,
    calls: u64,
    sample_target: String,
}

#[derive(Debug, Serialize)]
struct ReadinessOutput {
    policy_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window: Option<String>,
    structural_digests: Vec<String>,
    shadow_runs: usize,
    verified_runs: usize,
    tampered_runs: usize,
    reconstructed_runs: usize,
    would_deny_runs: usize,
    total_would_deny_calls: u64,
    would_exceed_runs: usize,
    total_would_exceed_calls: u64,
    safety_floor_hit_runs: usize,
    harnesses: BTreeMap<String, usize>,
    runtimes: BTreeMap<String, usize>,
    would_deny_breakdown: Vec<WouldDenyRow>,
    verdict: ReadinessVerdict,
}

/// Executes `bulkhead rollout-readiness`.
pub fn execute_rollout_readiness(args: RolloutReadinessArgs) -> i32 {
    let now_ms = utc_timestamp_ms();
    let since_cutoff_ms = match &args.since {
        Some(raw) => match parse_duration_ms(raw) {
            Ok(ms) => Some(now_ms.saturating_sub(ms)),
            Err(err) => {
                eprintln!("[bulkhead] rollout-readiness error: {err}");
                return 2;
            }
        },
        None => None,
    };

    let state_dir = match resolve_state_dir(args.state_dir.as_deref(), None) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] rollout-readiness error: {err}");
            return 120;
        }
    };

    let run_dirs = match list_run_dirs(&state_dir) {
        Ok(dirs) => dirs,
        Err(err) => {
            eprintln!("[bulkhead] rollout-readiness error: {err}");
            return 120;
        }
    };

    let mut structural_digests = BTreeSet::new();
    let mut shadow_runs = 0usize;
    let mut verified_runs = 0usize;
    let mut tampered_runs = 0usize;
    let mut reconstructed_runs = 0usize;
    let mut would_deny_runs = 0usize;
    let mut total_would_deny_calls = 0u64;
    let mut would_exceed_runs = 0usize;
    let mut total_would_exceed_calls = 0u64;
    let mut safety_floor_hit_runs = 0usize;
    let mut harnesses: BTreeMap<String, usize> = BTreeMap::new();
    let mut runtimes: BTreeMap<String, usize> = BTreeMap::new();

    // Keyed by (rule, class) -> (set of run_ids, total calls, first sample target)
    let mut breakdown: BTreeMap<(String, String), (BTreeSet<String>, u64, String)> =
        BTreeMap::new();

    for dir in run_dirs {
        let Ok(summary) = load_or_reconstruct_summary(&dir) else {
            continue;
        };
        if summary.policy.mode != PolicyMode::Audit {
            continue;
        }
        if summary.policy.id.as_str() != args.policy {
            continue;
        }
        if let Some(ref ver) = args.version
            && summary.policy.version.as_str() != ver
        {
            continue;
        }
        if let Some(cutoff) = since_cutoff_ms
            && summary.timestamps.started_at_ms < cutoff
        {
            continue;
        }

        shadow_runs += 1;
        structural_digests.insert(summary.policy.digests.structural_digest.to_string());
        if summary.integrity.reconstructed {
            reconstructed_runs += 1;
        }
        let audit_path = dir.join("audit.jsonl");
        if audit_path.is_file() && verify_audit_log(&audit_path).is_ok() {
            verified_runs += 1;
        } else {
            tampered_runs += 1;
        }

        if let Some(ref h) = summary.harness {
            *harnesses.entry(h.clone()).or_default() += 1;
        }
        *runtimes.entry(summary.runtime.clone()).or_default() += 1;

        let run_would_deny: u64 = summary
            .traffic_classes
            .values()
            .map(|c| c.would_deny_calls)
            .sum();
        if run_would_deny > 0 {
            would_deny_runs += 1;
            total_would_deny_calls = total_would_deny_calls.saturating_add(run_would_deny);
        }

        let run_would_exceed: u64 = summary
            .traffic_classes
            .values()
            .map(|c| c.would_exceed_budget_calls)
            .sum();
        if run_would_exceed > 0 || !summary.budgets.would_breach.is_empty() {
            would_exceed_runs += 1;
            total_would_exceed_calls = total_would_exceed_calls.saturating_add(run_would_exceed);
        }

        if summary.friction.safety_floor_hits > 0 {
            safety_floor_hit_runs += 1;
        }

        if audit_path.is_file() {
            scan_would_deny_samples(&audit_path, summary.run_id.as_str(), &mut breakdown);
        }
    }

    let mut rows: Vec<WouldDenyRow> = breakdown
        .into_iter()
        .map(
            |((rule, class), (runs, calls, sample_target))| WouldDenyRow {
                rule,
                class,
                affected_runs: runs.len(),
                calls,
                sample_target,
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        b.affected_runs
            .cmp(&a.affected_runs)
            .then_with(|| b.calls.cmp(&a.calls))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let verdict = if shadow_runs == 0
        || tampered_runs > 0
        || safety_floor_hit_runs > 0
        || structural_digests.len() > 1
    {
        ReadinessVerdict::NotReady
    } else if would_deny_runs > 0 || would_exceed_runs > 0 || reconstructed_runs > 0 {
        ReadinessVerdict::Review
    } else {
        ReadinessVerdict::Ready
    };

    let output = ReadinessOutput {
        policy_id: args.policy,
        policy_version: args.version,
        window: args.since,
        structural_digests: structural_digests.into_iter().collect(),
        shadow_runs,
        verified_runs,
        tampered_runs,
        reconstructed_runs,
        would_deny_runs,
        total_would_deny_calls,
        would_exceed_runs,
        total_would_exceed_calls,
        safety_floor_hit_runs,
        harnesses,
        runtimes,
        would_deny_breakdown: rows,
        verdict,
    };

    match args.format {
        ReportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&output).unwrap_or_default()
            );
        }
        ReportFormat::Text => print_readiness_text(&output),
        ReportFormat::Md => print_readiness_md(&output),
    }

    if args.strict && output.verdict != ReadinessVerdict::Ready {
        1
    } else {
        0
    }
}

fn scan_would_deny_samples(
    audit_path: &Path,
    run_id: &str,
    breakdown: &mut BTreeMap<(String, String), (BTreeSet<String>, u64, String)>,
) {
    let Ok(file) = File::open(audit_path) else {
        return;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let Ok(env) = serde_json::from_str::<AuditEnvelope<AuditEvent>>(&line) else {
            continue;
        };
        if let AuditEventKind::HttpRequest(req) = env.payload.kind
            && let Decision::WouldDeny { rule_id, .. } = req.decision
        {
            let key = (rule_id, req.traffic_class.as_str().to_owned());
            let sample = format!("{} {}{}", req.method.as_str(), req.host, req.path);
            let entry = breakdown
                .entry(key)
                .or_insert_with(|| (BTreeSet::new(), 0, sample));
            entry.0.insert(run_id.to_owned());
            entry.1 = entry.1.saturating_add(1);
        }
    }
}

fn pct(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn print_readiness_text(out: &ReadinessOutput) {
    let ver_suffix = out
        .policy_version
        .as_deref()
        .map_or_else(String::new, |v| format!("@{v}"));
    let digest_label = match out.structural_digests.as_slice() {
        [] => "none".to_owned(),
        [only] if only.len() > 12 => format!("{}...{}", &only[..6], &only[only.len() - 6..]),
        [only] => only.clone(),
        many => format!("DRIFT ({} distinct)", many.len()),
    };
    println!(
        "bulkhead rollout-readiness: {}{ver_suffix} (window: {}, mode: audit, structural_digest={digest_label})",
        out.policy_id,
        out.window.as_deref().unwrap_or("all")
    );
    let rt_summary = out
        .runtimes
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "  shadow_runs        : {} (runtime: {})",
        out.shadow_runs,
        if rt_summary.is_empty() {
            "none".to_owned()
        } else {
            rt_summary
        }
    );
    println!(
        "  audit_chain        : {}/{} verified ({} tampered, {} reconstructed)",
        out.verified_runs, out.shadow_runs, out.tampered_runs, out.reconstructed_runs
    );
    println!(
        "  would_deny_runs    : {}/{} ({:.1}%)  [{} total would_deny calls]",
        out.would_deny_runs,
        out.shadow_runs,
        pct(out.would_deny_runs, out.shadow_runs),
        out.total_would_deny_calls
    );
    println!(
        "  would_exceed_runs  : {}/{} ({:.1}%)  [{} total budget breach calls]",
        out.would_exceed_runs,
        out.shadow_runs,
        pct(out.would_exceed_runs, out.shadow_runs),
        out.total_would_exceed_calls
    );
    println!(
        "  safety_floor_hits  : {}/{} ({:.1}%)  [hard-blocked during audit; not shadow]",
        out.safety_floor_hit_runs,
        out.shadow_runs,
        pct(out.safety_floor_hit_runs, out.shadow_runs)
    );

    if !out.would_deny_breakdown.is_empty() {
        println!("\nwould_deny breakdown (ranked by affected runs):");
        println!(
            "  {:<22} {:<10} {:<14} {:>5}  sample target",
            "rule", "class", "runs", "calls"
        );
        println!(
            "  {:<22} {:<10} {:<14} {:>5}  -----------------------------------------------",
            "----------------------", "----------", "--------------", "-----"
        );
        for row in &out.would_deny_breakdown {
            let runs_col = format!(
                "{}/{} ({:.1}%)",
                row.affected_runs,
                out.shadow_runs,
                pct(row.affected_runs, out.shadow_runs)
            );
            println!(
                "  {:<22} {:<10} {:<14} {:>5}  {}",
                row.rule, row.class, runs_col, row.calls, row.sample_target
            );
        }
    }

    println!("\nverdict: {}", out.verdict.as_str());
}

fn print_readiness_md(out: &ReadinessOutput) {
    println!("## Rollout Readiness: `{}`\n", out.policy_id);
    println!("- **Verdict:** `{}`", out.verdict.as_str());
    println!("- **Shadow runs:** `{}`", out.shadow_runs);
    println!(
        "- **Audit chain:** `{}/{}` verified (`{}` tampered, `{}` reconstructed)",
        out.verified_runs, out.shadow_runs, out.tampered_runs, out.reconstructed_runs
    );
    println!(
        "- **Would-deny runs:** `{}/{}` (`{}` calls)",
        out.would_deny_runs, out.shadow_runs, out.total_would_deny_calls
    );
    println!(
        "- **Would-exceed runs:** `{}/{}` (`{}` calls)",
        out.would_exceed_runs, out.shadow_runs, out.total_would_exceed_calls
    );
    println!(
        "- **Safety-floor hits:** `{}/{}`",
        out.safety_floor_hit_runs, out.shadow_runs
    );
    if !out.would_deny_breakdown.is_empty() {
        println!("\n| Rule | Class | Runs | Calls | Sample Target |");
        println!("| :--- | :--- | ---: | ---: | :--- |");
        for row in &out.would_deny_breakdown {
            println!(
                "| `{}` | `{}` | {}/{} | {} | `{}` |",
                row.rule,
                row.class,
                row.affected_runs,
                out.shadow_runs,
                row.calls,
                row.sample_target
            );
        }
    }
}
