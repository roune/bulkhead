//! `bulkhead report` command (RFC-006 §7.1, §7.3).

use std::path::Path;

use bulkhead_core::{FrictionSummary, SessionSummary};

use crate::cli::{ReportArgs, ReportFormat};
use crate::notices::{format_num, format_run_summary, termination_label};
use crate::state::{resolve_run_dir, resolve_state_dir};
use crate::summary::load_or_reconstruct_summary;

/// Executes `bulkhead report`.
pub fn execute_report(args: ReportArgs) -> i32 {
    let state_dir = match resolve_state_dir(args.state_dir.as_deref(), None) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] report error: {err}");
            return 120;
        }
    };

    let run_dir = match resolve_run_dir(&args.target, &state_dir) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] report error: {err}");
            return 120;
        }
    };

    let summary = match load_or_reconstruct_summary(&run_dir) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("[bulkhead] report error: {err}");
            return 120;
        }
    };

    match args.format {
        ReportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).unwrap_or_default()
            );
        }
        ReportFormat::Text => print_report_text(&summary, &run_dir),
        ReportFormat::Md => print_report_md(&summary, &run_dir),
    }
    0
}

fn print_report_text(summary: &SessionSummary, run_dir: &Path) {
    if summary.integrity.reconstructed {
        eprintln!(
            "[bulkhead] warning: summary.json missing; reconstructed offline from audit.jsonl (reconstructed=true)"
        );
    }
    println!(
        "[bulkhead] run={} policy={}@{} mode={} runtime={}",
        summary.run_id,
        summary.policy.id,
        summary.policy.version,
        summary.policy.mode.as_str(),
        summary.runtime
    );
    print!("{}", format_run_summary(summary, run_dir));
    if !summary.friction.top_rules.is_empty() {
        println!("[bulkhead] rule_hits:");
        for (rule, count) in &summary.friction.top_rules {
            println!("  {rule}: {count}");
        }
    }
}

fn print_report_md(summary: &SessionSummary, run_dir: &Path) {
    println!("## Bulkhead Run Report: `{}`\n", summary.run_id);
    if summary.integrity.reconstructed {
        println!(
            "> **Warning:** `summary.json` was missing; metrics were reconstructed offline from `audit.jsonl` (`reconstructed = true`).\n"
        );
    }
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

    println!(
        "- **Policy:** `{}@{}` (`mode = {}`)",
        summary.policy.id,
        summary.policy.version,
        summary.policy.mode.as_str()
    );
    println!("- **Runtime:** `{}`", summary.runtime);
    println!(
        "- **Outcome:** `{}` (exit `{}`)",
        termination_label(summary.termination_reason),
        summary.exit_code
    );
    println!(
        "- **Autonomous time:** `{:.2} min` (wall `{:.1}s`, llm_wait `{:.1}s`, tool_exec `{:.1}s`, idle `{:.1}s`)",
        summary.timing.autonomous_active_ms as f64 / 60_000.0,
        summary.timing.session_wall_ms as f64 / 1_000.0,
        summary.timing.llm_inference_wait_ms as f64 / 1_000.0,
        summary.timing.tool_and_local_exec_ms as f64 / 1_000.0,
        summary.timing.human_idle_ms as f64 / 1_000.0,
    );
    println!(
        "- **Tokens:** `{}` total (`{}` in, `{}` out; cache_r `{}`, cache_w `{}`; turns `{}`, aux `{}`)",
        format_num(summary.llm.total_tokens()),
        format_num(summary.llm.input_tokens),
        format_num(summary.llm.output_tokens),
        format_num(summary.llm.cache_read_tokens),
        format_num(summary.llm.cache_write_tokens),
        summary.llm.turns,
        summary.llm.auxiliary_calls
    );
    println!(
        "- **Calls:** `{total_admitted}` admitted / `{total_raw}` raw (`{ratio:.2}x`, retries `{}`)",
        summary.friction.retry_amplification_count
    );
    println!(
        "- **Audit:** `{}` events, chain_verified=`{}`, path=`{}`",
        summary.integrity.audit_events,
        summary.integrity.chain_verified,
        run_dir.display()
    );
}
