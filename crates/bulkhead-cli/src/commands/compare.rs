//! `bulkhead compare` command over persisted runs (RFC-006 §7.1, §7.3).

use std::collections::{BTreeMap, BTreeSet};

use bulkhead_core::{FrictionSummary, PolicyMode, SessionSummary};
use bulkhead_watch::audit::utc_timestamp_ms;
use serde::Serialize;

use crate::cli::{CompareArgs, ReportFormat};
use crate::commands::parse_duration_ms;
use crate::notices::{format_num, termination_label};
use crate::state::{list_run_dirs, resolve_state_dir};
use crate::summary::load_or_reconstruct_summary;

/// Parsed conjunctive selector matching a subset of persisted runs.
#[derive(Debug, Default, Clone)]
pub struct RunSelector {
    /// `policy:<id>` or `policy:<id>@<ver>`.
    pub policy_id: Option<String>,
    /// Optional policy version from `policy:<id>@<ver>`.
    pub policy_version: Option<String>,
    /// `exp:<id>`.
    pub experiment_id: Option<String>,
    /// `arm:<arm>`.
    pub experiment_arm: Option<String>,
    /// `model:<model>`.
    pub model: Option<String>,
    /// `mode:<audit|enforce>`.
    pub mode: Option<PolicyMode>,
    /// `harness:<harness>`.
    pub harness: Option<String>,
    /// `runtime:<runtime>`.
    pub runtime: Option<String>,
    /// `since:<duration>` converted to minimum UTC epoch ms.
    pub since_ms: Option<u64>,
    /// `run:<run_id>`.
    pub run_id: Option<String>,
    /// `tag:<k>=<v>`.
    pub tags: BTreeMap<String, String>,
}

impl RunSelector {
    /// Parses a comma-separated conjunctive selector (RFC-006 §7.1).
    pub fn parse(raw: &str, now_ms: u64) -> Result<Self, String> {
        let mut sel = Self::default();
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((key, val)) = token.split_once(':') else {
                return Err(format!(
                    "invalid selector clause '{token}': expected <key>:<value>"
                ));
            };
            if val.is_empty() {
                return Err(format!(
                    "invalid selector clause '{token}': empty value for '{key}'"
                ));
            }
            match key {
                "policy" => {
                    if let Some((id, ver)) = val.split_once('@') {
                        if id.is_empty() || ver.is_empty() {
                            return Err(format!("invalid policy selector '{token}'"));
                        }
                        sel.policy_id = Some(id.to_owned());
                        sel.policy_version = Some(ver.to_owned());
                    } else {
                        sel.policy_id = Some(val.to_owned());
                    }
                }
                "exp" => sel.experiment_id = Some(val.to_owned()),
                "arm" => sel.experiment_arm = Some(val.to_owned()),
                "model" => sel.model = Some(val.to_owned()),
                "mode" => {
                    sel.mode = Some(match val {
                        "audit" => PolicyMode::Audit,
                        "enforce" => PolicyMode::Enforce,
                        _ => {
                            return Err(format!(
                                "invalid mode '{val}' in selector (expected audit or enforce)"
                            ));
                        }
                    });
                }
                "harness" => sel.harness = Some(val.to_owned()),
                "runtime" => sel.runtime = Some(val.to_owned()),
                "run" => sel.run_id = Some(val.to_owned()),
                "since" => {
                    let window_ms = parse_duration_ms(val)?;
                    sel.since_ms = Some(now_ms.saturating_sub(window_ms));
                }
                "tag" => {
                    let Some((tk, tv)) = val.split_once('=') else {
                        return Err(format!(
                            "invalid tag selector '{token}': expected tag:<k>=<v>"
                        ));
                    };
                    if tk.is_empty() {
                        return Err(format!("empty tag key in '{token}'"));
                    }
                    sel.tags.insert(tk.to_owned(), tv.to_owned());
                }
                other => {
                    return Err(format!(
                        "unknown selector key '{other}' (supported: policy, exp, arm, model, mode, harness, runtime, since, tag, run)"
                    ));
                }
            }
        }
        Ok(sel)
    }

    /// Returns `true` if `summary` satisfies every predicate in this selector.
    #[must_use]
    pub fn matches(&self, summary: &SessionSummary) -> bool {
        if let Some(ref id) = self.policy_id
            && summary.policy.id.as_str() != id
        {
            return false;
        }
        if let Some(ref ver) = self.policy_version
            && summary.policy.version.as_str() != ver
        {
            return false;
        }
        if let Some(ref exp) = self.experiment_id
            && summary.experiment_id.as_deref() != Some(exp.as_str())
        {
            return false;
        }
        if let Some(ref arm) = self.experiment_arm
            && summary.experiment_arm.as_deref() != Some(arm.as_str())
        {
            return false;
        }
        if let Some(ref model) = self.model
            && !summary.models_observed.iter().any(|m| m == model)
        {
            return false;
        }
        if let Some(mode) = self.mode
            && summary.policy.mode != mode
        {
            return false;
        }
        if let Some(ref harness) = self.harness
            && summary.harness.as_deref() != Some(harness.as_str())
        {
            return false;
        }
        if let Some(ref runtime) = self.runtime
            && summary.runtime != *runtime
        {
            return false;
        }
        if let Some(since_ms) = self.since_ms
            && summary.timestamps.started_at_ms < since_ms
        {
            return false;
        }
        if let Some(ref run_id) = self.run_id
            && summary.run_id.as_str() != run_id
        {
            return false;
        }
        for (k, v) in &self.tags {
            if summary.tags.get(k) != Some(v) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Serialize)]
struct ArmStats {
    selector: String,
    runs: usize,
    modes: Vec<String>,
    models: Vec<String>,
    harnesses: Vec<String>,
    runtimes: Vec<String>,
    structural_digests: Vec<String>,
    admitted_calls_median: f64,
    raw_requests_median: f64,
    policy_denied_median: f64,
    post_denial_calls_median: f64,
    post_denial_tokens_median: f64,
    attempt_to_admitted_ratio_median: f64,
    retry_amplification_median: f64,
    total_tokens_median: f64,
    autonomous_minutes_median: f64,
    usage_incomplete_streams: u64,
    termination_reasons: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
struct CompareOutput {
    baseline: ArmStats,
    candidate: ArmStats,
    warnings: Vec<String>,
}

/// Executes `bulkhead compare`.
pub fn execute_compare(args: CompareArgs) -> i32 {
    let now_ms = utc_timestamp_ms();
    let baseline_sel = match RunSelector::parse(&args.baseline, now_ms) {
        Ok(sel) => sel,
        Err(err) => {
            eprintln!("[bulkhead] compare selector error: {err}");
            return 2;
        }
    };
    let candidate_sel = match RunSelector::parse(&args.candidate, now_ms) {
        Ok(sel) => sel,
        Err(err) => {
            eprintln!("[bulkhead] compare selector error: {err}");
            return 2;
        }
    };

    let state_dir = match resolve_state_dir(args.state_dir.as_deref(), None) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] compare error: {err}");
            return 120;
        }
    };

    let run_dirs = match list_run_dirs(&state_dir) {
        Ok(dirs) => dirs,
        Err(err) => {
            eprintln!("[bulkhead] compare error: {err}");
            return 120;
        }
    };

    let mut summaries = Vec::new();
    for dir in run_dirs {
        if let Ok(summary) = load_or_reconstruct_summary(&dir) {
            summaries.push(summary);
        }
    }

    let baseline_runs: Vec<&SessionSummary> = summaries
        .iter()
        .filter(|s| baseline_sel.matches(s))
        .collect();
    let candidate_runs: Vec<&SessionSummary> = summaries
        .iter()
        .filter(|s| candidate_sel.matches(s))
        .collect();

    if baseline_runs.is_empty() {
        eprintln!(
            "[bulkhead] compare error: baseline selector '{}' matched 0 runs",
            args.baseline
        );
        return 120;
    }
    if candidate_runs.is_empty() {
        eprintln!(
            "[bulkhead] compare error: candidate selector '{}' matched 0 runs",
            args.candidate
        );
        return 120;
    }

    let baseline = aggregate_arm(&args.baseline, &baseline_runs);
    let candidate = aggregate_arm(&args.candidate, &candidate_runs);
    let warnings = detect_confounders(&baseline, &candidate, &baseline_runs, &candidate_runs);

    let output = CompareOutput {
        baseline,
        candidate,
        warnings,
    };

    match args.format {
        ReportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&output).unwrap_or_default()
            );
        }
        ReportFormat::Text => print_compare_text(&output),
        ReportFormat::Md => print_compare_md(&output),
    }
    0
}

fn aggregate_arm(selector: &str, runs: &[&SessionSummary]) -> ArmStats {
    let mut modes = BTreeSet::new();
    let mut models = BTreeSet::new();
    let mut harnesses = BTreeSet::new();
    let mut runtimes = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut termination_reasons: BTreeMap<String, usize> = BTreeMap::new();

    let mut admitted = Vec::with_capacity(runs.len());
    let mut raw = Vec::with_capacity(runs.len());
    let mut denied = Vec::with_capacity(runs.len());
    let mut post_calls = Vec::with_capacity(runs.len());
    let mut post_tokens = Vec::with_capacity(runs.len());
    let mut ratios = Vec::with_capacity(runs.len());
    let mut retries = Vec::with_capacity(runs.len());
    let mut tokens = Vec::with_capacity(runs.len());
    let mut minutes = Vec::with_capacity(runs.len());
    let mut incomplete_streams = 0u64;

    for s in runs {
        modes.insert(s.policy.mode.as_str().to_owned());
        for m in &s.models_observed {
            models.insert(m.clone());
        }
        if let Some(ref h) = s.harness {
            harnesses.insert(h.clone());
        }
        runtimes.insert(s.runtime.clone());
        digests.insert(s.policy.digests.structural_digest.to_string());
        *termination_reasons
            .entry(termination_label(s.termination_reason).to_owned())
            .or_default() += 1;

        let total_admitted: u64 = s.traffic_classes.values().map(|c| c.admitted_calls).sum();
        let total_raw: u64 = s.traffic_classes.values().map(|c| c.raw_requests).sum();
        let total_denied: u64 = s
            .traffic_classes
            .values()
            .map(|c| c.policy_denied_calls)
            .sum();

        admitted.push(total_admitted as f64);
        raw.push(total_raw as f64);
        denied.push(total_denied as f64);
        post_calls.push(s.friction.post_denial_calls as f64);
        post_tokens.push(s.friction.post_denial_tokens as f64);
        ratios.push(FrictionSummary::attempt_to_admitted_ratio(
            total_raw,
            total_admitted,
        ));
        retries.push(s.friction.retry_amplification_count as f64);
        tokens.push(s.llm.total_tokens() as f64);
        minutes.push(s.timing.autonomous_active_ms as f64 / 60_000.0);
        incomplete_streams = incomplete_streams.saturating_add(s.llm.usage_incomplete_streams);
    }

    ArmStats {
        selector: selector.to_owned(),
        runs: runs.len(),
        modes: modes.into_iter().collect(),
        models: models.into_iter().collect(),
        harnesses: harnesses.into_iter().collect(),
        runtimes: runtimes.into_iter().collect(),
        structural_digests: digests.into_iter().collect(),
        admitted_calls_median: median_f64(&mut admitted),
        raw_requests_median: median_f64(&mut raw),
        policy_denied_median: median_f64(&mut denied),
        post_denial_calls_median: median_f64(&mut post_calls),
        post_denial_tokens_median: median_f64(&mut post_tokens),
        attempt_to_admitted_ratio_median: median_f64(&mut ratios),
        retry_amplification_median: median_f64(&mut retries),
        total_tokens_median: median_f64(&mut tokens),
        autonomous_minutes_median: median_f64(&mut minutes),
        usage_incomplete_streams: incomplete_streams,
        termination_reasons,
    }
}

fn detect_confounders(
    baseline: &ArmStats,
    candidate: &ArmStats,
    b_runs: &[&SessionSummary],
    c_runs: &[&SessionSummary],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if baseline.models != candidate.models
        && (!baseline.models.is_empty() || !candidate.models.is_empty())
    {
        warnings.push(format!(
            "model mismatch between arms (baseline={:?}, candidate={:?})",
            baseline.models, candidate.models
        ));
    }
    if baseline.harnesses != candidate.harnesses {
        warnings.push(format!(
            "harness mismatch between arms (baseline={:?}, candidate={:?})",
            baseline.harnesses, candidate.harnesses
        ));
    }
    if baseline.runtimes != candidate.runtimes {
        warnings.push(format!(
            "runtime mismatch between arms (baseline={:?}, candidate={:?})",
            baseline.runtimes, candidate.runtimes
        ));
    }
    let total_incomplete = baseline
        .usage_incomplete_streams
        .saturating_add(candidate.usage_incomplete_streams);
    if total_incomplete > 0 {
        warnings.push(format!(
            "{total_incomplete} inference stream(s) had incomplete/missing LLM usage extraction"
        ));
    }
    // Check structural_digest drift if comparing audit vs enforce on the same policy id@version.
    let same_policy_id_ver = b_runs.first().is_some_and(|b| {
        c_runs.first().is_some_and(|c| {
            b.policy.id == c.policy.id
                && b.policy.version == c.policy.version
                && b.policy.mode != c.policy.mode
        })
    });
    if same_policy_id_ver && baseline.structural_digests != candidate.structural_digests {
        warnings.push(
            "structural_digest differs between audit and enforce arms for the same policy id@version (rules or budgets drifted during promotion)"
                .to_owned(),
        );
    }
    warnings
}

fn median_f64(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

fn format_delta(base: f64, cand: f64, unit: &str) -> String {
    let diff = cand - base;
    let sign = if diff > 0.0 { "+" } else { "" };
    if base.abs() > f64::EPSILON {
        let pct = (diff / base) * 100.0;
        format!("{sign}{diff:.1}{unit} ({sign}{pct:.1}%)")
    } else {
        format!("{sign}{diff:.1}{unit}")
    }
}

fn format_int_delta(base: f64, cand: f64) -> String {
    let diff = cand - base;
    let sign = if diff > 0.0 { "+" } else { "" };
    let diff_i = diff.round() as i64;
    if base.abs() > f64::EPSILON {
        let pct = (diff / base) * 100.0;
        format!("{sign}{diff_i} ({sign}{pct:.1}%)")
    } else {
        format!("{sign}{diff_i}")
    }
}

fn format_outcomes(map: &BTreeMap<String, usize>, total: usize) -> String {
    map.iter()
        .map(|(k, v)| format!("{k} {v}/{total}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_compare_text(out: &CompareOutput) {
    let b = &out.baseline;
    let c = &out.candidate;
    println!("bulkhead compare: baseline vs candidate");
    println!(
        "  baseline : {}  n={}  mode={}  runtime={}",
        b.selector,
        b.runs,
        b.modes.join(","),
        b.runtimes.join(",")
    );
    println!(
        "  candidate: {}  n={}  mode={}  runtime={}\n",
        c.selector,
        c.runs,
        c.modes.join(","),
        c.runtimes.join(",")
    );
    println!(
        "{:<28}  {:<15}  {:<15}  delta",
        "metric", "baseline", "candidate"
    );
    println!(
        "{:<28}  {:<15}  {:<15}  -----------------------",
        "----------------------------", "---------------", "---------------"
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "admitted_calls (median)",
        format_num(b.admitted_calls_median.round() as u64),
        format_num(c.admitted_calls_median.round() as u64),
        format_int_delta(b.admitted_calls_median, c.admitted_calls_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "raw_requests (median)",
        format_num(b.raw_requests_median.round() as u64),
        format_num(c.raw_requests_median.round() as u64),
        format_int_delta(b.raw_requests_median, c.raw_requests_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "policy_denied_calls (med)",
        format_num(b.policy_denied_median.round() as u64),
        format_num(c.policy_denied_median.round() as u64),
        format_int_delta(b.policy_denied_median, c.policy_denied_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "post_denial_calls (med)",
        format_num(b.post_denial_calls_median.round() as u64),
        format_num(c.post_denial_calls_median.round() as u64),
        format_int_delta(b.post_denial_calls_median, c.post_denial_calls_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "post_denial_tokens (med)",
        format_num(b.post_denial_tokens_median.round() as u64),
        format_num(c.post_denial_tokens_median.round() as u64),
        format_int_delta(b.post_denial_tokens_median, c.post_denial_tokens_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {:+.2}x",
        "attempt_to_admitted_ratio",
        format!("{:.2}x", b.attempt_to_admitted_ratio_median),
        format!("{:.2}x", c.attempt_to_admitted_ratio_median),
        c.attempt_to_admitted_ratio_median - b.attempt_to_admitted_ratio_median
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "retry_amplification_count",
        format_num(b.retry_amplification_median.round() as u64),
        format_num(c.retry_amplification_median.round() as u64),
        format_int_delta(b.retry_amplification_median, c.retry_amplification_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "total_tokens (median)",
        format_num(b.total_tokens_median.round() as u64),
        format_num(c.total_tokens_median.round() as u64),
        format_int_delta(b.total_tokens_median, c.total_tokens_median)
    );
    println!(
        "{:<28}  {:<15}  {:<15}  {}",
        "autonomous_minutes (median)",
        format!("{:.2} min", b.autonomous_minutes_median),
        format!("{:.2} min", c.autonomous_minutes_median),
        format_delta(
            b.autonomous_minutes_median,
            c.autonomous_minutes_median,
            " min"
        )
    );
    println!(
        "{:<28}  {:<15}  {:<15}",
        "termination_reason",
        format_outcomes(&b.termination_reasons, b.runs),
        format_outcomes(&c.termination_reasons, c.runs)
    );
    if !out.warnings.is_empty() {
        println!("\nwarnings:");
        for w in &out.warnings {
            println!("  - {w}");
        }
    }
}

fn print_compare_md(out: &CompareOutput) {
    let b = &out.baseline;
    let c = &out.candidate;
    println!("## Bulkhead Compare: Baseline vs Candidate\n");
    println!("- **Baseline:** `{}` (`n={}`)", b.selector, b.runs);
    println!("- **Candidate:** `{}` (`n={}`)\n", c.selector, c.runs);
    println!("| Metric | Baseline | Candidate | Delta |");
    println!("| :--- | ---: | ---: | ---: |");
    println!(
        "| admitted_calls (median) | {} | {} | {} |",
        format_num(b.admitted_calls_median.round() as u64),
        format_num(c.admitted_calls_median.round() as u64),
        format_int_delta(b.admitted_calls_median, c.admitted_calls_median)
    );
    println!(
        "| raw_requests (median) | {} | {} | {} |",
        format_num(b.raw_requests_median.round() as u64),
        format_num(c.raw_requests_median.round() as u64),
        format_int_delta(b.raw_requests_median, c.raw_requests_median)
    );
    println!(
        "| policy_denied_calls (med) | {} | {} | {} |",
        format_num(b.policy_denied_median.round() as u64),
        format_num(c.policy_denied_median.round() as u64),
        format_int_delta(b.policy_denied_median, c.policy_denied_median)
    );
    println!(
        "| total_tokens (median) | {} | {} | {} |",
        format_num(b.total_tokens_median.round() as u64),
        format_num(c.total_tokens_median.round() as u64),
        format_int_delta(b.total_tokens_median, c.total_tokens_median)
    );
    println!(
        "| autonomous_minutes (median) | {:.2} min | {:.2} min | {} |",
        b.autonomous_minutes_median,
        c.autonomous_minutes_median,
        format_delta(
            b.autonomous_minutes_median,
            c.autonomous_minutes_median,
            " min"
        )
    );
    if !out.warnings.is_empty() {
        println!("\n### Confounding Warnings");
        for w in &out.warnings {
            println!("- {w}");
        }
    }
}
