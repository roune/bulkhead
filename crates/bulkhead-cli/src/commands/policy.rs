//! `bulkhead policy check` and `bulkhead policy diff` commands (RFC-006 §3.3, §7.1).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use bulkhead_core::{ExhaustionMode, PolicyEngine, PolicyMode, TransportMode};
use bulkhead_policy::{
    BudgetLimitConfig, CompiledPolicy, PolicyConfig, RouteConfig,
    validate_runtime_path_disjointness, validate_runtime_sandbox_extra_path,
};
use serde::Serialize;

use crate::cli::{PolicyCheckArgs, PolicyDiffArgs, ReportFormat, TextOrJsonFormat};
use crate::state::{expand_home_path, resolve_state_dir};

/// Semantic direction of a single policy change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDirection {
    /// Expands permissions, weakens caps, or shifts `enforce -> audit`.
    Widening,
    /// Restricts permissions, tightens caps, or shifts `audit -> enforce`.
    Narrowing,
    /// Metadata or non-security-expanding adjustment.
    Neutral,
}

impl ChangeDirection {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Widening => "widening",
            Self::Narrowing => "narrowing",
            Self::Neutral => "neutral",
        }
    }
}

/// One semantic delta entry emitted by `bulkhead policy diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffEntry {
    /// Section and item identifier (e.g., `route:anthropic-inference`).
    pub target: String,
    /// Impact direction (`widening`, `narrowing`, `neutral`).
    pub direction: ChangeDirection,
    /// Human-readable description of the change.
    pub detail: String,
}

#[derive(Debug, Serialize)]
struct CheckOutput {
    valid: bool,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<PolicyMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    structural_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_file_sha256: Option<String>,
    routes: usize,
    credentials: usize,
    budget_scopes: Vec<String>,
    hints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DiffOutput {
    old_path: String,
    new_path: String,
    old_policy: String,
    new_policy: String,
    old_mode: PolicyMode,
    new_mode: PolicyMode,
    old_policy_digest: String,
    new_policy_digest: String,
    old_structural_digest: String,
    new_structural_digest: String,
    policy_digest_match: bool,
    structural_digest_match: bool,
    clean_mode_promotion: bool,
    changes: Vec<DiffEntry>,
}

/// Executes `bulkhead policy check`.
pub fn execute_check(args: PolicyCheckArgs) -> i32 {
    let bytes = match std::fs::read(&args.path) {
        Ok(bytes) => bytes,
        Err(err) => {
            emit_check_error(
                &args,
                format!("failed to read '{}': {err}", args.path.display()),
            );
            return 120;
        }
    };

    let compiled = match CompiledPolicy::from_toml_bytes(&bytes) {
        Ok(compiled) => compiled,
        Err(err) => {
            emit_check_error(&args, err.to_string());
            return 1;
        }
    };

    if let Err(err) = check_runtime_paths(compiled.config()) {
        emit_check_error(&args, err);
        return 1;
    }

    let cfg = compiled.config();
    let ident = compiled.identity();
    let digests = compiled.digests();
    let hints = platform_hints(cfg);
    let budget_scopes: Vec<String> = cfg
        .budgets
        .scopes
        .keys()
        .map(|s| scope_name(*s).to_owned())
        .collect();

    let out = CheckOutput {
        valid: true,
        path: args.path.display().to_string(),
        policy_id: Some(ident.id.to_string()),
        policy_version: Some(ident.version.to_string()),
        mode: Some(ident.mode),
        policy_digest: Some(digests.policy_digest.to_string()),
        structural_digest: Some(digests.structural_digest.to_string()),
        raw_file_sha256: Some(digests.raw_file_sha256.to_string()),
        routes: cfg.routes.len(),
        credentials: cfg.credentials.len(),
        budget_scopes,
        hints,
        error: None,
    };

    match args.format {
        TextOrJsonFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        }
        TextOrJsonFormat::Text => {
            println!(
                "policy check: OK ({}@{} mode={})",
                ident.id,
                ident.version,
                ident.mode.as_str()
            );
            println!("  policy_digest    : {}", digests.policy_digest);
            println!("  structural_digest: {}", digests.structural_digest);
            println!("  raw_file_sha256  : {}", digests.raw_file_sha256);
            println!(
                "  summary          : {} route(s), {} credential slot(s), {} budget scope(s) ({})",
                out.routes,
                out.credentials,
                out.budget_scopes.len(),
                if out.budget_scopes.is_empty() {
                    "none".to_owned()
                } else {
                    out.budget_scopes.join(", ")
                }
            );
            for hint in &out.hints {
                println!("  hint             : {hint}");
            }
        }
    }
    0
}

/// Executes `bulkhead policy diff`.
pub fn execute_diff(args: PolicyDiffArgs) -> i32 {
    let old = match load_policy(&args.old) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[bulkhead] policy diff error: {err}");
            return 120;
        }
    };
    let new = match load_policy(&args.new) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[bulkhead] policy diff error: {err}");
            return 120;
        }
    };

    let changes = compute_policy_diff(old.config(), new.config());
    let policy_digest_match = old.digests().policy_digest == new.digests().policy_digest;
    let structural_digest_match = old.digests().matches_structure(new.digests());
    let clean_mode_promotion = structural_digest_match
        && old.config().policy.mode == PolicyMode::Audit
        && new.config().policy.mode == PolicyMode::Enforce;

    let output = DiffOutput {
        old_path: args.old.display().to_string(),
        new_path: args.new.display().to_string(),
        old_policy: format!("{}@{}", old.identity().id, old.identity().version),
        new_policy: format!("{}@{}", new.identity().id, new.identity().version),
        old_mode: old.config().policy.mode,
        new_mode: new.config().policy.mode,
        old_policy_digest: old.digests().policy_digest.to_string(),
        new_policy_digest: new.digests().policy_digest.to_string(),
        old_structural_digest: old.digests().structural_digest.to_string(),
        new_structural_digest: new.digests().structural_digest.to_string(),
        policy_digest_match,
        structural_digest_match,
        clean_mode_promotion,
        changes,
    };

    match args.format {
        ReportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&output).unwrap_or_default()
            );
        }
        ReportFormat::Text => print_diff_text(&output),
        ReportFormat::Md => print_diff_md(&output),
    }
    0
}

/// Computes semantic permission-subset changes between `old` and `new`.
#[must_use]
pub fn compute_policy_diff(old: &PolicyConfig, new: &PolicyConfig) -> Vec<DiffEntry> {
    let mut changes = Vec::new();

    if old.policy.id != new.policy.id || old.policy.version != new.policy.version {
        changes.push(DiffEntry {
            target: "policy.identity".to_owned(),
            direction: ChangeDirection::Neutral,
            detail: format!(
                "{}@{} -> {}@{}",
                old.policy.id, old.policy.version, new.policy.id, new.policy.version
            ),
        });
    }

    if old.policy.mode != new.policy.mode {
        let direction = match (old.policy.mode, new.policy.mode) {
            (PolicyMode::Audit, PolicyMode::Enforce) => ChangeDirection::Narrowing,
            (PolicyMode::Enforce, PolicyMode::Audit) => ChangeDirection::Widening,
            _ => ChangeDirection::Neutral,
        };
        changes.push(DiffEntry {
            target: "policy.mode".to_owned(),
            direction,
            detail: format!(
                "{} -> {}",
                old.policy.mode.as_str(),
                new.policy.mode.as_str()
            ),
        });
    }

    diff_routes(old, new, &mut changes);
    diff_credentials(old, new, &mut changes);
    diff_budgets(old, new, &mut changes);
    diff_sandbox(old, new, &mut changes);
    diff_accounting_and_audit(old, new, &mut changes);

    changes
}

fn diff_routes(old: &PolicyConfig, new: &PolicyConfig, out: &mut Vec<DiffEntry>) {
    let old_map: BTreeMap<&str, &RouteConfig> =
        old.routes.iter().map(|r| (r.id.as_str(), r)).collect();
    let new_map: BTreeMap<&str, &RouteConfig> =
        new.routes.iter().map(|r| (r.id.as_str(), r)).collect();
    let all_ids: BTreeSet<&str> = old_map.keys().chain(new_map.keys()).copied().collect();

    for id in all_ids {
        match (old_map.get(id), new_map.get(id)) {
            (None, Some(r)) => out.push(DiffEntry {
                target: format!("route:{id}"),
                direction: ChangeDirection::Widening,
                detail: format!("added route (class={})", r.match_rule.class.as_str()),
            }),
            (Some(r), None) => out.push(DiffEntry {
                target: format!("route:{id}"),
                direction: ChangeDirection::Narrowing,
                detail: format!("removed route (class={})", r.match_rule.class.as_str()),
            }),
            (Some(a), Some(b)) if a != b => {
                let a_methods: BTreeSet<&str> =
                    a.match_rule.methods.iter().map(|m| m.as_str()).collect();
                let b_methods: BTreeSet<&str> =
                    b.match_rule.methods.iter().map(|m| m.as_str()).collect();
                let a_paths: BTreeSet<_> = a.match_rule.paths.iter().collect();
                let b_paths: BTreeSet<_> = b.match_rule.paths.iter().collect();

                let mut added = Vec::new();
                let mut removed = Vec::new();
                for m in b_methods.difference(&a_methods) {
                    added.push(format!("method {m}"));
                }
                for m in a_methods.difference(&b_methods) {
                    removed.push(format!("method {m}"));
                }
                for p in b_paths.difference(&a_paths) {
                    added.push(format!("path {p}"));
                }
                for p in a_paths.difference(&b_paths) {
                    removed.push(format!("path {p}"));
                }
                if a.credential != b.credential {
                    match (&a.credential, &b.credential) {
                        (None, Some(cred)) => added.push(format!("credential {cred}")),
                        (Some(cred), None) => removed.push(format!("credential {cred}")),
                        _ => added.push("credential binding changed".to_owned()),
                    }
                }
                let direction = if !added.is_empty() {
                    ChangeDirection::Widening
                } else if !removed.is_empty() {
                    ChangeDirection::Narrowing
                } else {
                    ChangeDirection::Neutral
                };
                let mut parts = Vec::new();
                if !added.is_empty() {
                    parts.push(format!("added [{}]", added.join(", ")));
                }
                if !removed.is_empty() {
                    parts.push(format!("removed [{}]", removed.join(", ")));
                }
                if parts.is_empty() {
                    parts.push("route metadata/options updated".to_owned());
                }
                out.push(DiffEntry {
                    target: format!("route:{id}"),
                    direction,
                    detail: parts.join("; "),
                });
            }
            _ => {}
        }
    }
}

fn diff_credentials(old: &PolicyConfig, new: &PolicyConfig, out: &mut Vec<DiffEntry>) {
    let all_slots: BTreeSet<_> = old
        .credentials
        .keys()
        .chain(new.credentials.keys())
        .collect();
    for slot in all_slots {
        match (old.credentials.get(slot), new.credentials.get(slot)) {
            (None, Some(c)) => out.push(DiffEntry {
                target: format!("credential:{slot}"),
                direction: ChangeDirection::Widening,
                detail: format!("added credential slot (header={})", c.inject_header),
            }),
            (Some(_), None) => out.push(DiffEntry {
                target: format!("credential:{slot}"),
                direction: ChangeDirection::Narrowing,
                detail: "removed credential slot".to_owned(),
            }),
            (Some(a), Some(b)) if a != b => {
                if a.require_placeholder != b.require_placeholder {
                    let dir = if !b.require_placeholder {
                        ChangeDirection::Widening
                    } else {
                        ChangeDirection::Narrowing
                    };
                    out.push(DiffEntry {
                        target: format!("credential:{slot}.require_placeholder"),
                        direction: dir,
                        detail: format!("{} -> {}", a.require_placeholder, b.require_placeholder),
                    });
                }
                if a.source != b.source
                    || a.inject_header != b.inject_header
                    || a.scheme != b.scheme
                {
                    out.push(DiffEntry {
                        target: format!("credential:{slot}"),
                        direction: ChangeDirection::Neutral,
                        detail: "credential source/header/scheme updated".to_owned(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn diff_budgets(old: &PolicyConfig, new: &PolicyConfig, out: &mut Vec<DiffEntry>) {
    let scopes: BTreeSet<_> = old
        .budgets
        .scopes
        .keys()
        .chain(new.budgets.scopes.keys())
        .copied()
        .collect();

    for scope in scopes {
        let label = scope_name(scope);
        match (old.budgets.get(scope), new.budgets.get(scope)) {
            (None, Some(_)) => out.push(DiffEntry {
                target: format!("budget:{label}"),
                direction: ChangeDirection::Narrowing,
                detail: "added budget scope".to_owned(),
            }),
            (Some(_), None) => out.push(DiffEntry {
                target: format!("budget:{label}"),
                direction: ChangeDirection::Widening,
                detail: "removed budget scope".to_owned(),
            }),
            (Some(a), Some(b)) if a != b => diff_budget_limit(label, a, b, out),
            _ => {}
        }
    }
}

fn diff_budget_limit(
    scope: &str,
    a: &BudgetLimitConfig,
    b: &BudgetLimitConfig,
    out: &mut Vec<DiffEntry>,
) {
    compare_opt_cap(scope, "max_calls", a.max_calls, b.max_calls, out);
    compare_opt_cap(
        scope,
        "max_input_tokens",
        a.max_input_tokens,
        b.max_input_tokens,
        out,
    );
    compare_opt_cap(
        scope,
        "max_output_tokens",
        a.max_output_tokens,
        b.max_output_tokens,
        out,
    );
    compare_opt_cap(
        scope,
        "max_total_tokens",
        a.max_total_tokens,
        b.max_total_tokens,
        out,
    );
    compare_opt_cap(
        scope,
        "max_autonomous_ms",
        a.max_autonomous_ms,
        b.max_autonomous_ms,
        out,
    );
    compare_opt_cap(
        scope,
        "max_egress_bytes",
        a.max_egress_bytes,
        b.max_egress_bytes,
        out,
    );
    if a.on_exhausted != b.on_exhausted {
        let rank = |m: ExhaustionMode| match m {
            ExhaustionMode::SoftDeny429 { .. } => 1,
            ExhaustionMode::SoftDeny403 => 2,
            ExhaustionMode::HardStop => 3,
        };
        let direction = if rank(b.on_exhausted) > rank(a.on_exhausted) {
            ChangeDirection::Narrowing
        } else if rank(b.on_exhausted) < rank(a.on_exhausted) {
            ChangeDirection::Widening
        } else {
            ChangeDirection::Neutral
        };
        out.push(DiffEntry {
            target: format!("budget:{scope}.on_exhausted"),
            direction,
            detail: format!("{:?} -> {:?}", a.on_exhausted, b.on_exhausted),
        });
    }
}

fn compare_opt_cap(
    scope: &str,
    field: &str,
    a: Option<u64>,
    b: Option<u64>,
    out: &mut Vec<DiffEntry>,
) {
    if a == b {
        return;
    }
    let (direction, detail) = match (a, b) {
        (None, Some(v)) => (ChangeDirection::Narrowing, format!("none -> {v}")),
        (Some(v), None) => (ChangeDirection::Widening, format!("{v} -> unlimited")),
        (Some(old_v), Some(new_v)) if new_v < old_v => {
            (ChangeDirection::Narrowing, format!("{old_v} -> {new_v}"))
        }
        (Some(old_v), Some(new_v)) => (ChangeDirection::Widening, format!("{old_v} -> {new_v}")),
        (None, None) => return,
    };
    out.push(DiffEntry {
        target: format!("budget:{scope}.{field}"),
        direction,
        detail,
    });
}

fn diff_sandbox(old: &PolicyConfig, new: &PolicyConfig, out: &mut Vec<DiffEntry>) {
    diff_string_set(
        "sandbox.extra_reads",
        &old.sandbox.extra_reads,
        &new.sandbox.extra_reads,
        out,
    );
    diff_string_set(
        "sandbox.extra_writes",
        &old.sandbox.extra_writes,
        &new.sandbox.extra_writes,
        out,
    );
    diff_string_set(
        "sandbox.env_pass",
        &old.sandbox.env_pass,
        &new.sandbox.env_pass,
        out,
    );
    if old.sandbox.allow_loopback_upstream != new.sandbox.allow_loopback_upstream {
        let direction = if new.sandbox.allow_loopback_upstream {
            ChangeDirection::Widening
        } else {
            ChangeDirection::Narrowing
        };
        out.push(DiffEntry {
            target: "sandbox.allow_loopback_upstream".to_owned(),
            direction,
            detail: format!(
                "{} -> {}",
                old.sandbox.allow_loopback_upstream, new.sandbox.allow_loopback_upstream
            ),
        });
    }
    if old.sandbox.runtime != new.sandbox.runtime {
        out.push(DiffEntry {
            target: "sandbox.runtime".to_owned(),
            direction: ChangeDirection::Neutral,
            detail: format!("{} -> {}", old.sandbox.runtime, new.sandbox.runtime),
        });
    }
}

fn diff_string_set(target: &str, old: &[String], new: &[String], out: &mut Vec<DiffEntry>) {
    let old_set: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let new_set: BTreeSet<&str> = new.iter().map(String::as_str).collect();
    for added in new_set.difference(&old_set) {
        out.push(DiffEntry {
            target: target.to_owned(),
            direction: ChangeDirection::Widening,
            detail: format!("added '{added}'"),
        });
    }
    for removed in old_set.difference(&new_set) {
        out.push(DiffEntry {
            target: target.to_owned(),
            direction: ChangeDirection::Narrowing,
            detail: format!("removed '{removed}'"),
        });
    }
}

fn diff_accounting_and_audit(old: &PolicyConfig, new: &PolicyConfig, out: &mut Vec<DiffEntry>) {
    if old.accounting != new.accounting {
        out.push(DiffEntry {
            target: "accounting".to_owned(),
            direction: ChangeDirection::Neutral,
            detail: "accounting configuration changed".to_owned(),
        });
    }
    if old.audit != new.audit {
        out.push(DiffEntry {
            target: "audit".to_owned(),
            direction: ChangeDirection::Neutral,
            detail: "audit configuration changed".to_owned(),
        });
    }
}

fn check_runtime_paths(cfg: &PolicyConfig) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|err| format!("cannot determine cwd: {err}"))?;
    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let state_dir =
        resolve_state_dir(None, Some(&cfg.audit.state_dir)).map_err(|err| err.to_string())?;
    let extra_reads: Vec<PathBuf> = cfg
        .sandbox
        .extra_reads
        .iter()
        .map(|p| expand_home_path(p))
        .collect::<Result<_, _>>()?;
    let extra_writes: Vec<PathBuf> = cfg
        .sandbox
        .extra_writes
        .iter()
        .map(|p| expand_home_path(p))
        .collect::<Result<_, _>>()?;
    for p in extra_reads.iter().chain(extra_writes.iter()) {
        validate_runtime_sandbox_extra_path(p, host_home.as_deref())
            .map_err(|err| err.to_string())?;
    }
    let mut sandbox_paths: Vec<&Path> =
        Vec::with_capacity(1 + extra_reads.len() + extra_writes.len());
    sandbox_paths.push(cwd.as_path());
    for p in &extra_reads {
        sandbox_paths.push(p.as_path());
    }
    for p in &extra_writes {
        sandbox_paths.push(p.as_path());
    }
    validate_runtime_path_disjointness(&state_dir, &sandbox_paths).map_err(|err| err.to_string())
}

fn platform_hints(cfg: &PolicyConfig) -> Vec<String> {
    let mut hints = Vec::new();
    let has_pattern_b = cfg
        .routes
        .iter()
        .any(|r| r.transport == TransportMode::PatternB);
    if has_pattern_b && cfg!(target_os = "macos") {
        hints.push(
            "macOS Go binaries using Security.framework (e.g., gh) ignore SSL_CERT_FILE; use a pattern_a route or microsandbox runtime for those CLIs (RFC-002)".to_owned(),
        );
    }
    if cfg.sandbox.allow_loopback_upstream {
        hints.push(
            "sandbox.allow_loopback_upstream = true is enabled (intended for local mock testing)"
                .to_owned(),
        );
    }
    hints
}

fn load_policy(path: &Path) -> Result<CompiledPolicy, String> {
    let bytes =
        std::fs::read(path).map_err(|err| format!("failed reading '{}': {err}", path.display()))?;
    CompiledPolicy::from_toml_bytes(&bytes)
        .map_err(|err| format!("invalid policy '{}': {err}", path.display()))
}

fn emit_check_error(args: &PolicyCheckArgs, message: String) {
    match args.format {
        TextOrJsonFormat::Json => {
            let out = CheckOutput {
                valid: false,
                path: args.path.display().to_string(),
                policy_id: None,
                policy_version: None,
                mode: None,
                policy_digest: None,
                structural_digest: None,
                raw_file_sha256: None,
                routes: 0,
                credentials: 0,
                budget_scopes: Vec::new(),
                hints: Vec::new(),
                error: Some(message),
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        }
        TextOrJsonFormat::Text => {
            eprintln!("policy check: FAILED ({}): {message}", args.path.display());
        }
    }
}

fn print_diff_text(out: &DiffOutput) {
    println!(
        "bulkhead policy diff: {} ({}) -> {} ({})",
        out.old_policy,
        out.old_mode.as_str(),
        out.new_policy,
        out.new_mode.as_str()
    );
    println!(
        "  policy_digest    : {} -> {} ({})",
        short_digest(&out.old_policy_digest),
        short_digest(&out.new_policy_digest),
        if out.policy_digest_match {
            "match"
        } else {
            "changed"
        }
    );
    println!(
        "  structural_digest: {} -> {} ({})",
        short_digest(&out.old_structural_digest),
        short_digest(&out.new_structural_digest),
        if out.structural_digest_match {
            "match"
        } else {
            "changed"
        }
    );
    if out.clean_mode_promotion {
        println!(
            "  promotion        : CLEAN audit -> enforce mode promotion (zero rule/budget drift)"
        );
    }
    if out.changes.is_empty() {
        println!("  changes          : none");
        return;
    }
    println!("\nchanges ({}):", out.changes.len());
    for entry in &out.changes {
        println!(
            "  [{:<9}] {:<32} {}",
            entry.direction.as_str(),
            entry.target,
            entry.detail
        );
    }
}

fn print_diff_md(out: &DiffOutput) {
    println!(
        "## Policy Diff: `{}` (`{}`) → `{}` (`{}`)\n",
        out.old_policy,
        out.old_mode.as_str(),
        out.new_policy,
        out.new_mode.as_str()
    );
    println!(
        "- `policy_digest`: `{}` → `{}` ({})",
        short_digest(&out.old_policy_digest),
        short_digest(&out.new_policy_digest),
        if out.policy_digest_match {
            "match"
        } else {
            "changed"
        }
    );
    println!(
        "- `structural_digest`: `{}` → `{}` ({})",
        short_digest(&out.old_structural_digest),
        short_digest(&out.new_structural_digest),
        if out.structural_digest_match {
            "match"
        } else {
            "changed"
        }
    );
    if out.clean_mode_promotion {
        println!(
            "- **Promotion status:** Clean `audit` → `enforce` promotion (zero structural drift)"
        );
    }
    if out.changes.is_empty() {
        println!("\nNo semantic changes.");
        return;
    }
    println!("\n| Direction | Target | Detail |");
    println!("| :--- | :--- | :--- |");
    for entry in &out.changes {
        println!(
            "| `{}` | `{}` | {} |",
            entry.direction.as_str(),
            entry.target,
            entry.detail
        );
    }
}

fn short_digest(hex: &str) -> String {
    if hex.len() <= 16 {
        hex.to_owned()
    } else {
        format!("{}...{}", &hex[..8], &hex[hex.len() - 8..])
    }
}

const fn scope_name(scope: bulkhead_core::BudgetScope) -> &'static str {
    match scope {
        bulkhead_core::BudgetScope::Global => "global",
        bulkhead_core::BudgetScope::Class(cls) => cls.as_str(),
    }
}
