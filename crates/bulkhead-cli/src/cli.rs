//! Command-line argument schema for `bulkhead` (RFC-006 §7.1).

use std::path::PathBuf;

use bulkhead_core::PolicyMode;
use clap::{Args, Parser, Subcommand, ValueEnum};

/// Top-level `bulkhead` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "bulkhead",
    version,
    about = "Out-of-sandbox boundary plane for AI coding agents"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands defined by RFC-006 §7.1.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a command inside the Bulkhead boundary plane.
    Run(RunArgs),
    /// Validate or compare declarative `bulkhead.toml` policies.
    Policy(PolicyCommand),
    /// Verify tamper-evident out-of-band audit logs.
    Audit(AuditCommand),
    /// Render a single-run developer and governance telemetry summary.
    Report(ReportArgs),
    /// Compare baseline and candidate permission-subset or model runs.
    Compare(CompareArgs),
    /// Evaluate shadow (`mode = "audit"`) runs for promotion to `enforce`.
    RolloutReadiness(RolloutReadinessArgs),
}

/// CLI enforcement mode override (`audit` or `enforce`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliMode {
    /// Shadow mode: log `would_deny` and `would_exceed_budget` while keeping hard safety floors active.
    Audit,
    /// Enforcement mode: block policy and budget violations.
    Enforce,
}

impl From<CliMode> for PolicyMode {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::Audit => Self::Audit,
            CliMode::Enforce => Self::Enforce,
        }
    }
}

/// Output format for commands supporting text or JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum TextOrJsonFormat {
    /// Human-readable terminal output.
    #[default]
    Text,
    /// Machine-readable JSON output.
    Json,
}

/// Output format for commands supporting text, JSON, or Markdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ReportFormat {
    /// Human-readable terminal output.
    #[default]
    Text,
    /// Machine-readable JSON output.
    Json,
    /// GitHub-flavored Markdown report.
    Md,
}

/// Arguments for `bulkhead run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to declarative `bulkhead.toml` policy file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Override policy enforcement mode (`audit` or `enforce`).
    #[arg(long, value_enum)]
    pub mode: Option<CliMode>,

    /// Override sandbox runtime adapter (`nono` or `microsandbox`).
    #[arg(long)]
    pub runtime: Option<String>,

    /// Cached OCI image for `--runtime microsandbox` (falls back to `$BULKHEAD_MICROSANDBOX_IMAGE`).
    #[arg(long)]
    pub microsandbox_image: Option<String>,

    /// Key-value session metadata tags (`k=v`), repeatable.
    #[arg(long = "session-tag", value_name = "K=V")]
    pub session_tags: Vec<String>,

    /// Optional agent harness label (defaults to target command basename).
    #[arg(long)]
    pub harness: Option<String>,

    /// Optional experiment identifier override.
    #[arg(long)]
    pub experiment_id: Option<String>,

    /// Optional experiment arm label override.
    #[arg(long)]
    pub experiment_arm: Option<String>,

    /// Optional wall-clock timeout in seconds (exits 124 on expiry).
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Force non-TTY headless mode (`human_idle_ms = 0`).
    #[arg(long, conflicts_with = "interactive")]
    pub headless: bool,

    /// Force interactive PTY proxy mode.
    #[arg(long, conflicts_with = "headless")]
    pub interactive: bool,

    /// Suppress host-side stderr notices and end-of-run summary.
    #[arg(long, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Emit host-side stderr notices and end-of-run summary even when stderr is not a TTY.
    #[arg(long, conflicts_with = "quiet")]
    pub verbose: bool,

    /// Write structured JSONL host-side notices to an inherited host file descriptor (`>= 3`).
    #[arg(long, value_name = "FD")]
    pub notice_fd: Option<i32>,

    /// Append structured JSONL host-side notices to a host file outside the sandbox.
    #[arg(long, value_name = "PATH")]
    pub notice_file: Option<PathBuf>,

    /// Target command and arguments to run inside the sandbox.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

/// `bulkhead policy` command group.
#[derive(Debug, Args)]
pub struct PolicyCommand {
    /// Policy operation.
    #[command(subcommand)]
    pub action: PolicyAction,
}

/// Operations under `bulkhead policy`.
#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    /// Parse, validate, and lint a `bulkhead.toml` policy file.
    Check(PolicyCheckArgs),
    /// Compare two `bulkhead.toml` policies and verify promotion integrity.
    Diff(PolicyDiffArgs),
}

/// Arguments for `bulkhead policy check`.
#[derive(Debug, Args)]
pub struct PolicyCheckArgs {
    /// Path to `bulkhead.toml`.
    pub path: PathBuf,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = TextOrJsonFormat::Text)]
    pub format: TextOrJsonFormat,
}

/// Arguments for `bulkhead policy diff`.
#[derive(Debug, Args)]
pub struct PolicyDiffArgs {
    /// Baseline (older) `bulkhead.toml` path.
    pub old: PathBuf,

    /// Candidate (newer) `bulkhead.toml` path.
    pub new: PathBuf,

    /// Output format (`text`, `json`, or `md`).
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
}

/// `bulkhead audit` command group.
#[derive(Debug, Args)]
pub struct AuditCommand {
    /// Audit operation.
    #[command(subcommand)]
    pub action: AuditAction,
}

/// Operations under `bulkhead audit`.
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Verify the SHA-256 hash chain of a run's `audit.jsonl`.
    Verify(AuditVerifyArgs),
}

/// Arguments for `bulkhead audit verify`.
#[derive(Debug, Args)]
pub struct AuditVerifyArgs {
    /// Target run ID, `latest`, run directory, or path to `audit.jsonl`.
    pub target: String,

    /// Override host audit state directory (defaults to `~/.local/state/bulkhead`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Require the final record to be `session_finished`.
    #[arg(long)]
    pub require_finished: bool,

    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = TextOrJsonFormat::Text)]
    pub format: TextOrJsonFormat,
}

/// Arguments for `bulkhead report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Target run ID, `latest`, or run directory.
    pub target: String,

    /// Override host audit state directory (defaults to `~/.local/state/bulkhead`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Output format (`text`, `json`, or `md`).
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
}

/// Arguments for `bulkhead compare`.
#[derive(Debug, Args)]
pub struct CompareArgs {
    /// Conjunctive selector for baseline runs (e.g., `policy:eng-dev@1.0,mode:enforce`).
    #[arg(long)]
    pub baseline: String,

    /// Conjunctive selector for candidate runs (e.g., `policy:eng-dev@1.1,mode:enforce`).
    #[arg(long)]
    pub candidate: String,

    /// Override host audit state directory (defaults to `~/.local/state/bulkhead`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Output format (`text`, `json`, or `md`).
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
}

/// Arguments for `bulkhead rollout-readiness`.
#[derive(Debug, Args)]
pub struct RolloutReadinessArgs {
    /// Policy ID to evaluate across shadow (`mode = "audit"`) runs.
    #[arg(long)]
    pub policy: String,

    /// Optional policy version filter.
    #[arg(long)]
    pub version: Option<String>,

    /// Lookback window (e.g., `7d`, `24h`, `30m`).
    #[arg(long)]
    pub since: Option<String>,

    /// Override host audit state directory (defaults to `~/.local/state/bulkhead`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Exit with status `1` unless the readiness verdict is `READY`.
    #[arg(long)]
    pub strict: bool,

    /// Output format (`text`, `json`, or `md`).
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
}
