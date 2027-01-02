//! Developer and governance CLI library for Bulkhead (`bulkhead-cli`).
//!
//! Exposes the thin command handlers wired over `bulkhead-core`,
//! `bulkhead-policy`, `bulkhead-watch`, `bulkhead-broker`, and
//! `bulkhead-runtime` (RFC-006 §7–8).

#![forbid(unsafe_code)]

pub mod cli;
pub mod commands;
pub mod credentials;
pub mod notices;
pub mod observer;
pub mod run;
pub mod state;
pub mod summary;

use crate::cli::{AuditAction, Cli, Command, PolicyAction};

/// Dispatches a parsed [`Cli`] command and returns its deterministic POSIX exit
/// code (RFC-006 §8.2).
pub async fn execute(cli: Cli) -> i32 {
    match cli.command {
        Command::Run(args) => run::execute_run(args).await,
        Command::Policy(cmd) => match cmd.action {
            PolicyAction::Check(args) => commands::policy::execute_check(args),
            PolicyAction::Diff(args) => commands::policy::execute_diff(args),
        },
        Command::Audit(cmd) => match cmd.action {
            AuditAction::Verify(args) => commands::audit::execute_verify(args),
        },
        Command::Report(args) => commands::report::execute_report(args),
        Command::Compare(args) => commands::compare::execute_compare(args),
        Command::RolloutReadiness(args) => commands::readiness::execute_rollout_readiness(args),
    }
}
