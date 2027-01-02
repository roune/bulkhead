//! `bulkhead audit verify` command (RFC-004 §6.1, RFC-006 §7.1).

use bulkhead_core::SessionSummary;
use bulkhead_watch::{AuditVerifyOptions, verify_audit_log_with_options};
use serde::Serialize;

use crate::cli::{AuditVerifyArgs, TextOrJsonFormat};
use crate::state::{StateError, resolve_audit_target, resolve_state_dir};

#[derive(Debug, Serialize)]
struct VerifyOutput {
    verified: bool,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    entries: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tail_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_finished: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Executes `bulkhead audit verify`.
pub fn execute_verify(args: AuditVerifyArgs) -> i32 {
    let state_dir = match resolve_state_dir(args.state_dir.as_deref(), None) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] audit verify error: {err}");
            return 120;
        }
    };

    let (audit_path, sibling_summary) = match resolve_audit_target(&args.target, &state_dir) {
        Ok(resolved) => resolved,
        Err(StateError::NotFound(msg)) => {
            eprintln!("[bulkhead] audit verify error: {msg}");
            return 120;
        }
        Err(err) => {
            eprintln!("[bulkhead] audit verify error: {err}");
            return 120;
        }
    };

    let mut options = AuditVerifyOptions {
        require_session_finished: args.require_finished,
        ..AuditVerifyOptions::default()
    };

    // Anchor expected_entries against sibling summary.json when present and
    // non-reconstructed so whole-line tail truncation is detected.
    if let Some(summary_path) = sibling_summary
        && let Ok(bytes) = std::fs::read(&summary_path)
        && let Ok(summary) = serde_json::from_slice::<SessionSummary>(&bytes)
        && !summary.integrity.reconstructed
        && summary.integrity.audit_events > 0
    {
        options.expected_entries = Some(summary.integrity.audit_events);
    }

    match verify_audit_log_with_options(&audit_path, &options) {
        Ok(report) => {
            let out = VerifyOutput {
                verified: true,
                path: audit_path.display().to_string(),
                entries: Some(report.entries),
                last_seq: Some(report.last_seq),
                tail_hash: Some(report.tail_hash.to_string()),
                session_finished: Some(report.session_finished),
                error: None,
            };
            match args.format {
                TextOrJsonFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                }
                TextOrJsonFormat::Text => {
                    println!(
                        "audit verify: OK ({} entries, tail={}, session_finished={}) -> {}",
                        report.entries,
                        report.tail_hash,
                        report.session_finished,
                        audit_path.display()
                    );
                }
            }
            0
        }
        Err(err) => {
            let out = VerifyOutput {
                verified: false,
                path: audit_path.display().to_string(),
                entries: None,
                last_seq: None,
                tail_hash: None,
                session_finished: None,
                error: Some(err.to_string()),
            };
            match args.format {
                TextOrJsonFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                }
                TextOrJsonFormat::Text => {
                    eprintln!("audit verify: FAILED ({}): {err}", audit_path.display());
                }
            }
            1
        }
    }
}
