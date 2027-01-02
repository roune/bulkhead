//! Out-of-band audit, supervision, and autonomy accounting for Bulkhead.
//!
//! `bulkhead-watch` implements the Stage 1 plane specified in
//! `docs/ARCHITECTURE.md` (§6.1–6.3), RFC-004 (§3, §6.1–6.2), and RFC-006 (§6):
//!
//! - [`JsonlAuditSink`]: append-only, `.create_new(true)` (`0600` on Unix)
//!   JSONL writer with parent-directory `sync_all()`, per-record
//!   [`bulkhead_core::Durability`] barriers, bounded fail-closed backpressure,
//!   and immediate fault latching + optional revocation hook on I/O error.
//! - [`verify_audit_log`] / [`verify_audit_reader`]: streaming line-by-line
//!   `RawValue` SHA-256 hash-chain verifier detecting modified, deleted,
//!   reordered, malformed, or truncated records.
//! - [`Supervisor`] / [`KillSwitch`] (Unix): runs the sandboxed process tree and
//!   enforces the two-phase kill order on every termination cause.
//! - [`TurnActivity`]: splits session time into autonomous work and human idle,
//!   for headless and interactive runs.

#![forbid(unsafe_code)]

pub mod audit;
pub mod autonomy;
#[cfg(unix)]
pub mod supervisor;

pub use audit::{
    AuditFailureMode, AuditSinkConfig, AuditVerificationReport, AuditVerifyError,
    AuditVerifyOptions, AuditWriterBackend, DEFAULT_CHANNEL_CAPACITY, DEFAULT_MAX_LINE_BYTES,
    FileAuditBackend, JsonlAuditSink, compute_entry_hash, utc_timestamp_ms, verify_audit_log,
    verify_audit_log_with_options, verify_audit_reader,
};
pub use autonomy::{
    ActivitySpan, Clock, DEFAULT_IDLE_TURN_TIMEOUT, MockClock, RequestActivity, SystemClock,
    TurnActivity, TurnActivityConfig, TurnActivityError, TurnActivitySnapshot, TurnActivityState,
    TurnMode,
};
#[cfg(unix)]
pub use supervisor::{
    CgroupV2, ChildCommand, KillSwitch, LaunchError, Revocation, SessionStart, SupervisedChild,
    SupervisionReport, Supervisor,
};
