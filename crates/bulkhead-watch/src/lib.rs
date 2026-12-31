//! Out-of-band tamper-evident audit sink and chain verifier for Bulkhead.
//!
//! `bulkhead-watch` implements the Stage 1 persistence and verification plane
//! specified in `docs/ARCHITECTURE.md` (§6.1–6.2) and RFC-004 (§6.1–6.2):
//!
//! - [`JsonlAuditSink`]: append-only, `.create_new(true)` (`0600` on Unix)
//!   JSONL writer with parent-directory `sync_all()`, per-record
//!   [`bulkhead_core::Durability`] barriers, bounded fail-closed backpressure,
//!   and immediate fault latching + optional revocation hook on I/O error.
//! - [`verify_audit_log`] / [`verify_audit_reader`]: streaming line-by-line
//!   `RawValue` SHA-256 hash-chain verifier detecting modified, deleted,
//!   reordered, malformed, or truncated records.

#![forbid(unsafe_code)]

pub mod audit;

pub use audit::{
    AuditFailureMode, AuditSinkConfig, AuditVerificationReport, AuditVerifyError,
    AuditVerifyOptions, AuditWriterBackend, DEFAULT_CHANNEL_CAPACITY, DEFAULT_MAX_LINE_BYTES,
    FileAuditBackend, JsonlAuditSink, compute_entry_hash, utc_timestamp_ms, verify_audit_log,
    verify_audit_log_with_options, verify_audit_reader,
};
