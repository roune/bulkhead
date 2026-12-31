//! Append-only, hash-chained JSONL audit sink and standalone verifier
//! (`docs/ARCHITECTURE.md` §6.1–6.2, RFC-004 §6.1–6.2).

pub mod backend;
pub mod sink;
pub mod verifier;

use std::time::{SystemTime, UNIX_EPOCH};

use bulkhead_core::{AuditEnvelope, Sha256Digest};
use sha2::{Digest, Sha256};

pub use backend::{AuditWriterBackend, FileAuditBackend};
pub use sink::{AuditFailureMode, AuditSinkConfig, DEFAULT_CHANNEL_CAPACITY, JsonlAuditSink};
pub use verifier::{
    AuditVerificationReport, AuditVerifyError, AuditVerifyOptions, DEFAULT_MAX_LINE_BYTES,
    verify_audit_log, verify_audit_log_with_options, verify_audit_reader,
};

/// Returns the current wall-clock UTC timestamp in milliseconds since the Unix
/// epoch (`1970-01-01T00:00:00Z`), saturating to `0` if the system clock is
/// set before the Unix epoch.
#[must_use]
pub fn utc_timestamp_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Computes the canonical RFC-004 §6.1 SHA-256 entry hash over the monotonic
/// sequence number, previous entry hash, and exact serialized payload bytes:
///
/// `SHA-256("{seq}:{prev_hash}:{raw_payload_json_bytes}")`
#[must_use]
pub fn compute_entry_hash(
    seq: u64,
    prev_hash: &Sha256Digest,
    raw_payload_json: &[u8],
) -> Sha256Digest {
    let prefix = AuditEnvelope::hash_preimage_prefix(seq, prev_hash);
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(raw_payload_json);
    let digest: [u8; 32] = hasher.finalize().into();
    Sha256Digest::from_bytes(digest)
}
