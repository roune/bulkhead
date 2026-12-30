//! Streaming line-by-line `RawValue` SHA-256 hash-chain verifier
//! (RFC-004 §6.1, RFC-006 §7.1).

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use bulkhead_core::{AuditError, Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use thiserror::Error;

use crate::audit::compute_entry_hash;

/// Default maximum byte length permitted for a single JSONL audit record during
/// streaming verification (`16 MiB`), preventing unbounded heap growth on
/// malformed or adversarial inputs lacking a newline terminator.
pub const DEFAULT_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum buffer capacity retained across lines during streaming verification.
const MAX_RETAINED_LINE_BUF_BYTES: usize = 64 * 1024;

/// Optional external-anchor, line-bound, and terminal-event assertions applied
/// during hash-chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyOptions {
    /// If set, requires the verified log to contain exactly this many entries
    /// (detects whole-line tail truncation against `summary.json`).
    pub expected_entries: Option<u64>,
    /// If set, requires the final entry's `entry_hash` to match this digest.
    pub expected_tail_hash: Option<Sha256Digest>,
    /// If `true`, requires the final record's payload to be a
    /// `session_finished` lifecycle event.
    pub require_session_finished: bool,
    /// Optional upper bound on bytes per JSONL line (including `\n`). Defaults
    /// to `Some(DEFAULT_MAX_LINE_BYTES)`.
    pub max_line_bytes: Option<usize>,
}

impl Default for AuditVerifyOptions {
    fn default() -> Self {
        Self {
            expected_entries: None,
            expected_tail_hash: None,
            require_session_finished: false,
            max_line_bytes: Some(DEFAULT_MAX_LINE_BYTES),
        }
    }
}

/// Summary returned when an audit log passes full cryptographic chain
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    /// Total number of verified entries in the chain (`>= 1`).
    pub entries: u64,
    /// Monotonic sequence number of the final entry (`== entries`).
    pub last_seq: u64,
    /// `entry_hash` of the final verified entry.
    pub tail_hash: Sha256Digest,
    /// Whether the final entry's payload carries `"event": "session_finished"`.
    pub session_finished: bool,
}

/// Structured tamper-detection and format error returned by
/// [`verify_audit_log`] and [`verify_audit_reader`] (RFC-004 §6.1, RFC-006 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditVerifyError {
    /// File contained zero bytes (missing genesis record at `seq = 1`).
    #[error("audit log is empty (missing genesis record at seq 1)")]
    EmptyLog,

    /// Final line was truncated (missing trailing `\n` or incomplete JSON at EOF).
    #[error("truncated tail at seq {seq} (line {line}): {detail}")]
    TruncatedTail {
        /// Expected 1-based sequence number of the truncated record.
        seq: u64,
        /// 1-based line number in the audit log.
        line: u64,
        /// Diagnostic detail.
        detail: String,
    },

    /// Record failed UTF-8 decoding, line-length bounds, JSON syntax, strict
    /// envelope schema, or payload object validation.
    #[error("malformed audit record at seq {seq} (line {line}): {detail}")]
    MalformedRecord {
        /// Expected 1-based sequence number of the malformed record.
        seq: u64,
        /// 1-based line number in the audit log.
        line: u64,
        /// Diagnostic detail.
        detail: String,
    },

    /// Sequence number broke strict `1, 2, 3, ...` monotonicity (deleted,
    /// duplicated, or reordered line).
    #[error("sequence mismatch at line {line}: expected seq {expected}, found {actual}")]
    SeqMismatch {
        /// 1-based line number where the break occurred.
        line: u64,
        /// Expected monotonic sequence number.
        expected: u64,
        /// Sequence number parsed from the record.
        actual: u64,
    },

    /// Entry's `prev_hash` did not match the prior entry's `entry_hash` (or
    /// `Sha256Digest::genesis()` for `seq = 1`).
    #[error("prev_hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    PrevHashMismatch {
        /// 1-based sequence number of the offending entry.
        seq: u64,
        /// Expected previous hash.
        expected: Sha256Digest,
        /// Persisted `prev_hash`.
        actual: Sha256Digest,
    },

    /// Recomputed `SHA-256("{seq}:{prev_hash}:{raw_payload}")` did not match
    /// the persisted `entry_hash` (modified payload, hash, or header field).
    #[error("entry_hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    EntryHashMismatch {
        /// 1-based sequence number of the tampered entry.
        seq: u64,
        /// Recomputed canonical SHA-256 digest.
        expected: Sha256Digest,
        /// Persisted `entry_hash`.
        actual: Sha256Digest,
    },

    /// Verified chain did not satisfy external-anchor or terminal-event
    /// constraints in [`AuditVerifyOptions`].
    #[error("audit tail verification failed at seq {seq}: {detail}")]
    TailAnchorMismatch {
        /// Final verified sequence number observed in the log.
        seq: u64,
        /// Specific mismatch description.
        detail: String,
    },

    /// Underlying I/O error opening or reading the audit log.
    #[error("failed to read audit log: {0}")]
    Io(String),
}

impl AuditVerifyError {
    /// Returns the 1-based sequence number associated with this error, if any.
    #[must_use]
    pub const fn seq(&self) -> Option<u64> {
        match self {
            Self::EmptyLog => Some(1),
            Self::TruncatedTail { seq, .. }
            | Self::MalformedRecord { seq, .. }
            | Self::PrevHashMismatch { seq, .. }
            | Self::EntryHashMismatch { seq, .. }
            | Self::TailAnchorMismatch { seq, .. } => Some(*seq),
            Self::SeqMismatch { expected, .. } => Some(*expected),
            Self::Io(_) => None,
        }
    }
}

impl From<AuditVerifyError> for AuditError {
    fn from(err: AuditVerifyError) -> Self {
        match err {
            AuditVerifyError::Io(msg) => Self::IoFailed(msg),
            other => Self::ChainCorrupted {
                seq: other.seq().unwrap_or(0),
                detail: other.to_string(),
            },
        }
    }
}

/// Strict top-level envelope deserialized zero-copy via `&'a RawValue`.
///
/// Rejects unknown or duplicate top-level envelope fields while leaving
/// `payload` as an unparsed raw JSON slice so future/older telemetry schemas
/// verify bit-for-bit without re-serialization.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictRawEnvelope<'a> {
    seq: u64,
    prev_hash: Sha256Digest,
    entry_hash: Sha256Digest,
    #[serde(borrow)]
    payload: &'a RawValue,
}

/// Minimal forward-compatible probe inspecting only `payload.kind.event` on
/// verified records to detect `session_finished`.
#[derive(Deserialize)]
struct PayloadKindProbe<'a> {
    #[serde(borrow)]
    kind: EventTagProbe<'a>,
}

#[derive(Deserialize)]
struct EventTagProbe<'a> {
    #[serde(borrow)]
    event: Cow<'a, str>,
}

enum LineRead {
    Eof,
    Line { ended_with_newline: bool },
    LimitExceeded { limit: usize },
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_line_bytes: Option<usize>,
) -> io::Result<LineRead> {
    buf.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };

        if available.is_empty() {
            return if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line {
                    ended_with_newline: false,
                })
            };
        }

        let (take, found_nl) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };

        if let Some(limit) = max_line_bytes {
            if buf.len().saturating_add(take) > limit {
                return Ok(LineRead::LimitExceeded { limit });
            }
        }

        buf.extend_from_slice(&available[..take]);
        reader.consume(take);

        if found_nl {
            return Ok(LineRead::Line {
                ended_with_newline: true,
            });
        }
    }
}

/// Verifies an append-only JSONL audit log at `path` using default options
/// (streaming line-by-line `RawValue` SHA-256 chain check).
pub fn verify_audit_log(
    path: impl AsRef<Path>,
) -> Result<AuditVerificationReport, AuditVerifyError> {
    verify_audit_log_with_options(path, &AuditVerifyOptions::default())
}

/// Verifies an append-only JSONL audit log at `path` with additional
/// external-anchor, line-bound, or terminal-event checks.
pub fn verify_audit_log_with_options(
    path: impl AsRef<Path>,
    options: &AuditVerifyOptions,
) -> Result<AuditVerificationReport, AuditVerifyError> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|err| {
        AuditVerifyError::Io(format!(
            "unable to open audit log '{}': {err}",
            path.display()
        ))
    })?;
    let reader = BufReader::new(file);
    verify_audit_reader(reader, options)
}

/// Streams and verifies a hash-chained JSONL audit log from any [`BufRead`]
/// source without loading the full log into memory.
pub fn verify_audit_reader<R: BufRead>(
    mut reader: R,
    options: &AuditVerifyOptions,
) -> Result<AuditVerificationReport, AuditVerifyError> {
    let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut expected_seq: Option<u64> = Some(1);
    let mut expected_prev_hash = Sha256Digest::genesis();
    let mut line_no: u64 = 0;
    let mut last_seq: u64 = 0;
    let mut last_hash: Option<Sha256Digest> = None;
    let mut last_payload_is_finished = false;

    loop {
        let read_outcome = read_line_bounded(&mut reader, &mut line_buf, options.max_line_bytes)
            .map_err(|err| AuditVerifyError::Io(err.to_string()))?;

        match read_outcome {
            LineRead::Eof => break,
            LineRead::LimitExceeded { limit } => {
                line_no = line_no.saturating_add(1);
                let current_expected_seq = expected_seq.unwrap_or(u64::MAX);
                return Err(AuditVerifyError::MalformedRecord {
                    seq: current_expected_seq,
                    line: line_no,
                    detail: format!("audit record exceeds maximum line length ({limit} bytes)"),
                });
            }
            LineRead::Line { ended_with_newline } => {
                line_no = line_no.saturating_add(1);
                let Some(current_expected_seq) = expected_seq else {
                    return Err(AuditVerifyError::MalformedRecord {
                        seq: u64::MAX,
                        line: line_no,
                        detail: "audit log exceeds maximum u64 sequence number".to_owned(),
                    });
                };

                if !ended_with_newline {
                    return Err(AuditVerifyError::TruncatedTail {
                        seq: current_expected_seq,
                        line: line_no,
                        detail: "unterminated trailing record (missing newline)".to_owned(),
                    });
                }

                let raw_line = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
                let line_str = std::str::from_utf8(raw_line).map_err(|err| {
                    AuditVerifyError::MalformedRecord {
                        seq: current_expected_seq,
                        line: line_no,
                        detail: format!("invalid UTF-8: {err}"),
                    }
                })?;

                if line_str.trim().is_empty() {
                    return Err(AuditVerifyError::MalformedRecord {
                        seq: current_expected_seq,
                        line: line_no,
                        detail: "unexpected empty line in audit log".to_owned(),
                    });
                }

                let envelope: StrictRawEnvelope<'_> = match serde_json::from_str(line_str) {
                    Ok(env) => env,
                    Err(err) => {
                        let at_eof = reader
                            .fill_buf()
                            .map_err(|io_err| AuditVerifyError::Io(io_err.to_string()))?
                            .is_empty();
                        if at_eof && err.is_eof() {
                            return Err(AuditVerifyError::TruncatedTail {
                                seq: current_expected_seq,
                                line: line_no,
                                detail: format!("incomplete JSON record at EOF: {err}"),
                            });
                        }
                        return Err(AuditVerifyError::MalformedRecord {
                            seq: current_expected_seq,
                            line: line_no,
                            detail: err.to_string(),
                        });
                    }
                };

                let raw_payload = envelope.payload.get();
                if !raw_payload.starts_with('{') {
                    return Err(AuditVerifyError::MalformedRecord {
                        seq: current_expected_seq,
                        line: line_no,
                        detail: "audit envelope payload must be a JSON object".to_owned(),
                    });
                }

                if envelope.seq != current_expected_seq {
                    return Err(AuditVerifyError::SeqMismatch {
                        line: line_no,
                        expected: current_expected_seq,
                        actual: envelope.seq,
                    });
                }

                if envelope.prev_hash != expected_prev_hash {
                    return Err(AuditVerifyError::PrevHashMismatch {
                        seq: envelope.seq,
                        expected: expected_prev_hash,
                        actual: envelope.prev_hash,
                    });
                }

                let computed =
                    compute_entry_hash(envelope.seq, &envelope.prev_hash, raw_payload.as_bytes());
                if envelope.entry_hash != computed {
                    return Err(AuditVerifyError::EntryHashMismatch {
                        seq: envelope.seq,
                        expected: computed,
                        actual: envelope.entry_hash,
                    });
                }

                last_payload_is_finished = is_session_finished_payload(raw_payload);
                last_seq = envelope.seq;
                expected_prev_hash = envelope.entry_hash.clone();
                last_hash = Some(envelope.entry_hash);
                expected_seq = envelope.seq.checked_add(1);

                if line_buf.capacity() > MAX_RETAINED_LINE_BUF_BYTES {
                    line_buf = Vec::with_capacity(1024);
                }
            }
        }
    }

    let Some(tail_hash) = last_hash else {
        return Err(AuditVerifyError::EmptyLog);
    };

    if let Some(expected_entries) = options.expected_entries {
        if last_seq != expected_entries {
            return Err(AuditVerifyError::TailAnchorMismatch {
                seq: last_seq,
                detail: format!("expected {expected_entries} entries, verified {last_seq}"),
            });
        }
    }

    if let Some(expected_tail_hash) = &options.expected_tail_hash {
        if &tail_hash != expected_tail_hash {
            return Err(AuditVerifyError::TailAnchorMismatch {
                seq: last_seq,
                detail: format!("expected tail_hash {expected_tail_hash}, verified {tail_hash}"),
            });
        }
    }

    if options.require_session_finished && !last_payload_is_finished {
        return Err(AuditVerifyError::TailAnchorMismatch {
            seq: last_seq,
            detail: "final audit record is not session_finished (possible tail truncation)"
                .to_owned(),
        });
    }

    Ok(AuditVerificationReport {
        entries: last_seq,
        last_seq,
        tail_hash,
        session_finished: last_payload_is_finished,
    })
}

fn is_session_finished_payload(raw_payload: &str) -> bool {
    serde_json::from_str::<PayloadKindProbe<'_>>(raw_payload)
        .is_ok_and(|probe| probe.kind.event == "session_finished")
}
