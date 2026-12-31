//! Declarative `bulkhead.toml` parser, canonical promotion digests,
//! [`PolicyEngine`](bulkhead_core::PolicyEngine) evaluator, and
//! multi-dimensional non-refilling budget & retry state machine.
//!
//! Implements the Stage 0 policy contracts specified in RFC-004 (§2, §4, §5),
//! RFC-006 (§2–§4, §8.1), and `docs/ARCHITECTURE.md` (§6.4, §7, §8).

#![forbid(unsafe_code)]

pub mod budget;
pub mod digest;
pub mod engine;
pub mod path;
pub mod safety;
pub mod schema;

pub use budget::{
    BudgetCheckRequest, BudgetManager, BudgetOutcome, CallReservation,
    DEFAULT_RETRY_TRACKER_CAPACITY, RetryKey, RetryTracker,
};
pub use digest::{canonical_policy_json, compute_policy_digests, sha256_digest};
pub use engine::CompiledPolicy;
pub use path::{
    PathError, PathGlob, local_prefixes_conflict, normalize_and_validate_request_path,
    validate_local_prefix,
};
pub use safety::{
    CanonicalOrigin, canonicalize_request_host, is_loopback_host, is_loopback_ip, is_metadata_host,
    is_metadata_ip, parse_and_validate_origin, validate_and_canonicalize_policy_host,
    validate_env_pass, validate_inject_header, validate_ip_safety_floor,
    validate_runtime_path_disjointness, validate_runtime_sandbox_extra_path,
};
pub use schema::{
    AccountingConfig, AuditConfig, AuditFailureMode, BudgetLimitConfig, BudgetsConfig,
    CredentialConfig, CredentialSourceScheme, CredentialTargetBinding,
    DEFAULT_AUDIT_CHANNEL_CAPACITY, DEFAULT_IDLE_TURN_TIMEOUT_SECS,
    DEFAULT_MAX_BUFFERED_SCAN_BYTES, DEFAULT_MAX_DECOMPRESSED_TAP_BYTES, LargeBodyAction,
    MAX_AUDIT_CHANNEL_CAPACITY, MAX_IDLE_TURN_TIMEOUT_SECS, MAX_MAX_BUFFERED_SCAN_BYTES,
    MAX_MAX_DECOMPRESSED_TAP_BYTES, MIN_IDLE_TURN_TIMEOUT_SECS, MIN_MAX_BUFFERED_SCAN_BYTES,
    MIN_MAX_DECOMPRESSED_TAP_BYTES, PolicyConfig, PolicyHeader, RouteConfig, RouteMatch,
    RouteTarget, SUPPORTED_SCHEMA_VERSION, SandboxConfig, TelemetryConfig, TokenEnforcement,
};
