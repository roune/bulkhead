//! Structured error taxonomy for Bulkhead core contracts.
//!
//! Error values carry logical identifiers (slot names, rule IDs, sequence
//! numbers, or sanitized reasons) and must never include raw secret or
//! placeholder material.

use thiserror::Error;

/// Domain-value construction and invariant validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// Session ID did not match 8 lowercase hexadecimal characters.
    #[error("invalid session id '{0}': expected 8 lowercase hex characters")]
    InvalidSessionId(String),

    /// Run ID did not match `<YYYYMMDDTHHMMSSZ>-<8-hex-session-id>`.
    #[error("invalid run id '{0}': expected <YYYYMMDDTHHMMSSZ>-<8-hex>")]
    InvalidRunId(String),

    /// Policy ID did not match `[a-z0-9][a-z0-9_-]{1,63}`.
    #[error("invalid policy id '{0}': expected 2..=64 ASCII slug chars [a-z0-9_-]")]
    InvalidPolicyId(String),

    /// Policy version did not match non-empty printable ASCII (`1..=64` chars).
    #[error("invalid policy version '{0}': expected 1..=64 printable non-whitespace ASCII chars")]
    InvalidPolicyVersion(String),

    /// HTTP method did not match a valid RFC 9110 token.
    #[error("invalid http method '{0}': expected non-empty RFC 9110 token")]
    InvalidHttpMethod(String),

    /// SHA-256 digest did not match 64 lowercase hexadecimal characters.
    #[error("invalid sha256 digest '{0}': expected 64 lowercase hex characters")]
    InvalidSha256Digest(String),

    /// Credential slot name did not match `[a-z0-9][a-z0-9_-]{0,63}`.
    #[error("invalid credential slot '{0}': expected 1..=64 ASCII slug chars [a-z0-9_-]")]
    InvalidCredentialSlot(String),

    /// Placeholder token failed format validation.
    ///
    /// Carries only a static reason string so candidate token bytes can never
    /// leak through error formatting.
    #[error("invalid placeholder token: {0}")]
    InvalidPlaceholderFormat(&'static str),

    /// Token usage violated canonical subset invariants.
    #[error("invalid token usage: {0}")]
    InvalidTokenUsage(&'static str),
}

/// Errors returned by [`crate::PolicyEngine`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// Policy definition failed parsing or structural validation.
    #[error("invalid policy configuration: {0}")]
    InvalidConfig(String),

    /// Policy attempted to weaken or violate a non-overridable safety floor.
    #[error("safety floor violation ({rule}): {detail}")]
    SafetyFloorViolation {
        /// Identifier of the violated safety floor.
        rule: String,
        /// Sanitized diagnostic detail.
        detail: String,
    },

    /// Policy evaluation failed unexpectedly at runtime.
    #[error("policy evaluation failed: {0}")]
    EvaluationFailed(String),
}

/// Errors returned by [`crate::CredentialProvider`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialError {
    /// Requested logical credential slot does not exist.
    #[error("credential slot not found: {0}")]
    SlotNotFound(String),

    /// Credential source URI scheme is not supported by this provider.
    #[error("unsupported credential scheme: {0}")]
    UnsupportedScheme(String),

    /// Underlying credential backend failed or could not be reached.
    #[error("credential provider unavailable for slot '{slot}': {detail}")]
    ProviderUnavailable {
        /// Logical credential slot name (never a raw secret).
        slot: String,
        /// Sanitized diagnostic detail.
        detail: String,
    },

    /// Session lease has already been revoked; credential resolution denied.
    #[error("credential resolution denied: session revoked")]
    SessionRevoked,
}

/// Errors returned by [`crate::AuditSink`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    /// Audit sink previously latched unhealthy after a write or sync fault.
    #[error("audit sink faulted: {0}")]
    SinkFaulted(String),

    /// Bounded audit channel is full under fail-closed backpressure.
    #[error("audit buffer saturated under fail-closed mode")]
    BufferSaturated,

    /// Tamper-evident hash chain verification failed.
    #[error("audit hash chain corrupted at seq {seq}: {detail}")]
    ChainCorrupted {
        /// 1-based monotonic sequence number where corruption was detected.
        seq: u64,
        /// Specific mismatch description.
        detail: String,
    },

    /// Underlying persistence failure surfaced as a sanitized message.
    #[error("audit storage error: {0}")]
    IoFailed(String),
}

/// Errors returned by [`crate::Runtime`] and [`crate::SandboxHandle`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuntimeError {
    /// Runtime specification failed pre-launch validation.
    #[error("invalid runtime spec: {0}")]
    InvalidSpec(String),

    /// Failed to prepare isolation boundary or spawn the sandboxed command.
    #[error("sandbox launch failed: {0}")]
    LaunchFailed(String),

    /// Failed to terminate the sandboxed process tree or VM.
    #[error("sandbox termination failed: {0}")]
    TerminationFailed(String),

    /// Failed while waiting for sandbox exit status.
    #[error("sandbox wait failed: {0}")]
    WaitFailed(String),

    /// Requested capability or isolation feature is unsupported on this host.
    #[error("unsupported runtime operation: {0}")]
    Unsupported(String),
}
