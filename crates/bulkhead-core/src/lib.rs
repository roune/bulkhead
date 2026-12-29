//! Zero-I/O domain types, secret wrappers, and extension traits for Bulkhead.
//!
//! `bulkhead-core` defines the shared contracts across `bulkhead-policy`,
//! `bulkhead-broker`, `bulkhead-watch`, `bulkhead-runtime`, and `bulkhead-cli`
//! without depending on any network, async-runtime, or OS I/O crates.

#![forbid(unsafe_code)]

pub mod audit;
pub mod error;
pub mod id;
pub mod request;
pub mod secret;
pub mod traits;
pub mod usage;

pub use audit::{
    AuditEnvelope, AuditEvent, AuditEventKind, AutonomousAccountingSource, BudgetBreach,
    BudgetSummary, DnsSummary, Durability, FrictionSummary, HttpRequestAudit, IntegritySummary,
    LlmSummary, PhaseTimings, SUMMARY_SCHEMA_VERSION, SessionSummary, SessionTimestamps,
    SessionTimingSummary, TerminationReason, TrafficClassSummary, TurnTransitionKind,
};
pub use error::{AuditError, CoreError, CredentialError, PolicyError, RuntimeError};
pub use id::{
    PolicyDigests, PolicyId, PolicyIdentity, PolicyMode, PolicyVersion, RunId, SessionId,
    Sha256Digest,
};
pub use request::{
    BudgetDimension, BudgetScope, Decision, DecisionReason, EndpointRole, ExhaustionMode,
    HttpMethod, RequestMeta, RevocationReason, SessionState, TrafficClass, TransportMode,
    TripwireKind,
};
pub use secret::{
    CredentialSlot, ExposeSecret, PLACEHOLDER_LEN, PLACEHOLDER_PREFIX, PlaceholderToken,
    SecretString, SecretValue, Zeroize, ZeroizeOnDrop, Zeroizing,
};
pub use traits::{
    AuditPermit, AuditSink, BoxFuture, CredentialProvider, CredentialRequest, LlmUsageExtractor,
    LlmUsageTap, PolicyEngine, ResolvedCredential, Runtime, RuntimeSpec, SandboxExit,
    SandboxHandle, TurnActivityObserver,
};
pub use usage::{TokenUsage, UsageExtractionStatus, UsageFormat, UsageResponseMeta};
