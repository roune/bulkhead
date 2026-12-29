//! L7 request classification, policy evaluation inputs, and decision types.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;
use crate::id::{PolicyMode, SessionId};
use crate::secret::CredentialSlot;

/// Broker transport mode for a matched route (RFC-002 / RFC-006 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Path-prefixed local reverse proxy (`*_BASE_URL`).
    PatternA,
    /// Ephemeral-CA TLS MITM forward proxy.
    PatternB,
    /// Uninspected TLS passthrough tunnel (no credentials or usage extraction).
    Passthrough,
}

/// Logical traffic class used for per-class budgets and telemetry (RFC-006 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    /// LLM inference and auxiliary endpoints.
    Llm,
    /// Source-control management (GitHub, GitLab, Git smart HTTP).
    Scm,
    /// Cloud provider control/data planes.
    Cloud,
    /// Package registries (npm, PyPI, crates.io).
    Registry,
    /// Internal company services and gateways.
    Internal,
    /// Unclassified or unallowlisted destination.
    Unknown,
}

impl TrafficClass {
    /// Stable lowercase wire representation (`X-Bulkhead-Traffic-Class`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Llm => "llm",
            Self::Scm => "scm",
            Self::Cloud => "cloud",
            Self::Registry => "registry",
            Self::Internal => "internal",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for TrafficClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic role of an endpoint within a traffic class (RFC-006 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRole {
    /// Billable LLM inference turn (e.g., `/v1/messages`, `/v1/responses`).
    Inference,
    /// Auxiliary LLM metadata/counting endpoint (excluded from turn budget by default).
    Auxiliary,
    /// Non-LLM tool/API call.
    Tool,
}

/// Zero-dependency HTTP method enum validated against RFC 9110 `tchar` tokens
/// and serialized as canonical uppercase strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
    /// `HEAD`
    Head,
    /// `OPTIONS`
    Options,
    /// `CONNECT`
    Connect,
    /// `TRACE`
    Trace,
    /// Validated non-standard RFC 9110 HTTP method token (stored uppercase).
    Other(String),
}

const fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

impl HttpMethod {
    /// Parses and validates an HTTP method token (RFC 9110 `1*tchar`),
    /// normalizing to canonical uppercase without allocating for standard
    /// methods.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.is_empty() || !raw.bytes().all(is_rfc9110_tchar) {
            return Err(CoreError::InvalidHttpMethod(raw.to_owned()));
        }
        if raw.eq_ignore_ascii_case("GET") {
            Ok(Self::Get)
        } else if raw.eq_ignore_ascii_case("POST") {
            Ok(Self::Post)
        } else if raw.eq_ignore_ascii_case("PUT") {
            Ok(Self::Put)
        } else if raw.eq_ignore_ascii_case("PATCH") {
            Ok(Self::Patch)
        } else if raw.eq_ignore_ascii_case("DELETE") {
            Ok(Self::Delete)
        } else if raw.eq_ignore_ascii_case("HEAD") {
            Ok(Self::Head)
        } else if raw.eq_ignore_ascii_case("OPTIONS") {
            Ok(Self::Options)
        } else if raw.eq_ignore_ascii_case("CONNECT") {
            Ok(Self::Connect)
        } else if raw.eq_ignore_ascii_case("TRACE") {
            Ok(Self::Trace)
        } else {
            Ok(Self::Other(raw.to_ascii_uppercase()))
        }
    }

    /// Returns the uppercase HTTP method token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Connect => "CONNECT",
            Self::Trace => "TRACE",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for HttpMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HttpMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Pure, canonicalized L7 request metadata produced by Pre-Stage-3 parsing
/// (RFC-004 §2).
///
/// Never carries raw credential or placeholder strings—only the logical
/// [`CredentialSlot`] and constant-time validation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestMeta {
    /// Broker transport path (`pattern_a`, `pattern_b`, or `passthrough`).
    pub transport: TransportMode,
    /// Canonical uppercase HTTP method.
    pub method: HttpMethod,
    /// Canonical lowercase destination host.
    pub host: String,
    /// Optional explicit destination port.
    pub port: Option<u16>,
    /// Canonical normalized request path (leading `/`, query excluded).
    pub path: String,
    /// Matched Pattern A local path prefix, if applicable.
    pub local_prefix: Option<String>,
    /// Whether host, `CONNECT` authority, TLS SNI, and HTTP `Host`/`:authority`
    /// passed consistency checks. When `false`, Stage 4 hard-rejects even in
    /// `mode = "audit"`.
    pub host_valid: bool,
    /// Matched declarative route identifier, if any.
    pub route_id: Option<String>,
    /// Logical traffic class for accounting and reporting.
    pub traffic_class: TrafficClass,
    /// Endpoint role (inference, auxiliary, or tool).
    pub endpoint_role: Option<EndpointRole>,
    /// Logical credential slot bound to the matched route, if any.
    pub credential_slot: Option<CredentialSlot>,
    /// Result of constant-time placeholder validation on credentialed routes.
    pub placeholder_valid: Option<bool>,
    /// Declared request `Content-Length`, if known.
    pub content_length: Option<u64>,
}

/// Read-only session snapshot passed alongside [`RequestMeta`] to
/// [`crate::PolicyEngine::evaluate`].
///
/// `SessionState.mode` reflects the effective session enforcement mode
/// (including any CLI `--mode` override) and takes precedence over the policy's
/// default [`crate::PolicyIdentity::mode`] during evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// Active session identifier.
    pub session_id: SessionId,
    /// Effective session enforcement mode (`audit` or `enforce`).
    pub mode: PolicyMode,
    /// Whether Phase 1 logical revocation has already latched.
    pub revoked: bool,
    /// Cumulative count of policy-denied calls so far in this session.
    pub policy_denied_calls: u64,
    /// Cumulative count of budget-rejected calls so far in this session.
    pub budget_rejected_calls: u64,
}

/// Scope of a budget limit (`global` or a single [`TrafficClass`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    /// Cross-session aggregate budget cap.
    Global,
    /// Per-traffic-class budget cap.
    Class(TrafficClass),
}

/// Specific resource dimension enforced by a budget cap (RFC-004 §4.1, RFC-006 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    /// Non-refilling admitted L7 request cap.
    Calls,
    /// LLM input token cap.
    InputTokens,
    /// LLM output token cap.
    OutputTokens,
    /// LLM combined input + output token cap.
    TotalTokens,
    /// Autonomous working duration cap.
    AutonomousMinutes,
    /// Outbound request body byte cap.
    EgressBytes,
}

/// Policy-configured action when a budget cap is reached (RFC-004 §4.2, RFC-006 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode")]
pub enum ExhaustionMode {
    /// Return non-retryable HTTP `403` with `X-Bulkhead-Budget-Exhausted: true`.
    #[serde(rename = "soft_deny_403")]
    SoftDeny403,
    /// Return retryable HTTP `429` with optional `Retry-After` seconds.
    #[serde(rename = "soft_deny_429")]
    SoftDeny429 {
        /// Optional `Retry-After` header value in seconds.
        retry_after_secs: Option<u32>,
    },
    /// Execute Phase 1 lease revocation + Phase 2 kill (`budget_exceeded`).
    #[serde(rename = "hard_stop")]
    HardStop,
}

/// Security tripwire category triggering immediate two-phase containment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TripwireKind {
    /// Session placeholder appeared on an unapproved host/prefix, wrong header,
    /// URI/query, or request body.
    PlaceholderExfil,
    /// Attempted access to a cloud metadata endpoint (`169.254.169.254`, etc.).
    MetadataSsrf,
    /// Burst of policy-denied egress attempts exceeding threshold.
    DeniedBurst,
    /// High-entropy or covert DNS query burst.
    DnsAnomaly,
    /// Attempted write to a protected control path (e.g., `.git/hooks`).
    ForbiddenWrite,
}

/// Root cause of Phase 1 atomic session lease revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum RevocationReason {
    /// Triggered by a security tripwire.
    Tripwire(TripwireKind),
    /// Triggered by a budget configured with `hard_stop`.
    BudgetHardStop,
    /// Triggered by an audit writer fault under `failure_mode = "fail_closed"`.
    AuditFailed,
    /// Triggered by supervisor wall-clock timeout.
    Timeout,
    /// Triggered by operator/user signal cancellation.
    OperatorCancel,
    /// Triggered by an internal runtime or broker fault.
    RuntimeError,
}

/// Stable `snake_case` reason codes emitted in `X-Bulkhead-Reason` headers and
/// audit records (RFC-004 §3.3, RFC-006 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    /// Blocked by route/method/path/host policy.
    PolicyDenied,
    /// Blocked by soft budget cap (`403` or `429`).
    BudgetExceeded,
    /// Terminated by `hard_stop` budget cap.
    BudgetHardStop,
    /// Terminated by placeholder exfiltration canary.
    TripwirePlaceholderExfil,
    /// Terminated by cloud metadata SSRF floor.
    TripwireMetadataSsrf,
    /// Terminated by denied egress burst tripwire.
    TripwireDeniedBurst,
    /// Terminated by DNS anomaly tripwire.
    TripwireDnsAnomaly,
    /// Terminated by forbidden control-path write tripwire.
    TripwireForbiddenWrite,
    /// Rejected because the session lease was already revoked.
    SessionRevoked,
    /// Blocked because the audit sink latched unhealthy (`fail_closed`).
    AuditSinkFaulted,
    /// Blocked because the bounded audit channel saturated (`fail_closed`).
    AuditBufferSaturated,
    /// Hard-rejected due to invalid or mismatched `CONNECT`/SNI/`Host`/`:authority`.
    InvalidHostAuthority,
    /// Hard-rejected because a credentialed route lacked a valid session placeholder.
    MissingPlaceholder,
    /// Hard-rejected because a Pattern A request matched no configured `local_prefix`.
    UnmatchedPrefix,
    /// Rejected with HTTP `413` under `large_body = "reject_413"` (RFC-002 / RFC-006 §3.1).
    RequestBodyTooLarge,
    /// Upstream response completed normally.
    UpstreamCompleted,
    /// Downstream client disconnected before upstream EOF.
    ClientDisconnectedMidStream,
    /// Active stream terminated by Phase 1 revocation before upstream EOF.
    SessionRevokedStreamDropped,
    /// Session revoked after upstream response already reached EOF.
    SessionRevokedAfterUpstreamEof,
}

impl DecisionReason {
    /// Returns the stable `snake_case` header and audit wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDenied => "policy_denied",
            Self::BudgetExceeded => "budget_exceeded",
            Self::BudgetHardStop => "budget_hard_stop",
            Self::TripwirePlaceholderExfil => "tripwire_placeholder_exfil",
            Self::TripwireMetadataSsrf => "tripwire_metadata_ssrf",
            Self::TripwireDeniedBurst => "tripwire_denied_burst",
            Self::TripwireDnsAnomaly => "tripwire_dns_anomaly",
            Self::TripwireForbiddenWrite => "tripwire_forbidden_write",
            Self::SessionRevoked => "session_revoked",
            Self::AuditSinkFaulted => "audit_sink_faulted",
            Self::AuditBufferSaturated => "audit_buffer_saturated",
            Self::InvalidHostAuthority => "invalid_host_authority",
            Self::MissingPlaceholder => "missing_placeholder",
            Self::UnmatchedPrefix => "unmatched_prefix",
            Self::RequestBodyTooLarge => "request_body_too_large",
            Self::UpstreamCompleted => "upstream_completed",
            Self::ClientDisconnectedMidStream => "client_disconnected_mid_stream",
            Self::SessionRevokedStreamDropped => "session_revoked_stream_dropped",
            Self::SessionRevokedAfterUpstreamEof => "session_revoked_after_upstream_eof",
        }
    }
}

impl fmt::Display for DecisionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of policy, budget, safety-floor, or stream-finalization evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Request permitted to proceed.
    Allow {
        /// Matched rule identifier.
        rule_id: String,
        /// Assigned traffic class.
        traffic_class: TrafficClass,
    },
    /// Request denied in `enforce` mode (or hard-rejected safety/validity floor).
    Deny {
        /// Rule or safety-floor identifier.
        rule_id: String,
        /// Stable denial reason code.
        reason: DecisionReason,
        /// HTTP status code returned to the client (`400`, `401`, `403`, `404`, `413`).
        status_code: u16,
    },
    /// Shadow-mode (`mode = "audit"`) record of a request that would be denied
    /// under `enforce` mode.
    WouldDeny {
        /// Rule identifier that would have denied the request.
        rule_id: String,
        /// Stable reason code.
        reason: DecisionReason,
    },
    /// Budget cap exhausted in `enforce` mode.
    BudgetExceeded {
        /// Exhausted budget scope.
        scope: BudgetScope,
        /// Exhausted budget dimension.
        dimension: BudgetDimension,
        /// Configured exhaustion behavior (`soft_deny_403`, `soft_deny_429`, or `hard_stop`).
        exhaustion: ExhaustionMode,
    },
    /// Shadow-mode (`mode = "audit"`) record of a budget cap that would have
    /// fired under `enforce` mode.
    WouldExceedBudget {
        /// Budget scope that would have been exhausted.
        scope: BudgetScope,
        /// Budget dimension that would have been exhausted.
        dimension: BudgetDimension,
    },
    /// Security tripwire triggered; requires immediate Phase 1 + Phase 2 kill.
    Tripwire {
        /// Specific tripwire category.
        kind: TripwireKind,
        /// Rule or safety-floor identifier.
        rule_id: String,
        /// Sanitized diagnostic detail (never containing raw secrets).
        detail: String,
    },
    /// Active response stream terminated because the session lease was revoked.
    RevokedMidStream {
        /// Exact revocation classification (`stream_dropped` vs. `after_upstream_eof`).
        reason: DecisionReason,
        /// Whether upstream already finished delivering all response bytes.
        upstream_complete: bool,
    },
}

impl Decision {
    /// Returns `true` if this decision mandates immediate two-phase containment
    /// and a `Durability::DiskBarrier` audit commit.
    #[must_use]
    pub const fn requires_hard_kill(&self) -> bool {
        matches!(
            self,
            Self::Tripwire { .. }
                | Self::BudgetExceeded {
                    exhaustion: ExhaustionMode::HardStop,
                    ..
                }
        )
    }

    /// Returns `true` if this decision is a non-blocking shadow (`mode = "audit"`)
    /// observation.
    #[must_use]
    pub const fn is_shadow(&self) -> bool {
        matches!(
            self,
            Self::WouldDeny { .. } | Self::WouldExceedBudget { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_method_validates_rfc9110_and_serializes_uppercase() {
        let get = HttpMethod::parse("get").unwrap();
        assert_eq!(get, HttpMethod::Get);
        assert_eq!(serde_json::to_string(&get).unwrap(), "\"GET\"");

        let custom: HttpMethod = serde_json::from_str("\"propfind\"").unwrap();
        assert_eq!(custom, HttpMethod::Other("PROPFIND".to_owned()));
        assert_eq!(serde_json::to_string(&custom).unwrap(), "\"PROPFIND\"");

        assert!(HttpMethod::parse("").is_err());
        assert!(HttpMethod::parse("GET\r\nHost: evil").is_err());
        assert!(HttpMethod::parse("GET POST").is_err());
        assert!(serde_json::from_str::<HttpMethod>("\"\"").is_err());
        assert!(serde_json::from_str::<HttpMethod>("\"BAD\\r\\n\"").is_err());
    }

    #[test]
    fn exhaustion_mode_and_wire_strings_match_rfc006() {
        assert_eq!(
            serde_json::to_string(&ExhaustionMode::SoftDeny403).unwrap(),
            "{\"mode\":\"soft_deny_403\"}"
        );
        assert_eq!(
            serde_json::to_string(&ExhaustionMode::SoftDeny429 {
                retry_after_secs: Some(2),
            })
            .unwrap(),
            "{\"mode\":\"soft_deny_429\",\"retry_after_secs\":2}"
        );
        assert_eq!(
            serde_json::to_string(&ExhaustionMode::HardStop).unwrap(),
            "{\"mode\":\"hard_stop\"}"
        );
        assert!(serde_json::from_str::<ExhaustionMode>("{\"mode\":\"soft_deny403\"}").is_err());

        assert_eq!(
            serde_json::to_string(&TransportMode::PatternA).unwrap(),
            "\"pattern_a\""
        );
        assert_eq!(
            serde_json::to_string(&TransportMode::PatternB).unwrap(),
            "\"pattern_b\""
        );
        assert_eq!(
            serde_json::to_string(&DecisionReason::RequestBodyTooLarge).unwrap(),
            "\"request_body_too_large\""
        );
        assert_eq!(
            serde_json::to_string(&DecisionReason::TripwirePlaceholderExfil).unwrap(),
            "\"tripwire_placeholder_exfil\""
        );
    }

    #[test]
    fn decision_classification_and_serde_round_trip() {
        let trip = Decision::Tripwire {
            kind: TripwireKind::PlaceholderExfil,
            rule_id: "safety-floor.placeholder".to_owned(),
            detail: "placeholder detected in unapproved host header".to_owned(),
        };
        assert!(trip.requires_hard_kill());
        assert!(!trip.is_shadow());

        let hard_stop = Decision::BudgetExceeded {
            scope: BudgetScope::Global,
            dimension: BudgetDimension::AutonomousMinutes,
            exhaustion: ExhaustionMode::HardStop,
        };
        assert!(hard_stop.requires_hard_kill());

        let soft_deny = Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Scm),
            dimension: BudgetDimension::Calls,
            exhaustion: ExhaustionMode::SoftDeny429 {
                retry_after_secs: Some(2),
            },
        };
        assert!(!soft_deny.requires_hard_kill());

        let shadow = Decision::WouldDeny {
            rule_id: "default-deny-route".to_owned(),
            reason: DecisionReason::PolicyDenied,
        };
        assert!(shadow.is_shadow());

        for decision in [trip, hard_stop, soft_deny, shadow] {
            let json = serde_json::to_string(&decision).unwrap();
            let round_trip: Decision = serde_json::from_str(&json).unwrap();
            assert_eq!(round_trip, decision);
        }
    }

    #[test]
    fn request_meta_round_trip() {
        let meta = RequestMeta {
            transport: TransportMode::PatternA,
            method: HttpMethod::Post,
            host: "api.anthropic.com".to_owned(),
            port: Some(443),
            path: "/v1/messages".to_owned(),
            local_prefix: Some("/anthropic".to_owned()),
            host_valid: true,
            route_id: Some("anthropic-inference".to_owned()),
            traffic_class: TrafficClass::Llm,
            endpoint_role: Some(EndpointRole::Inference),
            credential_slot: Some(CredentialSlot::parse("anthropic").unwrap()),
            placeholder_valid: Some(true),
            content_length: Some(1024),
        };
        let json = serde_json::to_string(&meta).unwrap();
        let back: RequestMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(back, meta);
    }
}
