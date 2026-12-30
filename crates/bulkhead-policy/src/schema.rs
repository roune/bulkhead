//! Strict declarative `bulkhead.toml` schema parser and fail-closed validator
//! (RFC-006 §2, §3.1–§3.3).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use bulkhead_core::{
    BudgetScope, CredentialSlot, Durability, EndpointRole, ExhaustionMode, HttpMethod, PolicyError,
    PolicyId, PolicyMode, PolicyVersion, TrafficClass, TransportMode, UsageFormat,
};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::path::{PathGlob, local_prefixes_conflict, validate_local_prefix};
use crate::safety::{
    CanonicalOrigin, LexicalPath, is_http_header_tchar, is_valid_env_var_name,
    parse_and_validate_origin, validate_and_canonicalize_policy_host, validate_audit_state_dir,
    validate_env_pass, validate_inject_header, validate_sandbox_extra_path,
};

/// Current declarative TOML schema version supported in v0.1.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Default `max_buffered_scan_bytes` (256 KiB, RFC-006 §3.1).
pub const DEFAULT_MAX_BUFFERED_SCAN_BYTES: u64 = 262_144;
/// Minimum allowed `max_buffered_scan_bytes` (16 KiB).
pub const MIN_MAX_BUFFERED_SCAN_BYTES: u64 = 16_384;
/// Maximum allowed `max_buffered_scan_bytes` (16 MiB).
pub const MAX_MAX_BUFFERED_SCAN_BYTES: u64 = 16_777_216;

/// Default `max_decompressed_tap_bytes` (8 MiB, RFC-006 §3.1).
pub const DEFAULT_MAX_DECOMPRESSED_TAP_BYTES: u64 = 8_388_608;
/// Minimum allowed `max_decompressed_tap_bytes` (256 KiB).
pub const MIN_MAX_DECOMPRESSED_TAP_BYTES: u64 = 262_144;
/// Maximum allowed `max_decompressed_tap_bytes` (64 MiB).
pub const MAX_MAX_DECOMPRESSED_TAP_BYTES: u64 = 67_108_864;

/// Default audit channel capacity (RFC-006 §3.1).
pub const DEFAULT_AUDIT_CHANNEL_CAPACITY: usize = 256;
/// Maximum allowed audit channel capacity.
pub const MAX_AUDIT_CHANNEL_CAPACITY: usize = 65_536;

/// Default interactive turn idle timeout in seconds (RFC-006 §3.1).
pub const DEFAULT_IDLE_TURN_TIMEOUT_SECS: u64 = 30;
/// Minimum allowed `idle_turn_timeout_secs`.
pub const MIN_IDLE_TURN_TIMEOUT_SECS: u64 = 5;
/// Maximum allowed `idle_turn_timeout_secs`.
pub const MAX_IDLE_TURN_TIMEOUT_SECS: u64 = 3_600;

/// Reserved system rule identifiers that user routes cannot shadow.
const RESERVED_ROUTE_IDS: &[&str] = &[
    "default-deny-route",
    "default-deny-egress",
    "default-deny-prefix",
    "session.revoked",
    "audit.sink",
];

// ---------------------------------------------------------------------------
// Public validated/normalized policy model
// ---------------------------------------------------------------------------

/// Handling for request bodies larger than `accounting.max_buffered_scan_bytes`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeBodyAction {
    /// Stream body through a rolling-window placeholder canary, resetting the
    /// upstream stream immediately on match (default, RFC-006 §3.1).
    #[default]
    StreamWithRollingAbort,
    /// Hard-reject requests larger than `max_buffered_scan_bytes` with HTTP `413`.
    #[serde(rename = "reject_413")]
    Reject413,
}

/// Token budget enforcement timing mode (RFC-006 §3.1, §4.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEnforcement {
    /// Exact post-response accounting enforced on request `N+1` (default).
    #[default]
    NextRequest,
    /// Opt-in best-effort mid-stream cancellation.
    MidStreamCutoff,
}

/// Audit sink failure handling mode (v0.1 supports `fail_closed` only).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFailureMode {
    /// Block outbound traffic (`503`) and revoke session on writer `EIO` (exit `121`).
    #[default]
    FailClosed,
}

/// Canonical `[policy]` header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyHeader {
    /// Policy schema version (must equal `1`).
    pub schema_version: u32,
    /// Validated ASCII policy slug.
    pub id: PolicyId,
    /// Validated policy version string.
    pub version: PolicyVersion,
    /// Default enforcement mode (`audit` or `enforce`; defaults to `enforce`).
    pub mode: PolicyMode,
}

/// Canonical `[sandbox]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxConfig {
    /// Sandbox runtime adapter identifier (default `"nono"`).
    pub runtime: String,
    /// Normalized, sorted extra read-only paths.
    pub extra_reads: Vec<String>,
    /// Normalized, sorted extra read-write paths.
    pub extra_writes: Vec<String>,
    /// Validated, sorted allowlisted environment variable names.
    pub env_pass: Vec<String>,
    /// Whether loopback upstreams (`127.0.0.1`, `::1`, `localhost`) are permitted.
    pub allow_loopback_upstream: bool,
}

/// Validated credential backend source URI scheme (RFC-006 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSourceScheme {
    /// `env://<VAR>`
    Env,
    /// `keychain://<target>`
    Keychain,
    /// `file://<path>`
    File,
}

/// Canonical `[credentials.<slot>]` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialConfig {
    /// Validated source URI (`env://`, `keychain://`, or `file://`).
    pub source: String,
    /// Parsed credential source URI scheme.
    #[serde(skip_serializing)]
    pub source_scheme: CredentialSourceScheme,
    /// Environment variable name if `source` is `env://<VAR>`.
    #[serde(skip_serializing)]
    pub env_var_name: Option<String>,
    /// Lowercase HTTP header where the broker injects the real credential.
    pub inject_header: String,
    /// Optional auth scheme prefix (e.g., `"Bearer"`).
    pub scheme: Option<String>,
    /// Whether credentialed routes must present a valid session placeholder (default `true`).
    pub require_placeholder: bool,
}

/// Canonical single-target binding enforced for a credential slot (RFC-006 §3.1, §3.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum CredentialTargetBinding {
    /// Bound to a single Pattern A `(origin, local_prefix)`.
    PatternA {
        /// Canonical origin URL (`scheme://host[:port]`).
        origin: String,
        /// Canonical origin host.
        origin_host: String,
        /// Effective origin TCP port.
        origin_port: u16,
        /// Normalized Pattern A local path prefix.
        local_prefix: String,
    },
    /// Bound to a single Pattern B destination host.
    PatternB {
        /// Canonical destination host.
        host: String,
    },
}

/// Canonical normalized route target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteTarget {
    /// Pattern A reverse-proxy target.
    PatternA {
        /// Normalized local prefix (e.g., `"/anthropic"`).
        local_prefix: String,
        /// Canonical origin URL (e.g., `"https://api.anthropic.com"`).
        origin: String,
        /// Normalized upstream host extracted from `origin`.
        #[serde(skip_serializing)]
        origin_host: String,
        /// Effective upstream port extracted from `origin`.
        #[serde(skip_serializing)]
        origin_port: u16,
    },
    /// Pattern B MITM or Passthrough destination host.
    Host {
        /// Canonical lowercase destination host.
        host: String,
    },
}

/// Canonical route match criteria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteMatch {
    /// Canonical sorted HTTP methods.
    pub methods: Vec<HttpMethod>,
    /// Canonical sorted path glob strings.
    pub paths: Vec<String>,
    /// Compiled path globs matching `paths`.
    #[serde(skip_serializing)]
    pub compiled_paths: Vec<PathGlob>,
    /// Logical traffic class.
    pub class: TrafficClass,
    /// Semantic endpoint role.
    pub role: EndpointRole,
}

/// Canonical validated `[[routes]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteConfig {
    /// Unique route identifier.
    pub id: String,
    /// Transport mode (`pattern_a`, `pattern_b`, `passthrough`).
    pub transport: TransportMode,
    /// Normalized target.
    pub target: RouteTarget,
    /// Normalized method/path/class/role matcher.
    #[serde(rename = "match")]
    pub match_rule: RouteMatch,
    /// Passive LLM usage wire format.
    pub usage_format: UsageFormat,
    /// Opt-in OpenAI `stream_options.include_usage` injection flag.
    pub inject_openai_stream_usage: bool,
    /// Whether requests on this route count toward autonomous turn activity.
    pub counts_as_autonomous_activity: bool,
    /// Optional logical credential slot bound to this route.
    pub credential: Option<CredentialSlot>,
    /// Large request body handling policy.
    pub large_body: LargeBodyAction,
}

/// Canonical per-scope budget limits (`[budgets.<scope>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetLimitConfig {
    /// Maximum non-refilling admitted calls.
    pub max_calls: Option<u64>,
    /// Maximum chargeable input tokens (`llm` / `global` only).
    pub max_input_tokens: Option<u64>,
    /// Maximum output tokens (`llm` / `global` only).
    pub max_output_tokens: Option<u64>,
    /// Maximum combined input + output tokens (`llm` / `global` only).
    pub max_total_tokens: Option<u64>,
    /// Maximum autonomous working duration stored in exact milliseconds.
    pub max_autonomous_ms: Option<u64>,
    /// Maximum metered outbound request body bytes.
    pub max_egress_bytes: Option<u64>,
    /// Exhaustion action (`soft_deny_403`, `soft_deny_429`, or `hard_stop`).
    pub on_exhausted: ExhaustionMode,
}

impl BudgetLimitConfig {
    /// Returns the configured autonomous duration cap in fractional minutes.
    #[must_use]
    pub fn max_autonomous_minutes(&self) -> Option<f64> {
        self.max_autonomous_ms.map(|ms| ms as f64 / 60_000.0)
    }
}

/// Canonical `[budgets]` table keyed by [`BudgetScope`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BudgetsConfig {
    /// Per-scope configured limits (sorted deterministically by scope).
    pub scopes: BTreeMap<BudgetScope, BudgetLimitConfig>,
}

impl Serialize for BudgetsConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map: BTreeMap<&'static str, &BudgetLimitConfig> = self
            .scopes
            .iter()
            .map(|(&scope, cfg)| (scope_label(scope), cfg))
            .collect();
        map.serialize(serializer)
    }
}

impl BudgetsConfig {
    /// Returns the limit configuration for `scope`, if configured.
    #[must_use]
    pub fn get(&self, scope: BudgetScope) -> Option<&BudgetLimitConfig> {
        self.scopes.get(&scope)
    }
}

/// Canonical `[accounting]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountingConfig {
    /// Whether `role = "auxiliary"` LLM requests consume call budgets (default `false`).
    pub count_auxiliary_llm_calls: bool,
    /// Whether upstream `5xx` or pre-response transport errors retain call charges (default `false`).
    pub charge_on_upstream_5xx: bool,
    /// Token cap enforcement timing (`next_request` or `mid_stream_cutoff`).
    pub token_enforcement: TokenEnforcement,
    /// Whether cache-read prompt tokens count toward input token budgets (default `false`).
    pub include_cache_read_in_budget: bool,
    /// Whether cache-write prompt tokens count toward input token budgets (default `true`).
    pub include_cache_write_in_budget: bool,
    /// Maximum request body buffered for pre-upstream placeholder scanning (`16 KiB..=16 MiB`).
    pub max_buffered_scan_bytes: u64,
    /// Maximum decompressed side-channel bytes per LLM usage tap (`256 KiB..=64 MiB`).
    pub max_decompressed_tap_bytes: u64,
}

impl Default for AccountingConfig {
    fn default() -> Self {
        Self {
            count_auxiliary_llm_calls: false,
            charge_on_upstream_5xx: false,
            token_enforcement: TokenEnforcement::NextRequest,
            include_cache_read_in_budget: false,
            include_cache_write_in_budget: true,
            max_buffered_scan_bytes: DEFAULT_MAX_BUFFERED_SCAN_BYTES,
            max_decompressed_tap_bytes: DEFAULT_MAX_DECOMPRESSED_TAP_BYTES,
        }
    }
}

/// Canonical `[audit]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditConfig {
    /// Out-of-band host directory where session audit trails are written.
    pub state_dir: String,
    /// Failure handling mode (`fail_closed` only in v0.1).
    pub failure_mode: AuditFailureMode,
    /// Bounded audit channel capacity.
    pub channel_capacity: usize,
    /// Default persistence durability for non-critical events.
    pub durability_default: Durability,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            state_dir: "~/.local/state/bulkhead".to_owned(),
            failure_mode: AuditFailureMode::FailClosed,
            channel_capacity: DEFAULT_AUDIT_CHANNEL_CAPACITY,
            durability_default: Durability::PageCache,
        }
    }
}

/// Canonical `[telemetry]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TelemetryConfig {
    /// Whether passive `LlmUsageExtractor` inspection is enabled (default `true`).
    pub extract_llm_usage: bool,
    /// Interactive grace timeout in seconds before accruing idle time (`5..=3600`).
    pub idle_turn_timeout_secs: u64,
    /// Optional Stage-4 process-tree CPU sampling toggle (default `false`).
    pub process_cpu_sampling: bool,
    /// Optional OpenTelemetry collector HTTP(S) endpoint.
    pub otel_endpoint: Option<String>,
    /// Whether to write `summary.json` on shutdown (default `true`).
    pub emit_summary_json: bool,
    /// Optional experiment identifier tag.
    pub experiment_id: Option<String>,
    /// Optional experiment arm label.
    pub experiment_arm: Option<String>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            extract_llm_usage: true,
            idle_turn_timeout_secs: DEFAULT_IDLE_TURN_TIMEOUT_SECS,
            process_cpu_sampling: false,
            otel_endpoint: None,
            emit_summary_json: true,
            experiment_id: None,
            experiment_arm: None,
        }
    }
}

/// Fully validated, normalized declarative policy configuration parsed from
/// `bulkhead.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyConfig {
    /// `[policy]` metadata.
    pub policy: PolicyHeader,
    /// `[sandbox]` configuration.
    pub sandbox: SandboxConfig,
    /// `[credentials]` map sorted by [`CredentialSlot`].
    pub credentials: BTreeMap<CredentialSlot, CredentialConfig>,
    /// Validated `[[routes]]` sorted canonically by route `id`.
    pub routes: Vec<RouteConfig>,
    /// `[budgets]` configuration.
    pub budgets: BudgetsConfig,
    /// `[accounting]` configuration.
    pub accounting: AccountingConfig,
    /// `[audit]` configuration.
    pub audit: AuditConfig,
    /// `[telemetry]` configuration.
    pub telemetry: TelemetryConfig,
    /// Derived single-target bindings for each credential slot referenced by routes.
    #[serde(skip_serializing)]
    pub credential_bindings: BTreeMap<CredentialSlot, CredentialTargetBinding>,
}

impl PolicyConfig {
    /// Parses, validates, and normalizes a `bulkhead.toml` document from UTF-8 text.
    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicyFile = toml::from_str(input)
            .map_err(|err| PolicyError::InvalidConfig(format!("TOML parse error: {err}")))?;
        validate_and_normalize(raw)
    }

    /// Parses, validates, and normalizes a `bulkhead.toml` document from raw bytes.
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let text = std::str::from_utf8(bytes).map_err(|err| {
            PolicyError::InvalidConfig(format!("policy is not valid UTF-8: {err}"))
        })?;
        Self::from_toml_str(text)
    }
}

// ---------------------------------------------------------------------------
// Strict raw serde TOML structs (`#[serde(deny_unknown_fields)]` everywhere)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile {
    policy: RawPolicyHeader,
    #[serde(default)]
    sandbox: RawSandboxConfig,
    #[serde(default)]
    credentials: BTreeMap<CredentialSlot, RawCredentialConfig>,
    #[serde(default)]
    routes: Vec<RawRouteConfig>,
    #[serde(default)]
    budgets: RawBudgetsConfig,
    #[serde(default)]
    accounting: RawAccountingConfig,
    #[serde(default)]
    audit: RawAuditConfig,
    #[serde(default)]
    telemetry: RawTelemetryConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyHeader {
    schema_version: u32,
    id: PolicyId,
    version: PolicyVersion,
    #[serde(default)]
    mode: PolicyMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSandboxConfig {
    #[serde(default = "default_runtime")]
    runtime: String,
    #[serde(default)]
    extra_reads: Vec<String>,
    #[serde(default)]
    extra_writes: Vec<String>,
    #[serde(default = "default_env_pass")]
    env_pass: Vec<String>,
    #[serde(default)]
    allow_loopback_upstream: bool,
}

impl Default for RawSandboxConfig {
    fn default() -> Self {
        Self {
            runtime: default_runtime(),
            extra_reads: Vec::new(),
            extra_writes: Vec::new(),
            env_pass: default_env_pass(),
            allow_loopback_upstream: false,
        }
    }
}

fn default_runtime() -> String {
    "nono".to_owned()
}

fn default_env_pass() -> Vec<String> {
    vec!["TERM".to_owned(), "LANG".to_owned(), "LC_ALL".to_owned()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentialConfig {
    source: String,
    inject_header: String,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default = "default_true")]
    require_placeholder: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteConfig {
    id: String,
    transport: TransportMode,
    target: RawRouteTarget,
    #[serde(rename = "match")]
    match_rule: RawRouteMatch,
    #[serde(default)]
    usage_format: UsageFormat,
    #[serde(default)]
    inject_openai_stream_usage: bool,
    #[serde(default)]
    counts_as_autonomous_activity: Option<bool>,
    #[serde(default)]
    credential: Option<CredentialSlot>,
    #[serde(default)]
    large_body: LargeBodyAction,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteTarget {
    #[serde(default)]
    local_prefix: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteMatch {
    #[serde(default)]
    methods: Option<Vec<HttpMethod>>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    class: TrafficClass,
    #[serde(default)]
    role: Option<EndpointRole>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBudgetsConfig {
    #[serde(default)]
    global: Option<RawBudgetLimitConfig>,
    #[serde(default)]
    llm: Option<RawBudgetLimitConfig>,
    #[serde(default)]
    scm: Option<RawBudgetLimitConfig>,
    #[serde(default)]
    cloud: Option<RawBudgetLimitConfig>,
    #[serde(default)]
    registry: Option<RawBudgetLimitConfig>,
    #[serde(default)]
    internal: Option<RawBudgetLimitConfig>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Deserialize)]
enum RawExhaustionMode {
    #[default]
    #[serde(rename = "soft_deny_403")]
    SoftDeny403,
    #[serde(rename = "soft_deny_429")]
    SoftDeny429,
    #[serde(rename = "hard_stop")]
    HardStop,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBudgetLimitConfig {
    #[serde(default)]
    max_calls: Option<u64>,
    #[serde(default)]
    max_input_tokens: Option<u64>,
    #[serde(default)]
    max_output_tokens: Option<u64>,
    #[serde(default)]
    max_total_tokens: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_number_as_f64")]
    max_autonomous_minutes: Option<f64>,
    #[serde(default)]
    max_egress_bytes: Option<u64>,
    #[serde(default)]
    on_exhausted: RawExhaustionMode,
    #[serde(default)]
    retry_after_secs: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccountingConfig {
    #[serde(default)]
    count_auxiliary_llm_calls: bool,
    #[serde(default)]
    charge_on_upstream_5xx: bool,
    #[serde(default)]
    token_enforcement: TokenEnforcement,
    #[serde(default)]
    include_cache_read_in_budget: bool,
    #[serde(default = "default_true")]
    include_cache_write_in_budget: bool,
    #[serde(default = "default_max_buffered_scan_bytes")]
    max_buffered_scan_bytes: u64,
    #[serde(default = "default_max_decompressed_tap_bytes")]
    max_decompressed_tap_bytes: u64,
}

impl Default for RawAccountingConfig {
    fn default() -> Self {
        Self {
            count_auxiliary_llm_calls: false,
            charge_on_upstream_5xx: false,
            token_enforcement: TokenEnforcement::NextRequest,
            include_cache_read_in_budget: false,
            include_cache_write_in_budget: true,
            max_buffered_scan_bytes: DEFAULT_MAX_BUFFERED_SCAN_BYTES,
            max_decompressed_tap_bytes: DEFAULT_MAX_DECOMPRESSED_TAP_BYTES,
        }
    }
}

const fn default_max_buffered_scan_bytes() -> u64 {
    DEFAULT_MAX_BUFFERED_SCAN_BYTES
}

const fn default_max_decompressed_tap_bytes() -> u64 {
    DEFAULT_MAX_DECOMPRESSED_TAP_BYTES
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuditConfig {
    #[serde(default = "default_state_dir")]
    state_dir: String,
    #[serde(default)]
    failure_mode: AuditFailureMode,
    #[serde(default = "default_audit_channel_capacity")]
    channel_capacity: usize,
    #[serde(default)]
    durability_default: Durability,
}

impl Default for RawAuditConfig {
    fn default() -> Self {
        Self {
            state_dir: default_state_dir(),
            failure_mode: AuditFailureMode::FailClosed,
            channel_capacity: DEFAULT_AUDIT_CHANNEL_CAPACITY,
            durability_default: Durability::PageCache,
        }
    }
}

fn default_state_dir() -> String {
    "~/.local/state/bulkhead".to_owned()
}

const fn default_audit_channel_capacity() -> usize {
    DEFAULT_AUDIT_CHANNEL_CAPACITY
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTelemetryConfig {
    #[serde(default = "default_true")]
    extract_llm_usage: bool,
    #[serde(default = "default_idle_turn_timeout_secs")]
    idle_turn_timeout_secs: u64,
    #[serde(default)]
    process_cpu_sampling: bool,
    #[serde(default)]
    otel_endpoint: Option<String>,
    #[serde(default = "default_true")]
    emit_summary_json: bool,
    #[serde(default)]
    experiment_id: Option<String>,
    #[serde(default)]
    experiment_arm: Option<String>,
}

impl Default for RawTelemetryConfig {
    fn default() -> Self {
        Self {
            extract_llm_usage: true,
            idle_turn_timeout_secs: DEFAULT_IDLE_TURN_TIMEOUT_SECS,
            process_cpu_sampling: false,
            otel_endpoint: None,
            emit_summary_json: true,
            experiment_id: None,
            experiment_arm: None,
        }
    }
}

const fn default_idle_turn_timeout_secs() -> u64 {
    DEFAULT_IDLE_TURN_TIMEOUT_SECS
}

/// Accepts both TOML integers (`max_autonomous_minutes = 20`) and floats
/// (`max_autonomous_minutes = 2.5`) as `Option<f64>`.
fn deserialize_opt_number_as_f64<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptNumberVisitor;

    impl<'de> Visitor<'de> for OptNumberVisitor {
        type Value = Option<f64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a positive finite number (integer or float)")
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v as f64))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v as f64))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }
    }

    deserializer.deserialize_option(OptNumberVisitor)
}

// ---------------------------------------------------------------------------
// Validation & canonical normalization
// ---------------------------------------------------------------------------

fn validate_and_normalize(raw: RawPolicyFile) -> Result<PolicyConfig, PolicyError> {
    // 1. [policy]
    if raw.policy.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(PolicyError::InvalidConfig(format!(
            "unsupported policy.schema_version {}: expected {}",
            raw.policy.schema_version, SUPPORTED_SCHEMA_VERSION
        )));
    }
    let policy = PolicyHeader {
        schema_version: raw.policy.schema_version,
        id: raw.policy.id,
        version: raw.policy.version,
        mode: raw.policy.mode,
    };

    // 2. [credentials]
    let mut credentials = BTreeMap::new();
    let mut credential_env_vars = BTreeSet::new();
    let mut credential_file_paths: Vec<(CredentialSlot, LexicalPath)> = Vec::new();
    for (slot, raw_cred) in raw.credentials {
        let (cred, file_path) = validate_credential(&slot, raw_cred)?;
        if let Some(ref var) = cred.env_var_name {
            credential_env_vars.insert(var.clone());
        }
        if let Some(lp) = file_path {
            credential_file_paths.push((slot.clone(), lp));
        }
        credentials.insert(slot, cred);
    }

    // 3. [sandbox] & [audit] path validation
    validate_slug(&raw.sandbox.runtime, "sandbox.runtime")?;

    let mut parsed_reads: Vec<LexicalPath> = Vec::with_capacity(raw.sandbox.extra_reads.len());
    for p in &raw.sandbox.extra_reads {
        parsed_reads.push(validate_sandbox_extra_path(p, "sandbox.extra_reads")?);
    }
    let mut parsed_writes: Vec<LexicalPath> = Vec::with_capacity(raw.sandbox.extra_writes.len());
    for p in &raw.sandbox.extra_writes {
        parsed_writes.push(validate_sandbox_extra_path(p, "sandbox.extra_writes")?);
    }

    // Zero-secret isolation floor: no `file://` credential source may overlap
    // any sandbox `extra_reads` or `extra_writes` path.
    for (slot, cred_lp) in &credential_file_paths {
        for granted in parsed_reads.iter().chain(parsed_writes.iter()) {
            if cred_lp.overlaps(granted) {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.credential-file".to_owned(),
                    detail: format!(
                        "credentials.{slot}.source '{}' overlaps sandbox path '{}'",
                        cred_lp.canonical_string(),
                        granted.canonical_string()
                    ),
                });
            }
        }
    }

    let env_pass = validate_env_pass(&raw.sandbox.env_pass, &credential_env_vars)?;
    let parsed_state_dir =
        validate_audit_state_dir(&raw.audit.state_dir, &parsed_reads, &parsed_writes)?;

    if raw.audit.channel_capacity == 0 || raw.audit.channel_capacity > MAX_AUDIT_CHANNEL_CAPACITY {
        return Err(PolicyError::InvalidConfig(format!(
            "audit.channel_capacity {} out of allowed range 1..={}",
            raw.audit.channel_capacity, MAX_AUDIT_CHANNEL_CAPACITY
        )));
    }

    let extra_reads: Vec<String> = parsed_reads
        .iter()
        .map(LexicalPath::canonical_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let extra_writes: Vec<String> = parsed_writes
        .iter()
        .map(LexicalPath::canonical_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let sandbox = SandboxConfig {
        runtime: raw.sandbox.runtime,
        extra_reads,
        extra_writes,
        env_pass,
        allow_loopback_upstream: raw.sandbox.allow_loopback_upstream,
    };

    let audit = AuditConfig {
        state_dir: parsed_state_dir.canonical_string(),
        failure_mode: raw.audit.failure_mode,
        channel_capacity: raw.audit.channel_capacity,
        durability_default: raw.audit.durability_default,
    };

    // 4. [[routes]] + cross-route ambiguity & credential-binding checks
    let (routes, credential_bindings) =
        validate_routes(raw.routes, &credentials, sandbox.allow_loopback_upstream)?;

    // 5. [budgets]
    let budgets = validate_budgets(raw.budgets)?;

    // 6. [accounting]
    let accounting = validate_accounting(raw.accounting)?;

    // 7. [telemetry]
    let telemetry = validate_telemetry(raw.telemetry, sandbox.allow_loopback_upstream)?;

    Ok(PolicyConfig {
        policy,
        sandbox,
        credentials,
        routes,
        budgets,
        accounting,
        audit,
        telemetry,
        credential_bindings,
    })
}

fn validate_slug(value: &str, field: &str) -> Result<(), PolicyError> {
    let bytes = value.as_bytes();
    let valid_len = (1..=64).contains(&bytes.len());
    let valid_first = bytes
        .first()
        .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'));
    let valid_rest = bytes
        .iter()
        .skip(1)
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    if valid_len && valid_first && valid_rest {
        Ok(())
    } else {
        Err(PolicyError::InvalidConfig(format!(
            "{field} '{value}' must match [a-z0-9][a-z0-9_-]{{0,63}}"
        )))
    }
}

fn validate_route_id(id: &str) -> Result<(), PolicyError> {
    let bytes = id.as_bytes();
    let valid_len = (1..=64).contains(&bytes.len());
    let valid_first = bytes
        .first()
        .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'));
    let valid_rest = bytes
        .iter()
        .skip(1)
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'));
    if !valid_len || !valid_first || !valid_rest {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid route id '{id}': expected [a-z0-9][a-z0-9_.-]{{0,63}}"
        )));
    }
    if RESERVED_ROUTE_IDS.contains(&id)
        || id.starts_with("safety-floor.")
        || id.starts_with("budget.")
    {
        return Err(PolicyError::InvalidConfig(format!(
            "route id '{id}' conflicts with a reserved Bulkhead rule namespace"
        )));
    }
    Ok(())
}

fn validate_credential(
    slot: &CredentialSlot,
    raw: RawCredentialConfig,
) -> Result<(CredentialConfig, Option<LexicalPath>), PolicyError> {
    let Some((scheme_str, target)) = raw.source.split_once("://") else {
        return Err(PolicyError::InvalidConfig(format!(
            "credentials.{slot}.source must be a URI (env://, keychain://, or file://); literal secrets are forbidden"
        )));
    };
    if target.is_empty() || target.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(PolicyError::InvalidConfig(format!(
            "credentials.{slot}.source has an empty or malformed target"
        )));
    }

    let (canonical_source, source_scheme, env_var_name, file_path) = match scheme_str {
        "env" => {
            if !is_valid_env_var_name(target) {
                return Err(PolicyError::InvalidConfig(format!(
                    "credentials.{slot}.source env variable '{target}' is invalid"
                )));
            }
            let var_name = target.to_owned();
            (
                raw.source,
                CredentialSourceScheme::Env,
                Some(var_name),
                None,
            )
        }
        "keychain" => {
            if target.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(PolicyError::InvalidConfig(format!(
                    "credentials.{slot}.source keychain target contains disallowed characters"
                )));
            }
            (raw.source, CredentialSourceScheme::Keychain, None, None)
        }
        "file" => {
            if target.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(PolicyError::InvalidConfig(format!(
                    "credentials.{slot}.source file path contains whitespace or control characters"
                )));
            }
            let field = format!("credentials.{slot}.source");
            let lp = LexicalPath::parse(target, &field)?;
            if lp.is_root_only() {
                return Err(PolicyError::InvalidConfig(format!(
                    "credentials.{slot}.source file path cannot be bare '/' or '~'"
                )));
            }
            (
                format!("file://{}", lp.canonical_string()),
                CredentialSourceScheme::File,
                None,
                Some(lp),
            )
        }
        other => {
            return Err(PolicyError::InvalidConfig(format!(
                "credentials.{slot}.source uses unsupported scheme '{other}' (expected env, keychain, or file)"
            )));
        }
    };

    let inject_header = validate_inject_header(&raw.inject_header)?;

    let scheme = match raw.scheme {
        Some(s) => {
            if s.is_empty() || !s.bytes().all(is_http_header_tchar) {
                return Err(PolicyError::InvalidConfig(format!(
                    "credentials.{slot}.scheme '{s}' is not a valid RFC 9110 HTTP auth scheme token"
                )));
            }
            Some(s)
        }
        None => None,
    };

    Ok((
        CredentialConfig {
            source: canonical_source,
            source_scheme,
            env_var_name,
            inject_header,
            scheme,
            require_placeholder: raw.require_placeholder,
        },
        file_path,
    ))
}

fn validate_routes(
    raw_routes: Vec<RawRouteConfig>,
    credentials: &BTreeMap<CredentialSlot, CredentialConfig>,
    allow_loopback: bool,
) -> Result<
    (
        Vec<RouteConfig>,
        BTreeMap<CredentialSlot, CredentialTargetBinding>,
    ),
    PolicyError,
> {
    let mut seen_ids = BTreeSet::new();
    let mut normalized_routes = Vec::with_capacity(raw_routes.len());

    // Pattern A prefix invariants: same local_prefix must share identical (origin, credential).
    let mut pattern_a_prefixes: BTreeMap<String, (CanonicalOrigin, Option<CredentialSlot>)> =
        BTreeMap::new();
    // Pattern B vs Passthrough host exclusivity.
    let mut host_transports: BTreeMap<String, TransportMode> = BTreeMap::new();
    // Single-target binding per credential slot.
    let mut credential_bindings: BTreeMap<CredentialSlot, CredentialTargetBinding> =
        BTreeMap::new();

    for raw in raw_routes {
        validate_route_id(&raw.id)?;
        if !seen_ids.insert(raw.id.clone()) {
            return Err(PolicyError::InvalidConfig(format!(
                "duplicate route id '{}'",
                raw.id
            )));
        }

        // Validate class & role invariants (RFC-006 §3.1).
        if raw.match_rule.class == TrafficClass::Unknown {
            return Err(PolicyError::InvalidConfig(format!(
                "route '{}': match.class cannot be 'unknown'",
                raw.id
            )));
        }
        let role = match (raw.match_rule.class, raw.match_rule.role) {
            (TrafficClass::Llm, Some(r @ (EndpointRole::Inference | EndpointRole::Auxiliary))) => r,
            (TrafficClass::Llm, Some(EndpointRole::Tool)) => {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': class 'llm' requires role 'inference' or 'auxiliary' (got 'tool')",
                    raw.id
                )));
            }
            (TrafficClass::Llm, None) => {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': class 'llm' requires explicit role ('inference' or 'auxiliary')",
                    raw.id
                )));
            }
            (_, Some(EndpointRole::Tool) | None) => EndpointRole::Tool,
            (cls, Some(r)) => {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': role '{r:?}' is only valid when class = 'llm' (got '{cls}')",
                    raw.id
                )));
            }
        };

        // Validate usage_format & inject_openai_stream_usage.
        if raw.transport == TransportMode::Passthrough && raw.usage_format != UsageFormat::None {
            return Err(PolicyError::InvalidConfig(format!(
                "route '{}': passthrough routes forbid usage_format != 'none'",
                raw.id
            )));
        }
        if raw.usage_format != UsageFormat::None
            && (raw.match_rule.class != TrafficClass::Llm || role != EndpointRole::Inference)
        {
            return Err(PolicyError::InvalidConfig(format!(
                "route '{}': usage_format != 'none' is only valid for llm inference routes",
                raw.id
            )));
        }
        if raw.inject_openai_stream_usage && raw.usage_format != UsageFormat::OpenAiChat {
            return Err(PolicyError::InvalidConfig(format!(
                "route '{}': inject_openai_stream_usage = true is only valid when usage_format = 'openai_chat'",
                raw.id
            )));
        }

        // Validate credential reference.
        if let Some(ref slot) = raw.credential {
            if raw.transport == TransportMode::Passthrough {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': passthrough routes forbid credentials",
                    raw.id
                )));
            }
            if !credentials.contains_key(slot) {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': references undefined credential slot '{slot}'",
                    raw.id
                )));
            }
        }

        // Validate transport-specific target.
        let (target, slot_binding) = match raw.transport {
            TransportMode::PatternA => {
                if raw.target.host.is_some() {
                    return Err(PolicyError::InvalidConfig(format!(
                        "route '{}': pattern_a target forbids 'host'; specify 'local_prefix' and 'origin'",
                        raw.id
                    )));
                }
                let raw_prefix = raw.target.local_prefix.ok_or_else(|| {
                    PolicyError::InvalidConfig(format!(
                        "route '{}': pattern_a target requires 'local_prefix'",
                        raw.id
                    ))
                })?;
                let raw_origin = raw.target.origin.ok_or_else(|| {
                    PolicyError::InvalidConfig(format!(
                        "route '{}': pattern_a target requires 'origin'",
                        raw.id
                    ))
                })?;
                let local_prefix = validate_local_prefix(&raw_prefix).map_err(|e| {
                    PolicyError::InvalidConfig(format!(
                        "route '{}': invalid local_prefix '{raw_prefix}': {e}",
                        raw.id
                    ))
                })?;
                let origin = parse_and_validate_origin(&raw_origin, allow_loopback)?;

                // Enforce identical (origin, credential) for shared local_prefix and
                // forbid prefix-segment overlap across distinct local_prefixes.
                for (existing_prefix, (existing_origin, existing_cred)) in &pattern_a_prefixes {
                    if existing_prefix == &local_prefix {
                        if existing_origin != &origin || existing_cred != &raw.credential {
                            return Err(PolicyError::InvalidConfig(format!(
                                "route '{}': pattern_a routes sharing local_prefix '{local_prefix}' must share identical origin and credential",
                                raw.id
                            )));
                        }
                    } else if local_prefixes_conflict(existing_prefix, &local_prefix) {
                        return Err(PolicyError::InvalidConfig(format!(
                            "route '{}': pattern_a local_prefix '{local_prefix}' overlaps existing prefix '{existing_prefix}'",
                            raw.id
                        )));
                    }
                }
                pattern_a_prefixes
                    .entry(local_prefix.clone())
                    .or_insert_with(|| (origin.clone(), raw.credential.clone()));

                let binding = CredentialTargetBinding::PatternA {
                    origin: origin.canonical.clone(),
                    origin_host: origin.host.clone(),
                    origin_port: origin.port,
                    local_prefix: local_prefix.clone(),
                };
                let target = RouteTarget::PatternA {
                    local_prefix,
                    origin: origin.canonical,
                    origin_host: origin.host,
                    origin_port: origin.port,
                };
                (target, Some(binding))
            }
            TransportMode::PatternB | TransportMode::Passthrough => {
                if raw.target.local_prefix.is_some() || raw.target.origin.is_some() {
                    return Err(PolicyError::InvalidConfig(format!(
                        "route '{}': {:?} target forbids 'local_prefix'/'origin'; specify 'host'",
                        raw.id, raw.transport
                    )));
                }
                let raw_host = raw.target.host.ok_or_else(|| {
                    PolicyError::InvalidConfig(format!(
                        "route '{}': {:?} target requires 'host'",
                        raw.id, raw.transport
                    ))
                })?;
                let host = validate_and_canonicalize_policy_host(&raw_host, allow_loopback)?;

                if let Some(&prev_transport) = host_transports.get(&host) {
                    if prev_transport != raw.transport {
                        return Err(PolicyError::InvalidConfig(format!(
                            "route '{}': host '{host}' cannot mix pattern_b and passthrough transports",
                            raw.id
                        )));
                    }
                } else {
                    host_transports.insert(host.clone(), raw.transport);
                }

                let binding = if raw.transport == TransportMode::PatternB {
                    Some(CredentialTargetBinding::PatternB { host: host.clone() })
                } else {
                    None
                };
                (RouteTarget::Host { host }, binding)
            }
        };

        // Enforce single-target binding per credential slot (RFC-006 §3.1, §3.3).
        if let (Some(slot), Some(binding)) = (&raw.credential, slot_binding) {
            if let Some(existing) = credential_bindings.get(slot) {
                if existing != &binding {
                    return Err(PolicyError::SafetyFloorViolation {
                        rule: "safety-floor.credential-binding".to_owned(),
                        detail: format!(
                            "credential slot '{slot}' cannot bind to multiple targets (route '{}')",
                            raw.id
                        ),
                    });
                }
            } else {
                credential_bindings.insert(slot.clone(), binding);
            }
        }

        // Validate methods & paths.
        let methods_raw = match (raw.transport, raw.match_rule.methods) {
            (TransportMode::Passthrough, None) => vec![HttpMethod::Connect],
            (TransportMode::Passthrough, Some(m)) => {
                if m.len() != 1 || m[0] != HttpMethod::Connect {
                    return Err(PolicyError::InvalidConfig(format!(
                        "route '{}': passthrough routes only support method CONNECT (uninspected TLS tunnel)",
                        raw.id
                    )));
                }
                m
            }
            (_, Some(m)) if !m.is_empty() => m,
            _ => {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': match.methods must be non-empty",
                    raw.id
                )));
            }
        };
        let mut method_map: BTreeMap<String, HttpMethod> = BTreeMap::new();
        for m in methods_raw {
            let key = m.as_str().to_owned();
            if method_map.contains_key(&key) {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': duplicate method '{key}' in match.methods",
                    raw.id
                )));
            }
            method_map.insert(key, m);
        }
        let methods: Vec<HttpMethod> = method_map.into_values().collect();

        let paths_raw = match (raw.transport, raw.match_rule.paths) {
            (TransportMode::Passthrough, None) => vec!["/**".to_owned()],
            (TransportMode::Passthrough, Some(p)) => {
                if p.len() != 1 || p[0] != "/**" {
                    return Err(PolicyError::InvalidConfig(format!(
                        "route '{}': passthrough routes cannot filter L7 paths (omit paths or use ['/**'])",
                        raw.id
                    )));
                }
                p
            }
            (_, Some(p)) if !p.is_empty() => p,
            _ => {
                return Err(PolicyError::InvalidConfig(format!(
                    "route '{}': match.paths must be non-empty",
                    raw.id
                )));
            }
        };

        let mut compiled_paths: Vec<PathGlob> = Vec::with_capacity(paths_raw.len());
        for raw_path in &paths_raw {
            let glob = PathGlob::parse(raw_path).map_err(|e| {
                PolicyError::InvalidConfig(format!(
                    "route '{}': invalid path glob '{raw_path}': {e}",
                    raw.id
                ))
            })?;
            // Reject overlapping patterns even within the same route.
            for existing in &compiled_paths {
                if existing.overlaps(&glob) {
                    return Err(PolicyError::InvalidConfig(format!(
                        "route '{}': overlapping path patterns '{}' and '{}'",
                        raw.id,
                        existing.as_str(),
                        glob.as_str()
                    )));
                }
            }
            compiled_paths.push(glob);
        }
        compiled_paths.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let paths: Vec<String> = compiled_paths
            .iter()
            .map(|g| g.as_str().to_owned())
            .collect();

        let counts_as_autonomous_activity = raw
            .counts_as_autonomous_activity
            .unwrap_or(!matches!(role, EndpointRole::Auxiliary));

        normalized_routes.push(RouteConfig {
            id: raw.id,
            transport: raw.transport,
            target,
            match_rule: RouteMatch {
                methods,
                paths,
                compiled_paths,
                class: raw.match_rule.class,
                role,
            },
            usage_format: raw.usage_format,
            inject_openai_stream_usage: raw.inject_openai_stream_usage,
            counts_as_autonomous_activity,
            credential: raw.credential,
            large_body: raw.large_body,
        });
    }

    // Sort routes canonically by `id` before checking pairwise cross-route overlaps.
    normalized_routes.sort_by(|a, b| a.id.cmp(&b.id));

    // Enforce pairwise disjointness of `(method, path_pattern)` within every target
    // (RFC-006 §3.3 — no silent first-match-wins collisions).
    for i in 0..normalized_routes.len() {
        for j in (i + 1)..normalized_routes.len() {
            let a = &normalized_routes[i];
            let b = &normalized_routes[j];
            if a.transport != b.transport || a.target != b.target {
                continue;
            }
            let shared_method = a
                .match_rule
                .methods
                .iter()
                .find(|m| b.match_rule.methods.contains(m));
            let Some(method) = shared_method else {
                continue;
            };
            for ga in &a.match_rule.compiled_paths {
                for gb in &b.match_rule.compiled_paths {
                    if ga.overlaps(gb) {
                        return Err(PolicyError::InvalidConfig(format!(
                            "ambiguous overlapping routes '{}' ('{}') and '{}' ('{}') for method {}",
                            a.id,
                            ga.as_str(),
                            b.id,
                            gb.as_str(),
                            method
                        )));
                    }
                }
            }
        }
    }

    Ok((normalized_routes, credential_bindings))
}

fn validate_budgets(raw: RawBudgetsConfig) -> Result<BudgetsConfig, PolicyError> {
    let entries = [
        (BudgetScope::Global, raw.global),
        (BudgetScope::Class(TrafficClass::Llm), raw.llm),
        (BudgetScope::Class(TrafficClass::Scm), raw.scm),
        (BudgetScope::Class(TrafficClass::Cloud), raw.cloud),
        (BudgetScope::Class(TrafficClass::Registry), raw.registry),
        (BudgetScope::Class(TrafficClass::Internal), raw.internal),
    ];

    let mut scopes = BTreeMap::new();
    for (scope, opt_limit) in entries {
        if let Some(raw_limit) = opt_limit {
            let validated = validate_budget_limit(scope, raw_limit)?;
            scopes.insert(scope, validated);
        }
    }

    Ok(BudgetsConfig { scopes })
}

fn scope_label(scope: BudgetScope) -> &'static str {
    match scope {
        BudgetScope::Global => "global",
        BudgetScope::Class(cls) => cls.as_str(),
    }
}

fn validate_budget_limit(
    scope: BudgetScope,
    raw: RawBudgetLimitConfig,
) -> Result<BudgetLimitConfig, PolicyError> {
    let label = scope_label(scope);

    let check_positive_u64 = |val: Option<u64>, field: &str| -> Result<Option<u64>, PolicyError> {
        match val {
            Some(0) => Err(PolicyError::InvalidConfig(format!(
                "budgets.{label}.{field} must be >= 1"
            ))),
            other => Ok(other),
        }
    };

    let max_calls = check_positive_u64(raw.max_calls, "max_calls")?;
    let max_input_tokens = check_positive_u64(raw.max_input_tokens, "max_input_tokens")?;
    let max_output_tokens = check_positive_u64(raw.max_output_tokens, "max_output_tokens")?;
    let max_total_tokens = check_positive_u64(raw.max_total_tokens, "max_total_tokens")?;
    let max_egress_bytes = check_positive_u64(raw.max_egress_bytes, "max_egress_bytes")?;

    let token_caps_present =
        max_input_tokens.is_some() || max_output_tokens.is_some() || max_total_tokens.is_some();
    if token_caps_present
        && !matches!(
            scope,
            BudgetScope::Global | BudgetScope::Class(TrafficClass::Llm)
        )
    {
        return Err(PolicyError::InvalidConfig(format!(
            "budgets.{label}: token caps are valid only on 'llm' and 'global' scopes"
        )));
    }

    let max_autonomous_ms = match raw.max_autonomous_minutes {
        Some(mins) => {
            if !mins.is_finite() || mins <= 0.0 {
                return Err(PolicyError::InvalidConfig(format!(
                    "budgets.{label}.max_autonomous_minutes must be finite and > 0.0"
                )));
            }
            let ms_f64 = (mins * 60_000.0).round();
            if !ms_f64.is_finite() || ms_f64 < 1.0 || ms_f64 > (u64::MAX / 2) as f64 {
                return Err(PolicyError::InvalidConfig(format!(
                    "budgets.{label}.max_autonomous_minutes ({mins}) out of representable millisecond range"
                )));
            }
            Some(ms_f64 as u64)
        }
        None => None,
    };

    let any_cap = max_calls.is_some()
        || token_caps_present
        || max_autonomous_ms.is_some()
        || max_egress_bytes.is_some();
    if !any_cap {
        return Err(PolicyError::InvalidConfig(format!(
            "budgets.{label} must specify at least one budget cap"
        )));
    }

    let on_exhausted = match (raw.on_exhausted, raw.retry_after_secs) {
        (RawExhaustionMode::SoftDeny429, retry_after_secs) => {
            ExhaustionMode::SoftDeny429 { retry_after_secs }
        }
        (RawExhaustionMode::SoftDeny403, None) => ExhaustionMode::SoftDeny403,
        (RawExhaustionMode::HardStop, None) => ExhaustionMode::HardStop,
        (_, Some(_)) => {
            return Err(PolicyError::InvalidConfig(format!(
                "budgets.{label}.retry_after_secs is valid only when on_exhausted = 'soft_deny_429'"
            )));
        }
    };

    Ok(BudgetLimitConfig {
        max_calls,
        max_input_tokens,
        max_output_tokens,
        max_total_tokens,
        max_autonomous_ms,
        max_egress_bytes,
        on_exhausted,
    })
}

fn validate_accounting(raw: RawAccountingConfig) -> Result<AccountingConfig, PolicyError> {
    if !(MIN_MAX_BUFFERED_SCAN_BYTES..=MAX_MAX_BUFFERED_SCAN_BYTES)
        .contains(&raw.max_buffered_scan_bytes)
    {
        return Err(PolicyError::InvalidConfig(format!(
            "accounting.max_buffered_scan_bytes ({}) must be in {}..={}",
            raw.max_buffered_scan_bytes, MIN_MAX_BUFFERED_SCAN_BYTES, MAX_MAX_BUFFERED_SCAN_BYTES
        )));
    }
    if !(MIN_MAX_DECOMPRESSED_TAP_BYTES..=MAX_MAX_DECOMPRESSED_TAP_BYTES)
        .contains(&raw.max_decompressed_tap_bytes)
    {
        return Err(PolicyError::InvalidConfig(format!(
            "accounting.max_decompressed_tap_bytes ({}) must be in {}..={}",
            raw.max_decompressed_tap_bytes,
            MIN_MAX_DECOMPRESSED_TAP_BYTES,
            MAX_MAX_DECOMPRESSED_TAP_BYTES
        )));
    }

    Ok(AccountingConfig {
        count_auxiliary_llm_calls: raw.count_auxiliary_llm_calls,
        charge_on_upstream_5xx: raw.charge_on_upstream_5xx,
        token_enforcement: raw.token_enforcement,
        include_cache_read_in_budget: raw.include_cache_read_in_budget,
        include_cache_write_in_budget: raw.include_cache_write_in_budget,
        max_buffered_scan_bytes: raw.max_buffered_scan_bytes,
        max_decompressed_tap_bytes: raw.max_decompressed_tap_bytes,
    })
}

fn validate_telemetry(
    raw: RawTelemetryConfig,
    allow_loopback: bool,
) -> Result<TelemetryConfig, PolicyError> {
    if !(MIN_IDLE_TURN_TIMEOUT_SECS..=MAX_IDLE_TURN_TIMEOUT_SECS)
        .contains(&raw.idle_turn_timeout_secs)
    {
        return Err(PolicyError::InvalidConfig(format!(
            "telemetry.idle_turn_timeout_secs ({}) must be in {}..={}",
            raw.idle_turn_timeout_secs, MIN_IDLE_TURN_TIMEOUT_SECS, MAX_IDLE_TURN_TIMEOUT_SECS
        )));
    }

    let otel_endpoint = match raw.otel_endpoint {
        Some(url) => {
            // Split off optional path so we can validate the origin cleanly.
            let Some((scheme, rest)) = url.split_once("://") else {
                return Err(PolicyError::InvalidConfig(format!(
                    "telemetry.otel_endpoint '{url}' must start with https:// or http://"
                )));
            };
            let (authority, path_suffix) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            let origin_str = format!("{scheme}://{authority}");
            let origin = parse_and_validate_origin(&origin_str, allow_loopback)?;
            if !path_suffix.is_empty()
                && !path_suffix
                    .bytes()
                    .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
            {
                return Err(PolicyError::InvalidConfig(format!(
                    "telemetry.otel_endpoint '{url}' contains disallowed path characters"
                )));
            }
            let normalized_suffix = if path_suffix == "/" { "" } else { path_suffix };
            Some(format!("{}{}", origin.canonical, normalized_suffix))
        }
        None => None,
    };

    let validate_tag = |val: Option<String>, field: &str| -> Result<Option<String>, PolicyError> {
        match val {
            Some(s) => {
                if s.is_empty() || s.len() > 128 || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    return Err(PolicyError::InvalidConfig(format!(
                        "telemetry.{field} '{s}' must be 1..=128 printable non-whitespace ASCII chars"
                    )));
                }
                Ok(Some(s))
            }
            None => Ok(None),
        }
    };

    let experiment_id = validate_tag(raw.experiment_id, "experiment_id")?;
    let experiment_arm = validate_tag(raw.experiment_arm, "experiment_arm")?;

    Ok(TelemetryConfig {
        extract_llm_usage: raw.extract_llm_usage,
        idle_turn_timeout_secs: raw.idle_turn_timeout_secs,
        process_cpu_sampling: raw.process_cpu_sampling,
        otel_endpoint,
        emit_summary_json: raw.emit_summary_json,
        experiment_id,
        experiment_arm,
    })
}
