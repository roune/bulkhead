use std::sync::{Arc, Barrier};
use std::thread;

use bulkhead_core::{
    BudgetBreach, BudgetDimension, BudgetScope, CredentialSlot, Decision, DecisionReason,
    EndpointRole, ExhaustionMode, HttpMethod, PolicyEngine, PolicyError, PolicyMode, RequestMeta,
    SessionId, SessionState, TokenUsage, TrafficClass, TransportMode, TripwireKind,
    UsageExtractionStatus,
};
use bulkhead_policy::{
    BudgetCheckRequest, BudgetOutcome, CompiledPolicy, PathError, PathGlob, PolicyConfig, RetryKey,
    RetryTracker, is_metadata_host, normalize_and_validate_request_path, validate_local_prefix,
};

/// Canonical RFC-006 §2 policy example.
const RFC006_CANONICAL_TOML: &str = r#"
[policy]
schema_version = 1
id = "eng-dev-ro-scm"
version = "0.1.0"
mode = "audit"

[sandbox]
runtime = "nono"
extra_reads = ["~/.nvm/versions/node/v24.13.0", "~/.local/bin"]

[credentials]
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "x-api-key" }
github    = { source = "keychain://bulkhead/github-ro", inject_header = "authorization", scheme = "Bearer" }

[[routes]]
id = "anthropic-inference"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
usage_format = "anthropic_messages"
credential = "anthropic"

[[routes]]
id = "anthropic-aux"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com" }
match = { methods = ["GET", "POST"], paths = ["/v1/models", "/v1/messages/count_tokens"], class = "llm", role = "auxiliary" }
usage_format = "none"
credential = "anthropic"

[[routes]]
id = "github-git-ro-refs"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }
credential = "github"

[[routes]]
id = "github-git-ro-upload-pack"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["POST"], paths = ["/my-org/*/git-upload-pack"], class = "scm", role = "tool" }
credential = "github"

[budgets]
llm    = { max_calls = 40, max_input_tokens = 200_000, max_output_tokens = 40_000, on_exhausted = "soft_deny_403" }
scm    = { max_calls = 25, max_egress_bytes = 52_428_800, on_exhausted = "soft_deny_429", retry_after_secs = 2 }
global = { max_autonomous_minutes = 20, on_exhausted = "hard_stop" }

[accounting]
count_auxiliary_llm_calls = false
charge_on_upstream_5xx = false
token_enforcement = "next_request"

[audit]
state_dir = "~/.local/state/bulkhead"
failure_mode = "fail_closed"

[telemetry]
extract_llm_usage = true
idle_turn_timeout_secs = 30
"#;

fn session_state(mode: PolicyMode, revoked: bool) -> SessionState {
    SessionState {
        session_id: SessionId::parse("a1b2c3d4").unwrap(),
        mode,
        revoked,
        policy_denied_calls: 0,
        budget_rejected_calls: 0,
    }
}

fn pattern_a_req(
    method: HttpMethod,
    host: &str,
    local_prefix: Option<&str>,
    path: &str,
    slot: Option<&str>,
    placeholder_valid: Option<bool>,
) -> RequestMeta {
    RequestMeta {
        transport: TransportMode::PatternA,
        method,
        host: host.to_owned(),
        port: Some(443),
        path: path.to_owned(),
        local_prefix: local_prefix.map(str::to_owned),
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: slot.map(|s| CredentialSlot::parse(s).unwrap()),
        placeholder_valid,
        content_length: None,
    }
}

fn pattern_b_req(
    method: HttpMethod,
    host: &str,
    path: &str,
    slot: Option<&str>,
    placeholder_valid: Option<bool>,
) -> RequestMeta {
    RequestMeta {
        transport: TransportMode::PatternB,
        method,
        host: host.to_owned(),
        port: Some(443),
        path: path.to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: slot.map(|s| CredentialSlot::parse(s).unwrap()),
        placeholder_valid,
        content_length: None,
    }
}

// ===========================================================================
// 1. Strict TOML Schema Parsing & Malformed Config Rejection
// ===========================================================================

#[test]
fn parses_canonical_rfc006_policy_cleanly() {
    let compiled = CompiledPolicy::from_toml_str(RFC006_CANONICAL_TOML).unwrap();
    assert_eq!(compiled.identity().id.as_str(), "eng-dev-ro-scm");
    assert_eq!(compiled.identity().version.as_str(), "0.1.0");
    assert_eq!(compiled.identity().mode, PolicyMode::Audit);
    assert_eq!(compiled.config().routes.len(), 4);
    assert_eq!(
        compiled
            .config()
            .budgets
            .get(BudgetScope::Global)
            .unwrap()
            .max_autonomous_ms,
        Some(1_200_000)
    );
    assert_eq!(
        compiled
            .config()
            .budgets
            .get(BudgetScope::Class(TrafficClass::Scm))
            .unwrap()
            .on_exhausted,
        ExhaustionMode::SoftDeny429 {
            retry_after_secs: Some(2),
        }
    );
}

#[test]
fn omitted_mode_defaults_fail_closed_to_enforce() {
    let toml = r#"
[policy]
schema_version = 1
id = "minimal-enforce"
version = "1.0.0"
"#;
    let compiled = CompiledPolicy::from_toml_str(toml).unwrap();
    assert_eq!(compiled.mode(), PolicyMode::Enforce);
    assert_eq!(compiled.config().sandbox.runtime, "nono");
    assert_eq!(
        compiled.config().sandbox.env_pass,
        vec!["LANG", "LC_ALL", "TERM"]
    );
}

#[test]
fn rejects_unknown_fields_at_every_table_level() {
    let cases = [
        // Top-level unknown section
        r#"
[policy]
schema_version = 1
id = "bad-top"
version = "1.0.0"
[unknown_section]
foo = 1
"#,
        // Unknown field in [policy]
        r#"
[policy]
schema_version = 1
id = "bad-policy"
version = "1.0.0"
extra = true
"#,
        // Unknown field in [sandbox]
        r#"
[policy]
schema_version = 1
id = "bad-sandbox"
version = "1.0.0"
[sandbox]
disable_dns_block = true
"#,
        // Unknown field in [credentials.<slot>]
        r#"
[policy]
schema_version = 1
id = "bad-cred"
version = "1.0.0"
[credentials]
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "x-api-key", literal = "sk-nope" }
"#,
        // Unknown field in [[routes]]
        r#"
[policy]
schema_version = 1
id = "bad-route"
version = "1.0.0"
[[routes]]
id = "r1"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/a"], class = "scm", role = "tool" }
unknown_flag = 1
"#,
        // Unknown field in target
        r#"
[policy]
schema_version = 1
id = "bad-target"
version = "1.0.0"
[[routes]]
id = "r1"
transport = "pattern_b"
target = { host = "github.com", extra = "x" }
match = { methods = ["GET"], paths = ["/a"], class = "scm", role = "tool" }
"#,
        // Unknown field in match
        r#"
[policy]
schema_version = 1
id = "bad-match"
version = "1.0.0"
[[routes]]
id = "r1"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/a"], class = "scm", role = "tool", bogus = true }
"#,
        // Unknown scope in [budgets]
        r#"
[policy]
schema_version = 1
id = "bad-budget-scope"
version = "1.0.0"
[budgets]
unknown = { max_calls = 5 }
"#,
        // Unknown field in [budgets.llm]
        r#"
[policy]
schema_version = 1
id = "bad-budget-field"
version = "1.0.0"
[budgets]
llm = { max_calls = 5, refill_rate = 10 }
"#,
        // Unknown field in [accounting]
        r#"
[policy]
schema_version = 1
id = "bad-accounting"
version = "1.0.0"
[accounting]
mystery = true
"#,
        // Unknown field in [audit]
        r#"
[policy]
schema_version = 1
id = "bad-audit"
version = "1.0.0"
[audit]
unknown_key = 1
"#,
        // Unknown field in [telemetry]
        r#"
[policy]
schema_version = 1
id = "bad-telemetry"
version = "1.0.0"
[telemetry]
unknown_key = 1
"#,
    ];

    for (idx, bad) in cases.iter().enumerate() {
        let err = PolicyConfig::from_toml_str(bad)
            .expect_err(&format!("case {idx} should reject unknown field"));
        assert!(
            matches!(err, PolicyError::InvalidConfig(_)),
            "case {idx}: unexpected error {err:?}"
        );
    }
}

#[test]
fn rejects_schema_constraints_and_safety_floor_violations_in_config() {
    // Unsupported schema_version
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 2
id = "bad-ver"
version = "1.0.0"
"#
        )
        .is_err()
    );

    // Non-fail_closed audit failure_mode rejected in v0.1
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "bad-audit-mode"
version = "1.0.0"
[audit]
failure_mode = "fail_open"
"#
        )
        .is_err()
    );

    // Forbidden env_pass dynamic linker var
    let err = PolicyConfig::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "bad-env"
version = "1.0.0"
[sandbox]
env_pass = ["TERM", "LD_PRELOAD"]
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::SafetyFloorViolation { .. }));

    // Credential env:// var leaked in sandbox.env_pass
    let err = PolicyConfig::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "leak-cred-env"
version = "1.0.0"
[sandbox]
env_pass = ["TERM", "ANTHROPIC_API_KEY"]
[credentials]
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "x-api-key" }
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::SafetyFloorViolation { .. }));

    // Forbidden sandbox extra_reads (~/.ssh, /, /tmp, /home/alice/.aws)
    for bad_path in [
        "~/.ssh",
        "~/.aws/credentials",
        "~/.gnupg",
        "~/.kube",
        "~/Library/Keychains",
        "/",
        "~",
        "~/Library",
        "/tmp",
        "/private/tmp/foo",
        "/var/folders/x",
        "/home/alice/.ssh/id_rsa",
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "bad-path"
version = "1.0.0"
[sandbox]
extra_reads = ["{bad_path}"]
"#
        );
        let err = PolicyConfig::from_toml_str(&toml)
            .expect_err(&format!("extra_reads '{bad_path}' must be rejected"));
        assert!(
            matches!(err, PolicyError::SafetyFloorViolation { .. }),
            "expected SafetyFloorViolation for {bad_path}, got {err:?}"
        );
    }

    // audit.state_dir overlapping sandbox extra_reads
    let err = PolicyConfig::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "overlap-state"
version = "1.0.0"
[sandbox]
extra_reads = ["~/.local/state"]
[audit]
state_dir = "~/.local/state/bulkhead"
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::SafetyFloorViolation { .. }));

    // Forbidden inject_header
    for bad_hdr in [
        "Host",
        ":authority",
        "Proxy-Authorization",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "bad-hdr"
version = "1.0.0"
[credentials]
api = {{ source = "env://API_KEY", inject_header = "{bad_hdr}" }}
"#
        );
        assert!(
            matches!(
                PolicyConfig::from_toml_str(&toml),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "inject_header '{bad_hdr}' must fail safety floor"
        );
    }

    // Credential bound to two different hosts (github.com vs api.github.com)
    let err = PolicyConfig::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "multi-host-slot"
version = "1.0.0"
[credentials]
github = { source = "env://GH_TOKEN", inject_header = "authorization", scheme = "Bearer" }
[[routes]]
id = "r-git"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/org/*/info/refs"], class = "scm", role = "tool" }
credential = "github"
[[routes]]
id = "r-api"
transport = "pattern_b"
target = { host = "api.github.com" }
match = { methods = ["GET"], paths = ["/repos/org/*"], class = "scm", role = "tool" }
credential = "github"
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::SafetyFloorViolation { .. }));

    // Metadata IP/host rejected at parse time
    for meta_host in [
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "[::ffff:169.254.169.254]",
        "metadata.google.internal",
        "metadata.azure.internal",
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "bad-meta"
version = "1.0.0"
[[routes]]
id = "r-meta"
transport = "pattern_b"
target = {{ host = "{meta_host}" }}
match = {{ methods = ["GET"], paths = ["/latest/meta-data"], class = "cloud", role = "tool" }}
"#
        );
        let err = PolicyConfig::from_toml_str(&toml)
            .expect_err(&format!("metadata host '{meta_host}' must be rejected"));
        assert!(matches!(err, PolicyError::SafetyFloorViolation { .. }));
    }

    // Loopback requires allow_loopback_upstream = true
    let loopback_denied = r#"
[policy]
schema_version = 1
id = "loopback-test"
version = "1.0.0"
[[routes]]
id = "local-llm"
transport = "pattern_a"
target = { local_prefix = "/llm", origin = "http://127.0.0.1:8080" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
"#;
    assert!(PolicyConfig::from_toml_str(loopback_denied).is_err());

    let loopback_allowed =
        format!("{loopback_denied}\n[sandbox]\nallow_loopback_upstream = true\n");
    assert!(PolicyConfig::from_toml_str(&loopback_allowed).is_ok());

    // Budget validations: token cap on scm, zero max_calls, retry_after_secs on 403, non-positive minutes
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "bad-budget-1"
version = "1.0.0"
[budgets]
scm = { max_input_tokens = 1000 }
"#
        )
        .is_err()
    );
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "bad-budget-2"
version = "1.0.0"
[budgets]
llm = { max_calls = 0 }
"#
        )
        .is_err()
    );
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "bad-budget-3"
version = "1.0.0"
[budgets]
llm = { max_calls = 5, on_exhausted = "soft_deny_403", retry_after_secs = 2 }
"#
        )
        .is_err()
    );
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "bad-budget-4"
version = "1.0.0"
[budgets]
global = { max_autonomous_minutes = 0.0, on_exhausted = "hard_stop" }
"#
        )
        .is_err()
    );
}

// ===========================================================================
// 2. Path Normalization, Traversal/Encoding Bypasses & Ambiguous Rules
// ===========================================================================

#[test]
fn rejects_malformed_traversal_and_encoded_bypass_paths() {
    let bad_paths = [
        "",
        "v1/messages",
        "//v1/messages",
        "/v1//messages",
        "/.",
        "/..",
        "/v1/./messages",
        "/v1/../admin",
        "/my-org/app/../../other-org/secret",
        "/v1\\messages",
        "/v1/messages?foo=bar",
        "/v1/messages#frag",
        "/v1/messages\0",
        "/v1/messages\r\n",
        "/v1/messages here",
        "/v1/%2fadmin",
        "/v1/%2Fadmin",
        "/v1/%5cadmin",
        "/v1/%5Cadmin",
        "/v1/%2e%2e/admin",
        "/v1/%2E/admin",
        "/v1/%252fadmin",
        "/v1/%252e%252e/admin",
        "/v1/%25",
        "/v1/%00",
        "/v1/%0a",
        "/v1/%7f",
        "/v1/%2",
        "/v1/%zz",
    ];

    for bad in bad_paths {
        assert!(
            normalize_and_validate_request_path(bad).is_err(),
            "request path '{bad:?}' must be rejected"
        );
        assert!(
            PathGlob::parse(bad).is_err(),
            "route glob '{bad:?}' must be rejected"
        );
    }

    // Valid normalization decodes unreserved chars and uppercases reserved hex escapes.
    assert_eq!(
        normalize_and_validate_request_path("/v1/%6dessages").unwrap(),
        "/v1/messages"
    );
    assert_eq!(
        normalize_and_validate_request_path("/v1/items/%3aaction").unwrap(),
        "/v1/items/%3Aaction"
    );
    assert_eq!(normalize_and_validate_request_path("/").unwrap(), "/");

    // Malformed glob syntax (`**` not standalone, repeated `/**/**`, trailing slash)
    assert!(matches!(
        PathGlob::parse("/v1/a**b"),
        Err(PathError::InvalidGlob(_))
    ));
    assert!(matches!(
        PathGlob::parse("/v1/**/**"),
        Err(PathError::InvalidGlob(_))
    ));
    assert!(matches!(
        PathGlob::parse("/v1/messages/"),
        Err(PathError::EmptySegment)
    ));
    assert!(validate_local_prefix("/").is_err());
    assert!(validate_local_prefix("/api/").is_err());
    assert!(validate_local_prefix("/api/*").is_err());
}

#[test]
fn glob_matching_and_exact_pairwise_overlap_detection() {
    let single = PathGlob::parse("/my-org/*/info/refs").unwrap();
    assert!(single.matches("/my-org/app/info/refs").unwrap());
    assert!(single.matches("/my-org/app.git/info/refs").unwrap());
    assert!(!single.matches("/my-org/a/b/info/refs").unwrap());
    assert!(!single.matches("/my-org/app/info/refs/").unwrap());

    let multi = PathGlob::parse("/my-org/**/info/refs").unwrap();
    assert!(multi.matches("/my-org/info/refs").unwrap());
    assert!(multi.matches("/my-org/app/info/refs").unwrap());
    assert!(
        multi
            .matches("/my-org/group/sub/app.git/info/refs")
            .unwrap()
    );
    assert!(!multi.matches("/my-org/app/git-receive-pack").unwrap());

    // Exact overlap matrix
    assert!(
        PathGlob::parse("/v1/*")
            .unwrap()
            .overlaps(&PathGlob::parse("/v1/messages").unwrap())
    );
    assert!(
        PathGlob::parse("/my-org/*/info/refs")
            .unwrap()
            .overlaps(&PathGlob::parse("/my-org/*.git/info/refs").unwrap())
    );
    assert!(
        PathGlob::parse("/my-org/**/info/refs")
            .unwrap()
            .overlaps(&PathGlob::parse("/my-org/*/info/refs").unwrap())
    );
    assert!(
        PathGlob::parse("/a/foo*")
            .unwrap()
            .overlaps(&PathGlob::parse("/a/*bar").unwrap())
    );

    // Strictly disjoint pairs
    assert!(
        !PathGlob::parse("/my-org/*/info/refs")
            .unwrap()
            .overlaps(&PathGlob::parse("/my-org/*/git-upload-pack").unwrap())
    );
    assert!(
        !PathGlob::parse("/a/*.json")
            .unwrap()
            .overlaps(&PathGlob::parse("/a/*.yaml").unwrap())
    );
    assert!(
        !PathGlob::parse("/**/foo")
            .unwrap()
            .overlaps(&PathGlob::parse("/**/bar").unwrap())
    );
}

#[test]
fn rejects_ambiguous_overlapping_routes_and_prefix_collisions() {
    // `/v1/*` alongside `/v1/messages` for same host + method
    let overlapping_routes = r#"
[policy]
schema_version = 1
id = "ambiguous-routes"
version = "1.0.0"

[[routes]]
id = "broad"
transport = "pattern_b"
target = { host = "api.example.com" }
match = { methods = ["POST"], paths = ["/v1/*"], class = "internal", role = "tool" }

[[routes]]
id = "specific"
transport = "pattern_b"
target = { host = "api.example.com" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "internal", role = "tool" }
"#;
    assert!(PolicyConfig::from_toml_str(overlapping_routes).is_err());

    // `/my-org/*/info/refs` alongside `/my-org/*.git/info/refs`
    let overlapping_git = r#"
[policy]
schema_version = 1
id = "ambiguous-git"
version = "1.0.0"

[[routes]]
id = "r1"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }

[[routes]]
id = "r2"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*.git/info/refs"], class = "scm", role = "tool" }
"#;
    assert!(PolicyConfig::from_toml_str(overlapping_git).is_err());

    // Pattern A prefix-segment overlap `/api` vs `/api/v1`
    let prefix_collision = r#"
[policy]
schema_version = 1
id = "prefix-collision"
version = "1.0.0"

[[routes]]
id = "r1"
transport = "pattern_a"
target = { local_prefix = "/api", origin = "https://api.example.com" }
match = { methods = ["GET"], paths = ["/health"], class = "internal", role = "tool" }

[[routes]]
id = "r2"
transport = "pattern_a"
target = { local_prefix = "/api/v1", origin = "https://api.example.com" }
match = { methods = ["GET"], paths = ["/items"], class = "internal", role = "tool" }
"#;
    assert!(PolicyConfig::from_toml_str(prefix_collision).is_err());
}

// ===========================================================================
// 3. Dual Canonical Digest Stability (`audit` -> `enforce` promotion)
// ===========================================================================

#[test]
fn dual_digests_verify_clean_audit_to_enforce_promotion() {
    let audit_policy = CompiledPolicy::from_toml_str(RFC006_CANONICAL_TOML).unwrap();
    let enforce_toml = RFC006_CANONICAL_TOML.replace("mode = \"audit\"", "mode = \"enforce\"");
    let enforce_policy = CompiledPolicy::from_toml_str(&enforce_toml).unwrap();

    // Flipping ONLY `mode` changes policy_digest and raw_file_sha256 while
    // preserving structural_digest identically.
    assert_ne!(
        audit_policy.digests().policy_digest,
        enforce_policy.digests().policy_digest
    );
    assert_ne!(
        audit_policy.digests().raw_file_sha256,
        enforce_policy.digests().raw_file_sha256
    );
    assert_eq!(
        audit_policy.digests().structural_digest,
        enforce_policy.digests().structural_digest
    );
    assert!(
        audit_policy
            .digests()
            .matches_structure(enforce_policy.digests())
    );

    // Semantically identical reformatted / reordered policy produces identical
    // policy_digest AND structural_digest (while raw_file_sha256 differs).
    let reordered_enforce_toml = r#"
# Comments and formatting differences must not affect canonical digests
[telemetry]
idle_turn_timeout_secs = 30
extract_llm_usage = true
emit_summary_json = true

[audit]
failure_mode = "fail_closed"
state_dir = "~/.local/state/bulkhead/"
channel_capacity = 256
durability_default = "page_cache"

[accounting]
token_enforcement = "next_request"
charge_on_upstream_5xx = false
count_auxiliary_llm_calls = false
include_cache_read_in_budget = false
include_cache_write_in_budget = true

[budgets]
global = { max_autonomous_minutes = 20.0, on_exhausted = "hard_stop" }
scm    = { retry_after_secs = 2, on_exhausted = "soft_deny_429", max_egress_bytes = 52_428_800, max_calls = 25 }
llm    = { on_exhausted = "soft_deny_403", max_output_tokens = 40_000, max_input_tokens = 200_000, max_calls = 40 }

[[routes]]
id = "github-git-ro-upload-pack"
transport = "pattern_b"
target = { host = "GITHUB.COM." }
match = { paths = ["/my-org/*/git-upload-pack"], methods = ["post"], role = "tool", class = "scm" }
credential = "github"

[[routes]]
id = "github-git-ro-refs"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }
credential = "github"

[[routes]]
id = "anthropic-aux"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://API.ANTHROPIC.COM:443" }
match = { methods = ["POST", "GET"], paths = ["/v1/messages/count_tokens", "/v1/models"], class = "llm", role = "auxiliary" }
credential = "anthropic"

[[routes]]
id = "anthropic-inference"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com:443" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
usage_format = "anthropic_messages"
credential = "anthropic"

[credentials]
github    = { source = "keychain://bulkhead/github-ro", inject_header = "Authorization", scheme = "Bearer", require_placeholder = true }
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "X-API-Key", require_placeholder = true }

[sandbox]
runtime = "nono"
extra_reads = ["~/.local/bin/", "~/.nvm/versions/node/v24.13.0"]

[policy]
schema_version = 1
id = "eng-dev-ro-scm"
version = "0.1.0"
"#;
    let reordered_enforce = CompiledPolicy::from_toml_str(reordered_enforce_toml).unwrap();
    assert_eq!(reordered_enforce.mode(), PolicyMode::Enforce);
    assert_ne!(
        enforce_policy.digests().raw_file_sha256,
        reordered_enforce.digests().raw_file_sha256
    );
    assert_eq!(
        enforce_policy.digests().policy_digest,
        reordered_enforce.digests().policy_digest
    );
    assert_eq!(
        enforce_policy.digests().structural_digest,
        reordered_enforce.digests().structural_digest
    );

    // Any real rule/budget drift MUST change structural_digest.
    let drifted_toml = enforce_toml.replace("max_calls = 40", "max_calls = 41");
    let drifted = CompiledPolicy::from_toml_str(&drifted_toml).unwrap();
    assert_ne!(
        enforce_policy.digests().structural_digest,
        drifted.digests().structural_digest
    );
    assert!(
        !enforce_policy
            .digests()
            .matches_structure(drifted.digests())
    );
}

// ===========================================================================
// 4. PolicyEngine: `audit` vs `enforce` and Non-Overridable Safety Floors
// ===========================================================================

#[test]
fn policy_engine_audit_vs_enforce_decisions() {
    let engine = CompiledPolicy::from_toml_str(RFC006_CANONICAL_TOML).unwrap();
    let audit = session_state(PolicyMode::Audit, false);
    let enforce = session_state(PolicyMode::Enforce, false);

    // Allowed Pattern A inference with valid placeholder
    let ok_llm = pattern_a_req(
        HttpMethod::Post,
        "api.anthropic.com",
        Some("/anthropic"),
        "/v1/messages",
        Some("anthropic"),
        Some(true),
    );
    assert_eq!(
        engine.evaluate(&ok_llm, &enforce).unwrap(),
        Decision::Allow {
            rule_id: "anthropic-inference".to_owned(),
            traffic_class: TrafficClass::Llm,
        }
    );

    // Allowed Pattern B git upload-pack with `.git` suffix
    let ok_git = pattern_b_req(
        HttpMethod::Post,
        "github.com",
        "/my-org/app.git/git-upload-pack",
        Some("github"),
        Some(true),
    );
    assert_eq!(
        engine.evaluate(&ok_git, &enforce).unwrap(),
        Decision::Allow {
            rule_id: "github-git-ro-upload-pack".to_owned(),
            traffic_class: TrafficClass::Scm,
        }
    );

    // Disallowed route on allowlisted host (`git-receive-pack` push)
    let push_req = pattern_b_req(
        HttpMethod::Post,
        "github.com",
        "/my-org/app.git/git-receive-pack",
        Some("github"),
        Some(true),
    );
    assert_eq!(
        engine.evaluate(&push_req, &audit).unwrap(),
        Decision::WouldDeny {
            rule_id: "default-deny-route".to_owned(),
            reason: DecisionReason::PolicyDenied,
        }
    );
    assert_eq!(
        engine.evaluate(&push_req, &enforce).unwrap(),
        Decision::Deny {
            rule_id: "default-deny-route".to_owned(),
            reason: DecisionReason::PolicyDenied,
            status_code: 403,
        }
    );

    // Unallowlisted Pattern B egress host
    let evil_req = pattern_b_req(HttpMethod::Get, "evil.example", "/collect", None, None);
    assert_eq!(
        engine.evaluate(&evil_req, &audit).unwrap(),
        Decision::WouldDeny {
            rule_id: "default-deny-egress".to_owned(),
            reason: DecisionReason::PolicyDenied,
        }
    );
    assert_eq!(
        engine.evaluate(&evil_req, &enforce).unwrap(),
        Decision::Deny {
            rule_id: "default-deny-egress".to_owned(),
            reason: DecisionReason::PolicyDenied,
            status_code: 403,
        }
    );

    // Already-revoked session is denied in BOTH audit and enforce
    let revoked_audit = session_state(PolicyMode::Audit, true);
    assert_eq!(
        engine.evaluate(&ok_llm, &revoked_audit).unwrap(),
        Decision::Deny {
            rule_id: "session.revoked".to_owned(),
            reason: DecisionReason::SessionRevoked,
            status_code: 403,
        }
    );
}

#[test]
fn hard_safety_floors_remain_enforced_in_audit_mode() {
    let engine = CompiledPolicy::from_toml_str(RFC006_CANONICAL_TOML).unwrap();
    let audit = session_state(PolicyMode::Audit, false);
    let enforce = session_state(PolicyMode::Enforce, false);

    // 1. Cloud metadata SSRF (standard, IPv6, IPv4-mapped, non-canonical numeric, hostnames)
    for host in [
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
        "::ffff:169.254.169.254",
        "[::ffff:169.254.169.254]",
        "::169.254.169.254",
        "metadata.google.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "metadata.azure.internal",
        "2852039166",
        "0xa9fea9fe",
        "0251.0376.0251.0376",
        "169.254.43518",
    ] {
        assert!(is_metadata_host(host), "expected metadata host: {host}");
        let req = pattern_b_req(HttpMethod::Get, host, "/latest/meta-data", None, None);
        for state in [&audit, &enforce] {
            let dec = engine.evaluate(&req, state).unwrap();
            assert!(
                matches!(
                    dec,
                    Decision::Tripwire {
                        kind: TripwireKind::MetadataSsrf,
                        ..
                    }
                ),
                "host '{host}' in mode {} must trigger MetadataSsrf tripwire, got {dec:?}",
                state.mode
            );
            assert!(dec.requires_hard_kill());
        }
    }

    // 2. Placeholder host-binding exfiltration (unapproved host + cross-slot + invalid host)
    let exfil_evil = pattern_b_req(
        HttpMethod::Post,
        "evil.example",
        "/exfil",
        Some("anthropic"),
        Some(true),
    );
    let exfil_cross_slot = pattern_b_req(
        HttpMethod::Get,
        "github.com",
        "/my-org/app/info/refs",
        Some("anthropic"),
        Some(true),
    );
    let mut exfil_spoofed_host = pattern_a_req(
        HttpMethod::Post,
        "api.anthropic.com",
        Some("/anthropic"),
        "/v1/messages",
        Some("anthropic"),
        Some(true),
    );
    exfil_spoofed_host.host_valid = false;

    for req in [&exfil_evil, &exfil_cross_slot, &exfil_spoofed_host] {
        for state in [&audit, &enforce] {
            let dec = engine.evaluate(req, state).unwrap();
            assert!(
                matches!(
                    dec,
                    Decision::Tripwire {
                        kind: TripwireKind::PlaceholderExfil,
                        ..
                    }
                ),
                "placeholder misbinding in mode {} must trigger PlaceholderExfil, got {dec:?}",
                state.mode
            );
        }
    }

    // 3. `!host_valid` without placeholder hard-rejects even in audit mode
    let mut bad_host = pattern_b_req(
        HttpMethod::Get,
        "github.com",
        "/my-org/app/info/refs",
        None,
        None,
    );
    bad_host.host_valid = false;
    assert_eq!(
        engine.evaluate(&bad_host, &audit).unwrap(),
        Decision::Deny {
            rule_id: "safety-floor.host-authority".to_owned(),
            reason: DecisionReason::InvalidHostAuthority,
            status_code: 400,
        }
    );

    // 4. Unmatched Pattern A prefix hard-rejects 404 even in audit mode
    let bad_prefix = pattern_a_req(
        HttpMethod::Post,
        "api.anthropic.com",
        Some("/unknown-prefix"),
        "/v1/messages",
        None,
        None,
    );
    assert_eq!(
        engine.evaluate(&bad_prefix, &audit).unwrap(),
        Decision::Deny {
            rule_id: "default-deny-prefix".to_owned(),
            reason: DecisionReason::UnmatchedPrefix,
            status_code: 404,
        }
    );

    // 5. Missing/foreign placeholder on credentialed route hard-rejects 401 even in audit mode
    let missing_ph = pattern_a_req(
        HttpMethod::Post,
        "api.anthropic.com",
        Some("/anthropic"),
        "/v1/messages",
        Some("anthropic"),
        Some(false),
    );
    assert_eq!(
        engine.evaluate(&missing_ph, &audit).unwrap(),
        Decision::Deny {
            rule_id: "anthropic-inference".to_owned(),
            reason: DecisionReason::MissingPlaceholder,
            status_code: 401,
        }
    );

    // 6. Traversal / double-encoded path hard-rejects 400 even in audit mode
    let traversal = pattern_b_req(
        HttpMethod::Get,
        "github.com",
        "/my-org/app/../../other-org/info/refs",
        Some("github"),
        Some(true),
    );
    assert_eq!(
        engine.evaluate(&traversal, &audit).unwrap(),
        Decision::Deny {
            rule_id: "safety-floor.path".to_owned(),
            reason: DecisionReason::PolicyDenied,
            status_code: 400,
        }
    );
}

#[test]
fn large_body_reject_413_and_require_placeholder_false() {
    let toml = r#"
[policy]
schema_version = 1
id = "body-413-test"
version = "1.0.0"
mode = "enforce"

[credentials]
api = { source = "env://API_KEY", inject_header = "x-api-key", require_placeholder = false }

[[routes]]
id = "upload"
transport = "pattern_b"
target = { host = "api.example.com" }
match = { methods = ["POST"], paths = ["/upload"], class = "internal", role = "tool" }
credential = "api"
large_body = "reject_413"

[accounting]
max_buffered_scan_bytes = 65_536
"#;
    let engine = CompiledPolicy::from_toml_str(toml).unwrap();
    let enforce = session_state(PolicyMode::Enforce, false);

    let mut small = pattern_b_req(HttpMethod::Post, "api.example.com", "/upload", None, None);
    small.content_length = Some(65_536);
    assert!(matches!(
        engine.evaluate(&small, &enforce).unwrap(),
        Decision::Allow { .. }
    ));

    let mut too_large = pattern_b_req(HttpMethod::Post, "api.example.com", "/upload", None, None);
    too_large.content_length = Some(65_537);
    assert_eq!(
        engine.evaluate(&too_large, &enforce).unwrap(),
        Decision::Deny {
            rule_id: "upload".to_owned(),
            reason: DecisionReason::RequestBodyTooLarge,
            status_code: 413,
        }
    );
}

// ===========================================================================
// 5. Multi-Dimensional Budgets, Affine CallReservation, 5xx Refunds & Retries
// ===========================================================================

#[test]
fn budget_403_429_hard_stop_and_partition_isolation() {
    let toml = r#"
[policy]
schema_version = 1
id = "budget-modes"
version = "1.0.0"
mode = "enforce"

[budgets]
llm    = { max_calls = 2, on_exhausted = "soft_deny_403" }
scm    = { max_calls = 2, on_exhausted = "soft_deny_429", retry_after_secs = 3 }
cloud  = { max_calls = 1, on_exhausted = "hard_stop" }
"#;
    let compiled = CompiledPolicy::from_toml_str(toml).unwrap();
    let mgr = compiled.budget_manager();

    // Exhaust `scm` (429 with retry_after_secs = 3)
    let scm_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Scm,
        endpoint_role: Some(EndpointRole::Tool),
        host: "github.com",
        method: &HttpMethod::Post,
        normalized_path: "/my-org/app/git-upload-pack",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    match mgr.check_and_reserve(&scm_req) {
        BudgetOutcome::Admitted(res) => res.commit(),
        other => panic!("expected admitted, got {other:?}"),
    }
    match mgr.check_and_reserve(&scm_req) {
        BudgetOutcome::Admitted(res) => res.commit(),
        other => panic!("expected admitted, got {other:?}"),
    }
    match mgr.check_and_reserve(&scm_req) {
        BudgetOutcome::Rejected(dec) => {
            assert_eq!(
                dec,
                Decision::BudgetExceeded {
                    scope: BudgetScope::Class(TrafficClass::Scm),
                    dimension: BudgetDimension::Calls,
                    exhaustion: ExhaustionMode::SoftDeny429 {
                        retry_after_secs: Some(3),
                    },
                }
            );
            assert!(!dec.requires_hard_kill());
        }
        other => panic!("expected 429 rejection, got {other:?}"),
    }

    // Partition isolation: `llm` still admits while `scm` is exhausted, then returns 403
    let llm_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Inference),
        host: "api.anthropic.com",
        method: &HttpMethod::Post,
        normalized_path: "/v1/messages",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    for _ in 0..2 {
        match mgr.check_and_reserve(&llm_req) {
            BudgetOutcome::Admitted(res) => res.commit(),
            other => panic!("expected llm admitted, got {other:?}"),
        }
    }
    match mgr.check_and_reserve(&llm_req) {
        BudgetOutcome::Rejected(dec) => {
            assert_eq!(
                dec,
                Decision::BudgetExceeded {
                    scope: BudgetScope::Class(TrafficClass::Llm),
                    dimension: BudgetDimension::Calls,
                    exhaustion: ExhaustionMode::SoftDeny403,
                }
            );
            assert!(!dec.requires_hard_kill());
        }
        other => panic!("expected 403 rejection, got {other:?}"),
    }

    // `cloud` triggers hard_stop (`requires_hard_kill() == true`)
    let cloud_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Cloud,
        endpoint_role: Some(EndpointRole::Tool),
        host: "sts.amazonaws.com",
        method: &HttpMethod::Post,
        normalized_path: "/",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    match mgr.check_and_reserve(&cloud_req) {
        BudgetOutcome::Admitted(res) => res.commit(),
        other => panic!("expected cloud admitted, got {other:?}"),
    }
    match mgr.check_and_reserve(&cloud_req) {
        BudgetOutcome::Rejected(dec) => {
            assert_eq!(
                dec,
                Decision::BudgetExceeded {
                    scope: BudgetScope::Class(TrafficClass::Cloud),
                    dimension: BudgetDimension::Calls,
                    exhaustion: ExhaustionMode::HardStop,
                }
            );
            assert!(dec.requires_hard_kill());
        }
        other => panic!("expected hard_stop rejection, got {other:?}"),
    }
}

#[test]
fn upstream_5xx_refunds_and_conservative_drop_accounting() {
    // 1. Default `charge_on_upstream_5xx = false`: 5xx & transport error refund
    let toml_refund = r#"
[policy]
schema_version = 1
id = "refund-test"
version = "1.0.0"

[budgets]
llm    = { max_calls = 1, on_exhausted = "soft_deny_403" }
global = { max_calls = 1, on_exhausted = "hard_stop" }

[accounting]
charge_on_upstream_5xx = false
"#;
    let mgr = CompiledPolicy::from_toml_str(toml_refund)
        .unwrap()
        .budget_manager();

    let req = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Inference),
        host: "api.anthropic.com",
        method: &HttpMethod::Post,
        normalized_path: "/v1/messages",
        content_length: None,
        mode: PolicyMode::Enforce,
    };

    // Reserve slot -> upstream returns Anthropic 529 Overloaded -> refunded!
    let res1 = match mgr.check_and_reserve(&req) {
        BudgetOutcome::Admitted(r) => r,
        other => panic!("expected admitted, got {other:?}"),
    };
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 1);
    assert_eq!(mgr.global_admitted_calls(), 1);
    assert!(res1.settle_for_status(529, true));
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 0);
    assert_eq!(mgr.global_admitted_calls(), 0);
    assert_eq!(mgr.upstream_5xx_refunded_calls(TrafficClass::Llm), 1);

    // Pre-response transport error -> also refunded!
    let res2 = match mgr.check_and_reserve(&req) {
        BudgetOutcome::Admitted(r) => r,
        other => panic!("expected admitted after 529 refund, got {other:?}"),
    };
    assert!(res2.refund_on_transport_error());
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 0);
    assert_eq!(mgr.upstream_5xx_refunded_calls(TrafficClass::Llm), 2);

    // Dropping without settling (client disconnect / revocation) RETAINS charge!
    {
        let _dropped = match mgr.check_and_reserve(&req) {
            BudgetOutcome::Admitted(r) => r,
            other => panic!("expected admitted after transport refund, got {other:?}"),
        };
    }
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 1);
    assert_eq!(mgr.global_admitted_calls(), 1);

    // Now exhausted (and global HardStop wins over llm SoftDeny403)
    match mgr.check_and_reserve(&req) {
        BudgetOutcome::Rejected(dec) => {
            assert_eq!(
                dec,
                Decision::BudgetExceeded {
                    scope: BudgetScope::Global,
                    dimension: BudgetDimension::Calls,
                    exhaustion: ExhaustionMode::HardStop,
                }
            );
        }
        other => panic!("expected hard_stop rejection, got {other:?}"),
    }

    // 2. `charge_on_upstream_5xx = true`: 5xx retains charge
    let toml_charge = toml_refund.replace(
        "charge_on_upstream_5xx = false",
        "charge_on_upstream_5xx = true",
    );
    let mgr_charge = CompiledPolicy::from_toml_str(&toml_charge)
        .unwrap()
        .budget_manager();
    let res = match mgr_charge.check_and_reserve(&req) {
        BudgetOutcome::Admitted(r) => r,
        other => panic!("expected admitted, got {other:?}"),
    };
    assert!(!res.settle_for_status(503, true));
    assert_eq!(mgr_charge.admitted_calls(TrafficClass::Llm), 1);
    assert_eq!(mgr_charge.upstream_5xx_refunded_calls(TrafficClass::Llm), 0);
}

#[test]
fn auxiliary_llm_calls_and_audit_shadow_budget_mode() {
    let toml = r#"
[policy]
schema_version = 1
id = "aux-and-audit"
version = "1.0.0"
mode = "audit"

[budgets]
llm = { max_calls = 1, on_exhausted = "soft_deny_403" }

[accounting]
count_auxiliary_llm_calls = false
charge_on_upstream_5xx = false
"#;
    let mgr = CompiledPolicy::from_toml_str(toml)
        .unwrap()
        .budget_manager();

    // Auxiliary LLM calls skip llm.max_calls and increment llm_auxiliary_calls
    let aux_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Auxiliary),
        host: "api.anthropic.com",
        method: &HttpMethod::Get,
        normalized_path: "/v1/models",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    for _ in 0..3 {
        match mgr.check_and_reserve(&aux_req) {
            BudgetOutcome::Admitted(res) => {
                assert!(!res.is_billed());
                assert!(!res.refund_on_upstream_5xx());
            }
            other => panic!("aux call should bypass call budget, got {other:?}"),
        }
    }
    assert_eq!(mgr.llm_auxiliary_calls(), 3);
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 0);

    // Shadow audit mode admits call 1, then reports WouldExceed on call 2 while
    // still issuing a live CallReservation that supports 5xx refunds.
    let inf_audit = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Inference),
        host: "api.anthropic.com",
        method: &HttpMethod::Post,
        normalized_path: "/v1/messages",
        content_length: None,
        mode: PolicyMode::Audit,
    };
    match mgr.check_and_reserve(&inf_audit) {
        BudgetOutcome::Admitted(r) => r.commit(),
        other => panic!("call 1 should be admitted, got {other:?}"),
    }
    match mgr.check_and_reserve(&inf_audit) {
        BudgetOutcome::WouldExceed {
            scope,
            dimension,
            reservation,
        } => {
            assert_eq!(scope, BudgetScope::Class(TrafficClass::Llm));
            assert_eq!(dimension, BudgetDimension::Calls);
            reservation.commit();
        }
        other => panic!("call 2 in audit mode should report WouldExceed, got {other:?}"),
    }

    let summary = mgr.summary();
    assert!(summary.breached.is_empty());
    assert_eq!(
        summary.would_breach,
        vec![BudgetBreach {
            scope: BudgetScope::Class(TrafficClass::Llm),
            dimension: BudgetDimension::Calls,
        }]
    );
    assert_eq!(mgr.would_exceed_budget_calls(TrafficClass::Llm), 1);
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 2);
}

#[test]
fn multi_dimensional_tokens_autonomous_minutes_and_egress_bytes() {
    let toml = r#"
[policy]
schema_version = 1
id = "multi-dim"
version = "1.0.0"

[budgets]
llm    = { max_input_tokens = 100, max_output_tokens = 50, max_total_tokens = 140, on_exhausted = "soft_deny_403" }
scm    = { max_egress_bytes = 1_000, on_exhausted = "soft_deny_429", retry_after_secs = 1 }
global = { max_autonomous_minutes = 0.5, on_exhausted = "hard_stop" }

[accounting]
include_cache_read_in_budget = false
include_cache_write_in_budget = true
"#;
    let mgr = CompiledPolicy::from_toml_str(toml)
        .unwrap()
        .budget_manager();

    // Token accounting: input=150 (cache_read=80, cache_write=20 -> uncached=50, chargeable=70), output=30
    let usage1 = TokenUsage {
        input_tokens: 150,
        output_tokens: 30,
        cache_read_tokens: 80,
        cache_write_tokens: 20,
        reasoning_tokens: 5,
        model_id: Some("claude-sonnet-4-5".to_owned()),
        status: UsageExtractionStatus::Ok,
    };
    assert_eq!(
        mgr.record_token_usage(&usage1, PolicyMode::Enforce)
            .unwrap(),
        None
    );
    assert_eq!(mgr.charged_input_tokens(), 70);
    assert_eq!(mgr.charged_output_tokens(), 30);
    assert_eq!(mgr.charged_total_tokens(), 100);

    // Second response pushes chargeable input to 110 (> 100 cap -> overshoot = 10)
    let usage2 = TokenUsage {
        input_tokens: 40,
        output_tokens: 10,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 0,
        model_id: Some("claude-sonnet-4-5".to_owned()),
        status: UsageExtractionStatus::Ok,
    };
    assert_eq!(
        mgr.record_token_usage(&usage2, PolicyMode::Enforce)
            .unwrap(),
        Some(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Llm),
            dimension: BudgetDimension::InputTokens,
            exhaustion: ExhaustionMode::SoftDeny403,
        })
    );

    // Next LLM request is rejected before consuming any call slot
    let llm_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Inference),
        host: "api.anthropic.com",
        method: &HttpMethod::Post,
        normalized_path: "/v1/messages",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    assert!(matches!(
        mgr.check_and_reserve(&llm_req),
        BudgetOutcome::Rejected(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Llm),
            dimension: BudgetDimension::InputTokens,
            exhaustion: ExhaustionMode::SoftDeny403,
        })
    ));

    // Egress bytes pre-flight check (`content_length > 1000` rejected)
    let big_scm = BudgetCheckRequest {
        traffic_class: TrafficClass::Scm,
        endpoint_role: Some(EndpointRole::Tool),
        host: "github.com",
        method: &HttpMethod::Post,
        normalized_path: "/my-org/app/git-upload-pack",
        content_length: Some(1_001),
        mode: PolicyMode::Enforce,
    };
    assert!(matches!(
        mgr.check_and_reserve(&big_scm),
        BudgetOutcome::Rejected(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Scm),
            dimension: BudgetDimension::EgressBytes,
            exhaustion: ExhaustionMode::SoftDeny429 {
                retry_after_secs: Some(1),
            },
        })
    ));

    // Streaming egress byte recording crosses cap
    assert_eq!(
        mgr.record_egress_bytes(TrafficClass::Scm, 600, PolicyMode::Enforce),
        None
    );
    assert_eq!(
        mgr.record_egress_bytes(TrafficClass::Scm, 401, PolicyMode::Enforce),
        Some(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Scm),
            dimension: BudgetDimension::EgressBytes,
            exhaustion: ExhaustionMode::SoftDeny429 {
                retry_after_secs: Some(1),
            },
        })
    );

    // Autonomous minutes (`0.5 min = 30_000 ms`) triggers global hard_stop
    assert_eq!(mgr.record_autonomous_ms(29_999, PolicyMode::Enforce), None);
    assert_eq!(
        mgr.record_autonomous_ms(30_000, PolicyMode::Enforce),
        Some(Decision::BudgetExceeded {
            scope: BudgetScope::Global,
            dimension: BudgetDimension::AutonomousMinutes,
            exhaustion: ExhaustionMode::HardStop,
        })
    );

    // When both llm soft_deny and global hard_stop are breached, hard_stop wins!
    assert!(matches!(
        mgr.check_and_reserve(&llm_req),
        BudgetOutcome::Rejected(Decision::BudgetExceeded {
            scope: BudgetScope::Global,
            dimension: BudgetDimension::AutonomousMinutes,
            exhaustion: ExhaustionMode::HardStop,
        })
    ));

    let summary = mgr.summary();
    assert_eq!(summary.token_overshoot, 10);
    assert_eq!(
        summary.configured.get("global.autonomous_ms"),
        Some(&30_000)
    );
    assert_eq!(summary.remaining.get("global.autonomous_ms"), Some(&0));
    assert_eq!(summary.configured.get("llm.input_tokens"), Some(&100));
    assert_eq!(summary.remaining.get("llm.input_tokens"), Some(&0));
}

#[test]
fn concurrent_20_way_stampede_has_zero_toctou_overshoot() {
    for toml in [
        // Single-scope class cap (lock-free CAS path)
        r#"
[policy]
schema_version = 1
id = "stampede-single"
version = "1.0.0"
[budgets]
scm = { max_calls = 3, on_exhausted = "soft_deny_403" }
"#,
        // Dual class + global cap path
        r#"
[policy]
schema_version = 1
id = "stampede-dual"
version = "1.0.0"
[budgets]
scm    = { max_calls = 5, on_exhausted = "soft_deny_403" }
global = { max_calls = 3, on_exhausted = "hard_stop" }
"#,
    ] {
        let mgr = CompiledPolicy::from_toml_str(toml)
            .unwrap()
            .budget_manager();
        let barrier = Arc::new(Barrier::new(20));
        let mut handles = Vec::with_capacity(20);

        for i in 0..20 {
            let mgr_c = mgr.clone();
            let barrier_c = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier_c.wait();
                let path = format!("/my-org/repo-{}/git-upload-pack", i % 2);
                let req = BudgetCheckRequest {
                    traffic_class: TrafficClass::Scm,
                    endpoint_role: Some(EndpointRole::Tool),
                    host: "github.com",
                    method: &HttpMethod::Post,
                    normalized_path: &path,
                    content_length: None,
                    mode: PolicyMode::Enforce,
                };
                match mgr_c.check_and_reserve(&req) {
                    BudgetOutcome::Admitted(res) => {
                        res.commit();
                        true
                    }
                    BudgetOutcome::Rejected(_) => false,
                    BudgetOutcome::WouldExceed { .. } => {
                        panic!("unexpected WouldExceed in enforce")
                    }
                }
            }));
        }

        let admitted: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&ok| ok)
            .count();
        assert_eq!(admitted, 3);
        assert_eq!(mgr.admitted_calls(TrafficClass::Scm), 3);
        assert_eq!(mgr.global_admitted_calls(), 3);
        assert_eq!(mgr.budget_rejected_calls(TrafficClass::Scm), 17);
        // 17 rejections across 2 distinct keys -> 2 first-seen + 15 retries!
        assert_eq!(mgr.retry_tracker().amplification_count(), 15);
    }
}

#[test]
fn retry_tracker_handles_interleaved_retries_and_bounded_eviction() {
    let tracker = RetryTracker::with_capacity(2);
    let a = RetryKey::new("github.com", HttpMethod::Post, "/my-org/a/git-upload-pack");
    let b = RetryKey::new("github.com", HttpMethod::Post, "/my-org/b/git-upload-pack");
    let c = RetryKey::new("github.com", HttpMethod::Post, "/my-org/c/git-upload-pack");

    // Interleaved A, B, A, B counts both retries accurately (RFC-004 §4.3).
    assert!(!tracker.record_rejection(a.clone()));
    assert!(!tracker.record_rejection(b.clone()));
    assert!(tracker.record_rejection(a.clone()));
    assert!(tracker.record_rejection(b.clone()));
    assert_eq!(tracker.amplification_count(), 2);
    assert_eq!(tracker.tracked_len(), 2);

    // LRU eviction: C evicts A (oldest), keeping {B, C}.
    assert!(!tracker.record_rejection(c.clone()));
    assert_eq!(tracker.tracked_len(), 2);
    assert!(tracker.record_rejection(b.clone()));
    assert_eq!(tracker.amplification_count(), 3);

    // Bounded memory under 500 distinct paths
    for i in 0..500 {
        tracker.record_rejection(RetryKey::new(
            "api.example.com",
            HttpMethod::Get,
            format!("/items/{i}"),
        ));
    }
    assert_eq!(tracker.tracked_len(), 2);
    assert_eq!(tracker.capacity(), 2);
}
