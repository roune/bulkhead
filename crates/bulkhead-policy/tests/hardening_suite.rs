use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Barrier};
use std::thread;

use bulkhead_core::{
    BudgetBreach, BudgetDimension, BudgetScope, CredentialSlot, Decision, DecisionReason,
    EndpointRole, ExhaustionMode, HttpMethod, PolicyEngine, PolicyError, PolicyMode, RequestMeta,
    SessionId, SessionState, TokenUsage, TrafficClass, TransportMode, TripwireKind,
    UsageExtractionStatus,
};
use bulkhead_policy::{
    BudgetCheckRequest, BudgetOutcome, CompiledPolicy, PolicyConfig, canonicalize_request_host,
    is_loopback_host, is_loopback_ip, is_metadata_host, normalize_and_validate_request_path,
    parse_and_validate_origin, validate_and_canonicalize_policy_host, validate_ip_safety_floor,
    validate_runtime_path_disjointness, validate_runtime_sandbox_extra_path,
};

fn state(mode: PolicyMode) -> SessionState {
    SessionState {
        session_id: SessionId::parse("deadbeef").unwrap(),
        mode,
        revoked: false,
        policy_denied_calls: 0,
        budget_rejected_calls: 0,
    }
}

// ===========================================================================
// BLOCKER-1 & BLOCKER-2: Trailing-dot IPv4, 0.0.0.0/8, SIIT/6to4/reserved IPs
// ===========================================================================

#[test]
fn rejects_trailing_dot_ipv4_numeric_forms_and_digit_tlds() {
    for bad in [
        "127.0.0.1.",
        "10.0.0.1.",
        "169.254.170.23.",
        "100.64.0.1.",
        "0.0.0.0.",
        "0.0.0.1.",
        "2130706433.",
        "0x7f000001.",
        "0177.0.0.1.",
        "foo.123",
        "12345",
    ] {
        assert!(
            validate_and_canonicalize_policy_host(bad, false).is_err(),
            "policy host '{bad}' must be rejected"
        );
        assert!(
            validate_and_canonicalize_policy_host(bad, true).is_err(),
            "policy host '{bad}' must be rejected even with allow_loopback=true"
        );
        assert!(
            canonicalize_request_host(bad).is_err(),
            "request host '{bad}' must be rejected"
        );
    }

    // Valid DNS trailing dot still normalizes cleanly.
    assert_eq!(
        validate_and_canonicalize_policy_host("API.GITHUB.COM.", false).unwrap(),
        "api.github.com"
    );
    assert_eq!(
        canonicalize_request_host("API.GITHUB.COM.").unwrap(),
        "api.github.com"
    );
}

#[test]
fn blocks_non_public_ip_ranges_and_ipv6_metadata_embeddings() {
    // Metadata IPs including SIIT, 6to4, AWS EKS Pod Identity, Alibaba IMDS
    for meta in [
        "169.254.169.254",
        "169.254.169.254.",
        "169.254.170.2",
        "169.254.170.23",
        "100.100.100.200",
        "fd00:ec2::254",
        "[::ffff:0:169.254.169.254]",
        "[::ffff:0:169.254.170.2]",
        "[2002:a9fe:a9fe::1]",
        "[64:ff9b::169.254.169.254]",
    ] {
        assert!(is_metadata_host(meta), "expected metadata host: {meta}");
        let unbracketed = meta
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = IpAddr::from_str(unbracketed) {
            assert!(
                matches!(
                    validate_ip_safety_floor(ip, true),
                    Err(PolicyError::SafetyFloorViolation { ref rule, .. })
                        if rule == "safety-floor.metadata"
                ),
                "metadata IP '{ip}' must fail safety-floor.metadata even with allow_loopback=true"
            );
        }
    }

    // Non-public IP ranges unconditionally blocked even with allow_loopback=true
    for blocked in [
        "0.0.0.0",
        "0.0.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "64:ff9b:1::1",
        "2001:db8::1",
        "::ffff:0:100.64.0.1",
        "2002:0000:0001::1",
    ] {
        let ip = IpAddr::from_str(blocked).unwrap();
        assert!(
            matches!(
                validate_ip_safety_floor(ip, true),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "non-public IP '{blocked}' must always be blocked"
        );
    }

    // Loopback/private blocked when allow_loopback=false, permitted when true
    for local in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fd12::1",
    ] {
        let ip = IpAddr::from_str(local).unwrap();
        assert!(validate_ip_safety_floor(ip, false).is_err());
        assert!(validate_ip_safety_floor(ip, true).is_ok());
    }

    // Public IPs accepted
    assert!(validate_ip_safety_floor(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), false).is_ok());
    assert!(
        validate_ip_safety_floor(
            IpAddr::V6(Ipv6Addr::from_str("2606:4700:4700::1111").unwrap()),
            false
        )
        .is_ok()
    );
}

// ===========================================================================
// BLOCKER-3: Cross-slot / uncredentialed-route placeholder confusion & Pattern B audit gap
// ===========================================================================

#[test]
fn prevents_cross_slot_and_uncredentialed_placeholder_confusion_on_shared_host() {
    let toml = r#"
[policy]
schema_version = 1
id = "shared-host-slots"
version = "1.0.0"
mode = "audit"

[credentials]
gh_ro = { source = "env://GH_RO_TOKEN", inject_header = "authorization", scheme = "Bearer" }
gh_rw = { source = "env://GH_RW_TOKEN", inject_header = "authorization", scheme = "Bearer" }

[[routes]]
id = "repo-ro"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }
credential = "gh_ro"

[[routes]]
id = "repo-rw"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["POST"], paths = ["/my-org/*/git-receive-pack"], class = "scm", role = "tool" }
credential = "gh_rw"

[[routes]]
id = "public-status"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/status"], class = "scm", role = "tool" }
"#;
    let engine = CompiledPolicy::from_toml_str(toml).unwrap();
    let audit = state(PolicyMode::Audit);
    let enforce = state(PolicyMode::Enforce);

    // 1. Presenting `gh_rw` placeholder on `repo-ro` -> Tripwire(PlaceholderExfil) in BOTH modes!
    let cross_slot = RequestMeta {
        transport: TransportMode::PatternB,
        method: HttpMethod::Get,
        host: "github.com".to_owned(),
        port: Some(443),
        path: "/my-org/app/info/refs".to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Scm,
        endpoint_role: Some(EndpointRole::Tool),
        credential_slot: Some(CredentialSlot::parse("gh_rw").unwrap()),
        placeholder_valid: Some(true),
        content_length: None,
    };
    for st in [&audit, &enforce] {
        assert!(matches!(
            engine.evaluate(&cross_slot, st).unwrap(),
            Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                ..
            }
        ));
    }

    // 2. Presenting `gh_rw` placeholder on uncredentialed `/status` -> Tripwire(PlaceholderExfil)!
    let uncred_with_ph = RequestMeta {
        path: "/status".to_owned(),
        ..cross_slot.clone()
    };
    for st in [&audit, &enforce] {
        assert!(matches!(
            engine.evaluate(&uncred_with_ph, st).unwrap(),
            Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                ..
            }
        ));
    }

    // 3. `placeholder_valid = Some(true)` with `credential_slot = None` on credentialed route -> 401 MissingPlaceholder!
    let missing_slot = RequestMeta {
        credential_slot: None,
        placeholder_valid: Some(true),
        ..cross_slot.clone()
    };
    for st in [&audit, &enforce] {
        assert_eq!(
            engine.evaluate(&missing_slot, st).unwrap(),
            Decision::Deny {
                rule_id: "repo-ro".to_owned(),
                reason: DecisionReason::MissingPlaceholder,
                status_code: 401,
            }
        );
    }

    // 4. `classify_route` & `verify_placeholder_binding` direct checks
    let matched = engine
        .classify_route(
            TransportMode::PatternB,
            "GITHUB.COM.",
            Some(443),
            None,
            &HttpMethod::Get,
            "/my-org/app/info/refs",
        )
        .unwrap()
        .unwrap();
    assert_eq!(matched.id, "repo-ro");

    // 5. Exclusively credentialed Pattern B host hard-rejects unmatched path with placeholder_valid=None even in audit mode
    let excl_toml = r#"
[policy]
schema_version = 1
id = "excl-cred-b"
version = "1.0.0"
mode = "audit"

[credentials]
gh = { source = "env://GH_TOKEN", inject_header = "authorization", scheme = "Bearer" }

[[routes]]
id = "repo-ro"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }
credential = "gh"
"#;
    let excl_engine = CompiledPolicy::from_toml_str(excl_toml).unwrap();
    let unmatched_no_auth = RequestMeta {
        transport: TransportMode::PatternB,
        method: HttpMethod::Delete,
        host: "github.com".to_owned(),
        port: Some(443),
        path: "/my-org/app".to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: None,
        placeholder_valid: None,
        content_length: None,
    };
    assert_eq!(
        excl_engine.evaluate(&unmatched_no_auth, &audit).unwrap(),
        Decision::Deny {
            rule_id: "default-deny-route".to_owned(),
            reason: DecisionReason::MissingPlaceholder,
            status_code: 401,
        }
    );
}

#[test]
fn verify_placeholder_binding_checks_pattern_a_port_and_prefix() {
    let toml = r#"
[policy]
schema_version = 1
id = "pat-a-bind"
version = "1.0.0"

[credentials]
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "x-api-key" }

[[routes]]
id = "ant"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com:8443" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
credential = "anthropic"
"#;
    let engine = CompiledPolicy::from_toml_str(toml).unwrap();
    let slot = CredentialSlot::parse("anthropic").unwrap();

    let mut req = RequestMeta {
        transport: TransportMode::PatternA,
        method: HttpMethod::Post,
        host: "api.anthropic.com".to_owned(),
        port: Some(8443),
        path: "/v1/messages".to_owned(),
        local_prefix: Some("/anthropic".to_owned()),
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Inference),
        credential_slot: Some(slot.clone()),
        placeholder_valid: Some(true),
        content_length: None,
    };
    assert!(engine.verify_placeholder_binding(&slot, &req).is_ok());

    // Wrong port -> Tripwire
    req.port = Some(443);
    assert!(matches!(
        engine.verify_placeholder_binding(&slot, &req),
        Err(Decision::Tripwire {
            kind: TripwireKind::PlaceholderExfil,
            ..
        })
    ));

    // Wrong prefix -> Tripwire
    req.port = Some(8443);
    req.local_prefix = Some("/other".to_owned());
    assert!(matches!(
        engine.verify_placeholder_binding(&slot, &req),
        Err(Decision::Tripwire {
            kind: TripwireKind::PlaceholderExfil,
            ..
        })
    ));
}

// ===========================================================================
// BLOCKER-4: Mixed-class global.max_calls TOCTOU & concurrent refund race
// ===========================================================================

#[test]
fn mixed_capped_and_uncapped_classes_never_overshoot_global_max_calls() {
    let toml = r#"
[policy]
schema_version = 1
id = "mixed-stampede"
version = "1.0.0"

[budgets]
llm    = { max_calls = 10, on_exhausted = "soft_deny_403" }
global = { max_calls = 3, on_exhausted = "hard_stop" }
"#;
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
            // Even threads use capped `llm`; odd threads use uncapped `scm`.
            let (class, role) = if i % 2 == 0 {
                (TrafficClass::Llm, EndpointRole::Inference)
            } else {
                (TrafficClass::Scm, EndpointRole::Tool)
            };
            let req = BudgetCheckRequest {
                traffic_class: class,
                endpoint_role: Some(role),
                host: "example.com",
                method: &HttpMethod::Post,
                normalized_path: "/call",
                content_length: None,
                mode: PolicyMode::Enforce,
            };
            match mgr_c.check_and_reserve(&req) {
                BudgetOutcome::Admitted(res) => {
                    res.commit();
                    true
                }
                BudgetOutcome::Rejected(_) => false,
                BudgetOutcome::WouldExceed { .. } => panic!("unexpected WouldExceed"),
            }
        }));
    }

    let admitted: usize = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(admitted, 3);
    assert_eq!(mgr.global_admitted_calls(), 3);
    assert_eq!(
        mgr.admitted_calls(TrafficClass::Llm) + mgr.admitted_calls(TrafficClass::Scm),
        3
    );
}

#[test]
fn concurrent_reserve_and_5xx_refund_maintains_exact_global_invariants() {
    let toml = r#"
[policy]
schema_version = 1
id = "refund-race"
version = "1.0.0"

[budgets]
llm    = { max_calls = 4, on_exhausted = "soft_deny_403" }
global = { max_calls = 4, on_exhausted = "hard_stop" }

[accounting]
charge_on_upstream_5xx = false
"#;
    let mgr = CompiledPolicy::from_toml_str(toml)
        .unwrap()
        .budget_manager();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for _ in 0..8 {
        let mgr_c = mgr.clone();
        let barrier_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier_c.wait();
            let req = BudgetCheckRequest {
                traffic_class: TrafficClass::Llm,
                endpoint_role: Some(EndpointRole::Inference),
                host: "api.anthropic.com",
                method: &HttpMethod::Post,
                normalized_path: "/v1/messages",
                content_length: None,
                mode: PolicyMode::Enforce,
            };
            for _ in 0..50 {
                if let BudgetOutcome::Admitted(res) = mgr_c.check_and_reserve(&req) {
                    assert!(mgr_c.global_admitted_calls() <= 4);
                    assert!(mgr_c.admitted_calls(TrafficClass::Llm) <= 4);
                    assert!(res.refund_on_upstream_5xx());
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(mgr.global_admitted_calls(), 0);
    assert_eq!(mgr.admitted_calls(TrafficClass::Llm), 0);
    assert!(mgr.upstream_5xx_refunded_calls(TrafficClass::Llm) > 0);
}

// ===========================================================================
// BLOCKER-5, BLOCKER-6, BLOCKER-7: HardStop precedence, multi-breach, class
// autonomous_ms, u64::MAX saturation, MidStreamCutoff, cache flags, aux=true
// ===========================================================================

#[test]
fn hard_stop_call_cap_preempts_soft_token_cap_and_records_all_breaches() {
    let toml = r#"
[policy]
schema_version = 1
id = "hard-stop-wins"
version = "1.0.0"

[budgets]
llm    = { max_input_tokens = 100, max_output_tokens = 50, on_exhausted = "soft_deny_403" }
global = { max_calls = 1, on_exhausted = "hard_stop" }
"#;
    let mgr = CompiledPolicy::from_toml_str(toml)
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

    // Call 1 admitted, then exceeds BOTH input AND output token caps simultaneously.
    match mgr.check_and_reserve(&req) {
        BudgetOutcome::Admitted(res) => res.commit(),
        other => panic!("expected admitted, got {other:?}"),
    }
    let usage = TokenUsage {
        input_tokens: 150,
        output_tokens: 80,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 10,
        model_id: Some("claude-sonnet-4-5".to_owned()),
        status: UsageExtractionStatus::Ok,
    };
    assert!(
        mgr.record_token_usage(&usage, PolicyMode::Enforce)
            .unwrap()
            .is_some()
    );

    // Raw token getters reflect canonical values
    assert_eq!(mgr.raw_input_tokens(), 150);
    assert_eq!(mgr.raw_output_tokens(), 80);
    assert_eq!(mgr.raw_cache_read_tokens(), 0);
    assert_eq!(mgr.raw_cache_write_tokens(), 0);
    assert_eq!(mgr.raw_reasoning_tokens(), 10);

    // Call 2: global.max_calls (HardStop) MUST preempt llm token caps (SoftDeny403)!
    assert!(matches!(
        mgr.check_and_reserve(&req),
        BudgetOutcome::Rejected(Decision::BudgetExceeded {
            scope: BudgetScope::Global,
            dimension: BudgetDimension::Calls,
            exhaustion: ExhaustionMode::HardStop,
        })
    ));

    // ALL simultaneous breaches appear in summary.breached
    let summary = mgr.summary();
    assert!(summary.breached.contains(&BudgetBreach {
        scope: BudgetScope::Class(TrafficClass::Llm),
        dimension: BudgetDimension::InputTokens,
    }));
    assert!(summary.breached.contains(&BudgetBreach {
        scope: BudgetScope::Class(TrafficClass::Llm),
        dimension: BudgetDimension::OutputTokens,
    }));
    assert!(summary.breached.contains(&BudgetBreach {
        scope: BudgetScope::Global,
        dimension: BudgetDimension::Calls,
    }));

    // In audit mode, breaching non-call AND call caps records BOTH in would_breach
    let audit_req = BudgetCheckRequest {
        mode: PolicyMode::Audit,
        ..req
    };
    assert!(matches!(
        mgr.check_and_reserve(&audit_req),
        BudgetOutcome::WouldExceed { .. }
    ));
    let audit_summary = mgr.summary();
    assert!(audit_summary.would_breach.contains(&BudgetBreach {
        scope: BudgetScope::Class(TrafficClass::Llm),
        dimension: BudgetDimension::InputTokens,
    }));
    assert!(audit_summary.would_breach.contains(&BudgetBreach {
        scope: BudgetScope::Global,
        dimension: BudgetDimension::Calls,
    }));
}

#[test]
fn class_scoped_autonomous_minutes_and_u64_max_saturation() {
    let toml = r#"
[policy]
schema_version = 1
id = "class-auto-sat"
version = "1.0.0"

[budgets]
llm = { max_autonomous_minutes = 1, max_input_tokens = 100, max_egress_bytes = 100, on_exhausted = "hard_stop" }
"#;
    let mgr = CompiledPolicy::from_toml_str(toml)
        .unwrap()
        .budget_manager();

    // Non-global class-scoped autonomous_minutes triggers on record_autonomous_ms!
    assert_eq!(mgr.record_autonomous_ms(59_999, PolicyMode::Enforce), None);
    assert_eq!(
        mgr.record_autonomous_ms(60_000, PolicyMode::Enforce),
        Some(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Llm),
            dimension: BudgetDimension::AutonomousMinutes,
            exhaustion: ExhaustionMode::HardStop,
        })
    );

    // u64::MAX saturation never wraps back below cap
    let huge_usage = TokenUsage {
        input_tokens: u64::MAX - 10,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 0,
        model_id: None,
        status: UsageExtractionStatus::Ok,
    };
    assert!(
        mgr.record_token_usage(&huge_usage, PolicyMode::Enforce)
            .unwrap()
            .is_some()
    );
    let extra = TokenUsage {
        input_tokens: 1_000,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 0,
        model_id: None,
        status: UsageExtractionStatus::Ok,
    };
    assert!(
        mgr.record_token_usage(&extra, PolicyMode::Enforce)
            .unwrap()
            .is_some()
    );
    assert_eq!(mgr.charged_input_tokens(), u64::MAX);

    assert!(
        mgr.record_egress_bytes(TrafficClass::Llm, u64::MAX - 5, PolicyMode::Enforce)
            .is_some()
    );
    assert!(
        mgr.record_egress_bytes(TrafficClass::Llm, 500, PolicyMode::Enforce)
            .is_some()
    );
    assert_eq!(mgr.egress_bytes(TrafficClass::Llm), u64::MAX);
}

#[test]
fn mid_stream_cutoff_vs_next_request_and_cache_flags_and_aux_counting() {
    // 1. MidStreamCutoff triggers at exact `== max`, NextRequest triggers only on `> max`
    let toml_next = r#"
[policy]
schema_version = 1
id = "tok-next"
version = "1.0.0"

[budgets]
llm = { max_calls = 1, max_input_tokens = 100, on_exhausted = "soft_deny_403" }

[accounting]
count_auxiliary_llm_calls = true
token_enforcement = "next_request"
include_cache_read_in_budget = true
include_cache_write_in_budget = false
"#;
    let mgr_next = CompiledPolicy::from_toml_str(toml_next)
        .unwrap()
        .budget_manager();

    // count_auxiliary_llm_calls = true consumes llm.max_calls!
    let aux_req = BudgetCheckRequest {
        traffic_class: TrafficClass::Llm,
        endpoint_role: Some(EndpointRole::Auxiliary),
        host: "api.anthropic.com",
        method: &HttpMethod::Get,
        normalized_path: "/v1/models",
        content_length: None,
        mode: PolicyMode::Enforce,
    };
    match mgr_next.check_and_reserve(&aux_req) {
        BudgetOutcome::Admitted(res) => {
            assert!(res.is_billed());
            res.commit();
        }
        other => panic!("expected aux call admitted and billed, got {other:?}"),
    }
    assert_eq!(mgr_next.admitted_calls(TrafficClass::Llm), 1);
    assert!(matches!(
        mgr_next.check_and_reserve(&aux_req),
        BudgetOutcome::Rejected(_)
    ));

    // Cache flags: include_cache_read=true, include_cache_write=false
    // input=120, cache_read=40, cache_write=20 => uncached=60, chargeable=60+40=100 (exact boundary)
    let exact_boundary = TokenUsage {
        input_tokens: 120,
        output_tokens: 10,
        cache_read_tokens: 40,
        cache_write_tokens: 20,
        reasoning_tokens: 0,
        model_id: None,
        status: UsageExtractionStatus::Ok,
    };
    assert_eq!(
        mgr_next
            .record_token_usage(&exact_boundary, PolicyMode::Enforce)
            .unwrap(),
        None
    );
    assert_eq!(mgr_next.charged_input_tokens(), 100);

    // Invalid TokenUsage (cache_read + cache_write > input) returns PolicyError
    let invalid_usage = TokenUsage {
        input_tokens: 10,
        output_tokens: 5,
        cache_read_tokens: 8,
        cache_write_tokens: 8,
        reasoning_tokens: 0,
        model_id: None,
        status: UsageExtractionStatus::Ok,
    };
    assert!(
        mgr_next
            .record_token_usage(&invalid_usage, PolicyMode::Enforce)
            .is_err()
    );

    // MidStreamCutoff triggers immediately at exact `== 100`
    let toml_mid = toml_next.replace("next_request", "mid_stream_cutoff");
    let mgr_mid = CompiledPolicy::from_toml_str(&toml_mid)
        .unwrap()
        .budget_manager();
    assert_eq!(
        mgr_mid
            .record_token_usage(&exact_boundary, PolicyMode::Enforce)
            .unwrap(),
        Some(Decision::BudgetExceeded {
            scope: BudgetScope::Class(TrafficClass::Llm),
            dimension: BudgetDimension::InputTokens,
            exhaustion: ExhaustionMode::SoftDeny403,
        })
    );
}

// ===========================================================================
// BLOCKER-8: Case-insensitive APFS paths, broad ancestors, Home vs Abs, runtime symlinks
// ===========================================================================

#[test]
fn rejects_case_insensitive_apfs_broad_ancestors_and_home_vs_abs_overlaps() {
    for bad_path in [
        "~/.SSH",
        "~/.Aws/credentials",
        "~/library/keychains",
        "/Private/tmp",
        "/VAR/FOLDERS/x",
        "/users/alice",
        "/private",
        "/var",
        "/private/var",
        "/var/tmp/x",
        "/root",
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "apfs-paths"
version = "1.0.0"
[sandbox]
extra_reads = ["{bad_path}"]
"#
        );
        assert!(
            matches!(
                PolicyConfig::from_toml_str(&toml),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "sandbox extra_reads '{bad_path}' must fail safety floor"
        );
    }

    // audit.state_dir uppercase /TMP/audit or /var or /root rejected
    for bad_state in ["/TMP/audit", "/var", "/private/var", "/root"] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "apfs-state"
version = "1.0.0"
[audit]
state_dir = "{bad_state}"
"#
        );
        assert!(
            matches!(
                PolicyConfig::from_toml_str(&toml),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "audit.state_dir '{bad_state}' must fail safety floor"
        );
    }

    // Home vs Absolute overlap: `/Users/alice/.local/state` vs default `~/.local/state/bulkhead`
    let overlap_toml = r#"
[policy]
schema_version = 1
id = "home-abs-overlap"
version = "1.0.0"
[sandbox]
extra_writes = ["/Users/alice/.local/state"]
[audit]
state_dir = "~/.local/state/bulkhead"
"#;
    assert!(matches!(
        PolicyConfig::from_toml_str(overlap_toml),
        Err(PolicyError::SafetyFloorViolation { .. })
    ));
}

#[test]
fn runtime_path_validators_reject_relative_dotdot_and_symlinks() {
    // Relative paths fail closed
    assert!(
        validate_runtime_path_disjointness(Path::new("relative/audit"), &[Path::new("/workspace")])
            .is_err()
    );
    assert!(
        validate_runtime_path_disjointness(
            Path::new("/opt/bulkhead/audit"),
            &[Path::new("relative/ws")]
        )
        .is_err()
    );
    // Disjoint absolute paths pass
    assert!(
        validate_runtime_path_disjointness(
            Path::new("/opt/bulkhead/audit"),
            &[Path::new("/opt/bulkhead/workspace")]
        )
        .is_ok()
    );
    // `..` resolving back into `/tmp` fails closed
    assert!(
        validate_runtime_path_disjointness(
            Path::new("/tmp/missing/.."),
            &[Path::new("/opt/bulkhead/workspace")]
        )
        .is_err()
    );
    // Nonexistent overlapping descendant fails closed
    assert!(
        validate_runtime_path_disjointness(
            Path::new("/opt/bulkhead/ws/sub/audit"),
            &[Path::new("/opt/bulkhead/ws")]
        )
        .is_err()
    );

    // Symlink test for `validate_runtime_sandbox_extra_path` (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "bulkhead-policy-symlink-test-{}",
            std::process::id()
        ));
        let fake_home = base.join("home_dir");
        let ssh_dir = fake_home.join(".ssh");
        let safe_link = fake_home.join("safe-link");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ssh_dir).unwrap();
        symlink(&ssh_dir, &safe_link).unwrap();

        let res = validate_runtime_sandbox_extra_path(&safe_link, Some(&fake_home));
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            matches!(res, Err(PolicyError::SafetyFloorViolation { .. })),
            "symlink to ~/.ssh must fail runtime validation, got {res:?}"
        );
    }
}

// ===========================================================================
// BLOCKER-9, BLOCKER-10, & BLOCKER-11 remaining invariants
// ===========================================================================

#[test]
fn passthrough_routes_enforce_strict_connect_only_constraints() {
    // Valid passthrough (default methods/paths)
    let ok_toml = r#"
[policy]
schema_version = 1
id = "pt-ok"
version = "1.0.0"
mode = "enforce"

[[routes]]
id = "cdn"
transport = "passthrough"
target = { host = "cdn.example.com" }
match = { class = "registry" }
"#;
    let engine = CompiledPolicy::from_toml_str(ok_toml).unwrap();
    let req = RequestMeta {
        transport: TransportMode::Passthrough,
        method: HttpMethod::Connect,
        host: "cdn.example.com".to_owned(),
        port: Some(443),
        path: "/".to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: None,
        placeholder_valid: None,
        content_length: None,
    };
    assert_eq!(
        engine.evaluate(&req, &state(PolicyMode::Enforce)).unwrap(),
        Decision::Allow {
            rule_id: "cdn".to_owned(),
            traffic_class: TrafficClass::Registry,
        }
    );

    // Rejects arbitrary L7 method or path on passthrough
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "pt-bad-method"
version = "1.0.0"
[[routes]]
id = "cdn"
transport = "passthrough"
target = { host = "cdn.example.com" }
match = { methods = ["GET"], paths = ["/only"], class = "registry" }
"#
        )
        .is_err()
    );

    // Rejects credential on passthrough
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "pt-bad-cred"
version = "1.0.0"
[credentials]
tok = { source = "env://TOK", inject_header = "authorization" }
[[routes]]
id = "cdn"
transport = "passthrough"
target = { host = "cdn.example.com" }
match = { class = "registry" }
credential = "tok"
"#
        )
        .is_err()
    );

    // Rejects mixing pattern_b and passthrough on same host
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "pt-mix"
version = "1.0.0"
[[routes]]
id = "r1"
transport = "passthrough"
target = { host = "cdn.example.com" }
match = { class = "registry" }
[[routes]]
id = "r2"
transport = "pattern_b"
target = { host = "cdn.example.com" }
match = { methods = ["GET"], paths = ["/a"], class = "registry" }
"#
        )
        .is_err()
    );
}

#[test]
fn file_credential_validation_otel_normalization_session_mode_override_and_openai_stream_flag() {
    // Rejects relative, root-only, whitespace/control file:// URIs
    for bad_file in [
        "file://relative/secret.txt",
        "file://sk-raw-secret",
        "file:///",
        "file://~",
        "file:///etc/key with space",
        "file:///etc/key\t",
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "bad-file"
version = "1.0.0"
[credentials]
api = {{ source = "{bad_file}", inject_header = "x-api-key" }}
"#
        );
        assert!(
            PolicyConfig::from_toml_str(&toml).is_err(),
            "file source '{bad_file}' must be rejected"
        );
    }

    // Canonicalizes `file:///etc//key` == `file:///etc/key` and `otel_endpoint` trailing `/`
    let a = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "canon-uris"
version = "1.0.0"
[credentials]
api = { source = "file:///etc//secrets/key", inject_header = "x-api-key" }
[telemetry]
otel_endpoint = "https://otel.example.com/"
"#,
    )
    .unwrap();
    let b = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "canon-uris"
version = "1.0.0"
[credentials]
api = { source = "file:///etc/secrets/key", inject_header = "x-api-key" }
[telemetry]
otel_endpoint = "https://otel.example.com"
"#,
    )
    .unwrap();
    assert_eq!(a.digests().policy_digest, b.digests().policy_digest);
    assert_eq!(a.digests().structural_digest, b.digests().structural_digest);

    // SessionState.mode overrides policy.mode in BOTH directions
    let enforce_policy = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "mode-override"
version = "1.0.0"
mode = "enforce"
"#,
    )
    .unwrap();
    let audit_policy = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "mode-override"
version = "1.0.0"
mode = "audit"
"#,
    )
    .unwrap();
    let denied_req = RequestMeta {
        transport: TransportMode::PatternB,
        method: HttpMethod::Get,
        host: "other.example.com".to_owned(),
        port: Some(443),
        path: "/x".to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: None,
        placeholder_valid: None,
        content_length: None,
    };
    assert!(matches!(
        enforce_policy
            .evaluate(&denied_req, &state(PolicyMode::Audit))
            .unwrap(),
        Decision::WouldDeny { .. }
    ));
    assert!(matches!(
        audit_policy
            .evaluate(&denied_req, &state(PolicyMode::Enforce))
            .unwrap(),
        Decision::Deny {
            status_code: 403,
            ..
        }
    ));

    // `inject_openai_stream_usage = true` allowed ONLY on `openai_chat`
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "openai-ok"
version = "1.0.0"
[[routes]]
id = "oai"
transport = "pattern_a"
target = { local_prefix = "/openai", origin = "https://api.openai.com" }
match = { methods = ["POST"], paths = ["/v1/chat/completions"], class = "llm", role = "inference" }
usage_format = "openai_chat"
inject_openai_stream_usage = true
"#
        )
        .is_ok()
    );
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "openai-bad"
version = "1.0.0"
[[routes]]
id = "ant"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
usage_format = "anthropic_messages"
inject_openai_stream_usage = true
"#
        )
        .is_err()
    );

    // Semicolon matrix-parameter traversal segments rejected
    assert!(normalize_and_validate_request_path("/v1/..;/admin").is_err());
    assert!(normalize_and_validate_request_path("/v1/.;/admin").is_err());
}

// ===========================================================================
// Round 2 Review Regression Tests (BLOCKER-1..5 & Non-Blocking #1..4)
// ===========================================================================

#[test]
fn runtime_path_validators_catch_symlink_dotdot_dangling_symlinks_loops_and_home_ancestors() {
    // Ancestor of non-standard $HOME and case-folded $HOME/.ssh must be rejected.
    assert!(matches!(
        validate_runtime_sandbox_extra_path(
            Path::new("/srv/agents"),
            Some(Path::new("/srv/agents/alice"))
        ),
        Err(PolicyError::SafetyFloorViolation { .. })
    ));
    assert!(matches!(
        validate_runtime_sandbox_extra_path(
            Path::new("/Volumes/Work/alice/.ssh/new"),
            Some(Path::new("/Volumes/Work/Alice"))
        ),
        Err(PolicyError::SafetyFloorViolation { .. })
    ));
    // Non-forbidden subdir under non-standard $HOME is allowed.
    assert!(
        validate_runtime_sandbox_extra_path(
            Path::new("/srv/agents/alice/toolchain"),
            Some(Path::new("/srv/agents/alice"))
        )
        .is_ok()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let guard = TempDirGuard(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/bulkhead-policy-r2-symlinks-{}",
            std::process::id()
        )));
        let base = &guard.0;
        let _ = std::fs::remove_dir_all(base);

        // 1. Symlink + `..` escape into `$HOME/.ssh/new_key` (nonexistent leaf)
        let fake_home = base.join("custom_home");
        let ssh_sub = fake_home.join(".ssh/sub");
        std::fs::create_dir_all(&ssh_sub).unwrap();
        let link_into_ssh = fake_home.join("link");
        symlink(&ssh_sub, &link_into_ssh).unwrap();
        let escaped_key = link_into_ssh.join("../new_key");
        assert!(matches!(
            validate_runtime_sandbox_extra_path(&escaped_key, Some(&fake_home)),
            Err(PolicyError::SafetyFloorViolation { .. })
        ));

        // 2. Dangling symlink pointing into `$HOME/.ssh/future`
        let dangling_ssh = fake_home.join("dangling");
        symlink(fake_home.join(".ssh/future"), &dangling_ssh).unwrap();
        assert!(matches!(
            validate_runtime_sandbox_extra_path(&dangling_ssh, Some(&fake_home)),
            Err(PolicyError::SafetyFloorViolation { .. })
        ));

        // 3. Symlink + `..` audit-dir escape into `workspace/audit` (outside /tmp!)
        let ws_sub = base.join("workspace/sub");
        let out_dir = base.join("out");
        std::fs::create_dir_all(&ws_sub).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        // Verify disjoint sibling under `out/` passes first!
        assert!(
            validate_runtime_path_disjointness(
                &out_dir.join("clean_audit"),
                &[&base.join("workspace")]
            )
            .is_ok()
        );
        let audit_link = out_dir.join("link");
        symlink(&ws_sub, &audit_link).unwrap();
        assert!(matches!(
            validate_runtime_path_disjointness(
                &audit_link.join("../audit"),
                &[&base.join("workspace")]
            ),
            Err(PolicyError::SafetyFloorViolation { ref detail, .. })
                if detail.contains("overlaps sandbox path")
        ));

        // 4. Dangling symlink for `state_dir` pointing into workspace
        let dangling_audit = out_dir.join("dangling_audit");
        symlink(base.join("workspace/future_audit"), &dangling_audit).unwrap();
        assert!(matches!(
            validate_runtime_path_disjointness(&dangling_audit, &[&base.join("workspace")]),
            Err(PolicyError::SafetyFloorViolation { ref detail, .. })
                if detail.contains("overlaps sandbox path")
        ));

        // 5. Symlink loop fails closed
        let loop_a = out_dir.join("loop_a");
        let loop_b = out_dir.join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert!(matches!(
            validate_runtime_sandbox_extra_path(&loop_a, Some(&fake_home)),
            Err(PolicyError::SafetyFloorViolation { ref detail, .. })
                if detail.contains("symlink loop")
        ));
    }
}

#[test]
fn policy_engine_hard_denies_non_public_ips_and_localhost_even_in_audit_mode() {
    let default_engine = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "ip-floor-audit"
version = "1.0.0"
mode = "audit"
"#,
    )
    .unwrap();
    let audit = state(PolicyMode::Audit);
    let enforce = state(PolicyMode::Enforce);

    // Non-public IPs and localhost MUST be hard-denied (403) even in `mode = "audit"`
    for host in [
        "127.0.0.1",
        "::1",
        "localhost",
        "sub.localhost",
        "localhost.",
        "10.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "0.0.0.1",
        "fe80::1",
        "fc00::1",
        "100.64.0.1",
        "64:ff9b:1::1",
    ] {
        let req = RequestMeta {
            transport: TransportMode::PatternB,
            method: HttpMethod::Get,
            host: host.to_owned(),
            port: Some(443),
            path: "/".to_owned(),
            local_prefix: None,
            host_valid: true,
            route_id: None,
            traffic_class: TrafficClass::Unknown,
            endpoint_role: None,
            credential_slot: None,
            placeholder_valid: None,
            content_length: None,
        };
        for st in [&audit, &enforce] {
            let dec = default_engine.evaluate(&req, st).unwrap();
            assert!(
                matches!(
                    dec,
                    Decision::Deny {
                        reason: DecisionReason::PolicyDenied,
                        status_code: 403,
                        ..
                    }
                ),
                "host '{host}' in mode {} must be hard-denied (not WouldDeny), got {dec:?}",
                st.mode
            );
        }
    }

    // RFC 8215 local NAT64 embedding metadata triggers MetadataSsrf tripwire
    assert!(is_metadata_host("64:ff9b:1::169.254.169.254"));
    assert!(is_loopback_host("localhost."));
    let nat64_meta = RequestMeta {
        transport: TransportMode::PatternB,
        method: HttpMethod::Get,
        host: "[64:ff9b:1::169.254.169.254]".to_owned(),
        port: Some(80),
        path: "/latest/meta-data".to_owned(),
        local_prefix: None,
        host_valid: true,
        route_id: None,
        traffic_class: TrafficClass::Unknown,
        endpoint_role: None,
        credential_slot: None,
        placeholder_valid: None,
        content_length: None,
    };
    assert!(matches!(
        default_engine.evaluate(&nat64_meta, &audit).unwrap(),
        Decision::Tripwire {
            kind: TripwireKind::MetadataSsrf,
            ..
        }
    ));

    // With allow_loopback_upstream = true, 127.0.0.1/localhost pass Stage 4a (WouldDeny
    // when unallowlisted in audit), while 169.254.1.1/0.0.0.0/fe80::1 remain hard-denied!
    let loopback_engine = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "loopback-audit"
version = "1.0.0"
mode = "audit"
[sandbox]
allow_loopback_upstream = true
"#,
    )
    .unwrap();
    for allowed_loopback in ["127.0.0.1", "localhost"] {
        let req = RequestMeta {
            transport: TransportMode::PatternB,
            method: HttpMethod::Get,
            host: allowed_loopback.to_owned(),
            port: Some(8080),
            path: "/".to_owned(),
            local_prefix: None,
            host_valid: true,
            route_id: None,
            traffic_class: TrafficClass::Unknown,
            endpoint_role: None,
            credential_slot: None,
            placeholder_valid: None,
            content_length: None,
        };
        assert!(matches!(
            loopback_engine.evaluate(&req, &audit).unwrap(),
            Decision::WouldDeny { .. }
        ));
    }
    for still_blocked in ["169.254.1.1", "0.0.0.0", "fe80::1"] {
        let req = RequestMeta {
            transport: TransportMode::PatternB,
            method: HttpMethod::Get,
            host: still_blocked.to_owned(),
            port: Some(80),
            path: "/".to_owned(),
            local_prefix: None,
            host_valid: true,
            route_id: None,
            traffic_class: TrafficClass::Unknown,
            endpoint_role: None,
            credential_slot: None,
            placeholder_valid: None,
            content_length: None,
        };
        assert!(matches!(
            loopback_engine.evaluate(&req, &audit).unwrap(),
            Decision::Deny {
                status_code: 403,
                ..
            }
        ));
    }
}

#[test]
fn rejects_file_credential_overlap_with_sandbox_and_encoded_matrix_traversal_and_bad_auth_scheme() {
    // 1. file:// credential overlapping sandbox extra_reads / extra_writes (exact, ancestor, ~ vs /Users)
    for (extra_field, extra_val, cred_src) in [
        ("extra_reads", "/opt/secrets", "file:///opt/secrets/api.key"),
        (
            "extra_writes",
            "/opt/secrets/api.key",
            "file:///opt/secrets/api.key",
        ),
        (
            "extra_reads",
            "/opt/secrets/api.key/sub",
            "file:///opt/secrets/api.key",
        ),
        (
            "extra_reads",
            "/Users/alice/.secrets",
            "file://~/.secrets/api.key",
        ),
    ] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "cred-file-overlap"
version = "1.0.0"
[sandbox]
{extra_field} = ["{extra_val}"]
[credentials]
api = {{ source = "{cred_src}", inject_header = "x-api-key" }}
"#
        );
        assert!(
            matches!(
                PolicyConfig::from_toml_str(&toml),
                Err(PolicyError::SafetyFloorViolation { ref rule, .. })
                    if rule == "safety-floor.credential-file"
            ),
            "expected credential-file overlap violation for {extra_field}={extra_val} vs {cred_src}"
        );
    }

    // 2. Non-tchar auth scheme tokens rejected
    for bad_scheme in ["Bearer,evil", "Bearer\"x", "Bearer\\x"] {
        let toml = format!(
            r#"
[policy]
schema_version = 1
id = "bad-scheme"
version = "1.0.0"
[credentials]
api = {{ source = "env://API_KEY", inject_header = "authorization", scheme = '{bad_scheme}' }}
"#
        );
        assert!(
            PolicyConfig::from_toml_str(&toml).is_err(),
            "auth scheme '{bad_scheme}' must be rejected"
        );
    }

    // 3. Percent-encoded matrix-parameter traversal rejected
    for bad_path in ["/v1/..%3b/admin", "/v1/.%3b/admin", "/v1/..%3Bfoo/admin"] {
        assert!(
            normalize_and_validate_request_path(bad_path).is_err(),
            "encoded matrix traversal '{bad_path}' must be rejected"
        );
    }
}

// ===========================================================================
// Round 3 Review Regression Tests (BLOCKER-1 & Non-Blocking #1..3)
// ===========================================================================

#[test]
fn rejects_local_nat64_siit_ipv4_compat_discard_benchmark_and_teredo_even_with_public_v4() {
    let audit_engine = CompiledPolicy::from_toml_str(
        r#"
[policy]
schema_version = 1
id = "r3-ipv6-floor"
version = "1.0.0"
mode = "audit"
"#,
    )
    .unwrap();
    let audit = state(PolicyMode::Audit);

    // Non-globally-reachable IPv6 prefixes whose low 32 bits form a public IPv4 (`1.1.1.1`)
    // MUST still be hard-rejected even when `allow_loopback = true`!
    for blocked in [
        "64:ff9b:1::1.1.1.1",
        "64:ff9b:1:2::1.1.1.1",
        "64:ff9b:1::127.0.0.1",
        "::ffff:0:1.1.1.1",
        "::1.1.1.1",
        "100::1",
        "2001:2::1",
        "2001:0:4136:e378:8000:63bf:feff:fefe", // Teredo
    ] {
        let ip = IpAddr::from_str(blocked).unwrap();
        assert!(
            matches!(
                validate_ip_safety_floor(ip, false),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "IPv6 '{blocked}' must be rejected (allow_loopback=false)"
        );
        assert!(
            matches!(
                validate_ip_safety_floor(ip, true),
                Err(PolicyError::SafetyFloorViolation { ref rule, .. })
                    if rule == "safety-floor.ip-range"
            ),
            "IPv6 '{blocked}' must be rejected with safety-floor.ip-range (allow_loopback=true)"
        );
        assert!(validate_and_canonicalize_policy_host(blocked, false).is_err());

        let req = RequestMeta {
            transport: TransportMode::PatternB,
            method: HttpMethod::Get,
            host: format!("[{blocked}]"),
            port: Some(443),
            path: "/".to_owned(),
            local_prefix: None,
            host_valid: true,
            route_id: None,
            traffic_class: TrafficClass::Unknown,
            endpoint_role: None,
            credential_slot: None,
            placeholder_valid: None,
            content_length: None,
        };
        assert!(
            matches!(
                audit_engine.evaluate(&req, &audit).unwrap(),
                Decision::Deny {
                    reason: DecisionReason::PolicyDenied,
                    status_code: 403,
                    ..
                }
            ),
            "IPv6 '{blocked}' must hard-deny in audit mode"
        );
    }

    // Standard dual-stack IPv4-mapped public IPv4 (`::ffff:1.1.1.1`) remains accepted;
    // `::ffff:127.0.0.1` accepted only when `allow_loopback = true`.
    let mapped_pub = IpAddr::from_str("::ffff:1.1.1.1").unwrap();
    assert!(validate_ip_safety_floor(mapped_pub, false).is_ok());
    let mapped_lo = IpAddr::from_str("::ffff:127.0.0.1").unwrap();
    assert!(validate_ip_safety_floor(mapped_lo, false).is_err());
    assert!(validate_ip_safety_floor(mapped_lo, true).is_ok());

    // RFC 8215 subnet `64:ff9b:1:1::169.254.169.254` and Teredo-obfuscated `169.254.169.254`
    // (`0xa9fe ^ 0xffff = 0x5601`) trigger MetadataSsrf!
    assert!(is_metadata_host("64:ff9b:1:1::169.254.169.254"));
    assert!(is_metadata_host("2001:0:4136:e378:8000:63bf:5601:5601"));

    // otel_endpoint rejects traversal / double-encoded path suffix
    assert!(
        PolicyConfig::from_toml_str(
            r#"
[policy]
schema_version = 1
id = "otel-bad-path"
version = "1.0.0"
[telemetry]
otel_endpoint = "https://otel.example.com/v1/../traces"
"#
        )
        .is_err()
    );
}

// ===========================================================================
// Round 4 Review Regression Tests (BLOCKER-1 & Non-Blocking #1)
// ===========================================================================

#[test]
fn off_host_6to4_and_nat64_are_never_treated_as_loopback_or_allowed_plaintext_http() {
    // True loopback addresses remain recognized as loopback.
    for true_lo in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let ip = IpAddr::from_str(true_lo).unwrap();
        assert!(is_loopback_ip(ip), "expected true loopback: {true_lo}");
        assert!(is_loopback_host(true_lo));
    }
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("sub.localhost"));
    assert!(parse_and_validate_origin("http://127.0.0.1:8080", true).is_ok());
    assert!(parse_and_validate_origin("http://[::1]:8080", true).is_ok());
    assert!(parse_and_validate_origin("http://[::ffff:127.0.0.1]:8080", true).is_ok());

    // Off-host transition/translation IPv6 prefixes embedding 127.0.0.1 must NEVER
    // be classified as loopback!
    for not_lo in [
        "2002:7f00:1::1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::127.0.0.1",
        "::ffff:0:127.0.0.1",
        "::127.0.0.1",
        "2001:0::80ff:fffe", // Teredo embedding 127.0.0.1 (0x7f00 ^ 0xffff = 0x80ff, 0x0001 ^ 0xffff = 0xfffe)
    ] {
        let ip = IpAddr::from_str(not_lo).unwrap();
        assert!(
            !is_loopback_ip(ip),
            "off-host transition IP '{not_lo}' must not be treated as loopback"
        );
        assert!(!is_loopback_host(not_lo));
        assert!(
            matches!(
                parse_and_validate_origin(&format!("http://[{not_lo}]"), true),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "plaintext http:// to '{not_lo}' must fail safety floor even with allow_loopback=true"
        );
    }

    // NAT64/6to4 embedding loopback/RFC1918 and deprecated 6to4 + additional IANA
    // non-globally-reachable ranges are always rejected even with allow_loopback=true.
    for blocked in [
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "2002:7f00:1::1",
        "2002:0a00:1::1",
        "2002:0101:0101::1",
        "0:1::1",
        "3fff::1",
        "192.88.99.1",
    ] {
        let ip = IpAddr::from_str(blocked).unwrap();
        assert!(
            matches!(
                validate_ip_safety_floor(ip, false),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "'{blocked}' must be blocked (allow_loopback=false)"
        );
        assert!(
            matches!(
                validate_ip_safety_floor(ip, true),
                Err(PolicyError::SafetyFloorViolation { .. })
            ),
            "'{blocked}' must be blocked (allow_loopback=true)"
        );
    }

    // Well-known NAT64 with a public IPv4 (`64:ff9b::1.1.1.1`) still passes HTTPS/public floor.
    let nat64_pub = IpAddr::from_str("64:ff9b::1.1.1.1").unwrap();
    assert!(validate_ip_safety_floor(nat64_pub, false).is_ok());
    assert!(parse_and_validate_origin("https://[64:ff9b::1.1.1.1]", false).is_ok());
    assert!(parse_and_validate_origin("http://[64:ff9b::1.1.1.1]", true).is_err());
}
