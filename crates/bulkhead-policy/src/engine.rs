//! Built-in declarative [`PolicyEngine`] implementation supporting `audit`
//! (shadow) and `enforce` modes while unconditionally enforcing hard safety
//! floors (RFC-004 §2, §5; RFC-006 §3.2).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;

use bulkhead_core::{
    CredentialSlot, Decision, DecisionReason, HttpMethod, PolicyDigests, PolicyEngine, PolicyError,
    PolicyIdentity, PolicyMode, RequestMeta, SessionState, TransportMode, TripwireKind,
};

use crate::budget::BudgetManager;
use crate::digest::compute_policy_digests;
use crate::path::{PathError, normalize_and_validate_request_path, validate_local_prefix};
use crate::safety::{
    canonicalize_request_host, is_loopback_host, is_metadata_host, validate_ip_safety_floor,
};
use crate::schema::{
    CredentialTargetBinding, LargeBodyAction, PolicyConfig, RouteConfig, RouteTarget,
};

#[derive(Debug, Clone)]
struct PatternATargetMeta {
    origin_host: String,
    origin_port: u16,
    credential: Option<CredentialSlot>,
}

/// Compiled, immutable declarative policy implementing [`PolicyEngine`].
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    config: PolicyConfig,
    identity: PolicyIdentity,
    pattern_a_targets: BTreeMap<String, PatternATargetMeta>,
    pattern_b_hosts: BTreeSet<String>,
    passthrough_hosts: BTreeSet<String>,
    pattern_b_host_slots: BTreeMap<String, Vec<CredentialSlot>>,
    pattern_b_host_all_require_placeholder: BTreeSet<String>,
}

impl CompiledPolicy {
    /// Parses, validates, compiles, and digests a `bulkhead.toml` policy string.
    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        Self::from_toml_bytes(input.as_bytes())
    }

    /// Parses, validates, compiles, and digests raw `bulkhead.toml` bytes.
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let config = PolicyConfig::from_toml_bytes(bytes)?;
        Self::from_config(config, bytes)
    }

    /// Compiles an already-validated [`PolicyConfig`] alongside its raw source
    /// bytes for `raw_file_sha256` calculation.
    pub fn from_config(config: PolicyConfig, raw_bytes: &[u8]) -> Result<Self, PolicyError> {
        let digests = compute_policy_digests(&config, raw_bytes)?;
        let identity = PolicyIdentity {
            id: config.policy.id.clone(),
            version: config.policy.version.clone(),
            mode: config.policy.mode,
            digests,
        };

        let mut pattern_a_targets = BTreeMap::new();
        let mut pattern_b_hosts = BTreeSet::new();
        let mut passthrough_hosts = BTreeSet::new();
        let mut pattern_b_host_slots: BTreeMap<String, Vec<CredentialSlot>> = BTreeMap::new();
        let mut pattern_b_host_all_require: BTreeMap<String, bool> = BTreeMap::new();

        for route in &config.routes {
            match (&route.transport, &route.target) {
                (
                    TransportMode::PatternA,
                    RouteTarget::PatternA {
                        local_prefix,
                        origin_host,
                        origin_port,
                        ..
                    },
                ) => {
                    pattern_a_targets
                        .entry(local_prefix.clone())
                        .or_insert_with(|| PatternATargetMeta {
                            origin_host: origin_host.clone(),
                            origin_port: *origin_port,
                            credential: route.credential.clone(),
                        });
                }
                (TransportMode::PatternB, RouteTarget::Host { host }) => {
                    pattern_b_hosts.insert(host.clone());
                    let route_requires_ph = route
                        .credential
                        .as_ref()
                        .and_then(|slot| config.credentials.get(slot))
                        .is_some_and(|cred| cred.require_placeholder);
                    pattern_b_host_all_require
                        .entry(host.clone())
                        .and_modify(|all_req| *all_req = *all_req && route_requires_ph)
                        .or_insert(route_requires_ph);
                    if let Some(ref slot) = route.credential {
                        let slots = pattern_b_host_slots.entry(host.clone()).or_default();
                        if !slots.contains(slot) {
                            slots.push(slot.clone());
                        }
                    }
                }
                (TransportMode::Passthrough, RouteTarget::Host { host }) => {
                    passthrough_hosts.insert(host.clone());
                }
                _ => {}
            }
        }

        let pattern_b_host_all_require_placeholder: BTreeSet<String> = pattern_b_host_all_require
            .into_iter()
            .filter_map(|(host, all_req)| all_req.then_some(host))
            .collect();

        Ok(Self {
            config,
            identity,
            pattern_a_targets,
            pattern_b_hosts,
            passthrough_hosts,
            pattern_b_host_slots,
            pattern_b_host_all_require_placeholder,
        })
    }

    /// Returns the normalized declarative [`PolicyConfig`].
    #[must_use]
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Returns the canonical dual promotion digests (`policy_digest`,
    /// `structural_digest`, and `raw_file_sha256`).
    #[must_use]
    pub fn digests(&self) -> &PolicyDigests {
        &self.identity.digests
    }

    /// Instantiates a fresh multi-dimensional [`BudgetManager`] configured
    /// from this policy's `[budgets]` and `[accounting]` sections.
    #[must_use]
    pub fn budget_manager(&self) -> BudgetManager {
        BudgetManager::new(self.config.budgets.clone(), self.config.accounting.clone())
    }

    /// Pure Pre-Stage-3 route classification lookup for broker callers.
    ///
    /// Normalizes and validates `raw_path` (fail-closed) before matching.
    pub fn classify_route(
        &self,
        transport: TransportMode,
        raw_host: &str,
        port: Option<u16>,
        local_prefix: Option<&str>,
        method: &HttpMethod,
        raw_path: &str,
    ) -> Result<Option<&RouteConfig>, PathError> {
        let normalized_path = normalize_and_validate_request_path(raw_path)?;
        let Ok(canonical_host) = canonicalize_request_host(raw_host) else {
            return Ok(None);
        };
        let normalized_prefix = match local_prefix {
            Some(p) => match validate_local_prefix(p) {
                Ok(np) => Some(np),
                Err(_) => return Ok(None),
            },
            None => None,
        };
        Ok(self.find_matching_route(
            transport,
            &canonical_host,
            port,
            normalized_prefix.as_deref(),
            method,
            &normalized_path,
        ))
    }

    /// Explicitly verifies that presenting `presented_slot`'s session
    /// placeholder on `req` satisfies Stage 3 host/prefix binding invariants
    /// (active in both `audit` and `enforce` modes).
    pub fn verify_placeholder_binding(
        &self,
        presented_slot: &CredentialSlot,
        req: &RequestMeta,
    ) -> Result<(), Decision> {
        if !req.host_valid {
            return Err(Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: format!(
                    "placeholder for slot '{presented_slot}' presented on request with invalid host/authority"
                ),
            });
        }

        let Some(binding) = self.config.credential_bindings.get(presented_slot) else {
            return Err(Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: format!(
                    "placeholder for unbound or unknown slot '{presented_slot}' cannot be sent upstream"
                ),
            });
        };

        let Ok(canonical_host) = canonicalize_request_host(&req.host) else {
            return Err(Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: format!(
                    "placeholder for slot '{presented_slot}' presented on malformed host"
                ),
            });
        };

        let matches_binding = match binding {
            CredentialTargetBinding::PatternA {
                origin_host,
                origin_port,
                local_prefix,
                ..
            } => {
                let prefix_matches = req
                    .local_prefix
                    .as_deref()
                    .and_then(|p| validate_local_prefix(p).ok())
                    .is_some_and(|p| p == *local_prefix);
                let port_matches = req.port.is_none_or(|p| p == *origin_port);
                req.transport == TransportMode::PatternA
                    && canonical_host == *origin_host
                    && port_matches
                    && prefix_matches
            }
            CredentialTargetBinding::PatternB { host } => {
                req.transport == TransportMode::PatternB && canonical_host == *host
            }
        };

        if matches_binding {
            Ok(())
        } else {
            Err(Decision::Tripwire {
                kind: TripwireKind::PlaceholderExfil,
                rule_id: "safety-floor.placeholder".to_owned(),
                detail: format!(
                    "placeholder for slot '{presented_slot}' sent to unapproved target '{canonical_host}'"
                ),
            })
        }
    }

    fn find_matching_route(
        &self,
        transport: TransportMode,
        canonical_host: &str,
        port: Option<u16>,
        local_prefix: Option<&str>,
        method: &HttpMethod,
        normalized_path: &str,
    ) -> Option<&RouteConfig> {
        self.config.routes.iter().find(|route| {
            if route.transport != transport {
                return false;
            }
            let target_matches = match &route.target {
                RouteTarget::PatternA {
                    local_prefix: lp,
                    origin_host,
                    origin_port,
                    ..
                } => {
                    local_prefix == Some(lp.as_str())
                        && canonical_host == origin_host
                        && port.is_none_or(|p| p == *origin_port)
                }
                RouteTarget::Host { host } => canonical_host == host,
            };
            if !target_matches {
                return false;
            }
            if !route.match_rule.methods.contains(method) {
                return false;
            }
            route
                .match_rule
                .compiled_paths
                .iter()
                .any(|glob| glob.matches_normalized(normalized_path))
        })
    }

    fn target_allows_any_route(&self, transport: TransportMode, canonical_host: &str) -> bool {
        match transport {
            TransportMode::PatternA => true,
            TransportMode::PatternB => self.pattern_b_hosts.contains(canonical_host),
            TransportMode::Passthrough => self.passthrough_hosts.contains(canonical_host),
        }
    }

    fn pattern_b_host_requires_placeholder(&self, canonical_host: &str) -> bool {
        self.pattern_b_host_slots
            .get(canonical_host)
            .is_some_and(|slots| {
                slots.iter().any(|slot| {
                    self.config
                        .credentials
                        .get(slot)
                        .is_some_and(|cred| cred.require_placeholder)
                })
            })
    }
}

impl PolicyEngine for CompiledPolicy {
    fn identity(&self) -> &PolicyIdentity {
        &self.identity
    }

    fn evaluate(&self, req: &RequestMeta, state: &SessionState) -> Result<Decision, PolicyError> {
        // Stage 1: Session already revoked (enforced in both audit & enforce).
        if state.revoked {
            return Ok(Decision::Deny {
                rule_id: "session.revoked".to_owned(),
                reason: DecisionReason::SessionRevoked,
                status_code: 403,
            });
        }

        // Stage 3a: Non-overridable cloud metadata SSRF floor (active in both
        // audit and enforce, strictly before policy deny).
        if is_metadata_host(&req.host) {
            return Ok(Decision::Tripwire {
                kind: TripwireKind::MetadataSsrf,
                rule_id: "safety-floor.metadata".to_owned(),
                detail: format!(
                    "request targeted blocked cloud metadata endpoint '{}'",
                    req.host
                ),
            });
        }

        // Stage 3b: Non-overridable placeholder host-binding floor (active in
        // both audit and enforce, strictly before policy deny).
        if let Some(ref presented_slot) = req.credential_slot {
            // If a valid placeholder was presented (or slot was supplied without
            // placeholder_valid == Some(false)), verify strict binding to this target.
            if req.placeholder_valid != Some(false) {
                if let Err(tripwire) = self.verify_placeholder_binding(presented_slot, req) {
                    return Ok(tripwire);
                }
            }
        }

        // Stage 4a: Host/authority validity floor (hard-rejected even in audit).
        if !req.host_valid {
            return Ok(Decision::Deny {
                rule_id: "safety-floor.host-authority".to_owned(),
                reason: DecisionReason::InvalidHostAuthority,
                status_code: 400,
            });
        }
        let Ok(canonical_host) = canonicalize_request_host(&req.host) else {
            return Ok(Decision::Deny {
                rule_id: "safety-floor.host-authority".to_owned(),
                reason: DecisionReason::InvalidHostAuthority,
                status_code: 400,
            });
        };

        // Stage 4a.2: Non-overridable non-public IP / loopback safety floor
        // (active even in `mode = "audit"` per RFC-006 §3.2 #2).
        let allow_loopback = self.config.sandbox.allow_loopback_upstream;
        if let Ok(ip) = IpAddr::from_str(&canonical_host) {
            if let Err(err) = validate_ip_safety_floor(ip, allow_loopback) {
                let rule_id = match err {
                    PolicyError::SafetyFloorViolation { rule, .. } => rule,
                    _ => "safety-floor.ip-range".to_owned(),
                };
                return Ok(Decision::Deny {
                    rule_id,
                    reason: DecisionReason::PolicyDenied,
                    status_code: 403,
                });
            }
        } else if !allow_loopback && is_loopback_host(&canonical_host) {
            return Ok(Decision::Deny {
                rule_id: "safety-floor.loopback".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 403,
            });
        }

        // Stage 4b: Fail-closed request path normalization & traversal defense
        // (hard-rejected even in audit so traversal/encoding bypasses never shadow-pass).
        let Ok(normalized_path) = normalize_and_validate_request_path(&req.path) else {
            return Ok(Decision::Deny {
                rule_id: "safety-floor.path".to_owned(),
                reason: DecisionReason::PolicyDenied,
                status_code: 400,
            });
        };

        // Stage 4c: Pattern A prefix resolution & origin consistency (hard-rejected
        // even in audit because unmatched prefixes have no upstream origin).
        let normalized_prefix = if req.transport == TransportMode::PatternA {
            let Some(raw_prefix) = req.local_prefix.as_deref() else {
                return Ok(Decision::Deny {
                    rule_id: "default-deny-prefix".to_owned(),
                    reason: DecisionReason::UnmatchedPrefix,
                    status_code: 404,
                });
            };
            let Ok(prefix) = validate_local_prefix(raw_prefix) else {
                return Ok(Decision::Deny {
                    rule_id: "default-deny-prefix".to_owned(),
                    reason: DecisionReason::UnmatchedPrefix,
                    status_code: 404,
                });
            };
            let Some(target_meta) = self.pattern_a_targets.get(&prefix) else {
                return Ok(Decision::Deny {
                    rule_id: "default-deny-prefix".to_owned(),
                    reason: DecisionReason::UnmatchedPrefix,
                    status_code: 404,
                });
            };
            if canonical_host != target_meta.origin_host
                || !req.port.is_none_or(|p| p == target_meta.origin_port)
            {
                return Ok(Decision::Deny {
                    rule_id: "safety-floor.host-authority".to_owned(),
                    reason: DecisionReason::InvalidHostAuthority,
                    status_code: 400,
                });
            }
            Some(prefix)
        } else {
            None
        };

        // Stage 4d: Route match evaluation.
        if let Some(route) = self.find_matching_route(
            req.transport,
            &canonical_host,
            req.port,
            normalized_prefix.as_deref(),
            &req.method,
            &normalized_path,
        ) {
            // Route-level cross-slot and uncredentialed-route placeholder check
            // (prevents presenting slot A's placeholder on a same-host route bound
            // to slot B or on an uncredentialed route).
            if let Some(ref presented) = req.credential_slot {
                if req.placeholder_valid != Some(false)
                    && route.credential.as_ref() != Some(presented)
                {
                    return Ok(Decision::Tripwire {
                        kind: TripwireKind::PlaceholderExfil,
                        rule_id: "safety-floor.placeholder".to_owned(),
                        detail: format!(
                            "placeholder for slot '{presented}' is not bound to matched route '{}'",
                            route.id
                        ),
                    });
                }
            }

            if let Some(ref slot) = route.credential {
                if let Some(cred) = self.config.credentials.get(slot) {
                    if cred.require_placeholder
                        && (req.placeholder_valid != Some(true)
                            || req.credential_slot.as_ref() != Some(slot))
                    {
                        return Ok(Decision::Deny {
                            rule_id: route.id.clone(),
                            reason: DecisionReason::MissingPlaceholder,
                            status_code: 401,
                        });
                    }
                }
            }

            if route.large_body == LargeBodyAction::Reject413
                && req
                    .content_length
                    .is_some_and(|len| len > self.config.accounting.max_buffered_scan_bytes)
            {
                return Ok(Decision::Deny {
                    rule_id: route.id.clone(),
                    reason: DecisionReason::RequestBodyTooLarge,
                    status_code: 413,
                });
            }

            return Ok(Decision::Allow {
                rule_id: route.id.clone(),
                traffic_class: route.match_rule.class,
            });
        }

        // Unmatched route: check mandatory placeholder auth on credentialed targets
        // before shadow-forwarding in `audit` mode (RFC-004 §2 #2, #5; RFC-006 §3.2 #3).
        if let Some(ref prefix) = normalized_prefix {
            if let Some(target_meta) = self.pattern_a_targets.get(prefix) {
                if let Some(ref slot) = target_meta.credential {
                    if self
                        .config
                        .credentials
                        .get(slot)
                        .is_some_and(|c| c.require_placeholder)
                        && (req.placeholder_valid != Some(true)
                            || req.credential_slot.as_ref() != Some(slot))
                    {
                        return Ok(Decision::Deny {
                            rule_id: "default-deny-route".to_owned(),
                            reason: DecisionReason::MissingPlaceholder,
                            status_code: 401,
                        });
                    }
                }
            }
        } else if req.transport == TransportMode::PatternB {
            let all_require = self
                .pattern_b_host_all_require_placeholder
                .contains(&canonical_host);
            let any_requires = self.pattern_b_host_requires_placeholder(&canonical_host);
            let valid_for_host_slot = req.placeholder_valid == Some(true)
                && req.credential_slot.as_ref().is_some_and(|slot| {
                    self.pattern_b_host_slots
                        .get(&canonical_host)
                        .is_some_and(|slots| slots.contains(slot))
                });
            if (all_require && !valid_for_host_slot)
                || (any_requires && req.placeholder_valid == Some(false))
            {
                return Ok(Decision::Deny {
                    rule_id: "default-deny-route".to_owned(),
                    reason: DecisionReason::MissingPlaceholder,
                    status_code: 401,
                });
            }
        }

        let rule_id = if self.target_allows_any_route(req.transport, &canonical_host) {
            "default-deny-route".to_owned()
        } else {
            "default-deny-egress".to_owned()
        };

        // Effective session mode (`state.mode`) takes precedence over policy default.
        match state.mode {
            PolicyMode::Audit => Ok(Decision::WouldDeny {
                rule_id,
                reason: DecisionReason::PolicyDenied,
            }),
            PolicyMode::Enforce => Ok(Decision::Deny {
                rule_id,
                reason: DecisionReason::PolicyDenied,
                status_code: 403,
            }),
        }
    }
}
