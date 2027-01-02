//! Structured block responses (RFC-006 §7.2).

use bulkhead_core::{
    BudgetDimension, BudgetScope, BudgetSummary, Decision, DecisionReason, ExhaustionMode,
    PolicyMode, TrafficClass, TripwireKind,
};
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};

use super::body::ProxyBody;

/// Everything needed to render one blocked response.
#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub(crate) status: u16,
    pub(crate) rule: String,
    pub(crate) reason: &'static str,
    pub(crate) message: String,
    pub(crate) class: TrafficClass,
    pub(crate) mode: PolicyMode,
    pub(crate) event_id: Option<u64>,
    pub(crate) budget: Option<BudgetBlock>,
    pub(crate) close: bool,
}

/// Budget-specific response details.
#[derive(Debug, Clone)]
pub(crate) struct BudgetBlock {
    pub(crate) scope: BudgetScope,
    pub(crate) retry_after_secs: Option<u32>,
    pub(crate) remaining: Option<String>,
}

pub(crate) const fn tripwire_reason(kind: TripwireKind) -> DecisionReason {
    match kind {
        TripwireKind::PlaceholderExfil => DecisionReason::TripwirePlaceholderExfil,
        TripwireKind::MetadataSsrf => DecisionReason::TripwireMetadataSsrf,
        TripwireKind::DeniedBurst => DecisionReason::TripwireDeniedBurst,
        TripwireKind::DnsAnomaly => DecisionReason::TripwireDnsAnomaly,
        TripwireKind::ForbiddenWrite => DecisionReason::TripwireForbiddenWrite,
    }
}

const fn scope_name(scope: BudgetScope) -> &'static str {
    match scope {
        BudgetScope::Global => "global",
        BudgetScope::Class(class) => class.as_str(),
    }
}

const fn dimension_name(dimension: BudgetDimension) -> &'static str {
    match dimension {
        BudgetDimension::Calls => "calls",
        BudgetDimension::InputTokens => "input_tokens",
        BudgetDimension::OutputTokens => "output_tokens",
        BudgetDimension::TotalTokens => "total_tokens",
        BudgetDimension::AutonomousMinutes => "autonomous_minutes",
        BudgetDimension::EgressBytes => "egress_bytes",
    }
}

/// Stable rule identifier for any decision (`X-Bulkhead-Rule`).
pub(crate) fn rule_id(decision: &Decision) -> String {
    match decision {
        Decision::Allow { rule_id, .. }
        | Decision::Deny { rule_id, .. }
        | Decision::WouldDeny { rule_id, .. }
        | Decision::Tripwire { rule_id, .. } => rule_id.clone(),
        Decision::BudgetExceeded {
            scope, dimension, ..
        }
        | Decision::WouldExceedBudget { scope, dimension } => {
            format!(
                "budget.{}.{}",
                scope_name(*scope),
                dimension_name(*dimension)
            )
        }
        Decision::RevokedMidStream { .. } => "session.revoked".to_owned(),
    }
}

/// Formats `X-Bulkhead-Budget-Remaining` for `scope`.
pub(crate) fn remaining(summary: &BudgetSummary, scope: BudgetScope) -> Option<String> {
    let get = |unit: &str| {
        summary
            .remaining
            .get(&format!("{}.{unit}", scope_name(scope)))
    };
    let mut parts = Vec::new();
    for (label, unit) in [
        ("calls", "calls"),
        ("tokens", "total_tokens"),
        ("input_tokens", "input_tokens"),
        ("output_tokens", "output_tokens"),
        ("egress_bytes", "egress_bytes"),
    ] {
        if let Some(value) = get(unit) {
            parts.push(format!("{label}={value}"));
        }
    }
    if let Some(ms) = get("autonomous_ms") {
        parts.push(format!("minutes={:.1}", *ms as f64 / 60_000.0));
    }
    (!parts.is_empty()).then(|| parts.join(";"))
}

impl Block {
    /// Describes a blocking `decision`.
    pub(crate) fn from_decision(
        decision: &Decision,
        class: TrafficClass,
        mode: PolicyMode,
    ) -> Self {
        let (status, reason, message, budget) = match decision {
            Decision::Deny {
                reason,
                status_code,
                ..
            } => (
                *status_code,
                *reason,
                "request blocked by Bulkhead policy".to_owned(),
                None,
            ),
            Decision::BudgetExceeded {
                scope, exhaustion, ..
            } => {
                let (status, reason, retry) = match exhaustion {
                    ExhaustionMode::SoftDeny403 => (403, DecisionReason::BudgetExceeded, None),
                    ExhaustionMode::SoftDeny429 { retry_after_secs } => {
                        (429, DecisionReason::BudgetExceeded, *retry_after_secs)
                    }
                    ExhaustionMode::HardStop => (403, DecisionReason::BudgetHardStop, None),
                };
                (
                    status,
                    reason,
                    "session budget exhausted".to_owned(),
                    Some(BudgetBlock {
                        scope: *scope,
                        retry_after_secs: retry,
                        remaining: None,
                    }),
                )
            }
            Decision::Tripwire { kind, detail, .. } => (
                403,
                tripwire_reason(*kind),
                format!("session terminated: {detail}"),
                None,
            ),
            Decision::Allow { .. }
            | Decision::WouldDeny { .. }
            | Decision::WouldExceedBudget { .. }
            | Decision::RevokedMidStream { .. } => (
                403,
                DecisionReason::SessionRevoked,
                "session revoked".to_owned(),
                None,
            ),
        };
        Self {
            status,
            rule: rule_id(decision),
            reason: reason.as_str(),
            message,
            class,
            mode,
            event_id: None,
            budget,
            close: false,
        }
    }

    /// Describes a failure that is not itself a policy decision.
    pub(crate) fn fault(
        status: u16,
        rule: &str,
        reason: &'static str,
        message: &str,
        class: TrafficClass,
        mode: PolicyMode,
    ) -> Self {
        Self {
            status,
            rule: rule.to_owned(),
            reason,
            message: message.to_owned(),
            class,
            mode,
            event_id: None,
            budget: None,
            close: false,
        }
    }

    /// Renders the response.
    pub(crate) fn into_response(self) -> Response<ProxyBody> {
        let body = serde_json::json!({
            "error": {
                "type": "bulkhead_blocked",
                "reason": self.reason,
                "rule": self.rule,
                "message": self.message,
                "event_id": self.event_id,
            }
        });
        let mut response = Response::new(ProxyBody::full(Bytes::from(body.to_string())));
        *response.status_mut() = StatusCode::from_u16(self.status).unwrap_or(StatusCode::FORBIDDEN);
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let mut set = |name: &'static str, value: &str| {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(HeaderName::from_static(name), value);
            }
        };
        set("x-bulkhead-rule", &self.rule);
        set("x-bulkhead-reason", self.reason);
        set("x-bulkhead-traffic-class", self.class.as_str());
        set(
            "x-bulkhead-mode",
            match self.mode {
                PolicyMode::Audit => "audit",
                PolicyMode::Enforce => "enforce",
            },
        );
        if let Some(id) = self.event_id {
            set("x-bulkhead-event-id", &id.to_string());
        }
        if let Some(budget) = &self.budget {
            set("x-bulkhead-budget-exhausted", "true");
            if let Some(remaining) = &budget.remaining {
                set("x-bulkhead-budget-remaining", remaining);
            }
            if let Some(secs) = budget.retry_after_secs {
                set("retry-after", &secs.to_string());
            }
        }
        if self.close {
            set("connection", "close");
        }
        response
    }
}
