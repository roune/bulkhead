//! Deterministic dual canonical policy digests for safe `audit` -> `enforce`
//! promotion verification (RFC-006 §3.3).

use std::collections::BTreeMap;

use bulkhead_core::{PolicyDigests, PolicyError, Sha256Digest};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::schema::PolicyConfig;

/// Computes a lowercase SHA-256 [`Sha256Digest`] of arbitrary bytes.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> Sha256Digest {
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    Sha256Digest::from_bytes(hash)
}

/// Computes canonical normalized JSON bytes for `config` with recursively
/// sorted object keys.
///
/// When `include_mode` is `false`, `policy.mode` is omitted so flipping only
/// `audit` <-> `enforce` yields an identical `structural_digest`.
pub fn canonical_policy_json(
    config: &PolicyConfig,
    include_mode: bool,
) -> Result<String, PolicyError> {
    let mut value = serde_json::to_value(config).map_err(|err| {
        PolicyError::EvaluationFailed(format!("failed to serialize canonical policy JSON: {err}"))
    })?;

    if !include_mode {
        if let Value::Object(ref mut root) = value {
            if let Some(Value::Object(policy_obj)) = root.get_mut("policy") {
                policy_obj.remove("mode");
            }
        }
    }

    let sorted = sort_json_keys(value);
    serde_json::to_string(&sorted).map_err(|err| {
        PolicyError::EvaluationFailed(format!("failed to encode canonical policy JSON: {err}"))
    })
}

/// Computes `(policy_digest, structural_digest, raw_file_sha256)` for a
/// validated [`PolicyConfig`] and its raw source bytes (RFC-006 §3.3).
pub fn compute_policy_digests(
    config: &PolicyConfig,
    raw_bytes: &[u8],
) -> Result<PolicyDigests, PolicyError> {
    let full_json = canonical_policy_json(config, true)?;
    let structural_json = canonical_policy_json(config, false)?;

    Ok(PolicyDigests {
        policy_digest: sha256_digest(full_json.as_bytes()),
        structural_digest: sha256_digest(structural_json.as_bytes()),
        raw_file_sha256: sha256_digest(raw_bytes),
    })
}

fn sort_json_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, sort_json_keys(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_json_keys).collect()),
        other => other,
    }
}
