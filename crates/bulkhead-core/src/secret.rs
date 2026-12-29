//! Zeroizing secret and placeholder wrappers that prevent accidental leakage.
//!
//! Real credentials and session placeholders are wrapped over
//! [`secrecy::SecretString`] (which zeroizes memory on drop), redact in both
//! `Debug` and `Display`, omit `Serialize` so they cannot enter audit logs or
//! summaries, and compare using constant-time equality via `subtle`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

pub use secrecy::{ExposeSecret, SecretString};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::id::{SessionId, encode_lower_hex_into, is_lower_hex_len};

/// Canonical prefix for Bulkhead v1 session placeholder tokens (RFC-004 §5).
pub const PLACEHOLDER_PREFIX: &str = "bk_ph_v1_";

/// Total byte length of a valid `bk_ph_v1_<8-hex>_<32-hex>` placeholder token.
pub const PLACEHOLDER_LEN: usize = PLACEHOLDER_PREFIX.len() + 8 + 1 + 32;

/// Validated logical credential slot name (e.g., `"anthropic"`, `"github"`).
///
/// Safe to log and serialize in audit records—identifies *which* credential
/// slot was used without ever exposing secret material.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialSlot(String);

impl CredentialSlot {
    /// Parses and validates a logical credential slot name (`[a-z0-9][a-z0-9_-]{0,63}`).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        let valid_len = (1..=64).contains(&bytes.len());
        let valid_first = bytes
            .first()
            .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'));
        let valid_rest = bytes
            .iter()
            .skip(1)
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if valid_len && valid_first && valid_rest {
            Ok(Self(s.to_owned()))
        } else {
            Err(CoreError::InvalidCredentialSlot(s.to_owned()))
        }
    }

    /// Returns the logical credential slot name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for CredentialSlot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CredentialSlot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Zeroizing wrapper for a real upstream credential value (or secret sandbox
/// environment entry such as a session placeholder or proxy auth URI).
///
/// Intentionally does **not** implement `Serialize`, `Deserialize`, or
/// `PartialEq`: callers must use [`SecretValue::ct_eq`] for comparisons and
/// [`SecretValue::expose`] only at the final outbound injection site.
pub struct SecretValue {
    inner: SecretString,
}

impl ZeroizeOnDrop for SecretValue {}

impl SecretValue {
    /// Wraps a raw secret string in zeroizing storage.
    ///
    /// Copies into an exact-capacity boxed slice and zeroizes `raw` when
    /// `raw.capacity() > raw.len()`, preventing `String::into_boxed_str()` from
    /// shrinking and freeing an unzeroized over-allocated heap buffer.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        let mut raw = raw.into();
        let inner = if raw.capacity() > raw.len() {
            let boxed = Box::<str>::from(raw.as_str());
            raw.zeroize();
            SecretString::from(boxed)
        } else {
            SecretString::from(raw)
        };
        Self { inner }
    }

    /// Wraps an existing [`secrecy::SecretString`].
    #[must_use]
    pub fn from_secret_string(inner: SecretString) -> Self {
        Self { inner }
    }

    /// Narrow auditable accessor for the underlying secret bytes.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.inner.expose_secret()
    }

    /// Constant-time comparison against a candidate string.
    ///
    /// Delegates to `subtle`'s `[u8]::ct_eq`, which is constant-time for
    /// equal-length byte slices and short-circuits on length mismatch (secret
    /// length is not hidden).
    #[must_use]
    pub fn ct_eq(&self, candidate: &str) -> bool {
        bool::from(self.expose().as_bytes().ct_eq(candidate.as_bytes()))
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.expose().len()
    }

    /// Returns `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }
}

impl From<SecretString> for SecretValue {
    fn from(value: SecretString) -> Self {
        Self::from_secret_string(value)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Zeroizing wrapper for a session-scoped placeholder token injected into the
/// untrusted sandbox environment.
///
/// Format invariant (RFC-004 §5):
/// `bk_ph_v1_<8-hex-session-id>_<32-hex-csprng>` (128 bits of entropy).
///
/// Intentionally does **not** implement `Serialize`, `Deserialize`, or
/// `PartialEq`.
pub struct PlaceholderToken {
    session_id: SessionId,
    inner: SecretString,
}

impl ZeroizeOnDrop for PlaceholderToken {}

impl PlaceholderToken {
    /// Mints a valid placeholder token from a [`SessionId`] and 128 bits of
    /// caller-supplied CSPRNG entropy.
    ///
    /// Encodes directly into an exact-capacity buffer and zeroizes the stack
    /// copy of `entropy` so no unzeroized hex residue is left on the heap.
    #[must_use]
    pub fn from_entropy(session_id: &SessionId, mut entropy: [u8; 16]) -> Self {
        let mut buf = String::with_capacity(PLACEHOLDER_LEN);
        buf.push_str(PLACEHOLDER_PREFIX);
        buf.push_str(session_id.as_str());
        buf.push('_');
        encode_lower_hex_into(&entropy, &mut buf);
        entropy.zeroize();
        debug_assert_eq!(buf.len(), PLACEHOLDER_LEN);
        debug_assert_eq!(buf.capacity(), PLACEHOLDER_LEN);
        Self {
            session_id: session_id.clone(),
            inner: SecretString::from(buf),
        }
    }

    /// Validates an existing placeholder string, copying into an exact-capacity
    /// zeroizing buffer and zeroizing `raw` unconditionally (avoiding
    /// unzeroized shrinkage reallocations if `raw` had excess capacity).
    pub fn parse(mut raw: String) -> Result<Self, CoreError> {
        let validation = validate_placeholder_str(&raw);
        match validation {
            Ok(session_id) => {
                let mut exact = String::with_capacity(PLACEHOLDER_LEN);
                exact.push_str(&raw);
                raw.zeroize();
                Ok(Self {
                    session_id,
                    inner: SecretString::from(exact),
                })
            }
            Err(reason) => {
                raw.zeroize();
                Err(CoreError::InvalidPlaceholderFormat(reason))
            }
        }
    }

    /// Returns the [`SessionId`] bound to this placeholder.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Narrow auditable accessor for injecting the placeholder into the sandbox
    /// environment or building the exfiltration canary matcher.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.inner.expose_secret()
    }

    /// Constant-time comparison against an inbound request header value.
    ///
    /// Constant-time for equal-length inputs (all valid placeholders share
    /// fixed length [`PLACEHOLDER_LEN`]); short-circuits on length mismatch.
    #[must_use]
    pub fn ct_eq(&self, candidate: &str) -> bool {
        bool::from(self.expose().as_bytes().ct_eq(candidate.as_bytes()))
    }

    /// Converts this placeholder into a [`SecretValue`] for injection into
    /// [`crate::RuntimeSpec::secret_env`] without leaving plaintext in an
    /// ordinary `String`.
    #[must_use]
    pub fn into_secret_value(self) -> SecretValue {
        SecretValue::from_secret_string(self.inner)
    }
}

fn validate_placeholder_str(s: &str) -> Result<SessionId, &'static str> {
    if s.len() != PLACEHOLDER_LEN {
        return Err("expected exact length 50 (bk_ph_v1_<8-hex>_<32-hex>)");
    }
    let Some(rest) = s.strip_prefix(PLACEHOLDER_PREFIX) else {
        return Err("missing bk_ph_v1_ prefix");
    };
    let Some((session_part, random_part)) = rest.split_once('_') else {
        return Err("missing session/entropy separator");
    };
    let session_id = SessionId::parse(session_part)
        .map_err(|_| "session segment must be 8 lowercase hex chars")?;
    if !is_lower_hex_len(random_part, 32) {
        return Err("entropy segment must be 32 lowercase hex chars");
    }
    Ok(session_id)
}

impl fmt::Debug for PlaceholderToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_PLACEHOLDER]")
    }
}

impl fmt::Display for PlaceholderToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_PLACEHOLDER]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_value_redacts_debug_and_display() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretValue>();
        assert_zeroize_on_drop::<PlaceholderToken>();

        let raw = "sk-ant-live-super-secret-value-9999";
        let mut oversized = String::with_capacity(256);
        oversized.push_str(raw);
        let secret = SecretValue::new(oversized);

        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret:#?}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains(raw));
        assert!(!format!("{secret}").contains(raw));

        assert!(secret.ct_eq(raw));
        assert!(!secret.ct_eq("sk-ant-live-super-secret-value-0000"));
        assert_eq!(secret.len(), raw.len());
        assert!(!secret.is_empty());
    }

    #[test]
    fn placeholder_from_entropy_format_and_redaction() {
        let session = SessionId::from_bytes([0xde, 0xad, 0xbe, 0xef]);
        let entropy = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let token = PlaceholderToken::from_entropy(&session, entropy);
        let expected = "bk_ph_v1_deadbeef_00112233445566778899aabbccddeeff";

        assert_eq!(token.expose(), expected);
        assert_eq!(token.session_id(), &session);
        assert!(token.ct_eq(expected));
        assert!(!token.ct_eq("bk_ph_v1_deadbeef_00112233445566778899aabbccddee00"));

        assert_eq!(format!("{token}"), "[REDACTED_PLACEHOLDER]");
        assert_eq!(format!("{token:?}"), "[REDACTED_PLACEHOLDER]");
        assert_eq!(format!("{token:#?}"), "[REDACTED_PLACEHOLDER]");
        assert!(!format!("{token:?}").contains("deadbeef"));
        assert!(!format!("{token:?}").contains("00112233"));

        // Exercise oversized input String capacity path as well.
        let mut oversized = String::with_capacity(256);
        oversized.push_str(expected);
        let reparsed = PlaceholderToken::parse(oversized).unwrap();
        assert!(reparsed.ct_eq(expected));
        assert_eq!(reparsed.session_id(), &session);

        let as_secret = reparsed.into_secret_value();
        assert_eq!(format!("{as_secret:?}"), "[REDACTED]");
        assert!(as_secret.ct_eq(expected));
    }

    #[test]
    fn placeholder_parse_rejects_malformed_without_leaking_input() {
        let bad_cases = [
            "sk_live_secret_token_never_leak_this_12345678901234",
            "bk_ph_v1_DEADBEEF_00112233445566778899aabbccddeeff",
            "bk_ph_v1_deadbeef_00112233445566778899aabbccddeefg",
            "bk_ph_v1_deadbeef_short",
            "bk_ph_v1_deadbeef-00112233445566778899aabbccddeeff",
            "bk_ph_v2_deadbeef_00112233445566778899aabbccddeeff",
        ];

        for bad in bad_cases {
            let err = PlaceholderToken::parse(bad.to_owned()).unwrap_err();
            let rendered = format!("{err} / {err:?}");
            assert!(!rendered.contains("sk_live_secret"));
            assert!(!rendered.contains("DEADBEEF"));
            assert!(!rendered.contains("00112233"));
        }
    }

    #[test]
    fn credential_slot_validation_and_serde() {
        let slot = CredentialSlot::parse("github_git-ro").unwrap();
        assert_eq!(slot.as_str(), "github_git-ro");
        let json = serde_json::to_string(&slot).unwrap();
        assert_eq!(json, "\"github_git-ro\"");
        let back: CredentialSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, slot);

        assert!(CredentialSlot::parse("").is_err());
        assert!(CredentialSlot::parse("UPPER").is_err());
        assert!(CredentialSlot::parse("-leading-dash").is_err());
        assert!(serde_json::from_str::<CredentialSlot>("\"bad slot\"").is_err());
    }
}
