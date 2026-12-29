//! Validated session, run, policy, and digest identifiers.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Appends lowercase hexadecimal encoding of `bytes` directly into `out`
/// without intermediate heap allocations.
pub(crate) fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        out.push(LOWER_HEX[(b >> 4) as usize] as char);
        out.push(LOWER_HEX[(b & 0x0f) as usize] as char);
    }
}

/// Encodes a byte slice into lowercase hexadecimal without external crates.
pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    encode_lower_hex_into(bytes, &mut out);
    out
}

/// Returns `true` if `s` has exact byte length `expected_len` and contains only
/// lowercase ASCII hexadecimal characters (`0-9`, `a-f`).
pub(crate) fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Validated 8-character lowercase hexadecimal session identifier (`a1b2c3d4`).
///
/// Embedded in placeholder tokens (`bk_ph_v1_<session_id>_<random>`) and
/// [`RunId`] values (`<YYYYMMDDTHHMMSSZ>-<session_id>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Constructs a [`SessionId`] deterministically from 4 random bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 4]) -> Self {
        Self(encode_lower_hex(&bytes))
    }

    /// Parses and validates an 8-character lowercase hexadecimal session ID.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        if is_lower_hex_len(s, 8) {
            Ok(Self(s.to_owned()))
        } else {
            Err(CoreError::InvalidSessionId(s.to_owned()))
        }
    }

    /// Returns the canonical 8-character lowercase hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated run identifier formatted as `<YYYYMMDDTHHMMSSZ>-<8-hex-session-id>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunId(String);

impl RunId {
    /// Constructs a [`RunId`] from a compact UTC timestamp (`YYYYMMDDTHHMMSSZ`)
    /// and a validated [`SessionId`].
    pub fn new(utc_compact_timestamp: &str, session_id: &SessionId) -> Result<Self, CoreError> {
        let candidate = format!("{utc_compact_timestamp}-{session_id}");
        Self::parse(candidate)
    }

    /// Parses and validates `<YYYYMMDDTHHMMSSZ>-<8-hex-session-id>`.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        if bytes.len() != 25 || bytes[8] != b'T' || bytes[15] != b'Z' || bytes[16] != b'-' {
            return Err(CoreError::InvalidRunId(s.to_owned()));
        }
        let date_ok = bytes[0..8].iter().all(u8::is_ascii_digit);
        let time_ok = bytes[9..15].iter().all(u8::is_ascii_digit);
        if !date_ok || !time_ok || !is_lower_hex_len(&s[17..25], 8) {
            return Err(CoreError::InvalidRunId(s.to_owned()));
        }
        let year: u16 = s[0..4]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let month: u8 = s[4..6]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let day: u8 = s[6..8]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let hour: u8 = s[9..11]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let minute: u8 = s[11..13]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let second: u8 = s[13..15]
            .parse()
            .map_err(|_| CoreError::InvalidRunId(s.to_owned()))?;
        let max_day = days_in_month(year, month);
        if max_day == 0 || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 60 {
            return Err(CoreError::InvalidRunId(s.to_owned()));
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the full run identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the compact UTC timestamp prefix (`YYYYMMDDTHHMMSSZ`).
    #[must_use]
    pub fn timestamp(&self) -> &str {
        &self.0[..16]
    }

    /// Extracts the validated [`SessionId`] suffix.
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        SessionId(self.0[17..25].to_owned())
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RunId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RunId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated policy slug matching `[a-z0-9][a-z0-9_-]{1,63}` (RFC-006 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyId(String);

impl PolicyId {
    /// Parses and validates a policy identifier slug.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        let valid_len = (2..=64).contains(&bytes.len());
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
            Err(CoreError::InvalidPolicyId(s.to_owned()))
        }
    }

    /// Returns the validated policy slug string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PolicyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PolicyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated non-empty printable ASCII policy version string (e.g., `"0.1.0"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyVersion(String);

impl PolicyVersion {
    /// Parses and validates a policy version (`1..=64` printable non-whitespace
    /// ASCII bytes `0x21..=0x7e`).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        let valid_len = (1..=64).contains(&bytes.len());
        let valid_chars = bytes.iter().all(|b| (0x21..=0x7e).contains(b));
        if valid_len && valid_chars {
            Ok(Self(s.to_owned()))
        } else {
            Err(CoreError::InvalidPolicyVersion(s.to_owned()))
        }
    }

    /// Returns the validated policy version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PolicyVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PolicyVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated 64-character lowercase hexadecimal SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Canonical `prev_hash` for audit sequence number `1` (`"0".repeat(64)`).
    pub const GENESIS_PREV_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    /// Returns the all-zero genesis previous hash used by audit entry `seq = 1`.
    #[must_use]
    pub fn genesis() -> Self {
        Self(Self::GENESIS_PREV_HASH.to_owned())
    }

    /// Constructs a [`Sha256Digest`] from raw 32-byte SHA-256 output.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(encode_lower_hex(&bytes))
    }

    /// Parses and validates a 64-character lowercase hex SHA-256 digest.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        if is_lower_hex_len(s, 64) {
            Ok(Self(s.to_owned()))
        } else {
            Err(CoreError::InvalidSha256Digest(s.to_owned()))
        }
    }

    /// Returns the 64-character lowercase hex representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Policy enforcement mode.
///
/// Defaults to [`PolicyMode::Enforce`] (fail-closed per RFC-006 §3.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Shadow rollout mode: records `WouldDeny` / `WouldExceedBudget` while
    /// keeping hard safety floors enforced.
    Audit,
    /// Full enforcement mode.
    #[default]
    Enforce,
}

impl PolicyMode {
    /// Stable lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Dual canonical digests proving clean `audit` -> `enforce` promotion integrity
/// (RFC-006 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDigests {
    /// SHA-256 of canonical normalized `PolicyConfig` JSON including `mode`.
    pub policy_digest: Sha256Digest,
    /// SHA-256 of canonical normalized `PolicyConfig` JSON excluding `mode`.
    pub structural_digest: Sha256Digest,
    /// SHA-256 of the raw policy file bytes loaded from disk.
    pub raw_file_sha256: Sha256Digest,
}

impl PolicyDigests {
    /// Returns `true` when two policy snapshots share identical rules and
    /// budgets regardless of `policy.mode`.
    #[must_use]
    pub fn matches_structure(&self, other: &Self) -> bool {
        self.structural_digest == other.structural_digest
    }
}

/// Canonical identity of an active policy recorded in audit genesis and run
/// summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyIdentity {
    /// Policy slug identifier.
    pub id: PolicyId,
    /// Validated policy version string (e.g. `"0.1.0"`).
    pub version: PolicyVersion,
    /// Active enforcement mode.
    pub mode: PolicyMode,
    /// Canonical policy and structural digests.
    pub digests: PolicyDigests,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_from_bytes_and_parse() {
        let id = SessionId::from_bytes([0xa1, 0xb2, 0xc3, 0xd4]);
        assert_eq!(id.as_str(), "a1b2c3d4");
        assert_eq!(SessionId::parse("a1b2c3d4").unwrap(), id);

        assert!(SessionId::parse("A1B2C3D4").is_err());
        assert!(SessionId::parse("a1b2c3").is_err());
        assert!(SessionId::parse("a1b2c3d4ff").is_err());
        assert!(SessionId::parse("a1b2c3dg").is_err());
    }

    #[test]
    fn run_id_round_trip_and_calendar_validation() {
        let sid = SessionId::parse("a1b2c3d4").unwrap();
        let run = RunId::new("20261227T030345Z", &sid).unwrap();
        assert_eq!(run.as_str(), "20261227T030345Z-a1b2c3d4");
        assert_eq!(run.timestamp(), "20261227T030345Z");
        assert_eq!(run.session_id(), sid);

        // Leap day valid on leap year, rejected on non-leap year.
        assert!(RunId::parse("20240229T120000Z-a1b2c3d4").is_ok());
        assert!(RunId::parse("20250229T120000Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20260231T000000Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20260431T000000Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20260100T000000Z-a1b2c3d4").is_err());

        assert!(RunId::parse("20261327T030345Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20261227T240345Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20261227-030345Z-a1b2c3d4").is_err());
        assert!(RunId::parse("20261227T030345Z-A1B2C3D4").is_err());
    }

    #[test]
    fn policy_id_version_and_mode_invariants() {
        assert_eq!(PolicyMode::default(), PolicyMode::Enforce);
        assert_eq!(
            serde_json::to_string(&PolicyMode::Audit).unwrap(),
            "\"audit\""
        );
        assert_eq!(
            serde_json::to_string(&PolicyMode::Enforce).unwrap(),
            "\"enforce\""
        );

        assert!(PolicyId::parse("eng-dev-ro-scm").is_ok());
        assert!(PolicyId::parse("ab").is_ok());
        assert!(PolicyId::parse("a").is_err());
        assert!(PolicyId::parse("-bad").is_err());
        assert!(PolicyId::parse("BadUpper").is_err());
        assert!(PolicyId::parse("a".repeat(65)).is_err());

        let v = PolicyVersion::parse("0.1.0-rc.1").unwrap();
        assert_eq!(v.as_str(), "0.1.0-rc.1");
        assert!(PolicyVersion::parse("").is_err());
        assert!(PolicyVersion::parse("0.1.0\n").is_err());
        assert!(PolicyVersion::parse("0.1 0").is_err());
        assert!(serde_json::from_str::<PolicyVersion>("\"\"").is_err());
    }

    #[test]
    fn sha256_digest_validation_and_serde() {
        let g = Sha256Digest::genesis();
        assert_eq!(g.as_str().len(), 64);
        assert!(g.as_str().bytes().all(|b| b == b'0'));

        let from_bytes = Sha256Digest::from_bytes([0xab; 32]);
        let json = serde_json::to_string(&from_bytes).unwrap();
        let parsed: Sha256Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, from_bytes);

        assert!(serde_json::from_str::<Sha256Digest>("\"not-a-digest\"").is_err());
        assert!(serde_json::from_str::<SessionId>("\"INVALID!\"").is_err());
    }

    #[test]
    fn policy_digests_structure_match() {
        let s = Sha256Digest::from_bytes([0x11; 32]);
        let a = PolicyDigests {
            policy_digest: Sha256Digest::from_bytes([0xaa; 32]),
            structural_digest: s.clone(),
            raw_file_sha256: Sha256Digest::from_bytes([0x01; 32]),
        };
        let b = PolicyDigests {
            policy_digest: Sha256Digest::from_bytes([0xbb; 32]),
            structural_digest: s,
            raw_file_sha256: Sha256Digest::from_bytes([0x02; 32]),
        };
        assert!(a.matches_structure(&b));
    }
}
