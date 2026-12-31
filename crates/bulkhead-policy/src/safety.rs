//! Non-overridable safety floors active in both `audit` and `enforce` modes
//! (RFC-006 §3.1, §3.2, §8.1).

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use bulkhead_core::PolicyError;

/// Exact metadata hostnames blocked unconditionally (case-insensitive, trailing
/// dot stripped).
const METADATA_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

/// AWS IPv6 EC2 Instance Metadata Service address (`fd00:ec2::254`).
const AWS_IPV6_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Cloud metadata IPv4 addresses (`169.254.169.254` IMDS, `169.254.170.2` ECS,
/// `169.254.170.23` AWS EKS Pod Identity, `100.100.100.200` Alibaba IMDS).
const METADATA_IPV4S: &[Ipv4Addr] = &[
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// Forbidden HTTP headers for `[credentials.<slot>].inject_header` (RFC-006 §3.1).
const FORBIDDEN_INJECT_HEADERS: &[&str] = &[
    "host",
    ":authority",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
    "connection",
];

/// Forbidden exact `env_pass` variable names (RFC-006 §3.1).
const FORBIDDEN_ENV_EXACT: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUBYOPT",
    "PERL5OPT",
];

/// Forbidden `env_pass` variable prefixes (RFC-006 §3.1).
const FORBIDDEN_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_"];

/// Normalized Pattern A upstream origin (`scheme://host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalOrigin {
    /// Lowercase scheme (`"https"` or loopback-only `"http"`).
    pub scheme: String,
    /// Canonical lowercase host (DNS name without trailing dot, or canonical IP literal without brackets).
    pub host: String,
    /// Effective TCP port (`443` for `https`, `80` for `http`, or explicit override).
    pub port: u16,
    /// Canonical formatted origin URL (omitting default port, bracketing IPv6).
    pub canonical: String,
}

/// Returns `true` if `ip` is a cloud metadata endpoint (including IPv4-mapped,
/// IPv4-compatible, SIIT IPv4-translated, NAT64, and 6to4 IPv6 embeddings).
#[must_use]
pub fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => METADATA_IPV4S.contains(&v4),
        IpAddr::V6(v6) => {
            if v6 == AWS_IPV6_METADATA {
                return true;
            }
            if let Some(v4) = extract_embedded_ipv4(v6) {
                return METADATA_IPV4S.contains(&v4);
            }
            false
        }
    }
}

/// Extracts an embedded IPv4 address from:
/// - IPv4-mapped (`::ffff:a.b.c.d`)
/// - SIIT IPv4-translated (`::ffff:0:a.b.c.d`, RFC 2765)
/// - deprecated IPv4-compatible (`::a.b.c.d`, excluding `::` and `::1`)
/// - NAT64 well-known prefix (`64:ff9b::a.b.c.d`, RFC 6052)
/// - 6to4 (`2002:aabb:ccdd::/48`, RFC 3056)
fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // SIIT IPv4-translated `::ffff:0:a.b.c.d` (`::ffff:0:0/96`).
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // IPv4-compatible `::a.b.c.d` (excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known (`64:ff9b::/96`) and RFC 8215 local (`64:ff9b:1::/48`) prefixes.
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || segs[0..3] == [0x0064, 0xff9b, 0x0001] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // 6to4 `2002:aabb:ccdd::/48` (IPv4 embedded in segments 1 and 2).
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }
    // Teredo `2001:0000::/32` (RFC 4380; obfuscated client IPv4 in low 32 bits XOR 0xffff).
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let hi = segs[6] ^ 0xffff;
        let lo = segs[7] ^ 0xffff;
        return Some(Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xff) as u8,
            (lo >> 8) as u8,
            (lo & 0xff) as u8,
        ));
    }
    None
}

/// Attempts to parse alternative non-canonical IPv4 numeric notations
/// (single 32-bit decimal/hex/octal integer, or 2–4 part dotted decimal/octal/hex
/// forms per inet_aton) so attackers cannot smuggle `169.254.169.254` as
/// `2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, or `169.254.43518`.
fn parse_noncanonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = parse_inet_aton_part(part)?;
        nums.push(val);
    }

    let combined: u32 = match nums.as_slice() {
        [a] => *a,
        [a, b] => {
            if *a > 0xff || *b > 0x00ff_ffff {
                return None;
            }
            (*a << 24) | *b
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0xffff {
                return None;
            }
            (*a << 24) | (*b << 16) | *c
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };

    Some(Ipv4Addr::from(combined))
}

fn parse_inet_aton_part(part: &str) -> Option<u32> {
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        u32::from_str_radix(part, 8).ok()
    } else {
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse::<u32>().ok()
    }
}

/// Returns `true` if `raw_host` targets a cloud metadata IP or hostname
/// (active unconditionally in both `audit` and `enforce` modes).
#[must_use]
pub fn is_metadata_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Strip optional IPv6 brackets and optional zone ID (`%eth0`).
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unbracketed
        .split_once('%')
        .map_or(unbracketed, |(addr, _)| addr);

    if let Ok(ip) = IpAddr::from_str(without_zone) {
        return is_metadata_ip(ip);
    }

    let lower = without_zone.to_ascii_lowercase();
    let stripped_dot = lower.strip_suffix('.').unwrap_or(&lower);

    if METADATA_HOSTNAMES.contains(&stripped_dot) {
        return true;
    }

    if let Ok(v4) = Ipv4Addr::from_str(stripped_dot) {
        return is_metadata_ip(IpAddr::V4(v4));
    }

    if let Some(v4) = parse_noncanonical_ipv4(stripped_dot) {
        return is_metadata_ip(IpAddr::V4(v4));
    }

    false
}

/// Returns `true` if `ip` is a loopback address (`127.0.0.0/8`, `::1`, or
/// standard dual-stack IPv4-mapped `::ffff:127.0.0.0/104`).
///
/// Off-host transition/translation IPv6 prefixes (6to4, NAT64, SIIT, Teredo,
/// deprecated IPv4-compatible) are intentionally **not** treated as loopback.
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` if a canonicalized host string refers to loopback
/// (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, or dual-stack IPv4-mapped
/// loopback `::ffff:127.0.0.0/104`).
#[must_use]
pub fn is_loopback_host(canonical_host: &str) -> bool {
    let h = canonical_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(canonical_host);
    let dns = h.strip_suffix('.').unwrap_or(h);
    if dns.eq_ignore_ascii_case("localhost") || dns.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    IpAddr::from_str(h).is_ok_and(is_loopback_ip)
}

/// Validates an IP address against RFC-006 §3.2 safety floors (cloud metadata,
/// `0.0.0.0/8`, link-local, unspecified, broadcast, multicast, CGNAT, reserved/
/// benchmarking/documentation ranges, site-local, local NAT64, 6to4, Teredo,
/// SIIT, IPv4-compatible, and—unless `allow_loopback`—loopback, RFC1918, and
/// IPv6 ULA).
pub fn validate_ip_safety_floor(ip: IpAddr, allow_loopback: bool) -> Result<(), PolicyError> {
    if is_metadata_ip(ip) {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.metadata".to_owned(),
            detail: format!("cloud metadata address '{ip}' is unconditionally blocked"),
        });
    }

    let check_v4 = |v4: Ipv4Addr, allow_local: bool| -> Result<(), PolicyError> {
        let octets = v4.octets();
        let is_this_network = octets[0] == 0;
        let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
        let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
        let is_6to4_relay_anycast = octets[0] == 192 && octets[1] == 88 && octets[2] == 99;
        let is_documentation = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
            || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
            || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
        let is_benchmarking = octets[0] == 198 && matches!(octets[1], 18 | 19);
        let is_reserved_future = octets[0] >= 240;

        if is_this_network
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || is_cgnat
            || is_ietf_protocol
            || is_6to4_relay_anycast
            || is_documentation
            || is_benchmarking
            || is_reserved_future
        {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.ip-range".to_owned(),
                detail: format!("non-public IPv4 address '{v4}' is blocked"),
            });
        }
        if v4.is_loopback() && !allow_local {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.loopback".to_owned(),
                detail: format!(
                    "loopback address '{v4}' requires sandbox.allow_loopback_upstream = true"
                ),
            });
        }
        if v4.is_private() && !allow_local {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.private-ip".to_owned(),
                detail: format!("private RFC1918 address '{v4}' is blocked"),
            });
        }
        Ok(())
    };

    match ip {
        IpAddr::V4(v4) => check_v4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let seg0 = segs[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_site_local = (seg0 & 0xffc0) == 0xfec0;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_well_known_nat64 = segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0];
            let is_local_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_siit_translated = segs[0..6] == [0, 0, 0, 0, 0xffff, 0];
            let is_ipv4_compatible =
                segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1);
            let is_reserved_zero = (seg0 & 0xff00) == 0
                && !v6.is_loopback()
                && v6.to_ipv4_mapped().is_none()
                && !is_well_known_nat64;
            let is_discard = segs[0..4] == [0x0100, 0, 0, 0];
            let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = segs[0] == 0x2002;
            let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000);
            if v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_site_local
                || is_local_nat64
                || is_siit_translated
                || is_ipv4_compatible
                || is_reserved_zero
                || is_discard
                || is_benchmarking
                || is_teredo
                || is_6to4
                || is_documentation
            {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.ip-range".to_owned(),
                    detail: format!("non-public IPv6 address '{v6}' is blocked"),
                });
            }
            // Only standard dual-stack IPv4-mapped addresses (`::ffff:a.b.c.d`)
            // inherit `allow_loopback`; off-host translation prefixes (well-known
            // NAT64 `64:ff9b::/96`) must NEVER represent loopback or private IPv4
            // targets (RFC 6052 §3.1).
            if let Some(v4) = v6.to_ipv4_mapped() {
                check_v4(v4, allow_loopback)?;
            } else if let Some(v4) = extract_embedded_ipv4(v6) {
                check_v4(v4, false)?;
            }
            if v6.is_loopback() && !allow_loopback {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.loopback".to_owned(),
                    detail: format!(
                        "loopback address '{v6}' requires sandbox.allow_loopback_upstream = true"
                    ),
                });
            }
            if is_ula && !allow_loopback {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.private-ip".to_owned(),
                    detail: format!("private IPv6 ULA address '{v6}' is blocked"),
                });
            }
            Ok(())
        }
    }
}

/// Validates and canonicalizes a host name or IP literal for declarative
/// policy targets (`target.host` or `target.origin` host).
pub fn validate_and_canonicalize_policy_host(
    raw: &str,
    allow_loopback: bool,
) -> Result<String, PolicyError> {
    if raw.is_empty() || raw.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid host '{raw}': must be non-empty printable ASCII without whitespace"
        )));
    }
    if raw.contains('/') || raw.contains('?') || raw.contains('#') || raw.contains('@') {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid host '{raw}': must not contain scheme, path, query, fragment, or userinfo"
        )));
    }

    if is_metadata_host(raw) {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.metadata".to_owned(),
            detail: format!("cloud metadata host '{raw}' is unconditionally blocked"),
        });
    }

    // Check IPv6 literal (either `[...]` or bare containing `:`).
    if raw.starts_with('[') || raw.ends_with(']') {
        let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(PolicyError::InvalidConfig(format!(
                "malformed bracketed host '{raw}'"
            )));
        };
        let v6 = Ipv6Addr::from_str(inner)
            .map_err(|_| PolicyError::InvalidConfig(format!("invalid IPv6 literal '{raw}'")))?;
        validate_ip_safety_floor(IpAddr::V6(v6), allow_loopback)?;
        return Ok(v6.to_string());
    }

    if raw.contains(':') {
        let v6 = Ipv6Addr::from_str(raw).map_err(|_| {
            PolicyError::InvalidConfig(format!(
                "host '{raw}' contains ':' (ports are not allowed in target.host)"
            ))
        })?;
        validate_ip_safety_floor(IpAddr::V6(v6), allow_loopback)?;
        return Ok(v6.to_string());
    }

    // Standard IPv4 literal (no trailing dot).
    if let Ok(v4) = Ipv4Addr::from_str(raw) {
        validate_ip_safety_floor(IpAddr::V4(v4), allow_loopback)?;
        return Ok(v4.to_string());
    }

    let lower = raw.to_ascii_lowercase();
    let had_trailing_dot = lower.ends_with('.');
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);

    // Reject trailing-dot IPv4 literals (e.g. `127.0.0.1.`) and all non-canonical
    // numeric IPv4 encodings (`2130706433`, `0x7f000001.`, `0177.0.0.1`).
    if had_trailing_dot && Ipv4Addr::from_str(stripped).is_ok() {
        return Err(PolicyError::InvalidConfig(format!(
            "trailing dot is disallowed on IPv4 literal '{raw}'"
        )));
    }
    if parse_noncanonical_ipv4(stripped).is_some() {
        return Err(PolicyError::InvalidConfig(format!(
            "non-canonical numeric IPv4 host '{raw}' is disallowed"
        )));
    }

    // DNS hostname validation (RFC 1123 / RFC 3696 §2).
    if stripped.is_empty() || stripped.len() > 253 {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid hostname length for '{raw}'"
        )));
    }
    if stripped.contains('*') {
        return Err(PolicyError::InvalidConfig(format!(
            "wildcard hostname '{raw}' is disallowed; use explicit hostnames"
        )));
    }

    let labels: Vec<&str> = stripped.split('.').collect();
    // Per RFC 3696 §2 / WHATWG URL spec, a DNS top-level label cannot be all digits
    // (also eliminates numeric IPv4 confusion).
    if labels
        .last()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid hostname '{raw}': final DNS label cannot be all digits"
        )));
    }

    for label in labels {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(PolicyError::InvalidConfig(format!(
                "invalid DNS label in host '{raw}'"
            )));
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(PolicyError::InvalidConfig(format!(
                "DNS label cannot start or end with '-' in host '{raw}'"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(PolicyError::InvalidConfig(format!(
                "invalid character in DNS host '{raw}'"
            )));
        }
    }

    if (stripped == "localhost" || stripped.ends_with(".localhost")) && !allow_loopback {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.loopback".to_owned(),
            detail: format!(
                "loopback host '{stripped}' requires sandbox.allow_loopback_upstream = true"
            ),
        });
    }

    Ok(stripped.to_owned())
}

/// Canonicalizes an inbound runtime `RequestMeta.host` for safe comparison
/// (without rejecting non-loopback/private hosts so policy evaluation handles
/// allowlist vs. metadata floor cleanly).
pub fn canonicalize_request_host(raw: &str) -> Result<String, PolicyError> {
    if raw.is_empty() || raw.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(PolicyError::InvalidConfig(
            "empty or non-printable request host".to_owned(),
        ));
    }
    if raw.contains('/') || raw.contains('?') || raw.contains('#') || raw.contains('@') {
        return Err(PolicyError::InvalidConfig(
            "request host contains URL delimiters".to_owned(),
        ));
    }

    if raw.starts_with('[') || raw.ends_with(']') {
        let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(PolicyError::InvalidConfig(
                "malformed bracketed IPv6 request host".to_owned(),
            ));
        };
        let v6 = Ipv6Addr::from_str(inner)
            .map_err(|_| PolicyError::InvalidConfig("invalid IPv6 request host".to_owned()))?;
        return Ok(v6.to_string());
    }

    if raw.contains(':') {
        let v6 = Ipv6Addr::from_str(raw).map_err(|_| {
            PolicyError::InvalidConfig("malformed request host with ':'".to_owned())
        })?;
        return Ok(v6.to_string());
    }

    if let Ok(v4) = Ipv4Addr::from_str(raw) {
        return Ok(v4.to_string());
    }

    let lower = raw.to_ascii_lowercase();
    let had_trailing_dot = lower.ends_with('.');
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);

    if had_trailing_dot && Ipv4Addr::from_str(stripped).is_ok() {
        return Err(PolicyError::InvalidConfig(
            "trailing dot is disallowed on IPv4 request host".to_owned(),
        ));
    }
    if parse_noncanonical_ipv4(stripped).is_some() {
        return Err(PolicyError::InvalidConfig(
            "non-canonical numeric IPv4 request host".to_owned(),
        ));
    }

    if stripped.is_empty() || stripped.len() > 253 {
        return Err(PolicyError::InvalidConfig(
            "invalid request hostname length".to_owned(),
        ));
    }
    let labels: Vec<&str> = stripped.split('.').collect();
    if labels
        .last()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(PolicyError::InvalidConfig(
            "invalid request hostname: final DNS label cannot be all digits".to_owned(),
        ));
    }
    for label in labels {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || bytes[0] == b'-'
            || bytes[bytes.len() - 1] == b'-'
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(PolicyError::InvalidConfig(
                "invalid DNS label in request host".to_owned(),
            ));
        }
    }
    Ok(stripped.to_owned())
}

/// Parses, validates, and canonicalizes a Pattern A `target.origin` URL
/// (`https://host[:port]`, or `http://loopback[:port]` when
/// `allow_loopback == true`).
pub fn parse_and_validate_origin(
    raw: &str,
    allow_loopback: bool,
) -> Result<CanonicalOrigin, PolicyError> {
    if raw.is_empty() || raw.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid origin '{raw}': must be non-empty printable ASCII"
        )));
    }
    let Some((scheme_raw, authority)) = raw.split_once("://") else {
        return Err(PolicyError::InvalidConfig(format!(
            "origin '{raw}' must include 'https://' (or loopback 'http://')"
        )));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(PolicyError::InvalidConfig(format!(
            "unsupported origin scheme '{scheme}' in '{raw}'"
        )));
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(PolicyError::InvalidConfig(format!(
            "origin '{raw}' must contain only scheme://host[:port] without userinfo, path, query, or fragment"
        )));
    }

    let (host_raw, explicit_port) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(PolicyError::InvalidConfig(format!(
                "unterminated IPv6 bracket in origin '{raw}'"
            )));
        };
        let host_part = &authority[..=end_bracket];
        let rest = &authority[end_bracket + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_port(port_str, raw)?)
        } else {
            return Err(PolicyError::InvalidConfig(format!(
                "unexpected trailing characters after IPv6 host in origin '{raw}'"
            )));
        };
        (host_part, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(PolicyError::InvalidConfig(format!(
                "IPv6 origin '{raw}' must enclose host in brackets"
            )));
        }
        (h, Some(parse_port(port_str, raw)?))
    } else {
        (authority, None)
    };

    let host = validate_and_canonicalize_policy_host(host_raw, allow_loopback)?;

    if scheme == "http" && (!allow_loopback || !is_loopback_host(&host)) {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.tls-origin".to_owned(),
            detail: format!(
                "plaintext http:// origin '{raw}' is allowed only for loopback targets with allow_loopback_upstream = true"
            ),
        });
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = explicit_port.unwrap_or(default_port);

    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let canonical = if port == default_port {
        format!("{scheme}://{formatted_host}")
    } else {
        format!("{scheme}://{formatted_host}:{port}")
    };

    Ok(CanonicalOrigin {
        scheme,
        host,
        port,
        canonical,
    })
}

fn parse_port(raw_port: &str, context: &str) -> Result<u16, PolicyError> {
    if raw_port.is_empty()
        || !raw_port.bytes().all(|b| b.is_ascii_digit())
        || (raw_port.len() > 1 && raw_port.starts_with('0'))
    {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid port '{raw_port}' in '{context}'"
        )));
    }
    let port: u16 = raw_port.parse().map_err(|_| {
        PolicyError::InvalidConfig(format!("port out of range '{raw_port}' in '{context}'"))
    })?;
    if port == 0 {
        return Err(PolicyError::InvalidConfig(format!(
            "port 0 is invalid in '{context}'"
        )));
    }
    Ok(port)
}

pub(crate) const fn is_http_header_tchar(b: u8) -> bool {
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

/// Validates and lowercases `[credentials.<slot>].inject_header` (RFC-006 §3.1).
pub fn validate_inject_header(raw: &str) -> Result<String, PolicyError> {
    let lower = raw.to_ascii_lowercase();
    if FORBIDDEN_INJECT_HEADERS.contains(&lower.as_str()) || lower.starts_with(':') {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.inject-header".to_owned(),
            detail: format!("inject_header '{raw}' is forbidden by safety floor"),
        });
    }
    if lower.is_empty() || !lower.bytes().all(is_http_header_tchar) {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid inject_header '{raw}': expected RFC 9110 header token"
        )));
    }
    Ok(lower)
}

/// Validates a POSIX environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validates `[sandbox].env_pass` against dynamic-linker/runtime-injection
/// variables and configured `[credentials.<slot>]` `env://` variables
/// (RFC-006 §3.1).
pub fn validate_env_pass(
    raw_vars: &[String],
    credential_env_vars: &BTreeSet<String>,
) -> Result<Vec<String>, PolicyError> {
    let mut normalized = BTreeSet::new();
    for var in raw_vars {
        if !is_valid_env_var_name(var) {
            return Err(PolicyError::InvalidConfig(format!(
                "invalid env_pass variable name '{var}'"
            )));
        }
        let upper = var.to_ascii_uppercase();
        if FORBIDDEN_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
            || FORBIDDEN_ENV_EXACT.contains(&upper.as_str())
        {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.env-pass".to_owned(),
                detail: format!(
                    "sandbox.env_pass cannot include runtime-injection variable '{var}'"
                ),
            });
        }
        if credential_env_vars.contains(var)
            || credential_env_vars
                .iter()
                .any(|c| c.eq_ignore_ascii_case(var))
        {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.env-pass".to_owned(),
                detail: format!(
                    "sandbox.env_pass cannot expose credential source variable '{var}'"
                ),
            });
        }
        normalized.insert(var.clone());
    }
    Ok(normalized.into_iter().collect())
}

/// Normalized lexical filesystem path representation used for deterministic,
/// platform-independent safety-floor checks at policy parse time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LexicalPath {
    /// Path rooted at `/` (segments do not contain `.`, `..`, or empty entries).
    Absolute(Vec<String>),
    /// Path rooted at `~` (`$HOME`).
    Home(Vec<String>),
}

impl LexicalPath {
    pub(crate) fn parse(raw: &str, field_name: &str) -> Result<Self, PolicyError> {
        if raw.is_empty() || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(PolicyError::InvalidConfig(format!(
                "{field_name}: path '{raw}' is empty or contains NUL/control characters"
            )));
        }
        if raw.contains('\\') {
            return Err(PolicyError::InvalidConfig(format!(
                "{field_name}: path '{raw}' must use forward slashes"
            )));
        }

        let (is_home, rest) = if raw == "~" {
            (true, "")
        } else if let Some(after) = raw.strip_prefix("~/") {
            (true, after)
        } else if let Some(after) = raw.strip_prefix('/') {
            (false, after)
        } else {
            return Err(PolicyError::InvalidConfig(format!(
                "{field_name}: path '{raw}' must be absolute ('/...') or home-relative ('~/...')"
            )));
        };

        let mut segs = Vec::new();
        for seg in rest.split('/') {
            if seg.is_empty() {
                continue;
            }
            if seg == "." || seg == ".." {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!(
                        "{field_name}: traversal segment '{seg}' is disallowed in '{raw}'"
                    ),
                });
            }
            segs.push(seg.to_owned());
        }

        if is_home {
            Ok(Self::Home(segs))
        } else {
            Ok(Self::Absolute(segs))
        }
    }

    pub(crate) fn is_root_only(&self) -> bool {
        match self {
            Self::Absolute(segs) | Self::Home(segs) => segs.is_empty(),
        }
    }

    pub(crate) fn canonical_string(&self) -> String {
        match self {
            Self::Absolute(segs) => {
                if segs.is_empty() {
                    "/".to_owned()
                } else {
                    format!("/{}", segs.join("/"))
                }
            }
            Self::Home(segs) => {
                if segs.is_empty() {
                    "~".to_owned()
                } else {
                    format!("~/{}", segs.join("/"))
                }
            }
        }
    }

    /// Returns `true` if `self` equals, is an ancestor of, or is a descendant of
    /// `other`, including case-insensitive comparison and `Home` vs
    /// `/Users/<u/>` / `/home/<u/>` / `/root` home-relative overlap.
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Absolute(a), Self::Absolute(b)) | (Self::Home(a), Self::Home(b)) => {
                segs_overlap_ci(a, b)
            }
            _ => match (home_relative_segments(self), home_relative_segments(other)) {
                (Some(a), Some(b)) => segs_overlap_ci(a, b),
                _ => false,
            },
        }
    }
}

fn segs_overlap_ci(a: &[String], b: &[String]) -> bool {
    let min_len = a.len().min(b.len());
    a[..min_len]
        .iter()
        .zip(&b[..min_len])
        .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn home_relative_segments(path: &LexicalPath) -> Option<&[String]> {
    match path {
        LexicalPath::Home(segs) => Some(segs.as_slice()),
        LexicalPath::Absolute(segs) => match segs.as_slice() {
            // /Users/<user>/... or /home/<user>/... (case-insensitive for macOS APFS)
            [root, _, rest @ ..]
                if root.eq_ignore_ascii_case("users") || root.eq_ignore_ascii_case("home") =>
            {
                Some(rest)
            }
            // /root/...
            [root, rest @ ..] if root.eq_ignore_ascii_case("root") => Some(rest),
            _ => None,
        },
    }
}

/// Checks normalized lowercase segments for forbidden broad/temp/secret paths.
fn check_forbidden_extra_segments(lp: &LexicalPath, field_name: &str) -> Result<(), PolicyError> {
    match lp {
        LexicalPath::Absolute(segs) => {
            if segs.is_empty() {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!("{field_name}: root '/' is forbidden"),
                });
            }
            let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
            let s: Vec<&str> = lower.iter().map(String::as_str).collect();

            let is_broad = matches!(
                s.as_slice(),
                ["users"]
                    | ["home"]
                    | ["root"]
                    | ["private"]
                    | ["var"]
                    | ["private", "var"]
                    | ["users", _]
                    | ["home", _]
                    | ["users", _, "library"]
            );
            if is_broad {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!(
                        "{field_name}: broad root '{}' is forbidden",
                        lp.canonical_string()
                    ),
                });
            }
            let is_forbidden_tmp = matches!(
                s.as_slice(),
                ["tmp", ..]
                    | ["private", "tmp", ..]
                    | ["var", "tmp", ..]
                    | ["private", "var", "tmp", ..]
                    | ["var", "folders", ..]
                    | ["private", "var", "folders", ..]
            );
            if is_forbidden_tmp {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!(
                        "{field_name}: shared temporary path '{}' is forbidden",
                        lp.canonical_string()
                    ),
                });
            }
        }
        LexicalPath::Home(segs) => {
            let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
            let s: Vec<&str> = lower.iter().map(String::as_str).collect();
            if s.is_empty() || s.as_slice() == ["library"] {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!(
                        "{field_name}: broad home root '{}' is forbidden",
                        lp.canonical_string()
                    ),
                });
            }
        }
    }

    // Reject forbidden secret directories (case-insensitive for macOS APFS).
    if let Some(rel) = home_relative_segments(lp) {
        let lower: Vec<String> = rel.iter().map(|s| s.to_ascii_lowercase()).collect();
        let s: Vec<&str> = lower.iter().map(String::as_str).collect();
        let is_secret_dir = matches!(
            s.as_slice(),
            [".ssh", ..]
                | [".aws", ..]
                | [".gnupg", ..]
                | [".kube", ..]
                | ["library", "keychains", ..]
        );
        if is_secret_dir {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.sandbox-path".to_owned(),
                detail: format!(
                    "{field_name}: forbidden credential directory '{}' cannot be granted to sandbox",
                    lp.canonical_string()
                ),
            });
        }
    }

    Ok(())
}

/// Validates a sandbox `extra_reads` or `extra_writes` path against broad roots
/// and forbidden secret directories (RFC-006 §3.1, §3.2).
pub(crate) fn validate_sandbox_extra_path(
    raw: &str,
    field_name: &str,
) -> Result<LexicalPath, PolicyError> {
    let lp = LexicalPath::parse(raw, field_name)?;
    check_forbidden_extra_segments(&lp, field_name)?;
    Ok(lp)
}

/// Validates `audit.state_dir` at policy parse time and checks lexical
/// disjointness against sandbox `extra_reads` / `extra_writes` (RFC-006 §3.1, §8.1).
pub(crate) fn validate_audit_state_dir(
    raw: &str,
    extra_reads: &[LexicalPath],
    extra_writes: &[LexicalPath],
) -> Result<LexicalPath, PolicyError> {
    let lp = LexicalPath::parse(raw, "audit.state_dir")?;

    match &lp {
        LexicalPath::Absolute(segs) => {
            let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
            let s: Vec<&str> = lower.iter().map(String::as_str).collect();
            let forbidden = matches!(
                s.as_slice(),
                [] | ["tmp", ..]
                    | ["private", "tmp", ..]
                    | ["var", "tmp", ..]
                    | ["private", "var", "tmp", ..]
                    | ["var", "folders", ..]
                    | ["private", "var", "folders", ..]
                    | ["private"]
                    | ["var"]
                    | ["private", "var"]
                    | ["root"]
                    | ["users"]
                    | ["home"]
                    | ["users", _]
                    | ["home", _]
            );
            if forbidden {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.audit-state-dir".to_owned(),
                    detail: format!(
                        "audit.state_dir '{}' cannot reside in root, home root, /var, /tmp, or /var/folders",
                        lp.canonical_string()
                    ),
                });
            }
        }
        LexicalPath::Home(segs) if segs.is_empty() => {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.audit-state-dir".to_owned(),
                detail: "audit.state_dir cannot be bare '~'".to_owned(),
            });
        }
        LexicalPath::Home(_) => {}
    }

    for granted in extra_reads.iter().chain(extra_writes.iter()) {
        if lp.overlaps(granted) {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.audit-state-dir".to_owned(),
                detail: format!(
                    "audit.state_dir '{}' overlaps sandbox path '{}'",
                    lp.canonical_string(),
                    granted.canonical_string()
                ),
            });
        }
    }

    Ok(lp)
}

/// Runtime host-side path overlap guard using filesystem `canonicalize()` when
/// paths exist on disk (RFC-006 §3.1, §8.1).
///
/// Rejects relative paths fail-closed, resolves `.`/`..` and parent symlinks
/// before comparing, and verifies `state_dir` is disjoint from shared temp
/// directories and every sandbox path (`workspace_dir`, sandbox `HOME`/`TMPDIR`,
/// `extra_reads`, `extra_writes`).
pub fn validate_runtime_path_disjointness(
    state_dir: &Path,
    sandbox_paths: &[&Path],
) -> Result<(), PolicyError> {
    if !state_dir.is_absolute() {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.audit-state-dir".to_owned(),
            detail: format!(
                "audit.state_dir '{}' must be an absolute path at runtime",
                state_dir.display()
            ),
        });
    }
    let resolved_state = resolve_path_with_symlinks(state_dir, "safety-floor.audit-state-dir")?;

    for forbidden_root in [
        Path::new("/tmp"),
        Path::new("/private/tmp"),
        Path::new("/var/tmp"),
        Path::new("/private/var/tmp"),
        Path::new("/var/folders"),
        Path::new("/private/var/folders"),
    ] {
        let resolved_root =
            resolve_path_with_symlinks(forbidden_root, "safety-floor.audit-state-dir")?;
        if paths_overlap(&resolved_state, &resolved_root) {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.audit-state-dir".to_owned(),
                detail: format!(
                    "audit.state_dir '{}' overlaps forbidden shared directory '{}'",
                    resolved_state.display(),
                    resolved_root.display()
                ),
            });
        }
    }

    for sp in sandbox_paths {
        if !sp.is_absolute() {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.sandbox-path".to_owned(),
                detail: format!(
                    "sandbox path '{}' must be absolute at runtime",
                    sp.display()
                ),
            });
        }
        let resolved_sp = resolve_path_with_symlinks(sp, "safety-floor.sandbox-path")?;
        if paths_overlap(&resolved_state, &resolved_sp) {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.audit-state-dir".to_owned(),
                detail: format!(
                    "audit.state_dir '{}' overlaps sandbox path '{}'",
                    resolved_state.display(),
                    resolved_sp.display()
                ),
            });
        }
    }
    Ok(())
}

/// Runtime host-side `canonicalize()` validator for sandbox `extra_reads` /
/// `extra_writes` paths (RFC-006 §3.1), catching symlinks (including dangling
/// symlinks and `symlink/..` escapes) and ancestors/descendants of `$HOME`.
pub fn validate_runtime_sandbox_extra_path(
    path: &Path,
    home_dir: Option<&Path>,
) -> Result<(), PolicyError> {
    if !path.is_absolute() {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.sandbox-path".to_owned(),
            detail: format!("sandbox extra path '{}' must be absolute", path.display()),
        });
    }
    let resolved = resolve_path_with_symlinks(path, "safety-floor.sandbox-path")?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| PolicyError::SafetyFloorViolation {
            rule: "safety-floor.sandbox-path".to_owned(),
            detail: "sandbox extra path is not valid UTF-8".to_owned(),
        })?;
    let lp = LexicalPath::parse(resolved_str, "sandbox.extra_path")?;
    check_forbidden_extra_segments(&lp, "sandbox.extra_path")?;

    if let Some(home) = home_dir {
        if !home.is_absolute() {
            return Err(PolicyError::InvalidConfig(
                "home_dir must be an absolute path".to_owned(),
            ));
        }
        let resolved_home = resolve_path_with_symlinks(home, "safety-floor.sandbox-path")?;
        let resolved_segs = normalized_normal_segments(&resolved);
        let home_segs = normalized_normal_segments(&resolved_home);

        if resolved_segs.len() <= home_segs.len()
            && home_segs[..resolved_segs.len()] == resolved_segs[..]
        {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.sandbox-path".to_owned(),
                detail: format!(
                    "sandbox extra path '{}' equals or encompasses $HOME ('{}')",
                    resolved.display(),
                    resolved_home.display()
                ),
            });
        }
        if resolved_segs.len() > home_segs.len()
            && resolved_segs[..home_segs.len()] == home_segs[..]
        {
            let home_lp = LexicalPath::Home(resolved_segs[home_segs.len()..].to_vec());
            check_forbidden_extra_segments(&home_lp, "sandbox.extra_path")?;
        }
    }

    Ok(())
}

/// Maximum symlink indirections allowed before failing closed (POSIX `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug)]
enum PendingComp {
    Root,
    Parent,
    Normal(OsString),
}

/// Component-by-component POSIX path resolver that follows existing and
/// dangling symlinks *before* evaluating subsequent `..` segments so
/// `symlink/../nonexistent` and dangling symlinks cannot escape validation.
fn resolve_path_with_symlinks(path: &Path, rule: &str) -> Result<PathBuf, PolicyError> {
    let mut queue: VecDeque<PendingComp> = VecDeque::new();
    push_path_components_back(path, &mut queue);

    let mut out = PathBuf::new();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop_front() {
        match comp {
            PendingComp::Root => {
                out.clear();
                out.push("/");
            }
            PendingComp::Parent => {
                out.pop();
            }
            PendingComp::Normal(seg) => {
                out.push(&seg);
                match std::fs::symlink_metadata(&out) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(PolicyError::SafetyFloorViolation {
                                rule: rule.to_owned(),
                                detail: format!(
                                    "symlink loop exceeded {MAX_SYMLINK_HOPS} hops while resolving '{}'",
                                    path.display()
                                ),
                            });
                        }
                        let target = std::fs::read_link(&out).map_err(|err| {
                            PolicyError::SafetyFloorViolation {
                                rule: rule.to_owned(),
                                detail: format!(
                                    "failed to read symlink '{}' (fail-closed): {err}",
                                    out.display()
                                ),
                            }
                        })?;
                        out.pop();
                        let mut target_comps = Vec::new();
                        collect_path_components(&target, &mut target_comps);
                        for tc in target_comps.into_iter().rev() {
                            queue.push_front(tc);
                        }
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(PolicyError::SafetyFloorViolation {
                            rule: rule.to_owned(),
                            detail: format!(
                                "failed to inspect path component '{}' (fail-closed): {err}",
                                out.display()
                            ),
                        });
                    }
                }
            }
        }
    }

    Ok(out)
}

fn collect_path_components(path: &Path, dest: &mut Vec<PendingComp>) {
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => dest.push(PendingComp::Root),
            Component::CurDir => {}
            Component::ParentDir => dest.push(PendingComp::Parent),
            Component::Normal(os) => dest.push(PendingComp::Normal(os.to_os_string())),
        }
    }
}

fn push_path_components_back(path: &Path, queue: &mut VecDeque<PendingComp>) {
    let mut comps = Vec::new();
    collect_path_components(path, &mut comps);
    queue.extend(comps);
}

fn normalized_normal_segments(p: &Path) -> Vec<String> {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let sa = normalized_normal_segments(a);
    let sb = normalized_normal_segments(b);
    let min_len = sa.len().min(sb.len());
    sa[..min_len] == sb[..min_len]
}
