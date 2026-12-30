//! Non-overridable safety floors active in both `audit` and `enforce` modes
//! (RFC-006 §3.1, §3.2, §8.1).

use std::collections::BTreeSet;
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

/// Cloud metadata IPv4 addresses (`169.254.169.254` IMDS, `169.254.170.2` ECS).
const METADATA_IPV4S: &[Ipv4Addr] = &[
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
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
/// IPv4-compatible, and NAT64 well-known IPv6 embeddings).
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

/// Extracts an embedded IPv4 address from IPv4-mapped (`::ffff:a.b.c.d`),
/// deprecated IPv4-compatible (`::a.b.c.d`), or NAT64 well-known prefix
/// (`64:ff9b::a.b.c.d`) IPv6 addresses.
fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // IPv4-compatible `::a.b.c.d` (excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known prefix `64:ff9b::/96`.
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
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

    if let Some(v4) = parse_noncanonical_ipv4(stripped_dot) {
        return is_metadata_ip(IpAddr::V4(v4));
    }

    false
}

/// Returns `true` if `ip` is a loopback address (including IPv4-mapped loopback).
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` if a canonicalized host string refers to loopback
/// (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, or IPv4-mapped loopback).
#[must_use]
pub fn is_loopback_host(canonical_host: &str) -> bool {
    let h = canonical_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(canonical_host);
    if h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    IpAddr::from_str(h).is_ok_and(is_loopback_ip)
}

/// Validates an IP address against RFC-006 §3.2 safety floors (cloud metadata,
/// link-local, unspecified, multicast, CGNAT, and—unless `allow_loopback`—
/// loopback, RFC1918, and IPv6 ULA).
pub fn validate_ip_safety_floor(ip: IpAddr, allow_loopback: bool) -> Result<(), PolicyError> {
    if is_metadata_ip(ip) {
        return Err(PolicyError::SafetyFloorViolation {
            rule: "safety-floor.metadata".to_owned(),
            detail: format!("cloud metadata address '{ip}' is unconditionally blocked"),
        });
    }

    let check_v4 = |v4: Ipv4Addr| -> Result<(), PolicyError> {
        let octets = v4.octets();
        let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
        if v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || is_cgnat
        {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.ip-range".to_owned(),
                detail: format!("non-routable IPv4 address '{v4}' is blocked"),
            });
        }
        if v4.is_loopback() && !allow_loopback {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.loopback".to_owned(),
                detail: format!(
                    "loopback address '{v4}' requires sandbox.allow_loopback_upstream = true"
                ),
            });
        }
        if v4.is_private() && !allow_loopback {
            return Err(PolicyError::SafetyFloorViolation {
                rule: "safety-floor.private-ip".to_owned(),
                detail: format!("private RFC1918 address '{v4}' is blocked"),
            });
        }
        Ok(())
    };

    match ip {
        IpAddr::V4(v4) => check_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = extract_embedded_ipv4(v6) {
                return check_v4(v4);
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            if v6.is_unspecified() || v6.is_multicast() || is_link_local {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.ip-range".to_owned(),
                    detail: format!("non-routable IPv6 address '{v6}' is blocked"),
                });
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

    // Standard IPv4 literal.
    if let Ok(v4) = Ipv4Addr::from_str(raw) {
        validate_ip_safety_floor(IpAddr::V4(v4), allow_loopback)?;
        return Ok(v4.to_string());
    }

    // Reject ambiguous numeric/octal/hex IPv4 encodings.
    if parse_noncanonical_ipv4(raw).is_some() {
        return Err(PolicyError::InvalidConfig(format!(
            "non-canonical numeric IPv4 host '{raw}' is disallowed"
        )));
    }

    // DNS hostname validation.
    let lower = raw.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);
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

    for label in stripped.split('.') {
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

    if parse_noncanonical_ipv4(raw).is_some() {
        return Err(PolicyError::InvalidConfig(
            "non-canonical numeric IPv4 request host".to_owned(),
        ));
    }

    let lower = raw.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);
    if stripped.is_empty() || stripped.len() > 253 {
        return Err(PolicyError::InvalidConfig(
            "invalid request hostname length".to_owned(),
        ));
    }
    for label in stripped.split('.') {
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

const fn is_http_header_tchar(b: u8) -> bool {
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
        if raw.is_empty() || raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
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

    /// Returns `true` if `self` equals, is an ancestor of, or is a descendant of `other`.
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Absolute(a), Self::Absolute(b)) | (Self::Home(a), Self::Home(b)) => {
                segs_overlap(a, b)
            }
            _ => false,
        }
    }
}

fn segs_overlap(a: &[String], b: &[String]) -> bool {
    let min_len = a.len().min(b.len());
    a[..min_len] == b[..min_len]
}

fn home_relative_segments(path: &LexicalPath) -> Option<&[String]> {
    match path {
        LexicalPath::Home(segs) => Some(segs.as_slice()),
        LexicalPath::Absolute(segs) => match segs.as_slice() {
            // /Users/<user>/... or /home/<user>/...
            [root, _, rest @ ..] if root == "Users" || root == "home" => Some(rest),
            // /root/...
            [root, rest @ ..] if root == "root" => Some(rest),
            _ => None,
        },
    }
}

/// Validates a sandbox `extra_reads` or `extra_writes` path against broad roots
/// and forbidden secret directories (RFC-006 §3.1, §3.2).
pub(crate) fn validate_sandbox_extra_path(
    raw: &str,
    field_name: &str,
) -> Result<LexicalPath, PolicyError> {
    let lp = LexicalPath::parse(raw, field_name)?;

    // Reject broad filesystem roots.
    match &lp {
        LexicalPath::Absolute(segs) => {
            if segs.is_empty() {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.sandbox-path".to_owned(),
                    detail: format!("{field_name}: root '/' is forbidden"),
                });
            }
            let s: Vec<&str> = segs.iter().map(String::as_str).collect();
            let is_broad = matches!(
                s.as_slice(),
                ["Users"]
                    | ["home"]
                    | ["root"]
                    | ["tmp"]
                    | ["private", "tmp"]
                    | ["var", "folders"]
                    | ["private", "var", "folders"]
                    | ["Users", _]
                    | ["home", _]
                    | ["Users", _, "Library"]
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
            // Also block descendants of `/tmp`, `/private/tmp`, `/var/folders`, `/private/var/folders`.
            let is_forbidden_tmp = matches!(
                s.as_slice(),
                ["tmp", ..]
                    | ["private", "tmp", ..]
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
            let s: Vec<&str> = segs.iter().map(String::as_str).collect();
            if s.is_empty() || s.as_slice() == ["Library"] {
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

    // Reject forbidden secret paths (or any path inside them).
    if let Some(rel) = home_relative_segments(&lp) {
        let s: Vec<&str> = rel.iter().map(String::as_str).collect();
        let is_secret_dir = matches!(
            s.as_slice(),
            [".ssh", ..]
                | [".aws", ..]
                | [".gnupg", ..]
                | [".kube", ..]
                | ["Library", "Keychains", ..]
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
            let s: Vec<&str> = segs.iter().map(String::as_str).collect();
            let forbidden = matches!(
                s.as_slice(),
                [] | ["tmp", ..]
                    | ["private", "tmp", ..]
                    | ["var", "folders", ..]
                    | ["private", "var", "folders", ..]
                    | ["Users"]
                    | ["home"]
                    | ["Users", _]
                    | ["home", _]
            );
            if forbidden {
                return Err(PolicyError::SafetyFloorViolation {
                    rule: "safety-floor.audit-state-dir".to_owned(),
                    detail: format!(
                        "audit.state_dir '{}' cannot reside in root, home root, /tmp, or /var/folders",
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
/// Downstream crates (`bulkhead-cli`, `bulkhead-watch`) call this before
/// launching the sandbox with the concrete `workspace_dir`, sandbox `HOME`, and
/// sandbox `TMPDIR`.
pub fn validate_runtime_path_disjointness(
    state_dir: &Path,
    sandbox_paths: &[&Path],
) -> Result<(), PolicyError> {
    let resolved_state = canonicalize_or_lexical(state_dir);
    for forbidden_root in [
        Path::new("/tmp"),
        Path::new("/private/tmp"),
        Path::new("/var/folders"),
        Path::new("/private/var/folders"),
    ] {
        let resolved_root = canonicalize_or_lexical(forbidden_root);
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
        let resolved_sp = canonicalize_or_lexical(sp);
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

fn canonicalize_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    // Canonicalize the deepest existing ancestor if present, then append the
    // lexical suffix so symlinks on parent directories (e.g. /var -> /private/var)
    // are still resolved.
    let mut missing_suffix = Vec::new();
    let mut cursor = path.to_path_buf();
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        missing_suffix.push(name.to_os_string());
        if !cursor.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&cursor).unwrap_or(cursor);
    for seg in missing_suffix.into_iter().rev() {
        base.push(seg);
    }
    normalize_lexical_pathbuf(&base)
}

fn normalize_lexical_pathbuf(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}
