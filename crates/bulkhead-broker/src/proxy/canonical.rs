//! Pre-Stage-3 canonical parse, credential inspection, and header rewriting
//! (RFC-004 §2, §5).
//!
//! Parsing happens exactly once and rejects nothing: it classifies the request
//! so the safety floor and the policy engine judge the same canonical view that
//! is later forwarded upstream.

use std::net::SocketAddr;

use bulkhead_core::{
    CredentialSlot, Decision, EndpointRole, HttpMethod, RequestMeta, TrafficClass, TransportMode,
    TripwireKind,
};
use bulkhead_policy::{
    CompiledPolicy, CredentialConfig, PolicyConfig, RouteConfig, RouteTarget, is_loopback_host,
    is_metadata_host, normalize_and_validate_request_path,
};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::request::Parts;
use http::uri::Authority;
use http::{Method, Uri};

use crate::canary::{PlaceholderMatcher, percent_decode};
use crate::lease::{LeaseRevoked, SessionLease};
use crate::upstream::Origin;
use crate::usage::ContentEncoding;

/// Longest path or host persisted in an audit record, well inside the chain
/// verifier's line limit.
const MAX_AUDIT_TEXT: usize = 4096;

/// Connection-scoped headers never forwarded in either direction (RFC 9110
/// §7.6.1), plus framing headers that `hyper` regenerates.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Client-supplied authentication headers removed on credentialed routes so the
/// sandbox cannot pair the injected credential with one of its own.
const CLIENT_AUTH_HEADERS: &[&str] = &[
    "api-key",
    "authorization",
    "cookie",
    "x-api-key",
    "x-goog-api-key",
];

/// Credential bound to a Pattern A prefix.
#[derive(Debug, Clone)]
pub(crate) struct TargetCredential {
    pub(crate) slot: CredentialSlot,
    pub(crate) header: HeaderName,
    pub(crate) config: CredentialConfig,
}

/// One Pattern A `(local_prefix, origin, credential)` target.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) prefix: String,
    pub(crate) origin: Origin,
    pub(crate) host_header: HeaderValue,
    pub(crate) credential: Option<TargetCredential>,
}

/// Error building the target table from policy.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TargetError {
    #[error(transparent)]
    Policy(#[from] bulkhead_core::PolicyError),
    #[error("route '{0}' references an unusable origin or credential")]
    Route(String),
}

/// Builds the distinct Pattern A targets declared by `config`.
pub(crate) fn targets(config: &PolicyConfig) -> Result<Vec<Target>, TargetError> {
    let mut targets: Vec<Target> = Vec::new();
    for route in &config.routes {
        let RouteTarget::PatternA {
            local_prefix,
            origin,
            ..
        } = &route.target
        else {
            continue;
        };
        // Policy validation guarantees one (origin, credential) per prefix.
        if targets.iter().any(|t| t.prefix == *local_prefix) {
            continue;
        }
        let bad_route = || TargetError::Route(route.id.clone());
        let origin = Origin::parse(origin, config.sandbox.allow_loopback_upstream)?;
        let credential = match &route.credential {
            Some(slot) => {
                let cred = config.credentials.get(slot).ok_or_else(bad_route)?;
                Some(TargetCredential {
                    slot: slot.clone(),
                    header: HeaderName::from_bytes(cred.inject_header.as_bytes())
                        .map_err(|_| bad_route())?,
                    config: cred.clone(),
                })
            }
            None => None,
        };
        targets.push(Target {
            prefix: local_prefix.clone(),
            host_header: origin.host_header().map_err(|_| bad_route())?,
            origin,
            credential,
        });
    }
    Ok(targets)
}

/// Single canonical view of an inbound request.
#[derive(Debug)]
pub(crate) struct Canonical<'p> {
    pub(crate) meta: RequestMeta,
    pub(crate) target: Option<&'p Target>,
    pub(crate) route: Option<&'p RouteConfig>,
    /// Method as persisted in audit records.
    pub(crate) audit_method: HttpMethod,
    /// Path as persisted in audit records (redacted and length-bounded).
    pub(crate) audit_path: String,
    /// Host as persisted in audit records.
    pub(crate) audit_host: String,
}

/// Canonicalizes `parts` against the listener address and policy targets.
pub(crate) fn canonicalize<'p>(
    parts: &Parts,
    local: SocketAddr,
    policy: &'p CompiledPolicy,
    targets: &'p [Target],
    matcher: &PlaceholderMatcher,
) -> Canonical<'p> {
    let (host_valid, claimed_host) = check_authority(parts, local);
    let raw_path = parts.uri.path();
    // An unparseable path keeps its raw form: the engine rejects it with `400`,
    // and it is still matched to a prefix so that verdict is attributable.
    let path =
        normalize_and_validate_request_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
    let matched = targets.iter().find_map(|t| {
        let rest = path.strip_prefix(t.prefix.as_str())?;
        match rest.as_bytes().first() {
            None => Some((t, "/")),
            Some(b'/') => Some((t, rest)),
            Some(_) => None,
        }
    });
    let (target, upstream_path) = match matched {
        Some((t, rest)) => (Some(t), rest),
        None => (None, path.as_str()),
    };
    let method = HttpMethod::parse(parts.method.as_str())
        .unwrap_or_else(|_| HttpMethod::Other("INVALID".to_owned()));
    let route = target.and_then(|t| {
        policy
            .classify_route(
                TransportMode::PatternA,
                t.origin.host(),
                Some(t.origin.port()),
                Some(&t.prefix),
                &method,
                upstream_path,
            )
            .ok()
            .flatten()
    });
    let (host, port) = match target {
        Some(t) if host_valid => (t.origin.host().to_owned(), Some(t.origin.port())),
        _ => (claimed_host, None),
    };
    // A method is an arbitrary token, so it can carry a placeholder too. Its
    // replacement must itself be a token for the record to parse back.
    let audit_method = match &method {
        HttpMethod::Other(raw) if matcher.find(raw.as_bytes()).is_some() => {
            HttpMethod::Other("REDACTED".to_owned())
        }
        HttpMethod::Other(raw) => HttpMethod::Other(bounded(raw.clone())),
        known => known.clone(),
    };
    let audit_host = bounded(matcher.redact(&host));
    // Encoded placeholders survive normalization only when the path is invalid.
    let audit_path = if matcher.find(&percent_decode(upstream_path)).is_some() {
        bounded(matcher.redact(&String::from_utf8_lossy(&percent_decode(upstream_path))))
    } else {
        bounded(upstream_path.to_owned())
    };
    let meta = RequestMeta {
        transport: TransportMode::PatternA,
        method,
        host,
        port,
        path: upstream_path.to_owned(),
        local_prefix: target.map(|t| t.prefix.clone()),
        host_valid,
        route_id: route.map(|r| r.id.clone()),
        traffic_class: route.map_or(TrafficClass::Unknown, |r| r.match_rule.class),
        endpoint_role: route.map(|r| r.match_rule.role),
        credential_slot: None,
        placeholder_valid: None,
        content_length: content_length(&parts.headers),
    };
    Canonical {
        meta,
        target,
        route,
        audit_method,
        audit_path,
        audit_host,
    }
}

impl Canonical<'_> {
    pub(crate) fn endpoint_role(&self) -> Option<EndpointRole> {
        self.meta.endpoint_role
    }

    /// Scans the method, URI, and headers, then validates the placeholder on credentialed
    /// targets, recording the result in [`RequestMeta`] for the policy engine.
    ///
    /// Returns a tripwire if a placeholder appears anywhere other than its own
    /// slot's `inject_header` on its own bound target.
    pub(crate) fn inspect_credentials(
        &mut self,
        parts: &Parts,
        policy: &CompiledPolicy,
        matcher: &PlaceholderMatcher,
        lease: &SessionLease,
    ) -> Result<Option<Decision>, LeaseRevoked> {
        if let Some(hit) = matcher.find(parts.method.as_str().as_bytes()) {
            return Ok(Some(self.misplaced(
                policy,
                &hit.slot,
                "the request method",
            )));
        }
        let uri = parts.uri.to_string();
        let uri_hit = matcher
            .find(uri.as_bytes())
            .or_else(|| matcher.find(&percent_decode(&uri)));
        if let Some(hit) = uri_hit {
            return Ok(Some(self.misplaced(policy, &hit.slot, "the request URI")));
        }
        let bound = self.target.and_then(|t| t.credential.as_ref());
        for (name, value) in &parts.headers {
            if let Some(hit) = matcher.find(name.as_str().as_bytes()) {
                return Ok(Some(self.misplaced(policy, &hit.slot, "a header name")));
            }
            for hit in matcher.find_all(value.as_bytes()) {
                let legitimate = self.meta.host_valid
                    && bound.is_some_and(|c| c.slot == hit.slot && c.header == *name);
                if !legitimate {
                    let place = format!("header '{name}'");
                    return Ok(Some(self.misplaced(policy, &hit.slot, &place)));
                }
            }
        }
        if let Some(cred) = bound {
            let valid = match presented_token(&parts.headers, &cred.header) {
                Some(token) => lease.placeholder_matches(&cred.slot, token)?,
                None => false,
            };
            self.meta.credential_slot = Some(cred.slot.clone());
            self.meta.placeholder_valid = Some(valid);
        }
        Ok(None)
    }

    fn misplaced(&self, policy: &CompiledPolicy, slot: &CredentialSlot, place: &str) -> Decision {
        policy
            .verify_placeholder_binding(slot, &self.meta)
            .err()
            .unwrap_or_else(|| placeholder_tripwire(slot, place))
    }
}

/// Tripwire for a placeholder found in `place`.
pub(crate) fn placeholder_tripwire(slot: &CredentialSlot, place: &str) -> Decision {
    Decision::Tripwire {
        kind: TripwireKind::PlaceholderExfil,
        rule_id: "safety-floor.placeholder".to_owned(),
        detail: format!("placeholder for slot '{slot}' found in {place}"),
    }
}

/// Extracts the token from `<token>` or `<scheme> <token>`; ambiguous repeated
/// headers present nothing.
fn presented_token<'h>(headers: &'h HeaderMap, name: &HeaderName) -> Option<&'h str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() {
        return None;
    }
    Some(
        value
            .split_once(' ')
            .map_or(value, |(_, token)| token.trim()),
    )
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Checks that the request addresses this loopback listener and nothing else.
///
/// Returns the host the request claims to target, preferring a cloud metadata
/// claim so the metadata floor sees it even when several authorities disagree.
fn check_authority(parts: &Parts, local: SocketAddr) -> (bool, String) {
    let mut hosts = parts.headers.get_all(header::HOST).iter();
    let header_authority = hosts
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<Authority>().ok());
    let single_host = hosts.next().is_none();
    let uri_authority = parts.uri.authority();

    let claims = [uri_authority, header_authority.as_ref()];
    let metadata = claims
        .iter()
        .flatten()
        .find(|a| is_metadata_host(a.host()))
        .copied();
    let claimed = metadata
        .or(uri_authority)
        .or(header_authority.as_ref())
        .map_or_else(|| "-".to_owned(), |a| a.host().to_owned());

    let is_local = |a: &Authority| {
        !a.as_str().contains('@')
            && is_loopback_host(a.host())
            && a.port_u16().unwrap_or(80) == local.port()
    };
    let valid = single_host
        && parts.method != Method::CONNECT
        && header_authority.as_ref().is_some_and(is_local)
        && uri_authority.is_none_or(|uri| {
            parts.uri.scheme_str() == Some("http")
                && header_authority
                    .as_ref()
                    .is_some_and(|h| h.as_str().eq_ignore_ascii_case(uri.as_str()))
        });
    (valid, claimed)
}

fn bounded(mut text: String) -> String {
    if text.len() > MAX_AUDIT_TEXT {
        let mut end = MAX_AUDIT_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Removes connection-scoped headers, headers nominated by `Connection`, and
/// any `X-Bulkhead-*` header forged by the peer.
pub(crate) fn strip_connection_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    let forged: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-bulkhead-"))
        .cloned()
        .collect();
    for name in forged {
        headers.remove(name);
    }
}

/// Rewrites client headers into the upstream request's headers.
///
/// `injected` is the real credential header; every client-supplied
/// authentication header is removed before it is inserted. With `taps_usage`,
/// the response may only use encodings the usage tap can read: the client must
/// not be able to opt out of its token budget by asking for another.
pub(crate) fn upstream_headers(
    mut headers: HeaderMap,
    target: &Target,
    injected: Option<HeaderValue>,
    taps_usage: bool,
) -> HeaderMap {
    strip_connection_headers(&mut headers);
    if taps_usage {
        restrict_accept_encoding(&mut headers);
    }
    headers.remove(header::CONTENT_LENGTH);
    headers.insert(header::HOST, target.host_header.clone());
    if let Some(cred) = &target.credential {
        for name in CLIENT_AUTH_HEADERS {
            headers.remove(*name);
        }
        headers.remove(&cred.header);
        if let Some(value) = injected {
            headers.insert(cred.header.clone(), value);
        }
    }
    headers
}

fn restrict_accept_encoding(headers: &mut HeaderMap) {
    if !headers.contains_key(header::ACCEPT_ENCODING) {
        return;
    }
    let readable: Vec<&str> = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|item| {
            let coding = item.split(';').next().unwrap_or_default().trim();
            !coding.is_empty() && ContentEncoding::parse_header(Some(coding)).is_ok()
        })
        .collect();
    let value = HeaderValue::from_str(&readable.join(", "))
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or(HeaderValue::from_static("identity"));
    headers.insert(header::ACCEPT_ENCODING, value);
}

/// Origin-form upstream URI: the canonical path plus the client's raw query.
pub(crate) fn upstream_uri(path: &str, original: &Uri) -> Result<Uri, http::Error> {
    let path_and_query = match original.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    Uri::builder().path_and_query(path_and_query).build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    const LOCAL: &str = "127.0.0.1:4100";

    fn authority(uri: &str, hosts: &[&str]) -> (bool, String) {
        let mut req = Request::builder().uri(uri);
        for host in hosts {
            req = req.header("host", *host);
        }
        check_authority(
            &req.body(()).unwrap().into_parts().0,
            LOCAL.parse().unwrap(),
        )
    }

    #[test]
    fn only_this_loopback_listener_is_a_valid_authority() {
        for host in ["127.0.0.1:4100", "localhost:4100", "[::1]:4100"] {
            assert!(authority("/x", &[host]).0, "{host}");
        }
        assert!(authority("http://127.0.0.1:4100/x", &["127.0.0.1:4100"]).0);
        for hosts in [
            &[][..],
            &["127.0.0.1"],
            &["127.0.0.1:4101"],
            &["evil.example:4100"],
            &["user@127.0.0.1:4100"],
            &["127.0.0.1:4100", "127.0.0.1:4100"],
        ] {
            assert!(!authority("/x", hosts).0, "{hosts:?}");
        }
        assert!(!authority("http://evil.example/x", &["127.0.0.1:4100"]).0);
        assert!(!authority("https://127.0.0.1:4100/x", &["127.0.0.1:4100"]).0);
    }

    #[test]
    fn metadata_claims_win_over_a_valid_looking_authority() {
        let (valid, host) = authority("http://169.254.169.254/latest", &["127.0.0.1:4100"]);
        assert!(!valid);
        assert_eq!(host, "169.254.169.254");
        let (valid, host) = authority("/latest", &["169.254.169.254"]);
        assert!(!valid);
        assert_eq!(host, "169.254.169.254");
    }

    #[test]
    fn connection_nominated_and_forged_headers_are_stripped() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "keep-alive, X-Drop-Me"),
            ("x-drop-me", "1"),
            ("transfer-encoding", "chunked"),
            ("x-bulkhead-reason", "forged"),
            ("accept", "*/*"),
        ] {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        strip_connection_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("accept"));
    }

    #[test]
    fn repeated_or_schemed_auth_headers_are_parsed_strictly() {
        let name = header::AUTHORIZATION;
        let mut headers = HeaderMap::new();
        assert_eq!(presented_token(&headers, &name), None);
        headers.append(&name, HeaderValue::from_static("Bearer tok"));
        assert_eq!(presented_token(&headers, &name), Some("tok"));
        headers.append(&name, HeaderValue::from_static("Bearer tok"));
        assert_eq!(presented_token(&headers, &name), None);
    }
}
