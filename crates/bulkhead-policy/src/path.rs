//! Fail-closed route path normalization, glob compilation, matching, and
//! exact pairwise ambiguity detection (RFC-006 §3.1, §3.3).

use std::fmt;

use thiserror::Error;

/// Errors returned when validating or normalizing route patterns, prefixes,
/// or runtime request paths.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    /// Path or pattern was empty or did not begin with `/`.
    #[error("path '{0}' must start with '/'")]
    MissingLeadingSlash(String),

    /// Path or pattern contained a NUL byte, control character, whitespace,
    /// backslash, query (`?`), or fragment (`#`).
    #[error("path contains disallowed character: {0}")]
    DisallowedCharacter(&'static str),

    /// Path or pattern contained an empty segment (`//`) or disallowed trailing slash.
    #[error("path contains empty segment or disallowed trailing slash")]
    EmptySegment,

    /// Path or pattern contained a dot traversal segment (`.` or `..`).
    #[error("path contains disallowed traversal segment")]
    TraversalSegment,

    /// Path or pattern contained malformed, double-encoded (`%25`), or
    /// path-splitting/traversal percent-encoding (`%2f`, `%5c`, `%2e`, control).
    #[error("path contains disallowed percent-encoding: {0}")]
    DisallowedPercentEncoding(&'static str),

    /// Route glob used `**` outside a standalone segment or repeated `/**/**`.
    #[error("invalid path glob syntax: {0}")]
    InvalidGlob(&'static str),

    /// Pattern A `local_prefix` contained wildcards, percent-encoding, or was `/`.
    #[error("invalid pattern_a local_prefix: {0}")]
    InvalidLocalPrefix(&'static str),
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn is_rfc3986_unreserved_non_dot(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~')
}

const fn is_allowed_raw_path_byte(b: u8) -> bool {
    // Printable ASCII excluding whitespace, backslash, query, fragment.
    matches!(b, 0x21..=0x7e) && !matches!(b, b'\\' | b'?' | b'#')
}

/// Validates and canonicalizes an inbound HTTP request path (fail-closed).
///
/// Rejects:
/// - missing leading `/`
/// - NUL, control characters, whitespace, non-ASCII, `\`, `?`, `#`
/// - double slashes (`//`)
/// - malformed `%` escapes, double-encoding (`%25`), encoded control/NUL
///   (`%00..=%1f`, `%7f`), encoded slashes (`%2f`), encoded backslashes (`%5c`),
///   and encoded dots (`%2e`)
/// - `.` and `..` path traversal segments
///
/// Unreserved percent-encoded bytes (excluding `.`, which is rejected) are
/// decoded to their canonical literal form and remaining valid percent escapes
/// are uppercased so encoding variations cannot bypass route matching.
pub fn normalize_and_validate_request_path(raw: &str) -> Result<String, PathError> {
    normalize_path_inner(raw, true)
}

fn normalize_path_inner(raw: &str, allow_trailing_slash: bool) -> Result<String, PathError> {
    if !raw.starts_with('/') {
        return Err(PathError::MissingLeadingSlash(raw.to_owned()));
    }

    let bytes = raw.as_bytes();
    let mut normalized = String::with_capacity(raw.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(PathError::DisallowedCharacter("NUL byte"));
        }
        if b == b'\\' {
            return Err(PathError::DisallowedCharacter("backslash"));
        }
        if b == b'?' {
            return Err(PathError::DisallowedCharacter("query delimiter '?'"));
        }
        if b == b'#' {
            return Err(PathError::DisallowedCharacter("fragment delimiter '#'"));
        }
        if !is_allowed_raw_path_byte(b) {
            return Err(PathError::DisallowedCharacter(
                "control, whitespace, or non-ASCII byte",
            ));
        }

        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError::DisallowedPercentEncoding(
                    "truncated percent escape",
                ));
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err(PathError::DisallowedPercentEncoding(
                    "non-hex percent escape",
                ));
            };
            let decoded = (hi << 4) | lo;
            match decoded {
                0x00..=0x1f | 0x7f => {
                    return Err(PathError::DisallowedPercentEncoding(
                        "encoded control or NUL byte",
                    ));
                }
                b'%' => {
                    return Err(PathError::DisallowedPercentEncoding(
                        "double-encoded percent '%25'",
                    ));
                }
                b'/' => {
                    return Err(PathError::DisallowedPercentEncoding("encoded slash '%2f'"));
                }
                b'\\' => {
                    return Err(PathError::DisallowedPercentEncoding(
                        "encoded backslash '%5c'",
                    ));
                }
                b'.' => {
                    return Err(PathError::DisallowedPercentEncoding("encoded dot '%2e'"));
                }
                d if is_rfc3986_unreserved_non_dot(d) => {
                    normalized.push(d as char);
                }
                _ => {
                    normalized.push('%');
                    normalized.push(bytes[i + 1].to_ascii_uppercase() as char);
                    normalized.push(bytes[i + 2].to_ascii_uppercase() as char);
                }
            }
            i += 3;
        } else {
            normalized.push(b as char);
            i += 1;
        }
    }

    if normalized == "/" {
        return Ok(normalized);
    }

    if normalized.contains("//") {
        return Err(PathError::EmptySegment);
    }

    if !allow_trailing_slash && normalized.ends_with('/') {
        return Err(PathError::EmptySegment);
    }

    // Validate every segment for dot traversal.
    let tail = &normalized[1..];
    let body = if allow_trailing_slash {
        tail.strip_suffix('/').unwrap_or(tail)
    } else {
        tail
    };
    for seg in body.split('/') {
        if seg.is_empty() {
            return Err(PathError::EmptySegment);
        }
        if seg == "."
            || seg == ".."
            || seg.starts_with(".;")
            || seg.starts_with("..;")
            || seg.starts_with(".%3B")
            || seg.starts_with("..%3B")
        {
            return Err(PathError::TraversalSegment);
        }
    }

    Ok(normalized)
}

/// Validates and canonicalizes a Pattern A `local_prefix` (e.g., `"/anthropic"`).
///
/// Rejects root `"/"`, trailing slashes, empty segments, traversal segments,
/// wildcards (`*`), and percent-encoding.
pub fn validate_local_prefix(raw: &str) -> Result<String, PathError> {
    if raw == "/" {
        return Err(PathError::InvalidLocalPrefix(
            "local_prefix cannot be bare '/'",
        ));
    }
    if raw.contains('%') {
        return Err(PathError::InvalidLocalPrefix(
            "local_prefix must not contain percent-encoding",
        ));
    }
    if raw.contains('*') {
        return Err(PathError::InvalidLocalPrefix(
            "local_prefix must not contain wildcards",
        ));
    }
    normalize_path_inner(raw, false)
}

/// Returns `true` if two distinct Pattern A `local_prefix` values overlap on a
/// path-segment boundary (e.g. `"/api"` and `"/api/v1"`), which would create
/// ambiguous reverse-proxy prefix routing.
#[must_use]
pub fn local_prefixes_conflict(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    let (shorter, longer) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    longer
        .strip_prefix(shorter)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Compiled single-segment or multi-segment pattern element within a [`PathGlob`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SegmentPattern {
    /// Exact segment literal (no `*`).
    Literal(String),
    /// Standalone `*` matching any single non-empty segment (`[^/]+`).
    AnyOne,
    /// Intra-segment glob containing one or more single `*` wildcards
    /// (e.g., `*.git`, `v*-beta`), stored as literal parts separated by `*`.
    /// Each `*` matches `[^/]*`.
    Wildcard(Vec<String>),
    /// Standalone `**` matching zero or more path segments.
    MultiWildcard,
}

impl SegmentPattern {
    fn matches_segment(&self, segment: &str) -> bool {
        if segment.is_empty() {
            return false;
        }
        match self {
            Self::Literal(lit) => segment == lit,
            Self::AnyOne => true,
            Self::Wildcard(parts) => wildcard_matches(parts, segment),
            Self::MultiWildcard => true,
        }
    }
}

/// Matches a non-empty segment against literal parts separated by `*` (`[^/]*`).
fn wildcard_matches(parts: &[String], segment: &str) -> bool {
    debug_assert!(parts.len() >= 2);
    let Some(rest) = segment.strip_prefix(parts[0].as_str()) else {
        return false;
    };
    let last = parts[parts.len() - 1].as_str();
    let Some(mut middle) = rest.strip_suffix(last) else {
        return false;
    };
    for part in &parts[1..parts.len() - 1] {
        let Some(pos) = middle.find(part.as_str()) else {
            return false;
        };
        middle = &middle[pos + part.len()..];
    }
    true
}

/// Exact single-segment overlap check for two non-`**` segment patterns.
fn single_segments_overlap(a: &SegmentPattern, b: &SegmentPattern) -> bool {
    match (a, b) {
        (SegmentPattern::Literal(x), SegmentPattern::Literal(y)) => x == y,
        (SegmentPattern::Literal(x), SegmentPattern::AnyOne)
        | (SegmentPattern::AnyOne, SegmentPattern::Literal(x)) => !x.is_empty(),
        (SegmentPattern::Literal(x), SegmentPattern::Wildcard(w))
        | (SegmentPattern::Wildcard(w), SegmentPattern::Literal(x)) => wildcard_matches(w, x),
        (SegmentPattern::AnyOne, SegmentPattern::AnyOne)
        | (SegmentPattern::AnyOne, SegmentPattern::Wildcard(_))
        | (SegmentPattern::Wildcard(_), SegmentPattern::AnyOne) => true,
        (SegmentPattern::Wildcard(wa), SegmentPattern::Wildcard(wb)) => {
            let pa = wa[0].as_str();
            let pb = wb[0].as_str();
            let sa = wa[wa.len() - 1].as_str();
            let sb = wb[wb.len() - 1].as_str();
            let prefix_ok = pa.starts_with(pb) || pb.starts_with(pa);
            let suffix_ok = sa.ends_with(sb) || sb.ends_with(sa);
            prefix_ok && suffix_ok
        }
        (SegmentPattern::MultiWildcard, _) | (_, SegmentPattern::MultiWildcard) => {
            unreachable!("single_segments_overlap called with MultiWildcard")
        }
    }
}

/// Validated, normalized declarative route path glob (RFC-006 §3.1, §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathGlob {
    canonical: String,
    segments: Vec<SegmentPattern>,
}

impl PathGlob {
    /// Parses, normalizes, and validates a declarative route path glob.
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        let canonical = normalize_path_inner(raw, false)?;
        if canonical == "/" {
            return Ok(Self {
                canonical,
                segments: Vec::new(),
            });
        }

        let mut segments = Vec::new();
        let mut prev_was_multi = false;

        for seg in canonical[1..].split('/') {
            let parsed = if seg.contains("**") {
                if seg != "**" {
                    return Err(PathError::InvalidGlob(
                        "'**' is valid only as a full path segment ('/**' or '/**/')",
                    ));
                }
                if prev_was_multi {
                    return Err(PathError::InvalidGlob(
                        "consecutive '/**/**' segments are disallowed",
                    ));
                }
                prev_was_multi = true;
                SegmentPattern::MultiWildcard
            } else {
                prev_was_multi = false;
                if seg == "*" {
                    SegmentPattern::AnyOne
                } else if seg.contains('*') {
                    let parts: Vec<String> = seg.split('*').map(str::to_owned).collect();
                    SegmentPattern::Wildcard(parts)
                } else {
                    SegmentPattern::Literal(seg.to_owned())
                }
            };
            segments.push(parsed);
        }

        Ok(Self {
            canonical,
            segments,
        })
    }

    /// Returns the canonical pattern string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Validates and normalizes `raw_request_path` before testing whether it
    /// matches this glob.
    pub fn matches(&self, raw_request_path: &str) -> Result<bool, PathError> {
        let normalized = normalize_and_validate_request_path(raw_request_path)?;
        Ok(self.matches_normalized(&normalized))
    }

    /// Matches an already-normalized request path (as returned by
    /// [`normalize_and_validate_request_path`]) in $O(P \times R)$ time without
    /// exponential backtracking.
    #[must_use]
    pub fn matches_normalized(&self, normalized_path: &str) -> bool {
        if !normalized_path.starts_with('/') {
            return false;
        }
        // Non-root paths with a trailing slash do not match normalized route globs.
        if normalized_path.len() > 1 && normalized_path.ends_with('/') {
            return false;
        }

        let req_segments: Vec<&str> = if normalized_path == "/" {
            Vec::new()
        } else {
            normalized_path[1..].split('/').collect()
        };

        let p_len = self.segments.len();
        let r_len = req_segments.len();
        let mut dp = vec![vec![false; r_len + 1]; p_len + 1];
        dp[p_len][r_len] = true;

        for pi in (0..p_len).rev() {
            match &self.segments[pi] {
                SegmentPattern::MultiWildcard => {
                    // `**` matches 0 segments or consumes 1 segment and stays on `**`.
                    for ri in (0..=r_len).rev() {
                        dp[pi][ri] = dp[pi + 1][ri] || (ri < r_len && dp[pi][ri + 1]);
                    }
                }
                seg_pat => {
                    for ri in 0..r_len {
                        if seg_pat.matches_segment(req_segments[ri]) {
                            dp[pi][ri] = dp[pi + 1][ri + 1];
                        }
                    }
                }
            }
        }

        dp[0][0]
    }

    /// Returns `true` if there exists at least one valid normalized request path
    /// matched by both `self` and `other` (RFC-006 §3.3 ambiguity check).
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        let a = &self.segments;
        let b = &other.segments;
        let m = a.len();
        let n = b.len();

        let mut dp = vec![vec![false; n + 1]; m + 1];
        dp[m][n] = true;

        for i in (0..=m).rev() {
            for j in (0..=n).rev() {
                if i == m && j == n {
                    continue;
                }
                let a_multi = i < m && matches!(a[i], SegmentPattern::MultiWildcard);
                let b_multi = j < n && matches!(b[j], SegmentPattern::MultiWildcard);

                dp[i][j] = if a_multi && b_multi {
                    dp[i + 1][j] || dp[i][j + 1]
                } else if a_multi {
                    dp[i + 1][j] || (j < n && dp[i][j + 1])
                } else if b_multi {
                    dp[i][j + 1] || (i < m && dp[i + 1][j])
                } else if i < m && j < n {
                    single_segments_overlap(&a[i], &b[j]) && dp[i + 1][j + 1]
                } else {
                    false
                };
            }
        }

        dp[0][0]
    }
}

impl fmt::Display for PathGlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}
