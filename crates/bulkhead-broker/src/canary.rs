//! Literal placeholder exfiltration canary (RFC-002 §3.2, RFC-004 §5, `OQ-08`).
//!
//! [`PlaceholderMatcher`] is an Aho-Corasick automaton over every placeholder
//! minted for the session. [`RollingScanner`] applies it to a chunked body
//! while withholding the trailing `max_ph_len - 1` bytes: that tail is both the
//! overlap needed to see a match split across chunks and the only place a
//! not-yet-recognized placeholder prefix can sit, so an aborted upload leaks no
//! placeholder bytes at all, not merely no complete placeholder.
//!
//! This is a cleartext canary, not content DLP. Encoded or compressed bodies
//! (for example `Content-Encoding: gzip`) are scanned as sent.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use bulkhead_core::{CredentialSlot, PlaceholderToken};
use bytes::{Bytes, BytesMut};
use thiserror::Error;

/// Replacement written over placeholder text before it reaches an audit record.
const REDACTED: &str = "[REDACTED]";

/// Failure to compile the placeholder automaton.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("failed to build placeholder matcher: {0}")]
pub struct MatcherBuildError(String);

/// A session placeholder was found where it must not appear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryHit {
    /// Slot whose placeholder matched. Never carries the placeholder itself.
    pub slot: CredentialSlot,
}

/// Aho-Corasick matcher over all placeholders of one session.
///
/// Matching ignores ASCII case: placeholders are lowercase hex, so changing case
/// would otherwise be a lossless way around the canary.
pub struct PlaceholderMatcher {
    automaton: Option<AhoCorasick>,
    slots: Vec<CredentialSlot>,
    overlap: usize,
}

impl fmt::Debug for PlaceholderMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The automaton embeds placeholder bytes, so it is never printed.
        f.debug_struct("PlaceholderMatcher")
            .field("slots", &self.slots)
            .field("overlap", &self.overlap)
            .finish_non_exhaustive()
    }
}

impl PlaceholderMatcher {
    /// Compiles a matcher for the given session placeholders.
    pub fn new<'a>(
        placeholders: impl IntoIterator<Item = (&'a CredentialSlot, &'a PlaceholderToken)>,
    ) -> Result<Self, MatcherBuildError> {
        let (slots, patterns): (Vec<_>, Vec<_>) = placeholders
            .into_iter()
            .map(|(slot, ph)| (slot.clone(), ph.expose().as_bytes()))
            .unzip();
        let max_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let automaton = if patterns.is_empty() {
            None
        } else {
            let built = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&patterns);
            Some(built.map_err(|e| MatcherBuildError(e.to_string()))?)
        };
        Ok(Self {
            automaton,
            slots,
            overlap: max_len.saturating_sub(1),
        })
    }

    /// Bytes of overlap (`max_ph_len - 1`) retained between chunks.
    #[must_use]
    pub const fn overlap(&self) -> usize {
        self.overlap
    }

    /// Returns the first placeholder found in `haystack`.
    #[must_use]
    pub fn find(&self, haystack: &[u8]) -> Option<CanaryHit> {
        self.find_all(haystack).next()
    }

    /// Iterates over every placeholder found in `haystack`.
    pub fn find_all<'h>(&'h self, haystack: &'h [u8]) -> impl Iterator<Item = CanaryHit> + 'h {
        self.automaton
            .iter()
            .flat_map(move |ac| ac.find_iter(haystack))
            .map(|m| CanaryHit {
                slot: self.slots[m.pattern().as_usize()].clone(),
            })
    }

    /// Replaces any placeholder in `text` so it is safe to persist.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        match &self.automaton {
            Some(ac) => ac.replace_all(text, &vec![REDACTED; self.slots.len()]),
            None => text.to_owned(),
        }
    }
}

/// Incremental scanner releasing only bytes proven free of placeholders.
#[derive(Debug)]
pub struct RollingScanner {
    matcher: Arc<PlaceholderMatcher>,
    /// Withheld tail, at most `overlap` bytes.
    tail: Bytes,
}

impl RollingScanner {
    /// Starts scanning a new body.
    #[must_use]
    pub const fn new(matcher: Arc<PlaceholderMatcher>) -> Self {
        Self {
            matcher,
            tail: Bytes::new(),
        }
    }

    /// Continues after a prefix that was scanned elsewhere, whose last `overlap`
    /// bytes are `tail`.
    const fn resume(matcher: Arc<PlaceholderMatcher>, tail: Bytes) -> Self {
        Self { matcher, tail }
    }

    /// Scans `chunk` together with the withheld tail, appending the bytes that
    /// are now safe to forward to `out`.
    ///
    /// On a hit nothing further is released and the tail is discarded.
    pub fn push(&mut self, chunk: Bytes, out: &mut VecDeque<Bytes>) -> Result<(), CanaryHit> {
        let overlap = self.matcher.overlap();
        if overlap == 0 {
            push_nonempty(out, chunk);
            return Ok(());
        }
        if chunk.len() <= 2 * overlap {
            // Small chunk: joining is cheaper than tracking two fragments.
            let mut joined = BytesMut::with_capacity(self.tail.len() + chunk.len());
            joined.extend_from_slice(&self.tail);
            joined.extend_from_slice(&chunk);
            let joined = joined.freeze();
            self.scan(&joined)?;
            self.release(joined, out);
            return Ok(());
        }

        // A match either straddles the seam or lies wholly inside `chunk`.
        if !self.tail.is_empty() {
            let mut seam = BytesMut::with_capacity(self.tail.len() + overlap);
            seam.extend_from_slice(&self.tail);
            seam.extend_from_slice(&chunk[..overlap]);
            self.scan(&seam)?;
        }
        self.scan(&chunk)?;
        push_nonempty(out, std::mem::take(&mut self.tail));
        self.release(chunk, out);
        Ok(())
    }

    /// Ends the body, releasing the withheld tail.
    pub fn finish(&mut self, out: &mut VecDeque<Bytes>) {
        push_nonempty(out, std::mem::take(&mut self.tail));
    }

    fn scan(&mut self, haystack: &[u8]) -> Result<(), CanaryHit> {
        match self.matcher.find(haystack) {
            Some(hit) => {
                self.tail = Bytes::new();
                Err(hit)
            }
            None => Ok(()),
        }
    }

    fn release(&mut self, mut scanned: Bytes, out: &mut VecDeque<Bytes>) {
        let keep_from = scanned.len().saturating_sub(self.matcher.overlap());
        // Copied so a stalled upload does not pin the chunk's allocation.
        self.tail = Bytes::copy_from_slice(&scanned[keep_from..]);
        scanned.truncate(keep_from);
        push_nonempty(out, scanned);
    }
}

/// Contiguous, scanned head of a body.
///
/// Storage is allocated once at its final size, so memory use does not depend
/// on how the peer chunks its upload.
#[derive(Debug)]
pub(crate) struct ScannedPrefix {
    matcher: Arc<PlaceholderMatcher>,
    buf: Vec<u8>,
    capacity: usize,
}

impl ScannedPrefix {
    pub(crate) fn with_capacity(matcher: Arc<PlaceholderMatcher>, capacity: usize) -> Self {
        Self {
            matcher,
            buf: Vec::with_capacity(capacity),
            capacity,
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.buf.len() >= self.capacity
    }

    /// Moves bytes from the front of `chunk` until it is empty or the prefix is
    /// full, scanning them together with the overlap already held.
    pub(crate) fn fill(&mut self, chunk: &mut Bytes) -> Result<(), CanaryHit> {
        let room = self.capacity.saturating_sub(self.buf.len());
        let taken = chunk.split_to(room.min(chunk.len()));
        let scan_from = self.buf.len().saturating_sub(self.matcher.overlap());
        self.buf.extend_from_slice(&taken);
        self.matcher
            .find(&self.buf[scan_from..])
            .map_or(Ok(()), Err)
    }

    /// The whole body, once it has ended.
    pub(crate) fn finish(self) -> (Vec<u8>, RollingScanner) {
        (self.buf, RollingScanner::new(self.matcher))
    }

    /// The releasable bytes, and a scanner holding back the overlap window.
    pub(crate) fn split(mut self) -> (Vec<u8>, RollingScanner) {
        let keep_from = self.buf.len().saturating_sub(self.matcher.overlap());
        let tail = Bytes::copy_from_slice(&self.buf[keep_from..]);
        self.buf.truncate(keep_from);
        (self.buf, RollingScanner::resume(self.matcher, tail))
    }
}

fn push_nonempty(out: &mut VecDeque<Bytes>, chunk: Bytes) {
    if !chunk.is_empty() {
        out.push_back(chunk);
    }
}

/// Decodes `%XX` escapes so a percent-encoded placeholder is still recognized.
#[must_use]
pub(crate) fn percent_decode(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escape = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(decoded) = escape {
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_core::SessionId;

    fn fixture() -> (Arc<PlaceholderMatcher>, Vec<String>) {
        let sid = SessionId::parse("cafebabe").unwrap();
        let slots = ["llm", "scm"].map(|s| CredentialSlot::parse(s).unwrap());
        let tokens = [[0x11; 16], [0x22; 16]].map(|e| PlaceholderToken::from_entropy(&sid, e));
        let matcher = PlaceholderMatcher::new(slots.iter().zip(tokens.iter())).unwrap();
        let raw = tokens.iter().map(|t| t.expose().to_owned()).collect();
        (Arc::new(matcher), raw)
    }

    /// Feeds `body` split at `sizes` (cycled) and returns what was released.
    fn run(
        matcher: &Arc<PlaceholderMatcher>,
        body: &[u8],
        sizes: &[usize],
    ) -> (Vec<u8>, Option<CanaryHit>) {
        let mut scanner = RollingScanner::new(Arc::clone(matcher));
        let mut out = VecDeque::new();
        let mut hit = None;
        let mut rest = body;
        for size in sizes.iter().cycle() {
            if rest.is_empty() {
                scanner.finish(&mut out);
                break;
            }
            let (head, tail) = rest.split_at((*size).min(rest.len()));
            rest = tail;
            if let Err(h) = scanner.push(Bytes::copy_from_slice(head), &mut out) {
                hit = Some(h);
                break;
            }
        }
        (out.into_iter().flatten().collect(), hit)
    }

    #[test]
    fn clean_bodies_pass_through_byte_exact_at_any_chunking() {
        let (matcher, _) = fixture();
        let body: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
        for sizes in [&[1][..], &[7, 49, 50], &[51, 3], &[98, 99, 100], &[4096]] {
            let (released, hit) = run(&matcher, &body, sizes);
            assert_eq!(hit, None);
            assert_eq!(released, body, "sizes {sizes:?}");
        }
    }

    #[test]
    fn split_placeholder_is_caught_at_every_offset_without_leaking_a_prefix() {
        let (matcher, raw) = fixture();
        for (idx, ph) in raw.iter().enumerate() {
            for lead in [0usize, 1, 48, 49, 50, 150] {
                let mut body = vec![b'.'; lead];
                body.extend_from_slice(ph.as_bytes());
                body.extend_from_slice(&[b'.'; 200]);
                for cut in 1..body.len() {
                    let (released, hit) = run(&matcher, &body, &[cut, body.len()]);
                    let hit = hit.expect("placeholder must be detected");
                    assert_eq!(hit.slot.as_str(), ["llm", "scm"][idx]);
                    assert!(
                        released.iter().all(|b| *b == b'.'),
                        "leaked placeholder bytes at lead {lead} cut {cut}"
                    );
                }
                let (released, hit) = run(&matcher, &body, &[1]);
                assert!(hit.is_some());
                assert!(released.iter().all(|b| *b == b'.'));
            }
        }
    }

    #[test]
    fn prefix_memory_is_fixed_under_one_byte_chunks_and_seams_are_scanned() {
        let (matcher, raw) = fixture();
        let capacity = 64 * 1024;
        let mut prefix = ScannedPrefix::with_capacity(Arc::clone(&matcher), capacity);
        let allocated = prefix.buf.capacity();
        while !prefix.is_full() {
            prefix.fill(&mut Bytes::from_static(b".")).unwrap();
        }
        assert_eq!(
            (prefix.buf.len(), prefix.buf.capacity()),
            (capacity, allocated)
        );
        let mut extra = Bytes::from_static(b"abc");
        prefix.fill(&mut extra).unwrap();
        assert_eq!(extra, "abc", "a full prefix takes nothing");

        // The placeholder straddles the end of the prefix.
        for split in 1..raw[0].len() {
            let (head, tail) = raw[0].split_at(split);
            let mut prefix = ScannedPrefix::with_capacity(Arc::clone(&matcher), 300 + split);
            prefix.fill(&mut Bytes::from(vec![b'.'; 300])).unwrap();
            for byte in head.bytes() {
                prefix.fill(&mut Bytes::from(vec![byte])).unwrap();
            }
            let (released, mut scanner) = prefix.split();
            assert!(released.iter().all(|b| *b == b'.'));
            let mut out = VecDeque::new();
            let tail = Bytes::copy_from_slice(tail.as_bytes());
            assert!(scanner.push(tail, &mut out).is_err(), "split {split}");
            assert!(out.is_empty());
        }
    }

    #[test]
    fn matching_ignores_ascii_case() {
        let (matcher, raw) = fixture();
        let upper = raw[0].to_ascii_uppercase();
        assert!(matcher.find(upper.as_bytes()).is_some());
        assert_eq!(matcher.redact(&upper), REDACTED);
    }

    #[test]
    fn empty_matcher_forwards_everything_immediately() {
        let matcher = Arc::new(PlaceholderMatcher::new(std::iter::empty()).unwrap());
        assert_eq!(matcher.overlap(), 0);
        assert_eq!(matcher.find(b"bk_ph_v1_"), None);
        let mut out = VecDeque::new();
        RollingScanner::new(matcher)
            .push(Bytes::from_static(b"abc"), &mut out)
            .unwrap();
        assert_eq!(out, [Bytes::from_static(b"abc")]);
    }

    #[test]
    fn redaction_and_debug_never_expose_placeholders() {
        let (matcher, raw) = fixture();
        let text = matcher.redact(&format!("/a/{}/b", raw[1]));
        assert_eq!(text, "/a/[REDACTED]/b");
        assert!(!format!("{matcher:?}").contains("bk_ph_v1_"));
    }

    #[test]
    fn percent_decoding_reveals_encoded_placeholders_and_tolerates_junk() {
        assert_eq!(percent_decode("a%5Fb%zz%4"), b"a_b%zz%4");
        assert_eq!(percent_decode("%"), b"%");
        assert_eq!(percent_decode("%+1é"), "%+1é".as_bytes());
    }
}
