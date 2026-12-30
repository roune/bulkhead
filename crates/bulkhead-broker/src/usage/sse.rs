//! Streaming Server-Sent Events (SSE) framer with bounded line/event resync
//! (RFC-006 §5.3).
//!
//! Handles arbitrary chunk boundaries (including 1-byte chunks, split `\r\n`
//! endings, and multi-byte UTF-8 sequences split across chunks). When any
//! single line or assembled event payload exceeds `max_line_bytes` (default
//! `512 KiB`), only that oversized line/event is discarded via
//! `skip_until_newline` resync so subsequent usage events in the same stream
//! still parse cleanly.

use super::limits::MAX_SSE_LINE_BYTES;

/// Incremental, memory-bounded SSE event parser.
#[derive(Debug)]
pub(crate) struct SseParser {
    max_line_bytes: usize,
    line_buf: Vec<u8>,
    data_buf: Vec<u8>,
    has_data: bool,
    skip_until_newline: bool,
    skip_current_event: bool,
    pending_lf: bool,
    bom_checked: bool,
    bom_buf: [u8; 3],
    bom_len: usize,
    oversized_lines_skipped: u64,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new(MAX_SSE_LINE_BYTES)
    }
}

impl SseParser {
    /// Creates a new SSE parser enforcing `max_line_bytes` on both individual
    /// lines and assembled multi-line `data:` event payloads.
    pub(crate) fn new(max_line_bytes: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(1),
            line_buf: Vec::new(),
            data_buf: Vec::new(),
            has_data: false,
            skip_until_newline: false,
            skip_current_event: false,
            pending_lf: false,
            bom_checked: false,
            bom_buf: [0; 3],
            bom_len: 0,
            oversized_lines_skipped: 0,
        }
    }

    /// Returns the number of oversized SSE lines/events discarded and resynced.
    pub(crate) const fn oversized_lines_skipped(&self) -> u64 {
        self.oversized_lines_skipped
    }

    /// Feeds raw decompressed bytes into the SSE framer, invoking `on_event`
    /// with `(data_payload, oversized_events_skipped_so_far)` for each
    /// completed SSE event.
    pub(crate) fn push(&mut self, mut bytes: &[u8], on_event: &mut impl FnMut(&[u8], u64)) {
        if bytes.is_empty() {
            return;
        }

        // Strip a single optional leading UTF-8 BOM (`0xEF 0xBB 0xBF`) even if
        // split across 1-byte chunks (WHATWG SSE §9.2.6).
        if !self.bom_checked {
            const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            while !bytes.is_empty() && self.bom_len < 3 {
                let b = bytes[0];
                if b == BOM[self.bom_len] {
                    self.bom_buf[self.bom_len] = b;
                    self.bom_len += 1;
                    bytes = &bytes[1..];
                    if self.bom_len == 3 {
                        // Full BOM matched and stripped.
                        self.bom_checked = true;
                        self.bom_len = 0;
                        break;
                    }
                } else {
                    self.bom_checked = true;
                    let prefix_len = self.bom_len;
                    let prefix = self.bom_buf;
                    self.bom_len = 0;
                    if prefix_len > 0 {
                        self.push_after_bom(&prefix[..prefix_len], on_event);
                    }
                    break;
                }
            }
            if !self.bom_checked {
                return;
            }
        }

        self.push_after_bom(bytes, on_event);
    }

    fn push_after_bom(&mut self, mut bytes: &[u8], on_event: &mut impl FnMut(&[u8], u64)) {
        while !bytes.is_empty() {
            if self.pending_lf {
                self.pending_lf = false;
                if bytes[0] == b'\n' {
                    bytes = &bytes[1..];
                    continue;
                }
            }

            if self.skip_until_newline {
                if let Some(pos) = bytes.iter().position(|&b| b == b'\n' || b == b'\r') {
                    let delim = bytes[pos];
                    bytes = &bytes[pos + 1..];
                    self.skip_until_newline = false;
                    if delim == b'\r' {
                        self.pending_lf = true;
                    }
                } else {
                    // Entire chunk belongs to the discarded oversized line.
                    return;
                }
                continue;
            }

            if let Some(pos) = bytes.iter().position(|&b| b == b'\n' || b == b'\r') {
                let segment = &bytes[..pos];
                let delim = bytes[pos];
                bytes = &bytes[pos + 1..];
                if delim == b'\r' {
                    self.pending_lf = true;
                }

                if self.line_buf.len().saturating_add(segment.len()) > self.max_line_bytes {
                    self.discard_oversized_line(segment);
                    // We already consumed the line terminator, so no need to set
                    // `skip_until_newline`.
                    continue;
                }

                if self.line_buf.is_empty() {
                    self.process_line(segment, on_event);
                } else {
                    self.line_buf.extend_from_slice(segment);
                    let line = std::mem::take(&mut self.line_buf);
                    self.process_line(&line, on_event);
                    self.line_buf = line;
                    self.line_buf.clear();
                }
            } else {
                // No newline in the remaining slice.
                if self.line_buf.len().saturating_add(bytes.len()) > self.max_line_bytes {
                    self.discard_oversized_line(bytes);
                    self.skip_until_newline = true;
                    return;
                }
                self.line_buf.extend_from_slice(bytes);
                return;
            }
        }
    }

    /// Finalizes the stream.
    ///
    /// When `stream_completed` is `true`, flushes any unterminated trailing
    /// line and dispatches any buffered trailing event (accommodating servers
    /// that omit the final blank line). When `stream_completed` is `false`,
    /// unterminated partial lines/events are discarded rather than dispatched
    /// as truncated JSON so prior partial usage is not overwritten by a
    /// spurious parse error.
    pub(crate) fn finish(&mut self, stream_completed: bool, on_event: &mut impl FnMut(&[u8], u64)) {
        if !stream_completed {
            self.line_buf.clear();
            self.data_buf.clear();
            self.has_data = false;
            self.skip_current_event = false;
            self.skip_until_newline = false;
            return;
        }

        // Flush any partial BOM prefix that turned out to be the entire stream.
        if !self.bom_checked && self.bom_len > 0 {
            self.bom_checked = true;
            let prefix_len = self.bom_len;
            let prefix = self.bom_buf;
            self.bom_len = 0;
            self.push_after_bom(&prefix[..prefix_len], on_event);
        }

        if !self.skip_until_newline && !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            self.process_line(&line, on_event);
        }
        self.line_buf.clear();
        self.dispatch_event(on_event);
    }

    fn discard_oversized_line(&mut self, incoming_segment: &[u8]) {
        let first_byte = self
            .line_buf
            .first()
            .copied()
            .or_else(|| incoming_segment.first().copied());
        // Oversized comment lines (`:...`) cannot carry JSON usage and do not
        // taint an in-progress event or stream status; oversized field lines
        // (`data:...`) taint the current event until the next blank-line
        // boundary and increment the skipped-event counter.
        if first_byte != Some(b':') {
            self.skip_current_event = true;
            self.data_buf.clear();
            self.has_data = false;
            self.oversized_lines_skipped = self.oversized_lines_skipped.saturating_add(1);
        }
        self.line_buf.clear();
    }

    fn process_line(&mut self, line: &[u8], on_event: &mut impl FnMut(&[u8], u64)) {
        if line.is_empty() {
            self.dispatch_event(on_event);
            return;
        }

        // Comment line.
        if line[0] == b':' {
            return;
        }

        if self.skip_current_event {
            return;
        }

        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let field = &line[..colon];
                let mut val = &line[colon + 1..];
                // WHATWG SSE: strip at most one leading U+0020 SPACE.
                if val.first() == Some(&b' ') {
                    val = &val[1..];
                }
                (field, val)
            }
            None => (line, &[][..]),
        };

        if field == b"data" {
            let extra = value.len() + usize::from(self.has_data);
            if self.data_buf.len().saturating_add(extra) > self.max_line_bytes {
                self.skip_current_event = true;
                self.data_buf.clear();
                self.has_data = false;
                self.oversized_lines_skipped = self.oversized_lines_skipped.saturating_add(1);
                return;
            }
            if self.has_data {
                self.data_buf.push(b'\n');
            }
            self.data_buf.extend_from_slice(value);
            self.has_data = true;
        }
        // Other fields (`event`, `id`, `retry`) are intentionally ignored:
        // extractors dispatch on JSON `data.type` per RFC-006 §5.2.
    }

    fn dispatch_event(&mut self, on_event: &mut impl FnMut(&[u8], u64)) {
        if self.skip_current_event {
            self.skip_current_event = false;
            self.data_buf.clear();
            self.has_data = false;
            return;
        }
        if self.has_data {
            let payload = std::mem::take(&mut self.data_buf);
            self.has_data = false;
            on_event(&payload, self.oversized_lines_skipped);
            self.data_buf = payload;
            self.data_buf.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_lf_cr_and_one_byte_utf8_splits() {
        let stream = "\u{FEFF}: keepalive\r\nevent: message_start\r\ndata: {\"text\":\"🦀\"}\r\n\r\ndata: line1\ndata: line2\n\ndata: final\r\r";
        let mut events = Vec::new();
        let mut parser = SseParser::default();
        for b in stream.as_bytes() {
            parser.push(std::slice::from_ref(b), &mut |ev, _| {
                events.push(String::from_utf8(ev.to_vec()).unwrap());
            });
        }
        parser.finish(true, &mut |ev, _| {
            events.push(String::from_utf8(ev.to_vec()).unwrap());
        });

        assert_eq!(events, vec!["{\"text\":\"🦀\"}", "line1\nline2", "final"]);
    }

    #[test]
    fn resyncs_after_oversized_line_so_trailing_event_parses() {
        let mut parser = SseParser::new(64);
        let mut events = Vec::new();

        let big = format!(
            "data: {{\"delta\":\"{}\"}}\n\ndata: {{\"usage\":42}}\n\n",
            "x".repeat(200)
        );
        // Split across small chunks to exercise streaming skip_until_newline.
        for chunk in big.as_bytes().chunks(13) {
            parser.push(chunk, &mut |ev, skipped| {
                events.push((String::from_utf8(ev.to_vec()).unwrap(), skipped));
            });
        }
        parser.finish(true, &mut |ev, skipped| {
            events.push((String::from_utf8(ev.to_vec()).unwrap(), skipped));
        });

        assert_eq!(parser.oversized_lines_skipped(), 1);
        assert_eq!(events, vec![("{\"usage\":42}".to_owned(), 1)]);
    }

    #[test]
    fn oversized_comment_does_not_increment_skipped_events() {
        let mut parser = SseParser::new(32);
        let mut events = Vec::new();

        let stream = format!(": {}\ndata: {{\"ok\":true}}\n\n", "c".repeat(120));
        for chunk in stream.as_bytes().chunks(7) {
            parser.push(chunk, &mut |ev, skipped| {
                events.push((String::from_utf8(ev.to_vec()).unwrap(), skipped));
            });
        }
        parser.finish(true, &mut |ev, skipped| {
            events.push((String::from_utf8(ev.to_vec()).unwrap(), skipped));
        });

        assert_eq!(parser.oversized_lines_skipped(), 0);
        assert_eq!(events, vec![("{\"ok\":true}".to_owned(), 0)]);
    }

    #[test]
    fn resyncs_after_oversized_multiline_event() {
        let mut parser = SseParser::new(32);
        let mut events = Vec::new();

        let stream = b"data: 0123456789abcdef\ndata: 0123456789abcdef0123\n\ndata: ok\n\n";
        parser.push(stream, &mut |ev, _| {
            events.push(String::from_utf8(ev.to_vec()).unwrap());
        });
        parser.finish(true, &mut |ev, _| {
            events.push(String::from_utf8(ev.to_vec()).unwrap());
        });

        assert_eq!(parser.oversized_lines_skipped(), 1);
        assert_eq!(events, vec!["ok"]);
    }

    #[test]
    fn truncated_stream_discards_unterminated_partial_line() {
        let mut parser = SseParser::default();
        let mut events = Vec::new();

        parser.push(b"data: {\"a\":1}\n\ndata: {\"b\":", &mut |ev, _| {
            events.push(String::from_utf8(ev.to_vec()).unwrap());
        });
        parser.finish(false, &mut |ev, _| {
            events.push(String::from_utf8(ev.to_vec()).unwrap());
        });

        assert_eq!(events, vec!["{\"a\":1}"]);
    }
}
