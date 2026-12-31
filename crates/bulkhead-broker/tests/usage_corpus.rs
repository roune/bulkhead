//! Golden corpus and adversarial safety tests for passive LLM usage extraction
//! (`crates/bulkhead-broker/src/usage/`).
//!
//! Every test asserts byte-exact client output parity alongside canonical
//! `TokenUsage` normalization, streaming chunk-split resilience, compression
//! fidelity (`identity`, `gzip`, `br`, `deflate`), and decompression-bomb caps.

use std::io::{Cursor, Read, Write};

use brotli::CompressorWriter as BrotliEncoder;
use bulkhead_broker::usage::{
    AnthropicUsageExtractor, GeminiUsageExtractor, MAX_DECOMPRESSED_TAP_BYTES,
    OpenAiChatUsageExtractor, OpenAiRequestMeta, OpenAiResponsesUsageExtractor,
    OpenAiStreamUsagePolicy, PassiveTeeReader, PassiveTeeWriter, PassiveUsageTee, UsageTapLimits,
    extractor_for_format, maybe_inject_openai_stream_usage,
};
use bulkhead_core::{
    LlmUsageExtractor, TokenUsage, UsageExtractionStatus, UsageFormat, UsageResponseMeta,
};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn deflate_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn brotli_compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = BrotliEncoder::new(&mut out, 4096, 5, 22);
        enc.write_all(data).unwrap();
    }
    out
}

/// Tees `wire_bytes` in chunks of `chunk_size` through [`PassiveUsageTee`],
/// asserting byte-exact client output parity and canonical [`TokenUsage`]
/// validity on every run.
fn run_tee_parity(
    extractor: &dyn LlmUsageExtractor,
    meta: &UsageResponseMeta<'_>,
    wire_bytes: &[u8],
    chunk_size: usize,
    stream_completed: bool,
) -> (TokenUsage, u64, u64) {
    run_tee_parity_with_limits(
        extractor,
        meta,
        UsageTapLimits::default(),
        wire_bytes,
        chunk_size,
        stream_completed,
    )
}

fn run_tee_parity_with_limits(
    extractor: &dyn LlmUsageExtractor,
    meta: &UsageResponseMeta<'_>,
    limits: UsageTapLimits,
    wire_bytes: &[u8],
    chunk_size: usize,
    stream_completed: bool,
) -> (TokenUsage, u64, u64) {
    let mut tee = PassiveUsageTee::with_limits(extractor, meta, limits);
    let mut client_received = Vec::with_capacity(wire_bytes.len());
    for chunk in wire_bytes.chunks(chunk_size.max(1)) {
        let forwarded = tee.tee_chunk(chunk.to_vec());
        client_received.extend_from_slice(&forwarded);
    }
    assert_eq!(
        client_received, wire_bytes,
        "client must always receive byte-exact upstream wire bytes"
    );
    let wire_seen = tee.wire_bytes_seen();
    let decomp_seen = tee.decompressed_bytes_seen();
    let usage = tee.finish(stream_completed);
    assert!(
        usage.validate().is_ok(),
        "extracted TokenUsage must always satisfy canonical invariants: {usage:?}"
    );
    (usage, wire_seen, decomp_seen)
}

// ===========================================================================
// 1. Anthropic Messages (`/v1/messages`) — JSON & SSE
// ===========================================================================

#[test]
fn anthropic_json_canonical_normalization_across_encodings() {
    let body = br#"{
        "id": "msg_01XYZ",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-5-20250929",
        "content": [{"type": "text", "text": "Hello \uD83E\uDD80"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 1234,
            "cache_creation_input_tokens": 500,
            "cache_read_input_tokens": 890,
            "cache_creation": {
                "ephemeral_5m_input_tokens": 400,
                "ephemeral_1h_input_tokens": 100
            },
            "output_tokens": 567
        }
    }"#;

    let extractor = AnthropicUsageExtractor::new();
    let variants: [(&str, Option<&str>, Vec<u8>); 4] = [
        ("identity", None, body.to_vec()),
        ("gzip", Some("gzip"), gzip_compress(body)),
        ("br", Some("br"), brotli_compress(body)),
        ("deflate", Some("deflate"), deflate_compress(body)),
    ];

    for (label, encoding, wire) in variants {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("application/json; charset=utf-8"),
            content_encoding: encoding,
            request_path: "/v1/messages",
        };
        let (usage, _, _) = run_tee_parity(&extractor, &meta, &wire, 17, true);
        assert_eq!(usage.status, UsageExtractionStatus::Ok, "encoding={label}");
        assert_eq!(usage.input_tokens, 2624, "encoding={label}");
        assert_eq!(usage.uncached_input_tokens(), 1234, "encoding={label}");
        assert_eq!(usage.cache_write_tokens, 500, "encoding={label}");
        assert_eq!(usage.cache_read_tokens, 890, "encoding={label}");
        assert_eq!(usage.output_tokens, 567, "encoding={label}");
        assert_eq!(usage.reasoning_tokens, 0, "encoding={label}");
        assert_eq!(usage.total_tokens(), 3191, "encoding={label}");
        assert_eq!(
            usage.model_id.as_deref(),
            Some("claude-sonnet-4-5-20250929"),
            "encoding={label}"
        );
    }
}

#[test]
fn anthropic_sse_cumulative_output_chunk_splits_utf8_and_compressed() {
    // Deliberately omits/mismatches `event:` headers to prove JSON `data.type`
    // dispatch, includes multi-byte UTF-8 emojis/CJK, and emits two
    // `message_delta` events to verify cumulative overwrite (not summation).
    let sse = concat!(
        "event: ignored_header\r\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-4-1\",\"usage\":{\"input_tokens\":420,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":88,\"output_tokens\":1}}}\r\n\r\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"🦀 日本語 streaming\"}}\r\n\r\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null},\"usage\":{\"output_tokens\":50}}\r\n\r\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":430,\"output_tokens\":137}}\r\n\r\n",
        "data: {\"type\":\"message_stop\"}\r\n\r\n"
    );

    let extractor = AnthropicUsageExtractor::new();
    // Include multi-member gzip (two concatenated gzip frames) as well as br and 1-byte identity splits.
    let split = sse.len() / 2;
    let mut multi_gz = gzip_compress(&sse.as_bytes()[..split]);
    multi_gz.extend_from_slice(&gzip_compress(&sse.as_bytes()[split..]));

    let cases: [(&str, Option<&str>, Vec<u8>, usize); 4] = [
        (
            "identity-1byte",
            Some("identity"),
            sse.as_bytes().to_vec(),
            1,
        ),
        ("gzip-multi-member", Some("GZIP"), multi_gz, 7),
        ("br-3byte", Some("Br"), brotli_compress(sse.as_bytes()), 3),
        (
            "deflate-1byte",
            Some("deflate"),
            deflate_compress(sse.as_bytes()),
            1,
        ),
    ];

    for (label, encoding, wire, chunk_size) in cases {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream; charset=utf-8"),
            content_encoding: encoding,
            request_path: "/v1/messages",
        };
        let (usage, _, _) = run_tee_parity(&extractor, &meta, &wire, chunk_size, true);
        assert_eq!(usage.status, UsageExtractionStatus::Ok, "case={label}");
        // input_tokens updated by message_delta replace-if-present: 430 + 100 + 88 = 618.
        assert_eq!(usage.input_tokens, 618, "case={label}");
        assert_eq!(usage.cache_write_tokens, 100, "case={label}");
        assert_eq!(usage.cache_read_tokens, 88, "case={label}");
        assert_eq!(usage.uncached_input_tokens(), 430, "case={label}");
        // Cumulative overwrite: 137 (NOT 1 + 50 + 137 = 188).
        assert_eq!(usage.output_tokens, 137, "case={label}");
        assert_eq!(
            usage.model_id.as_deref(),
            Some("claude-opus-4-1"),
            "case={label}"
        );
    }
}

#[test]
fn anthropic_sse_truncated_after_message_start_returns_partial_even_compressed() {
    let partial_sse = concat!(
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":300,\"cache_read_input_tokens\":50,\"output_tokens\":1}}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"truncated mid-json"
    );

    let extractor = AnthropicUsageExtractor::new();
    // Test identity, truncated gzip (cut off before gzip trailer), and
    // truncated brotli (flushed stream with final bytes stripped).
    let gz_full = gzip_compress(partial_sse.as_bytes());
    let gz_truncated = &gz_full[..gz_full.len().saturating_sub(8)];

    let mut br_flushed = Vec::new();
    {
        let mut enc = BrotliEncoder::new(&mut br_flushed, 4096, 5, 22);
        enc.write_all(partial_sse.as_bytes()).unwrap();
        enc.flush().unwrap();
    }
    let br_truncated = &br_flushed[..br_flushed.len().saturating_sub(2)];

    let cases: [(&str, Option<&str>, &[u8]); 3] = [
        ("identity", None, partial_sse.as_bytes()),
        ("gzip-truncated", Some("gzip"), gz_truncated),
        ("br-truncated", Some("br"), br_truncated),
    ];

    for (label, encoding, wire) in cases {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream"),
            content_encoding: encoding,
            request_path: "/v1/messages",
        };
        let (usage, _, _) = run_tee_parity(&extractor, &meta, wire, 11, false);
        assert_eq!(usage.status, UsageExtractionStatus::Partial, "case={label}");
        assert_eq!(usage.input_tokens, 350, "case={label}");
        assert_eq!(usage.cache_read_tokens, 50, "case={label}");
        assert_eq!(usage.output_tokens, 1, "case={label}");
        assert_eq!(
            usage.model_id.as_deref(),
            Some("claude-sonnet-4-5"),
            "case={label}"
        );
    }
}

#[test]
fn anthropic_sse_non_object_message_field_does_not_wipe_usage() {
    // Some Anthropic-compatible proxies emit string `"message"` fields on
    // `ping` or `error` events; those must not break parsing or wipe usage.
    let sse = concat!(
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":20,\"output_tokens\":1}}}\n\n",
        "data: {\"type\":\"ping\",\"message\":\"keepalive\"}\n\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":75}}\n\n",
        "data: {\"type\":\"error\",\"message\":\"trailing proxy notice\"}\n\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );

    let extractor = AnthropicUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/messages",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, sse.as_bytes(), 13, true);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 120);
    assert_eq!(usage.cache_read_tokens, 20);
    assert_eq!(usage.output_tokens, 75);
    assert_eq!(usage.model_id.as_deref(), Some("claude-sonnet-4-5"));
}

#[test]
fn anthropic_sse_resyncs_past_512kib_delta_line_and_extracts_trailing_usage() {
    // 600 KiB realistic non-repetitive alphanumeric delta (> 512 KiB
    // MAX_SSE_LINE_BYTES, realistic ~1.3:1 gzip ratio so it tests SSE line
    // resync rather than the 100:1 decompression-bomb guard).
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut state: u64 = 0xfeed_face_cafe_beef;
    let mut huge_text = String::with_capacity(600 * 1024);
    for _ in 0..(600 * 1024) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let idx = ((state >> 32) as usize) % ALPHABET.len();
        huge_text.push(ALPHABET[idx] as char);
    }

    let sse = format!(
        "data: {{\"type\":\"message_start\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":1000,\"cache_read_input_tokens\":200,\"output_tokens\":1}}}}}}\n\n\
         data: {{\"type\":\"content_block_delta\",\"delta\":{{\"text\":\"{huge_text}\"}}}}\n\n\
         data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":999}}}}\n\n\
         data: {{\"type\":\"message_stop\"}}\n\n"
    );

    let extractor = AnthropicUsageExtractor::new();
    for (label, encoding, wire) in [
        ("identity", None, sse.as_bytes().to_vec()),
        ("gzip", Some("gzip"), gzip_compress(sse.as_bytes())),
    ] {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream"),
            content_encoding: encoding,
            request_path: "/v1/messages",
        };
        let (usage, _, _) = run_tee_parity(&extractor, &meta, &wire, 4096, true);
        assert_eq!(usage.status, UsageExtractionStatus::Ok, "case={label}");
        assert_eq!(usage.input_tokens, 1200, "case={label}");
        assert_eq!(usage.cache_read_tokens, 200, "case={label}");
        assert_eq!(usage.output_tokens, 999, "case={label}");
        assert_eq!(
            usage.model_id.as_deref(),
            Some("claude-sonnet-4-5"),
            "case={label}"
        );
    }
}

// ===========================================================================
// 2. OpenAI Chat Completions (`/v1/chat/completions`) — JSON, SSE & Opt-In
// ===========================================================================

#[test]
fn openai_chat_json_and_sse_with_usage_and_null_guard() {
    let json_body = br#"{
        "id": "chatcmpl-123",
        "object": "chat.completion",
        "model": "gpt-4.1-2025-04-14",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
        "usage": {
            "prompt_tokens": 1000,
            "completion_tokens": 250,
            "total_tokens": 1250,
            "prompt_tokens_details": {"cached_tokens": 600},
            "completion_tokens_details": {"reasoning_tokens": 80}
        }
    }"#;

    let extractor = OpenAiChatUsageExtractor::new();
    let json_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("br"),
        request_path: "/v1/chat/completions",
    };
    let (usage, _, _) =
        run_tee_parity(&extractor, &json_meta, &brotli_compress(json_body), 9, true);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 1000);
    assert_eq!(usage.uncached_input_tokens(), 400);
    assert_eq!(usage.cache_read_tokens, 600);
    assert_eq!(usage.cache_write_tokens, 0);
    assert_eq!(usage.output_tokens, 250);
    assert_eq!(usage.reasoning_tokens, 80);
    assert_eq!(usage.total_tokens(), 1250);
    assert_eq!(usage.model_id.as_deref(), Some("gpt-4.1-2025-04-14"));

    // SSE with intermediate `"usage": null`, a usage chunk, a subsequent
    // `"usage": null` (must NOT overwrite!), and `data: [DONE]`.
    let sse = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"model\":\"o3-mini\",\"choices\":[{\"delta\":{\"content\":\"hi 🌊\"}}],\"usage\":null}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"model\":\"o3-mini\",\"choices\":[],\"usage\":{\"prompt_tokens\":800,\"completion_tokens\":320,\"prompt_tokens_details\":{\"cached_tokens\":300},\"completion_tokens_details\":{\"reasoning_tokens\":200}}}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"model\":\"o3-mini\",\"choices\":[],\"usage\":null}\n\n",
        "data: [DONE]\n\n"
    );
    let sse_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: Some("gzip"),
        request_path: "/v1/chat/completions",
    };
    let (sse_usage, _, _) = run_tee_parity(
        &extractor,
        &sse_meta,
        &gzip_compress(sse.as_bytes()),
        1,
        true,
    );
    assert_eq!(sse_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(sse_usage.input_tokens, 800);
    assert_eq!(sse_usage.cache_read_tokens, 300);
    assert_eq!(sse_usage.output_tokens, 320);
    assert_eq!(sse_usage.reasoning_tokens, 200);
    assert_eq!(sse_usage.model_id.as_deref(), Some("o3-mini"));
}

#[test]
fn openai_chat_sse_without_usage_emits_missing_upstream_usage_under_passive_default() {
    // Passive-only default policy must never mutate requests.
    let policy = OpenAiStreamUsagePolicy::default();
    assert!(!policy.inject_openai_stream_usage);
    let req_meta = OpenAiRequestMeta::from_headers([("Content-Type", "application/json")]);
    assert!(
        maybe_inject_openai_stream_usage(
            policy,
            UsageFormat::OpenAiChat,
            &req_meta,
            br#"{"model":"gpt-4.1","stream":true,"messages":[]}"#,
        )
        .is_none()
    );

    let sse = concat!(
        "data: {\"id\":\"chatcmpl-2\",\"model\":\"gpt-4.1\",\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let extractor = extractor_for_format(UsageFormat::OpenAiChat);
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/chat/completions",
    };
    let (usage, _, _) = run_tee_parity(extractor.as_ref(), &meta, sse.as_bytes(), 5, true);
    assert_eq!(usage.status, UsageExtractionStatus::MissingUpstreamUsage);
    assert_eq!(usage.input_tokens, 0);
    assert_eq!(usage.output_tokens, 0);
    assert_eq!(usage.model_id.as_deref(), Some("gpt-4.1"));
}

#[test]
fn openai_chat_malformed_subset_exceeding_total_degrades_to_parse_error() {
    // Buggy gateway reporting cached_tokens > prompt_tokens.
    let bad_json = br#"{
        "model": "custom-gw",
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "prompt_tokens_details": {"cached_tokens": 150}
        }
    }"#;
    let extractor = OpenAiChatUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: None,
        request_path: "/v1/chat/completions",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, bad_json, 32, true);
    assert_eq!(usage.status, UsageExtractionStatus::ParseError);
    assert_eq!(usage.input_tokens, 0);
    assert_eq!(usage.cache_read_tokens, 0);
    assert_eq!(usage.model_id.as_deref(), Some("custom-gw"));
}

// ===========================================================================
// 3. OpenAI Responses API (`/v1/responses`) — JSON & SSE
// ===========================================================================

#[test]
fn openai_responses_json_and_all_terminal_sse_events() {
    let json_body = br#"{
        "id": "resp_01",
        "status": "completed",
        "model": "gpt-5-2026-01-15",
        "usage": {
            "input_tokens": 2000,
            "input_tokens_details": {
                "cached_tokens": 700,
                "cache_write_tokens": 300,
                "ttl_5m_tokens": 300
            },
            "output_tokens": 450,
            "output_tokens_details": {
                "reasoning_tokens": 180
            },
            "total_tokens": 2450
        }
    }"#;

    let extractor = OpenAiResponsesUsageExtractor::new();
    let json_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("gzip"),
        request_path: "/v1/responses",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &json_meta, &gzip_compress(json_body), 13, true);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 2000);
    assert_eq!(usage.cache_read_tokens, 700);
    assert_eq!(usage.cache_write_tokens, 300);
    assert_eq!(usage.uncached_input_tokens(), 1000);
    assert_eq!(usage.output_tokens, 450);
    assert_eq!(usage.reasoning_tokens, 180);
    assert_eq!(usage.total_tokens(), 2450);
    assert_eq!(usage.model_id.as_deref(), Some("gpt-5-2026-01-15"));

    for terminal_type in [
        "response.completed",
        "response.incomplete",
        "response.failed",
    ] {
        let sse = format!(
            "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_2\",\"model\":\"gpt-5\"}}}}\n\n\
             event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"delta\":\"chunk\"}}\n\n\
             event: {terminal_type}\ndata: {{\"type\":\"{terminal_type}\",\"response\":{{\"id\":\"resp_2\",\"usage\":{{\"input_tokens\":900,\"input_tokens_details\":{{\"cached_tokens\":250,\"cache_write_tokens\":50}},\"output_tokens\":140,\"output_tokens_details\":{{\"reasoning_tokens\":40}}}}}}}}\n\n"
        );
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream"),
            content_encoding: Some("br"),
            request_path: "/v1/responses",
        };
        let (u, _, _) =
            run_tee_parity(&extractor, &meta, &brotli_compress(sse.as_bytes()), 2, true);
        assert_eq!(
            u.status,
            UsageExtractionStatus::Ok,
            "terminal={terminal_type}"
        );
        assert_eq!(u.input_tokens, 900);
        assert_eq!(u.cache_read_tokens, 250);
        assert_eq!(u.cache_write_tokens, 50);
        assert_eq!(u.output_tokens, 140);
        assert_eq!(u.reasoning_tokens, 40);
        assert_eq!(u.model_id.as_deref(), Some("gpt-5"));
    }
}

// ===========================================================================
// 4. Google Gemini (`generateContent`, JSON-array, `?alt=sse`)
// ===========================================================================

#[test]
fn gemini_json_sse_cumulative_and_path_model_fallback() {
    let json_body = br#"{
        "candidates": [{"content": {"parts": [{"text": "answer"}]}}],
        "usageMetadata": {
            "promptTokenCount": 500,
            "toolUsePromptTokenCount": 120,
            "cachedContentTokenCount": 200,
            "candidatesTokenCount": 300,
            "thoughtsTokenCount": 150,
            "totalTokenCount": 1070
        },
        "modelVersion": "gemini-2.5-pro-001"
    }"#;

    let extractor = GeminiUsageExtractor::new();
    let json_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("gzip"),
        request_path: "/v1beta/models/gemini-2.5-pro:generateContent",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &json_meta, &gzip_compress(json_body), 19, true);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 620); // 500 + 120
    assert_eq!(usage.output_tokens, 450); // 300 + 150 (disjoint on wire)
    assert_eq!(usage.cache_read_tokens, 200);
    assert_eq!(usage.cache_write_tokens, 0);
    assert_eq!(usage.reasoning_tokens, 150);
    assert_eq!(usage.uncached_input_tokens(), 420);
    assert_eq!(usage.total_tokens(), 1070);
    assert_eq!(usage.model_id.as_deref(), Some("gemini-2.5-pro-001"));

    // `?alt=sse` without wire `modelVersion` (falls back to URL path `{model}`)
    // and multiple cumulative `usageMetadata` frames (overwrite, never sum).
    let sse = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"step 1\"}]}}],\"usageMetadata\":{\"promptTokenCount\":400,\"candidatesTokenCount\":10,\"thoughtsTokenCount\":20}}\n\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"step 2\"}]}}],\"usageMetadata\":{\"promptTokenCount\":400,\"toolUsePromptTokenCount\":50,\"cachedContentTokenCount\":100,\"candidatesTokenCount\":80,\"thoughtsTokenCount\":45}}\n\n"
    );
    let sse_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: Some("br"),
        request_path: "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
    };
    let (sse_usage, _, _) = run_tee_parity(
        &extractor,
        &sse_meta,
        &brotli_compress(sse.as_bytes()),
        1,
        true,
    );
    assert_eq!(sse_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(sse_usage.input_tokens, 450); // 400 + 50 (not summed with chunk 1!)
    assert_eq!(sse_usage.output_tokens, 125); // 80 + 45
    assert_eq!(sse_usage.cache_read_tokens, 100);
    assert_eq!(sse_usage.reasoning_tokens, 45);
    assert_eq!(sse_usage.model_id.as_deref(), Some("gemini-2.5-flash"));

    // Non-SSE JSON-array stream (`streamGenerateContent` without `?alt=sse`).
    let json_array = br#"[
        {"usageMetadata": {"promptTokenCount": 200, "candidatesTokenCount": 15}},
        {"modelVersion": "gemini-2.5-pro", "usageMetadata": {"promptTokenCount": 200, "candidatesTokenCount": 90, "thoughtsTokenCount": 30}}
    ]"#;
    let array_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: None,
        request_path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
    };
    let (arr_usage, _, _) = run_tee_parity(&extractor, &array_meta, json_array, 15, true);
    assert_eq!(arr_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(arr_usage.input_tokens, 200);
    assert_eq!(arr_usage.output_tokens, 120);
    assert_eq!(arr_usage.reasoning_tokens, 30);
    assert_eq!(arr_usage.model_id.as_deref(), Some("gemini-2.5-pro"));
}

#[test]
fn gemini_oversized_non_sse_json_array_degrades_to_tap_limit_exceeded() {
    // > 2 MiB JSON array (`MAX_JSON_TAP_BYTES`) degrades cleanly to TapLimitExceeded
    // while forwarding every raw byte untouched to the client.
    let pad = "x".repeat(2 * 1024 * 1024 + 1024);
    let oversized_json = format!("[{{\"text\":\"{pad}\"}}]");
    let extractor = GeminiUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: None,
        request_path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
    };
    let (usage, _, _) = run_tee_parity(
        &extractor,
        &meta,
        oversized_json.as_bytes(),
        32 * 1024,
        true,
    );
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(usage.model_id.as_deref(), Some("gemini-2.5-pro"));
}

// ===========================================================================
// 5. Decompression Bombs, Corrupt Streams, Unsupported Encodings & Parity
// ===========================================================================

#[test]
fn gzip_deflate_and_brotli_ratio_bombs_abort_early_with_byte_exact_client_parity() {
    // 4 MiB of zeros compresses > 1000:1 in gzip, deflate, and brotli.
    let raw_bomb = vec![0u8; 4 * 1024 * 1024];
    let gz_bomb = gzip_compress(&raw_bomb);
    let deflate_bomb = deflate_compress(&raw_bomb);
    let br_bomb = brotli_compress(&raw_bomb);
    assert!(gz_bomb.len() < 16 * 1024);
    assert!(deflate_bomb.len() < 16 * 1024);
    assert!(br_bomb.len() < 1024);

    let extractor = AnthropicUsageExtractor::new();

    for (label, encoding, wire) in [
        ("gzip-bomb", "gzip", gz_bomb),
        ("deflate-bomb", "deflate", deflate_bomb),
        ("brotli-bomb", "br", br_bomb),
    ] {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("text/event-stream"),
            content_encoding: Some(encoding),
            request_path: "/v1/messages",
        };
        let (usage, wire_seen, decomp_seen) = run_tee_parity(&extractor, &meta, &wire, 512, true);
        assert_eq!(
            usage.status,
            UsageExtractionStatus::TapLimitExceeded,
            "case={label}"
        );
        assert_eq!(wire_seen, wire.len() as u64, "case={label}");
        assert!(
            decomp_seen <= 512 * 1024,
            "ratio guard must cut {label} early (saw {decomp_seen} decompressed bytes)"
        );
    }
}

#[test]
fn brotli_ring_buffer_and_large_window_oom_bombs_are_blocked_with_client_parity() {
    let extractor = AnthropicUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("br"),
        request_path: "/v1/messages",
    };

    // 5-byte standard RFC 7932 header declaring WBITS = 24 (16 MiB window:
    // bit 0 = 1, bits 1..3 = 111), ISLAST = 0 (bit 4), MNIBBLES = 2 (bits 5..6
    // -> 24-bit MLEN = 16 MiB), ISUNCOMPRESSED = 1 (bit 31).
    // Without BoundedBrotliAlloc this immediately allocates 16 MiB + 566 B.
    let rfc7932_16mib_bomb = [0xCFu8, 0xFF, 0xFF, 0xFF, 0x00];
    let (usage, wire_seen, decomp_seen) =
        run_tee_parity(&extractor, &meta, &rfc7932_16mib_bomb, 2, true);
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(wire_seen, rfc7932_16mib_bomb.len() as u64);
    assert_eq!(decomp_seen, 0);

    // Large-window Brotli header (WBITS = 26 -> 64 MiB window):
    // WBITS=17 prefix `0001_0001` (bit 0=0, bits 1..3=000 -> n=0, bits 4..6=001 -> WBITS=17?
    // Actually RFC large-window escape is bits 0..6 = 0010001 (0x11) followed by 6-bit WBITS=26 (0x1A)).
    let large_window_bomb = [0x11u8, 0x1A, 0xFE, 0xFF, 0xFF, 0xFF, 0x00];
    let (lw_usage, lw_wire, lw_decomp) =
        run_tee_parity(&extractor, &meta, &large_window_bomb, 3, true);
    assert!(
        matches!(
            lw_usage.status,
            UsageExtractionStatus::ParseError | UsageExtractionStatus::TapLimitExceeded
        ),
        "large-window brotli bomb must fail safely, got {:?}",
        lw_usage.status
    );
    assert_eq!(lw_wire, large_window_bomb.len() as u64);
    assert_eq!(lw_decomp, 0);
}

#[test]
fn zero_output_concatenated_gzip_members_hit_wire_input_cap_with_client_parity() {
    // Repeat empty valid gzip members (20 bytes each, 0 decompressed output)
    // beyond `2 * max_decompressed_tap_bytes` under a 256 KiB configured cap.
    let empty_member = gzip_compress(b"");
    let limits = UsageTapLimits::with_decompressed_cap(256 * 1024).unwrap();
    let target_len = limits.max_decompressed_tap_bytes * 2 + 4096;
    let mut hostile = Vec::with_capacity(target_len + empty_member.len());
    while hostile.len() < target_len {
        hostile.extend_from_slice(&empty_member);
    }

    let extractor = AnthropicUsageExtractor::with_limits(limits);
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: Some("gzip"),
        request_path: "/v1/messages",
    };
    let (usage, wire_seen, decomp_seen) =
        run_tee_parity_with_limits(&extractor, &meta, limits, &hostile, 4096, true);
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(wire_seen, hostile.len() as u64);
    assert_eq!(decomp_seen, 0);
}

#[test]
fn openai_responses_oversized_terminal_sse_event_reports_tap_limit_exceeded() {
    // OpenAI Responses embeds the full generated output inside `response.completed`.
    // When that terminal event exceeds 512 KiB and gets skipped, status must be
    // `TapLimitExceeded` (not `MissingUpstreamUsage`), while preserving `model_id`.
    let big_output = "Z".repeat(600 * 1024);
    let sse = format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_big\",\"model\":\"gpt-5\"}}}}\n\n\
         event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_big\",\"output\":\"{big_output}\",\"usage\":{{\"input_tokens\":500,\"output_tokens\":200000}}}}}}\n\n"
    );

    let extractor = OpenAiResponsesUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/responses",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, sse.as_bytes(), 8192, true);
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(usage.model_id.as_deref(), Some("gpt-5"));
}

#[test]
fn empty_usage_objects_do_not_overwrite_or_fake_ok_status() {
    // OpenAI Chat SSE: valid usage followed by `"usage": {}` keeps valid usage.
    let chat_sse = concat!(
        "data: {\"model\":\"gpt-4.1\",\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25}}\n\n",
        "data: {\"model\":\"gpt-4.1\",\"usage\":{}}\n\n",
        "data: [DONE]\n\n"
    );
    let chat = OpenAiChatUsageExtractor::new();
    let sse_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/chat/completions",
    };
    let (u, _, _) = run_tee_parity(&chat, &sse_meta, chat_sse.as_bytes(), 16, true);
    assert_eq!(u.status, UsageExtractionStatus::Ok);
    assert_eq!(u.input_tokens, 100);
    assert_eq!(u.output_tokens, 25);

    // JSON with only `"usage": {}` reports MissingUpstreamUsage.
    let json_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: None,
        request_path: "/v1/chat/completions",
    };
    let (empty_u, _, _) = run_tee_parity(
        &chat,
        &json_meta,
        br#"{"model":"gpt-4.1","usage":{}}"#,
        16,
        true,
    );
    assert_eq!(empty_u.status, UsageExtractionStatus::MissingUpstreamUsage);
    assert_eq!(empty_u.model_id.as_deref(), Some("gpt-4.1"));
}

#[test]
fn hard_8mib_decompressed_cap_trips_on_low_ratio_streams_with_client_parity() {
    // Generate > 8 MiB of deterministic incompressible bytes (LCG) so ratio is ~1:1
    // and only the hard 8 MiB decompressed cap triggers.
    let total_len = MAX_DECOMPRESSED_TAP_BYTES + 128 * 1024;
    let mut incompressible = Vec::with_capacity(total_len);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..total_len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        incompressible.push((state >> 56) as u8);
    }

    let extractor = OpenAiChatUsageExtractor::new();

    // 1. Identity > 8 MiB
    let id_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/chat/completions",
    };
    let (id_usage, _, id_decomp) =
        run_tee_parity(&extractor, &id_meta, &incompressible, 64 * 1024, true);
    assert_eq!(id_usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert!(id_decomp <= MAX_DECOMPRESSED_TAP_BYTES as u64);

    // 2. Gzip incompressible > 8 MiB
    let gz_wire = gzip_compress(&incompressible);
    let gz_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: Some("gzip"),
        request_path: "/v1/chat/completions",
    };
    let (gz_usage, _, gz_decomp) = run_tee_parity(&extractor, &gz_meta, &gz_wire, 64 * 1024, true);
    assert_eq!(gz_usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert!(gz_decomp <= MAX_DECOMPRESSED_TAP_BYTES as u64);
}

#[test]
fn hostile_unbounded_gzip_fname_header_trips_tap_limit_without_oom() {
    // Valid 10-byte gzip header with FNAME (0x08) flag set followed by 256 KiB
    // of non-NUL bytes so flate2::GzHeaderParser would otherwise buffer unboundedly.
    let mut hostile = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 0xff];
    hostile.resize(hostile.len() + 256 * 1024, b'A');

    let extractor = AnthropicUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("gzip"),
        request_path: "/v1/messages",
    };
    let (usage, wire_seen, decomp_seen) = run_tee_parity(&extractor, &meta, &hostile, 4096, true);
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(wire_seen, hostile.len() as u64);
    assert_eq!(decomp_seen, 0);
}

#[test]
fn corrupt_compressed_and_stacked_or_unknown_encodings_fail_safely() {
    let garbage = b"not-valid-compressed-payload-at-all-0123456789";
    let extractor = AnthropicUsageExtractor::new();

    for enc in ["gzip", "br", "deflate"] {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("application/json"),
            content_encoding: Some(enc),
            request_path: "/v1/messages",
        };
        let (usage, _, _) = run_tee_parity(&extractor, &meta, garbage, 7, true);
        assert_eq!(
            usage.status,
            UsageExtractionStatus::ParseError,
            "encoding={enc}"
        );
    }

    for unsupported in ["gzip, br", "gzip, gzip", "zstd", "unknown-enc"] {
        let meta = UsageResponseMeta {
            status_code: 200,
            content_type: Some("application/json"),
            content_encoding: Some(unsupported),
            request_path: "/v1/messages",
        };
        let (usage, _, decomp) = run_tee_parity(&extractor, &meta, garbage, 7, true);
        assert_eq!(
            usage.status,
            UsageExtractionStatus::UnsupportedEncoding,
            "encoding={unsupported}"
        );
        assert_eq!(decomp, 0);
    }
}

#[test]
fn tee_writer_and_reader_preserve_byte_exact_wire_streams() {
    let payload = br#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":10,"cache_read_input_tokens":40,"output_tokens":5}}"#;
    let wire = brotli_compress(payload);
    let extractor = extractor_for_format(UsageFormat::AnthropicMessages);
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("br"),
        request_path: "/v1/messages",
    };

    // PassiveTeeWriter
    let tee_w = PassiveUsageTee::new(extractor.as_ref(), &meta);
    let mut writer = PassiveTeeWriter::new(Vec::new(), tee_w);
    for chunk in wire.chunks(5) {
        writer.write_all(chunk).unwrap();
    }
    writer.flush().unwrap();
    let (written, usage_w) = writer.finish(true);
    assert_eq!(written, wire);
    assert_eq!(usage_w.status, UsageExtractionStatus::Ok);
    assert_eq!(usage_w.input_tokens, 50);
    assert_eq!(usage_w.cache_read_tokens, 40);
    assert_eq!(usage_w.output_tokens, 5);

    // PassiveTeeReader
    let tee_r = PassiveUsageTee::new(extractor.as_ref(), &meta);
    let mut reader = PassiveTeeReader::new(Cursor::new(wire.as_slice()), tee_r);
    let mut read_out = Vec::new();
    let mut buf = [0u8; 7];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        read_out.extend_from_slice(&buf[..n]);
    }
    let (_, usage_r) = reader.finish(true);
    assert_eq!(read_out, wire);
    assert_eq!(usage_r, usage_w);
}

#[test]
fn non_2xx_and_none_format_skip_decompression_completely() {
    let extractor = AnthropicUsageExtractor::new();
    let meta_500 = UsageResponseMeta {
        status_code: 529,
        content_type: Some("application/json"),
        content_encoding: Some("gzip, br"), // would be UnsupportedEncoding if active
        request_path: "/v1/messages",
    };
    let mut tee = PassiveUsageTee::new(&extractor, &meta_500);
    assert!(!tee.is_active());
    let body = b"{\"error\":\"overloaded\"}";
    assert_eq!(tee.tee_chunk(body.as_slice()), body.as_slice());
    assert_eq!(tee.decompressed_bytes_seen(), 0);
    let usage = tee.finish(true);
    assert_eq!(usage.status, UsageExtractionStatus::MissingUpstreamUsage);

    let noop = extractor_for_format(UsageFormat::None);
    assert_eq!(noop.format(), UsageFormat::None);
    let meta_200 = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("gzip"),
        request_path: "/v1/models",
    };
    let tee_noop = PassiveUsageTee::new(noop.as_ref(), &meta_200);
    assert!(!tee_noop.is_active());
    assert_eq!(
        tee_noop.finish(true),
        TokenUsage::empty(UsageExtractionStatus::MissingUpstreamUsage, None)
    );
}

#[test]
fn brotli_decode_scratch_larger_than_decompressed_cap_terminates_cleanly() {
    // Regression test: decode_scratch_bytes > max_decompressed_tap_bytes must
    // clamp cleanly so Brotli output_buffer is never 0-length (which would hang).
    let mut limits = UsageTapLimits::with_decompressed_cap(256 * 1024).unwrap();
    limits.decode_scratch_bytes = 512 * 1024;
    assert!(limits.validate().is_ok());

    let payload = br#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":42,"output_tokens":7}}"#;
    let wire = brotli_compress(payload);
    let extractor = AnthropicUsageExtractor::with_limits(limits);
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: Some("br"),
        request_path: "/v1/messages",
    };

    let (usage, wire_seen, _) =
        run_tee_parity_with_limits(&extractor, &meta, limits, &wire, 11, true);
    assert_eq!(wire_seen, wire.len() as u64);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 42);
    assert_eq!(usage.output_tokens, 7);
}

#[test]
fn gemini_sse_oversized_intermediate_vs_final_chunk_status() {
    let extractor = GeminiUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
    };
    let big = "Q".repeat(600 * 1024);

    // Case A: oversized intermediate chunk followed by a later chunk with fresh
    // cumulative usageMetadata -> resync succeeds cleanly (`Ok` with final totals).
    let resync_ok_sse = format!(
        "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"{big}\"}}]}}}}],\"usageMetadata\":{{\"promptTokenCount\":400,\"candidatesTokenCount\":1000}}}}\n\n\
         data: {{\"modelVersion\":\"gemini-2.5-pro-001\",\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"done\"}}]}}}}],\"usageMetadata\":{{\"promptTokenCount\":400,\"candidatesTokenCount\":1050,\"thoughtsTokenCount\":50}}}}\n\n"
    );
    let (ok_usage, _, _) = run_tee_parity(&extractor, &meta, resync_ok_sse.as_bytes(), 8192, true);
    assert_eq!(ok_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(ok_usage.input_tokens, 400);
    assert_eq!(ok_usage.output_tokens, 1100);
    assert_eq!(ok_usage.reasoning_tokens, 50);
    assert_eq!(ok_usage.model_id.as_deref(), Some("gemini-2.5-pro-001"));

    // Case B: valid chunk 1 followed by oversized (>512 KiB) final chunk -> must
    // NOT report stale counts as `Ok`; reports `TapLimitExceeded` with partial counts.
    let stale_final_sse = format!(
        "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"part 1\"}}]}}}}],\"usageMetadata\":{{\"promptTokenCount\":400,\"candidatesTokenCount\":10}}}}\n\n\
         data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"{big}\"}}]}}}}],\"usageMetadata\":{{\"promptTokenCount\":400,\"candidatesTokenCount\":150000}}}}\n\n"
    );
    let (cap_usage, _, _) =
        run_tee_parity(&extractor, &meta, stale_final_sse.as_bytes(), 8192, true);
    assert_eq!(cap_usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(cap_usage.input_tokens, 400);
    assert_eq!(cap_usage.output_tokens, 10);
    assert_eq!(cap_usage.model_id.as_deref(), Some("gemini-2.5-pro"));
}

#[test]
fn corrupt_gzip_crc_zeros_partial_tokens_on_parse_error() {
    let sse = "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":500,\"output_tokens\":1}}}\n\n\
               data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":88}}\n\n\
               data: {\"type\":\"message_stop\"}\n\n";
    let mut bad_gz = gzip_compress(sse.as_bytes());
    // Flip a bit in the gzip CRC32 trailer so decompression decodes the events
    // but trailer verification fails at finish().
    let crc_idx = bad_gz.len() - 6;
    bad_gz[crc_idx] ^= 0xff;

    let extractor = AnthropicUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: Some("gzip"),
        request_path: "/v1/messages",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, &bad_gz, 19, true);
    assert_eq!(usage.status, UsageExtractionStatus::ParseError);
    assert_eq!(usage.input_tokens, 0);
    assert_eq!(usage.output_tokens, 0);
    assert_eq!(usage.model_id.as_deref(), Some("claude-sonnet-4-5"));
}

#[test]
fn gemini_large_json_array_folds_in_constant_memory_without_amplification() {
    // Hostile ~2 MiB JSON array of ~650k empty objects followed by a final chunk
    // carrying usageMetadata. Streaming `GeminiJsonFold` parses it in O(1)
    // auxiliary memory instead of materializing a ~112–165 MiB Vec/Content tree.
    let mut payload = String::with_capacity(2 * 1024 * 1024);
    payload.push('[');
    for _ in 0..650_000 {
        payload.push_str("{},");
    }
    payload.push_str(
        r#"{"modelVersion":"gemini-2.5-pro","usageMetadata":{"promptTokenCount":300,"toolUsePromptTokenCount":50,"cachedContentTokenCount":100,"candidatesTokenCount":80,"thoughtsTokenCount":20}}]"#,
    );
    assert!(payload.len() < 2 * 1024 * 1024);

    let extractor = GeminiUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("application/json"),
        content_encoding: None,
        request_path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, payload.as_bytes(), 32 * 1024, true);
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!(usage.input_tokens, 350);
    assert_eq!(usage.cache_read_tokens, 100);
    assert_eq!(usage.output_tokens, 100);
    assert_eq!(usage.reasoning_tokens, 20);
    assert_eq!(usage.model_id.as_deref(), Some("gemini-2.5-pro"));
}

#[test]
fn anthropic_oversized_message_start_before_message_delta_reports_tap_limit_exceeded() {
    // If `message_start` exceeds 512 KiB and is skipped, a trailing
    // `message_delta` carrying only `output_tokens` must NOT claim `Ok` with
    // `input_tokens = 0`; it must report `TapLimitExceeded`.
    let pad = "P".repeat(600 * 1024);
    let sse = format!(
        "data: {{\"type\":\"message_start\",\"pad\":\"{pad}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":5000,\"output_tokens\":1}}}}}}\n\n\
         data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":137}}}}\n\n\
         data: {{\"type\":\"message_stop\"}}\n\n"
    );

    let extractor = AnthropicUsageExtractor::new();
    let meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/messages",
    };
    let (usage, _, _) = run_tee_parity(&extractor, &meta, sse.as_bytes(), 8192, true);
    assert_eq!(usage.status, UsageExtractionStatus::TapLimitExceeded);
    assert_eq!(usage.output_tokens, 137);
}

#[test]
fn large_ignored_sse_subvalues_borrow_raw_json_without_dom_materialization() {
    // Build a ~480 KiB JSON array of 240,000 zeros (< 512 KiB line cap) inside
    // an ignored SSE event's `message` / `response` field. Borrowing `RawValue`
    // avoids allocating a ~16 MiB `serde_json::Value` DOM tree.
    let mut big_arr = String::with_capacity(480_010);
    big_arr.push('[');
    for i in 0..240_000 {
        if i > 0 {
            big_arr.push(',');
        }
        big_arr.push('0');
    }
    big_arr.push(']');

    let anthropic_sse = format!(
        "data: {{\"type\":\"message_start\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":200,\"output_tokens\":1}}}}}}\n\n\
         data: {{\"type\":\"ping\",\"message\":{big_arr}}}\n\n\
         data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":55}}}}\n\n\
         data: {{\"type\":\"message_stop\"}}\n\n"
    );
    let anthropic = AnthropicUsageExtractor::new();
    let a_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/messages",
    };
    let (a_usage, _, _) = run_tee_parity(&anthropic, &a_meta, anthropic_sse.as_bytes(), 8192, true);
    assert_eq!(a_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(a_usage.input_tokens, 200);
    assert_eq!(a_usage.output_tokens, 55);

    let responses_sse = format!(
        "data: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_1\",\"model\":\"gpt-5\"}}}}\n\n\
         data: {{\"type\":\"response.output_text.delta\",\"response\":{big_arr}}}\n\n\
         data: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_1\",\"usage\":{{\"input_tokens\":300,\"output_tokens\":90}}}}}}\n\n"
    );
    let responses = OpenAiResponsesUsageExtractor::new();
    let r_meta = UsageResponseMeta {
        status_code: 200,
        content_type: Some("text/event-stream"),
        content_encoding: None,
        request_path: "/v1/responses",
    };
    let (r_usage, _, _) = run_tee_parity(&responses, &r_meta, responses_sse.as_bytes(), 8192, true);
    assert_eq!(r_usage.status, UsageExtractionStatus::Ok);
    assert_eq!(r_usage.input_tokens, 300);
    assert_eq!(r_usage.output_tokens, 90);
    assert_eq!(r_usage.model_id.as_deref(), Some("gpt-5"));
}
