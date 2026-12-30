//! L7 boundary broker and passive LLM usage extraction for Bulkhead.
//!
//! Currently scaffolds the passive side-channel LLM usage extraction subsystem
//! (`usage`), providing zero-client-buffer wire-chunk teeing, bounded streaming
//! decompression (`gzip`, `br`, `deflate`, `identity`), and canonical
//! [`bulkhead_core::LlmUsageExtractor`] implementations for Anthropic, OpenAI
//! (Chat Completions and Responses), and Google Gemini.

#![forbid(unsafe_code)]

pub mod usage;
