//! L7 boundary broker for Bulkhead.
//!
//! - [`proxy`]: path-prefixed `*_BASE_URL` reverse proxy enforcing policy,
//!   budgets, and fail-closed audit on every request.
//! - [`lease`]: atomic Phase 1 session revocation shared by every socket.
//! - [`canary`]: rolling Aho-Corasick placeholder exfiltration scanner.
//! - [`upstream`]: session-pooled client pinned to validated addresses.
//! - [`usage`]: passive side-channel LLM token usage extraction for Anthropic,
//!   OpenAI (Chat Completions and Responses), and Google Gemini.

#![forbid(unsafe_code)]

pub mod canary;
pub mod lease;
pub mod proxy;
pub mod upstream;
pub mod usage;

pub use lease::{LeaseRevoked, Revocation, SessionLease};
pub use proxy::{ProxyLimits, ProxyStartError, ReverseProxy, ReverseProxyConfig};
