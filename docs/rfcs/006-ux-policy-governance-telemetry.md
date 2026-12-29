# RFC-006: Developer UX, Declarative TOML Policy Governance & Agent Autonomy Telemetry

- **Status:** Proposed (Design Locked; Pre-Code Spec for Stages 0–4)
- **Date:** 2026-12-27 (Updated 2026-12-29)
- **Depends On:** [RFC-001 (`nono` & `nono-proxy` Evaluation)](001-nono-evaluation.md), [RFC-002 (Practical Agent & Tool Compatibility Matrix)](002-agent-tool-compatibility.md), [RFC-004 (Thin L7 Broker Seam, Atomic Revocation, Configurable Budgets & Telemetry)](004-broker-budget-revocation.md)
- **Target Crates:** `bulkhead-core`, `bulkhead-policy`, `bulkhead-broker`, `bulkhead-watch`, `bulkhead-cli`

---

## 1. Summary & Scope

[RFC-001](001-nono-evaluation.md), [RFC-004](004-broker-budget-revocation.md), and [RFC-002](002-agent-tool-compatibility.md) locked Bulkhead's OS sandbox boundary (`nono` `.proxy_only(port).block_dns()`), thin L7 broker seam (`tokio-rustls` + `rcgen` + `hyper` v1 + `hyper-util`), `<1ms` atomic lease revocation, and real-tool transport compatibility across both offline mocks and live read-only GitHub checks.

RFC-006 specifies the **developer and governance control-plane contract** on top of those primitives, resolving the remaining schema and accounting pieces of `OQ-11`:

1. **Minimal declarative TOML policy (`bulkhead.toml`):** One ~45-line human-editable TOML file governing routes (Pattern A & Pattern B), credential slots, scoped sandbox paths, multi-dimensional budgets, accounting knobs, fail-closed audit settings, and shadow-to-enforce promotion (`mode = "audit"` -> `mode = "enforce"`).
2. **Passive `LlmUsageExtractor` wire normalization & safety bounds:** Canonical token normalization across Anthropic Messages, OpenAI Chat Completions, OpenAI Responses, Google Gemini, and custom OpenAI-compatible gateways—with zero-client-buffer wire pass-through, decompression-bomb caps, and a fail-safe decision on OpenAI `stream_options.include_usage`.
3. **Autonomous-minute accounting (`autonomous_active_ms`):** A deterministic out-of-sandbox Turn-Activity State Machine with retroactive zero-human-submit gap reconciliation that separates human prompt/approval idle wait (`human_idle_ms`) from autonomous execution (including multi-minute local `cargo test` builds).
4. **Developer & SecOps CLI UX (`bulkhead-cli`):** Zero-ceremony `bulkhead run` (100% pass-through `stdout`), structured `X-Bulkhead-*` headers, deterministic exit codes (`120..=125` control-plane range), canonical `SessionSummary` (`summary.json`), and `policy check` / `policy diff` / `audit verify` / `report` / `compare` / `rollout-readiness`.

> [!NOTE]
> Blueprints (`python-dev`, `ci-pr-agent`, org preset packs) remain intentionally deferred until after v0.1 proves this single minimal `bulkhead.toml` contract end-to-end.

---

## 2. Minimal v0.1 Declarative TOML Policy (`bulkhead.toml`)

A complete v0.1 coding-agent policy covering Pattern A (path-prefixed Anthropic/OpenAI reverse proxy) and Pattern B (ephemeral-CA TLS MITM for read-only GitHub/Git—incorporating the RFC-002 Phase B finding that modern Git Smart HTTP v2 sends `GET /<repo_path>/info/refs` and `POST /<repo_path>/git-upload-pack` with or without a `.git` suffix for read-only `ls-remote`/`fetch`, separated into two routes to avoid a `GET`/`POST` Cartesian product while keeping `git-receive-pack` denied):

```toml
[policy]
schema_version = 1
id = "eng-dev-ro-scm"
version = "0.1.0"
mode = "audit" # "audit" (shadow) | "enforce"

[sandbox]
runtime = "nono"
extra_reads = ["~/.nvm/versions/node/v24.13.0", "~/.local/bin"]

[credentials]
anthropic = { source = "env://ANTHROPIC_API_KEY", inject_header = "x-api-key" }
github    = { source = "keychain://bulkhead/github-ro", inject_header = "authorization", scheme = "Bearer" }

[[routes]]
id = "anthropic-inference"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com" }
match = { methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }
usage_format = "anthropic_messages"
credential = "anthropic"

[[routes]]
id = "anthropic-aux"
transport = "pattern_a"
target = { local_prefix = "/anthropic", origin = "https://api.anthropic.com" }
match = { methods = ["GET", "POST"], paths = ["/v1/models", "/v1/messages/count_tokens"], class = "llm", role = "auxiliary" }
usage_format = "none"
credential = "anthropic"

[[routes]]
id = "github-git-ro-refs"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/my-org/*/info/refs"], class = "scm", role = "tool" }
credential = "github"

[[routes]]
id = "github-git-ro-upload-pack"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["POST"], paths = ["/my-org/*/git-upload-pack"], class = "scm", role = "tool" }
credential = "github"

[budgets]
llm    = { max_calls = 40, max_input_tokens = 200_000, max_output_tokens = 40_000, on_exhausted = "soft_deny_403" }
scm    = { max_calls = 25, max_egress_bytes = 52_428_800, on_exhausted = "soft_deny_429", retry_after_secs = 2 }
global = { max_autonomous_minutes = 20, on_exhausted = "hard_stop" }

[accounting]
count_auxiliary_llm_calls = false
charge_on_upstream_5xx = false
token_enforcement = "next_request"

[audit]
state_dir = "~/.local/state/bulkhead"
failure_mode = "fail_closed"

[telemetry]
extract_llm_usage = true
idle_turn_timeout_secs = 30
```

- **OpenAI Pattern A:** Add a `[[routes]]` block with `local_prefix = "/openai"`, `origin = "https://api.openai.com"`, `paths = ["/v1/responses"]` (`usage_format = "openai_responses"`) or `["/v1/chat/completions"]` (`usage_format = "openai_chat"`).
- **Git optional `.git` suffix & nested groups:** Single-segment `*` matches both `/my-org/app/info/refs` and `/my-org/app.git/info/refs` (and similarly for `git-upload-pack`) in one non-overlapping pattern; for nested group hierarchies (e.g., GitLab), use multi-segment `/my-org/**/info/refs` and `/my-org/**/git-upload-pack`.
- **macOS Go CLIs (`gh 2.80.0`):** Per [RFC-002](002-agent-tool-compatibility.md), macOS Go binaries using `Security.framework` ignore `SSL_CERT_FILE`; target them via a `pattern_a` route (`local_prefix = "/github"`, `origin = "https://api.github.com"`) or execute inside a Linux container/`microsandbox` runtime.
- **Unconfigurable safety floors:** Cloud metadata blocks, DNS-rebinding pins, `.block_dns()`, and forbidden sandbox paths (`~/.ssh`, `~/.aws`, Keychain) are omitted from the writable TOML schema so policies cannot weaken them.

---

## 3. Formal Schema, Safety Floors & Fail-Closed Validation

### 3.1 Section Reference (`#[serde(deny_unknown_fields)]` Everywhere)

| Section | Key Fields & Defaults | Validation Constraints |
| :--- | :--- | :--- |
| **`[policy]`** | `schema_version = 1` (req), `id` (req), `version` (req), `mode = "enforce"` (`"audit" \| "enforce"`) | Fail-closed default `mode = "enforce"` if omitted; ASCII slug `[a-z0-9][a-z0-9_-]{1,63}` for `id`. |
| **`[sandbox]`** | `runtime = "nono"`, `extra_reads = []`, `extra_writes = []`, `env_pass = ["TERM","LANG","LC_ALL"]`, `allow_loopback_upstream = false` | Every extra path is `canonicalize()`-checked against forbidden paths and broad roots (`/`, `/Users`, `$HOME`, `$HOME/Library`, `/private/tmp`, `/var/folders`). `/dev/null` RW is always granted (RFC-002 `OQ-03`). `env_pass` fails closed at `policy check` / startup if it includes dynamic-linker/runtime-injection variables (`LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `RUBYOPT`, `PERL5OPT`) or any configured `[credentials.<slot>]` source env variable. |
| **`[credentials.<slot>]`** | `source` (req URI: `env://`, `keychain://`, `file://`), `inject_header` (req), `scheme` (opt, e.g. `"Bearer"`), `require_placeholder = true` | Unknown provider scheme fails closed; forbids injecting `host`, `:authority`, `proxy-authorization`, `content-length`, `transfer-encoding`, `connection`. Never accepts raw literal secrets in TOML. Each slot binds strictly to **one** canonical target—either one Pattern A `(origin, local_prefix)` or one Pattern B `host` (separate hosts such as `github.com` vs. `api.github.com` require distinct slots, e.g. `github_git` and `github_api`, which may reference the same `source` URI while minting distinct per-slot session placeholders). |
| **`[[routes]]`** | `id` (unique), `transport` (`"pattern_a" \| "pattern_b" \| "passthrough"`), `target`, `match.{methods,paths,class,role}`, `usage_format = "none"`, `inject_openai_stream_usage = false`, `counts_as_autonomous_activity` (default `true` for `inference`/`tool`, `false` for `auxiliary`), `credential` (opt), `large_body = "stream_with_rolling_abort"` (`\| "reject_413"`) | `pattern_a` requires `{ local_prefix, origin }`; `pattern_b`/`passthrough` require `{ host }`. `passthrough` forbids `credential` and `usage_format != "none"`. `role = "inference" \| "auxiliary"` valid only when `class = "llm"`. Path globs must start with `/` and reject `.`, `..`, `%2f`/`%5c`, and NUL: `*` matches within a single non-`/` segment (`[^/]+` as standalone `/*`, `[^/]*` within a segment like `*.git`); `**` is valid only as a full segment (`/**` or `/**/`) and matches zero or more path segments. |
| **`[budgets.<scope>]`** | Scopes: `global`, `llm`, `scm`, `cloud`, `registry`, `internal`. Caps: `max_calls`, `max_input_tokens`, `max_output_tokens`, `max_total_tokens`, `max_autonomous_minutes`, `max_egress_bytes`, `on_exhausted = "soft_deny_403"` (`\| "soft_deny_429" \| "hard_stop"`), `retry_after_secs` | Caps must be `>= 1` (`> 0.0` finite for minutes). Token caps valid only on `llm`/`global`. `retry_after_secs` valid only when `on_exhausted = "soft_deny_429"`. |
| **`[accounting]`** | `count_auxiliary_llm_calls = false`, `charge_on_upstream_5xx = false`, `token_enforcement = "next_request"` (`\| "mid_stream_cutoff"`), `include_cache_read_in_budget = false`, `include_cache_write_in_budget = true`, `max_buffered_scan_bytes = 262_144`, `max_decompressed_tap_bytes = 8_388_608` | `max_buffered_scan_bytes` bounded to `16 KiB..=16 MiB`; `max_decompressed_tap_bytes` bounded to `256 KiB..=64 MiB`. |
| **`[audit]`** | `state_dir = "~/.local/state/bulkhead"`, `failure_mode = "fail_closed"`, `channel_capacity = 256`, `durability_default = "page_cache"` (`\| "disk_barrier"`) | v0.1 supports `failure_mode = "fail_closed"` only (degraded buffering modes deferred past v0.1 and rejected fail-closed at parse time). `state_dir` must be strictly disjoint from workspace, sandbox `TMPDIR`/`HOME`, `extra_reads`/`extra_writes`, `/private/tmp`, and `/private/var/folders`. Lowering default `channel_capacity` to `256` bounds the async `EIO` blind window while keeping headroom. Critical events (`Tripwire`, `SessionRevoked`, `BudgetHardStop`, `ProcessKilled`, genesis, shutdown) **always** use `Durability::DiskBarrier`; setting `durability_default = "disk_barrier"` incurs a `~4–7 ms` `F_FULLFSYNC` ceiling per event on macOS APFS once queued. |
| **`[telemetry]`** | `extract_llm_usage = true`, `idle_turn_timeout_secs = 30`, `process_cpu_sampling = false`, `otel_endpoint` (opt), `emit_summary_json = true`, `experiment_id` (opt), `experiment_arm` (opt) | `idle_turn_timeout_secs` in `5..=3600`. |

### 3.2 Hard Safety Floors (Active Even in `mode = "audit"`)

Shadow mode (`mode = "audit"`) records `Decision::WouldDeny` and `Decision::WouldExceedBudget` for policy and budget rules while **always hard-enforcing** seven non-overridable invariants:

1. **Cloud metadata block:** `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.azure.internal`, and IPv4-mapped IPv6 equivalents—rejected both at policy parse time and post-DNS pre-dial.
2. **DNS-rebinding IP pin:** Host resolves DNS and pins TCP dials to validated public IPs (blocking link-local, unspecified, multicast, CGNAT, and—unless `allow_loopback_upstream = true`—loopback/RFC1918/ULA).
3. **Placeholder-to-host binding, mandatory placeholder auth & exfiltration canary (Stage 3 / Stage 4):** Canonical URI/host/Pattern-B authority parsing and target/slot classification run once purely *before* Stage 3 (before Stage 4 enforces policy denials). Stage 3 then runs before policy and budgets; any placeholder sent to an unapproved host/prefix, wrong header, URI/query, or body executes zero-I/O **Phase 1 Revoke first** (`<1ms`; `revoke_except_caller` with `5 ms` `403` flush grace on HTTP/1.1 or HTTP/2 with `active_streams <= 1` without `Connection: close`, or immediate `revoke_now()` TCP drop on multiplexed HTTP/2 with `active_streams > 1`) -> `DiskBarrier` `Tripwire` audit (yielding `event_id`) -> `403` flush / Phase 2 kill (supervisor awaits `DiskBarrier` before exit). On credentialed routes with `require_placeholder = true` (default), missing or foreign auth headers are hard-rejected (`401`/`403`) even in `mode = "audit"`—Stage 6 never injects a real credential unless a valid session placeholder matched (or `require_placeholder = false` is explicitly configured).
4. **Host/authority validity & Pattern A origin requirement (hard-rejected even in `mode = "audit"`):** TLS SNI must match `CONNECT` authority, and inner `Host`/`:authority` must match `CONNECT`/SNI (alongside HTTP/1.1 absolute-form and HTTP/2 `:authority` vs. `Host` checks per RFC 9113 §8.3.1). Any `!host_valid` condition is **always hard-rejected (`400`/`403`, `Decision::Deny`) even in `mode = "audit"`**—never `WouldDeny`. Likewise, an unmatched Pattern A `local_prefix` cannot be shadow-forwarded in `mode = "audit"` because no upstream `origin` exists (hard-rejected `404`/`403`). Ephemeral CA (`BasicConstraints::Constrained(0)`) and distinct-keypair leaf certs (`IsCa::NoCa`) always emit RFC 5280 `AKI`/`SKI` (RFC-002).
5. **Out-of-band fail-closed audit pre-flight (Stage 2):** `OwnedPermit` reserved before Stages 3–7; fault or ring saturation under `fail_closed` returns `503` with `0` upstream hits. On writer `EIO`/`ENOSPC` under `failure_mode = "fail_closed"`, the audit writer immediately invokes `lease.revoke_now(RevocationReason::AuditFailed)` + Phase 2 kill to cut off any in-flight dials/streams inside the bounded `<= channel_capacity` async window. `File::sync_data()` maps to `fcntl(F_FULLFSYNC)` on macOS and `fdatasync()` on Linux; if a non-local mount (VirtioFS, SMB, NFS) returns `ENOTTY`/`ENOTSUP` on macOS genesis `DiskBarrier`, `bulkhead` fails closed at startup (exit `120` before launching the sandbox, matching [RFC-004 §6.2](004-broker-budget-revocation.md)).
6. **OS sandbox floor (`nono`) & launcher hygiene:** `.proxy_only(port).block_dns()` + hard deny on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, Mach Keychain services, `/private/tmp`, `/private/var/folders`, and `audit.state_dir`. The parent supervisor performs `Command::env_clear().envs(allowlist)` *before* spawning `--internal-sandbox-exec` (zero secrets in `argv`) and sets `FD_CLOEXEC` on the PTY master FD and any received `--notice-fd` (`>= 3`). Inside the single-threaded launcher, after reading launcher config, sweep/close all FDs `>= 3` **immediately before `Sandbox::apply_auto(&caps)`** (`SYS_close_range` on Linux; `/dev/fd` on macOS) so macOS Seatbelt does not block `/dev/fd` with `EPERM` and Linux seccomp does not block `SYS_close_range`.
7. **Loopback `Proxy-Authorization`:** Per-session Basic auth on `CONNECT`, supporting both preemptive Basic and keep-alive `407` challenge-response (Apple `git`), with `407` retries exempt from budgets and tripwires.

### 3.3 Ambiguous-Route & Promotion-Integrity Rules

- **Path-glob syntax & no silent first-match-wins collisions:** Path patterns use normalized slash-separated globs where `*` matches within a single non-`/` segment (`[^/]+` as standalone `/*`, `[^/]*` within a segment) and `**` matches zero or more segments (valid only as a full segment `/**` or `/**/`). Two `pattern_a` routes may share a `local_prefix` only if they share identical `origin` and `credential` (e.g., `anthropic-inference` + `anthropic-aux`), and two `pattern_b` routes on the same `host` may share a `credential` slot (e.g., `github-git-ro-refs` + `github-git-ro-upload-pack`). Within any `(origin, local_prefix)` or Pattern B `host`, `(method, path_pattern)` sets must be disjoint (rejecting e.g. `/v1/*` alongside `/v1/messages`, `/my-org/*/info/refs` alongside `/my-org/*.git/info/refs`, or `%2f`/`..` traversal patterns). Each `[credentials.<slot>]` binds strictly to **one** canonical target—Pattern A `(origin, local_prefix)` or Pattern B `host`—so accessing both `github.com` and `api.github.com` requires two separate slots (e.g., `github_git` and `github_api`), which may point to the same `source` URI while minting distinct per-slot session placeholders.
- **Dual canonical policy digests (proving clean `audit` -> `enforce` promotion):**
  - `policy_digest`: SHA-256 of canonical normalized `PolicyConfig` JSON (sorted keys, normalized URLs/paths, **including** `mode`).
  - `structural_digest`: SHA-256 of canonical normalized `PolicyConfig` JSON **excluding** `policy.mode`.
  - Both digests (plus `raw_file_sha256`) are written to `audit.jsonl` genesis (`seq = 1`, `DiskBarrier`) and `summary.json`, letting `bulkhead compare` and `rollout-readiness` verify mechanically that flipping `audit` -> `enforce` introduced zero silent rule or budget drift.

---

## 4. Configurable Budgets & Accounting Edge Cases

### 4.1 Multi-Dimensional Evaluation & Affine `CallReservation`

1. **Stage 5 atomic reserve (`AtomicU64::fetch_update`, `AcqRel`/`Acquire`):** Reserves `admitted_calls` on both `<class>` and `global` simultaneously, returning a move-only (non-`Clone`, non-`Copy`) `CallReservation` ticket so double-refunds are impossible at compile time.
2. **Auxiliary LLM calls (`count_auxiliary_llm_calls = false`):** Routes with `role = "auxiliary"` still pass audit pre-flight, safety floors, host/method/path policy, and egress byte metering, but skip `llm.max_calls` and `global.max_calls` reservation and increment `llm_auxiliary_calls` rather than `llm_turns`.
3. **Upstream `5xx` reservation & refund (`charge_on_upstream_5xx = false`):**
   - Pre-response transport failure (DNS/connect/TLS error before upstream receives request) or upstream `500..=599` (including Anthropic `529 Overloaded`) -> **refund** `CallReservation` (`saturating_sub(1)`) and increment `upstream_5xx_refunded_calls`.
   - Upstream `2xx`/`3xx`/`4xx` -> **commit** `CallReservation`.
   - Mid-stream error *after* `200 OK` headers (e.g., SSE `event: error` or upstream TCP reset) -> **commit** `CallReservation` (upstream accepted execution); any extracted partial tokens still record in raw telemetry.
   - Revocation or client disconnect mid-flight -> `Drop` retains the charge (conservative fail-closed accounting).
4. **Token budget enforcement timing:**
   - **`next_request` (default, exact):** Because providers emit final `output_tokens` only near end of stream, request *N* streams to completion while `LlmUsageExtractor` atomically adds exact usage; request *N+1* enforces `max_input_tokens` / `max_output_tokens` / `max_total_tokens`. Maximum overshoot is strictly bounded to concurrently in-flight inference turns (typically `1`) and logged as `token_overshoot`.
   - **`mid_stream_cutoff` (opt-in, best-effort):** Evaluates incremental provider deltas (or clearly flagged byte estimates) mid-stream and aborts via `stream_token` / HTTP/2 `RST_STREAM`. Explicitly documented as approximate and unable to guarantee upstream stops billing pre-`RST` tokens.
   - **Budget-chargeable vs. canonical raw tokens:** Raw counters always store canonical `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `reasoning_tokens`, and `total_tokens` (Section 5.1). `include_cache_read_in_budget` (`false`) and `include_cache_write_in_budget` (`true`) govern only how budget-chargeable input tokens are summed: `uncached_input + (cache_write if flag) + (cache_read if flag)`.

---

## 5. Passive `LlmUsageExtractor` Wire Formats & Safety Bounds (`OQ-11`)

### 5.1 Canonical Normalization Invariant (No Double-Counting)

Providers disagree on whether cached and reasoning tokens are additive or subsets. `bulkhead-core` enforces **one canonical `TokenUsage` invariant**:
- **`input_tokens`:** Total effective prompt tokens (**inclusive** of `cache_read_tokens` and `cache_write_tokens`).
- **`output_tokens`:** Total generated tokens (**inclusive** of `reasoning_tokens`).
- **`cache_read_tokens`**, **`cache_write_tokens`:** Subsets of `input_tokens` (`0` if absent). Uncached input = `input_tokens.saturating_sub(cache_read_tokens.saturating_add(cache_write_tokens))`.
- **`reasoning_tokens`:** Subset of `output_tokens` (`0` if absent).
- **`total_tokens`:** `input_tokens + output_tokens`.

| Canonical Field | Anthropic Messages (`/v1/messages`) | OpenAI Chat (`/v1/chat/completions`) | OpenAI Responses (`/v1/responses`) | Google Gemini (`generateContent` / `?alt=sse`) |
| :--- | :--- | :--- | :--- | :--- |
| `input_tokens` (inclusive) | `input_tokens + cache_creation_input_tokens + cache_read_input_tokens` (**disjoint on wire**) | `prompt_tokens` (inclusive) | `input_tokens` (inclusive) | `promptTokenCount + toolUsePromptTokenCount` (inclusive of cached) |
| `output_tokens` (inclusive) | `output_tokens` (incl. thinking) | `completion_tokens` (incl. reasoning) | `output_tokens` (incl. reasoning) | `candidatesTokenCount + thoughtsTokenCount` (**disjoint on wire**) |
| `cache_read_tokens` | `cache_read_input_tokens` | `prompt_tokens_details.cached_tokens` | `input_tokens_details.cached_tokens` | `cachedContentTokenCount` |
| `cache_write_tokens` | `cache_creation_input_tokens` (do **not** add `cache_creation.ephemeral_*`) | `0` | `input_tokens_details.cache_write_tokens` (do **not** add `ttl_*`) | `0` |
| `reasoning_tokens` | `0` (not split) | `completion_tokens_details.reasoning_tokens` | `output_tokens_details.reasoning_tokens` | `thoughtsTokenCount` |
| `model_id` | `model` / SSE `message_start.message.model` | `model` | `model` / SSE `response.created.response.model` | `modelVersion` (fallback: URL path `{model}`) |

### 5.2 Provider-Specific SSE Wire Traps

- **Anthropic Messages:** `message_delta.usage.output_tokens` is **cumulative**, never an increment—overwrite prior `output_tokens` (seeded at `1`/`0` in `message_start`), never add across events. Apply replace-if-present per raw field on `message_delta` and recompute normalized `input_tokens` at `finish()`. Dispatch on JSON `data.type` (`"message_start"`, `"message_delta"`) rather than trusting `event:` headers alone. If truncated after `message_start`, emit `UsageExtractionStatus::Partial`.
- **OpenAI Chat Completions & `stream_options.include_usage` decision:**
  - Intermediate chunks send `"usage": null` (ignore `null`; never overwrite a prior non-null usage); ignore `data: [DONE]`.
  - **Decision: passive-only default (`inject_openai_stream_usage = false`).** Mutating client JSON request bodies by default breaks signed/digest headers (`Content-MD5`, `Digest`, SigV4), breaks `>256 KiB` zero-buffer streaming and compressed request bodies, can fail on strict custom gateways that reject `stream_options`, and emits an extra `choices: []` chunk that breaks naive clients indexing `choices[0]`.
  - When `inject_openai_stream_usage = false` and an OpenAI Chat SSE stream omits usage, emit `UsageExtractionStatus::MissingUpstreamUsage` and surface the count in `bulkhead report`.
  - Opt-in per-route `inject_openai_stream_usage = true` applies *only* to `usage_format = "openai_chat"` when `Content-Type: application/json`, `Content-Encoding: identity`, body `<= max_buffered_scan_bytes`, no signature/digest headers are present, `"stream": true`, and `stream_options.include_usage` is absent—failing open to unmodified passthrough otherwise.
- **OpenAI Responses API:** Always emits `response.usage` on terminal SSE events (`response.completed`, `response.incomplete`, `response.failed`) without `stream_options`.
- **Google Gemini:** `usageMetadata` on `streamGenerateContent?alt=sse` is **cumulative**—overwrite on each chunk carrying it, never sum. Oversized non-SSE JSON-array streams degrade cleanly to `TapLimitExceeded`.

### 5.3 Zero-I/O Trait Contract & Decompression-Bomb Safety Bounds

`bulkhead-core` owns zero network/compression dependencies; `bulkhead-broker` performs bounded side-channel decompression (`identity`, `gzip`, `br`, `zstd`, `deflate`) once and passes already-decompressed bytes to stateless-factory / per-response-tap extractors:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageExtractionStatus {
    Ok,
    Partial,
    MissingUpstreamUsage,
    UnsupportedEncoding,
    TapLimitExceeded,
    ParseError,
}

pub trait LlmUsageExtractor: Send + Sync {
    fn format(&self) -> UsageFormat;
    fn new_tap(&self) -> Box<dyn LlmUsageTap>;
}

pub trait LlmUsageTap: Send {
    fn on_headers(&mut self, meta: &UsageResponseMeta<'_>) -> bool;
    fn on_chunk(&mut self, decompressed_bytes: &[u8]);
    fn finish(self: Box<Self>, stream_completed: bool) -> TokenUsage;
}
```

**Streaming safety invariants (telemetry failure must NEVER stall, buffer, or break the client stream):**
- **Exact wire pass-through:** `CancellableMeteredBody::poll_frame` borrows `data.as_ref()` into the side-channel tap and forwards original `Frame<Bytes>`, `Content-Encoding`, `Content-Length`, and trailers untouched.
- **Hard side-channel limits:**
  - `MAX_DECOMPRESSED_TAP_BYTES = 8 MiB` (cumulative per response)
  - `MAX_COMPRESSION_RATIO = 100` (enforced once `decompressed > 256 KiB` to cut decompression bombs early)
  - `DECODE_SCRATCH_BYTES = 16 KiB` (fixed per-tap scratch buffer; never allocates an unbounded decompressed vector per chunk)
  - `MAX_ZSTD_WINDOW_LOG = 23` (`8 MiB` max backreference window)
  - `MAX_SSE_LINE_BYTES = 512 KiB` (on an oversized non-usage delta line, discard *only* that line via `skip_until_newline = true` and resync at the next `\n` so the trailing usage event still parses)
  - `MAX_JSON_TAP_BYTES = 2 MiB` (for non-streaming `application/json`)
  - Stacked/chained encodings (e.g., `gzip, br`) or unknown tokens immediately latch `UnsupportedEncoding` and enter a single-branch no-op `Disabled` state.

---

## 6. Autonomous-Minute Accounting (`autonomous_active_ms`, `OQ-11`)

Every session records `session_wall_ms = autonomous_active_ms + human_idle_ms` using monotonic clocks (`std::time::Instant`) and explicitly labels `autonomous_accounting_source` (`"headless_wall"` | `"interactive_l7_tty"` | `"interactive_l7_tty_cpu"`).

### 6.1 Interval-Union Bucket Precedence

To prevent `>100%` double-counting under concurrent LLM + tool requests, every slice of `autonomous_active_ms` belongs to exactly one disjoint bucket:
1. **`proxy_overhead_ms`:** Cumulative disjoint interval-union time spent in synchronous broker Stages 1–6 (`t_send_upstream - t_recv`; distinct from per-request `proxy_pre_us` `p50`/`p95`/`p99` quantiles).
2. **`llm_inference_wait_ms`:** Union of open intervals `[t_send_upstream, t_finish]` across `role = "inference"` requests (covers active SSE thinking pauses).
3. **`tool_and_local_exec_ms`:** Remaining `autonomous_active_ms` (external non-LLM HTTP calls + local command/build/test execution).

### 6.2 Headless vs. Interactive Turn-Activity State Machine

- **Headless mode (`--headless` or `!stdin.is_terminal()`):** `human_idle_ms = 0`; `autonomous_active_ms = session_wall_ms`.
- **Interactive PTY Proxy:** Interactive runs (`--interactive` or `stdin.is_terminal()`, without `--headless`) allocate a dedicated PTY pair (`openpty` + `setsid` + `TIOCSCTTY` in the child—avoiding `SIGTTIN`/`SIGTTOU` and decoupling from the host controlling TTY while preserving `pgid == sid == child.pid` for `kill(-pgid, SIGKILL)`), forward `SIGWINCH` window-size changes, restore host `termios` via an RAII `Drop` guard (plus signal cleanup), and feed the proxied PTY input stream to the `TurnActivity` submit detector. Under `--headless` or `!stdin.is_terminal()`, `bulkhead run` falls back cleanly to non-TTY stdio pipes.
- **Interactive TTY mode (`--interactive` or `stdin.is_terminal()`):** Tracks open L7 spans (`counts_as_autonomous_activity == true`, excluding auxiliary/heartbeat routes), PTY stdin submit events (`\r`/`\n` outside bracketed-paste `ESC[200~...ESC[201~`), and an optional Stage-4 process-tree CPU sampler (`cgroup v2 cpu.stat` on Linux; pgid sample on macOS):

```mermaid
stateDiagram-v2
    [*] --> WaitingForHuman: Spawn (interactive)
    WaitingForHuman --> AgentActiveLocalGrace: Human Submit (Enter)
    WaitingForHuman --> AgentActiveLlm: Outbound LLM Req
    WaitingForHuman --> AgentActiveTool: Outbound Ext Req / CPU Active
    AgentActiveLlm --> AgentActiveLocalGrace: active_llm==0 && active_ext==0
    AgentActiveTool --> AgentActiveLlm: Outbound LLM Req
    AgentActiveTool --> AgentActiveLocalGrace: active_ext==0 && !cpu_active
    AgentActiveLocalGrace --> AgentActiveLlm: Outbound LLM Req (reconcile gap)
    AgentActiveLocalGrace --> AgentActiveTool: Outbound Ext Req / CPU Active
    AgentActiveLocalGrace --> WaitingForHuman: elapsed >= idle_turn_timeout_secs
```

**Solving the 3-minute local `cargo test` vs. human coffee-break problem (Retroactive Zero-Human-Submit Gap Reconciliation):**
1. When all active L7 spans finish at `last_turn_end_ts`, enter `AgentActiveLocalGrace`. If `idle_turn_timeout_secs` (`30 s`) elapses with no L7/CPU activity, provisionally accrue time after `last_turn_end_ts` to `human_idle_ms`.
2. When the next outbound LLM/tool request arrives at `t_next`:
   - **Zero human submit in `(last_turn_end_ts, t_next)`:** No human pressed Enter or answered a `[y/N]` prompt—the entire gap was autonomous local execution (`cargo test`, compilation, file edits). **Reclassify 100% of `[last_turn_end_ts, t_next]` from `human_idle_ms` into `tool_and_local_exec_ms`**, and immediately re-check `max_autonomous_minutes`.
   - **Human submit at `t_submit` inside `(last_turn_end_ts, t_next)`:** Accrue `[last_turn_end_ts, t_submit]` to `human_idle_ms` and `[t_submit, t_next]` to `tool_and_local_exec_ms`.
3. **Process exit during `WaitingForHuman` (`Ctrl-C` / `/exit`):** Close open interval as `human_idle_ms` (never retroactively billed to autonomous execution).
4. **Audit replayability:** Record compact transition events (`turn_start`, `turn_end`, `human_submit`, `gap_reclassified`) in `audit.jsonl` so `bulkhead report` can recompute `autonomous_active_ms` deterministically offline.

---

## 7. Developer & SecOps CLI UX (`bulkhead-cli`)

### 7.1 Command Surface

| Command | Purpose |
| :--- | :--- |
| `bulkhead run [--policy <path>] [--mode audit\|enforce] [--session-tag k=v] [--headless\|--interactive] [--quiet\|--verbose] [--notice-fd <fd>\|--notice-file <path>] -- <cmd...>` | Runs an agent inside the boundary plane. Policy precedence: `--policy` -> `$BULKHEAD_POLICY` -> `./bulkhead.toml` -> `$XDG_CONFIG_HOME/bulkhead/default.toml` -> built-in safe-shadow fallback (`mode = "audit"`, safety floors active). Fails closed (exit `120`) if any resolved policy fails validation. |
| `bulkhead policy check <path> [--format text\|json]` | Strict schema + safety-floor linter; prints `policy_digest`, `structural_digest`, route/budget summary, and platform compatibility hints (e.g., macOS Go Pattern A reminder). |
| `bulkhead policy diff <old.toml> <new.toml> [--format text\|json\|md]` | Semantic permission-subset delta (`widening`, `narrowing`, `neutral`) across routes, credential slots, `mode`, and budgets. |
| `bulkhead audit verify <run_id\|latest\|path> [--format text\|json]` | Streaming line-by-line `RawValue` SHA-256 chain check (RFC-004 §6.1); flags `SeqMismatch`, `PrevHashMismatch`, `EntryHashMismatch`, or `TruncatedTail`. |
| `bulkhead report <run_id\|latest> [--format text\|json\|md]` | Renders single-run developer/SecOps summary (auto-reconstructs with `reconstructed = true` warning if host crash prevented final `summary.json`). |
| `bulkhead compare --baseline <sel> --candidate <sel> [--format text\|json\|md]` | Aggregates paired or multi-run permission-subset / model arms (median + spread + deltas) using conjunctive selectors (`policy:<id>@<ver>`, `exp:<id>,arm:<arm>`, `model:<m>`, `mode:<m>`, `since:7d`, `tag:k=v`) with automatic confounding warnings (`model`/`harness`/`runtime` mismatch or `usage_incomplete_streams > 0`). |
| `bulkhead rollout-readiness --policy <id> [--version <ver>] [--since 7d] [--strict]` | Aggregates `mode = "audit"` shadow runs to quantify exact `would_deny` and `would_exceed_budget` blast radius plus hard safety-floor hits before flipping to `enforce` (`READY` / `REVIEW` / `NOT_READY`). |

### 7.2 Stream Transparency, Structured HTTP Headers & Notice Routing

- **Zero `stdout` pollution:** `bulkhead run` **never** writes a single byte to `stdout` so piped workflows (`bulkhead run -- claude -p "..." | jq`) remain byte-for-byte identical to unwrapped execution.
- **Notice routing:** Emits compact host-side notices + end-of-run summary to `stderr` **only** when `stderr` is an interactive TTY (and `--quiet` is absent) or when `--verbose` is set; structured JSONL notices are available via `--notice-fd <fd>` (`FD_CLOEXEC`, not inherited by the child) or `--notice-file <path>` (outside sandbox). Repeated `429` notices for the same `(rule, method, normalized_path)` deduplicate over a 2-second window (all raw requests remain logged in `audit.jsonl`); tripwires and audit faults are never throttled.
- **Structured HTTP headers on `403` / `429` / `503`:**
  - `X-Bulkhead-Event-Id`: monotonic `audit.jsonl` `seq`
  - `X-Bulkhead-Rule`: matched route `id`, `default-deny-route`, `default-deny-egress`, `budget.<scope>.<dim>`, `safety-floor.<kind>`, or `audit.sink`
  - `X-Bulkhead-Reason`: stable snake_case code (`policy_denied`, `budget_exceeded`, `budget_hard_stop`, `tripwire_placeholder_exfil`, `tripwire_metadata_ssrf`, `session_revoked`, `audit_sink_faulted`, `audit_buffer_saturated`)
  - `X-Bulkhead-Traffic-Class`: logical class (`llm`, `scm`, `cloud`, `registry`, `internal`, `unknown`)
  - `X-Bulkhead-Budget-Remaining`: e.g., `calls=0;tokens=70350;minutes=10.8`
  - `X-Bulkhead-Mode`: `enforce` (or `audit` when a hard safety floor fired in shadow mode)
  - Plus `X-Bulkhead-Budget-Exhausted: true` on budget caps, `Retry-After` on `429`, and `Connection: close` on HTTP/1.1 revocations (**omitted on HTTP/2** per RFC 9113 §8.2.2). Mirrored as a structured JSON error body so agent SDKs surface actionable feedback into tool results.

### 7.3 Representative Terminal Output

**Developer `bulkhead run` (interactive TTY `stderr`):**
```text
[bulkhead] run=20261227T030345Z-a1b2c3d4 policy=eng-dev-ro-scm@0.1.0 mode=enforce runtime=nono
[bulkhead] BLOCKED event=18 rule=default-deny-route class=scm: POST github.com/my-org/app.git/git-receive-pack (403 policy_denied)
[bulkhead] --- summary (run=20261227T030345Z-a1b2c3d4) ---
[bulkhead] outcome=completed exit=0 autonomous=4.2min (llm_wait=198.4s tool_exec=53.6s human_idle=0.0s proxy_pre=0.01ms/0.04ms)
[bulkhead] tokens=179,650 (in=173,510 [cache_r=118,400 cache_w=12,300] out=6,140) llm_turns=14 aux=2
[bulkhead] calls: llm=14/14 scm=6/7(1 denied)  attempt/admitted=1.05x  retries=0
[bulkhead] friction: first_denial=event:18(default-deny-route) post_denial=2 calls, 11,420 tokens
[bulkhead] audit: 23 events verified (chain=ok) -> ~/.local/state/bulkhead/runs/20261227T030345Z-a1b2c3d4
```

**SecOps `bulkhead compare` (permission-subset impact):**
```text
bulkhead compare: baseline vs candidate
  baseline : policy:eng-dev@1.0 (full-repo-write)  n=5  mode=enforce  model=claude-sonnet-4-5  runtime=nono
  candidate: policy:eng-dev@1.1 (ro-github-subset) n=5  mode=enforce  model=claude-sonnet-4-5  runtime=nono

metric                        baseline         candidate        delta
----------------------------  ---------------  ---------------  -----------------------
admitted_calls (median)       28               24               -4 (-14.3%)
raw_requests (median)         29               34               +5 (+17.2%)
policy_denied_calls (med)     0                6                +6
post_denial_calls (med)       0                10               +10
post_denial_tokens (med)      0                61,840           +61,840
attempt_to_admitted_ratio     1.04x            1.42x            +0.38x
retry_amplification_count     0                4                +4
total_tokens (median)         184,200          258,910          +74,710 (+40.6%)
autonomous_minutes (median)   6.4 min          11.8 min         +5.4 min (+84.4%)
termination_reason            completed 5/5    completed 4/5    budget_exceeded 1/5
```

**SecOps `bulkhead rollout-readiness` (shadow `mode = "audit"` promotion gate):**
```text
bulkhead rollout-readiness: eng-dev-ro-scm@0.1.0 (window: 7d, mode: audit, structural_digest=4f8a...c91e)
  shadow_runs        : 42 (claude=29, codex=13; runtime: nono=42)
  audit_chain        : 42/42 verified (0 tampered, 0 reconstructed)
  would_deny_runs    : 11/42 (26.2%)  [39 total would_deny calls]
  would_exceed_runs  : 3/42  (7.1%)   [3 total budget breach runs]
  safety_floor_hits  : 1/42  (2.4%)   [hard-blocked during audit; not shadow]

would_deny breakdown (ranked by affected runs):
  rule                  class     runs         calls  sample target
  --------------------  --------  -----------  -----  -----------------------------------------------
  default-deny-route    scm       7/42 (16.7%)    22  POST github.com/my-org/app.git/git-receive-pack
  default-deny-route    registry  3/42 ( 7.1%)    12  PUT registry.npmjs.org/@acme/pkg
  default-deny-egress   unknown   2/42 ( 4.8%)     5  GET hooks.internal.example/notify

verdict: REVIEW
```

---

## 8. Out-of-Band Storage Layout, `summary.json` & Exit Code Contract

### 8.1 Host State Layout

```text
~/.local/state/bulkhead/                 # $XDG_STATE_HOME/bulkhead (0700)
└── runs/
    ├── latest -> 20261227T030345Z-a1b2c3d4
    └── <run_id>/                        # <YYYYMMDDTHHMMSSZ>-<8-hex-session-id> (0700)
        ├── policy.snapshot.toml         # Resolved policy (0600, .create_new(true), ZERO secrets)
        ├── audit.jsonl                  # Append-only RawValue SHA-256 chain (0600, .create_new(true); parent dir sync_all after create)
        └── summary.json                 # Canonical SessionSummary (0600, summary.json.tmp + sync_data + atomic rename + parent dir sync_all)
```

- **Directory durability barrier:** Immediately after creating `audit.jsonl` and immediately after atomically renaming `summary.json.tmp` -> `summary.json`, perform a one-time `sync_all()` on the parent `runs/<run_id>/` directory fd so directory entries survive power loss alongside file data.
- **Path-overlap fail-closed guard (RFC-001 finding):** Before launching a sandbox, `canonicalize()` `state_dir` and every `CapabilitySet` path; abort with exit `120` if `state_dir` equals, contains, or lies inside any readable/writable sandbox path, `/private/var/folders`, or `/private/tmp`.
- **Canonical `summary.json` (`schema_version = "bulkhead.summary.v1"`):** Keyed by `(run_id, session_short_id, policy_id, policy_version, policy_digest, structural_digest, mode, model, models_observed, harness, runtime, experiment_id, arm, tags)` with sections `timestamps`, `outcome`, `timing` (`session_wall_ms`, `autonomous_active_ms`, `human_idle_ms`, `autonomous_accounting_source`, `llm_inference_wait_ms`, `tool_and_local_exec_ms`, `proxy_overhead_ms`, per-request `proxy_pre_us` `p50`/`p95`/`p99`), `llm` (canonical `TokenUsage` + `turns`, `auxiliary_calls`, `usage_incomplete_streams`), `traffic_classes`, `friction` (`first_denial_*`, `post_denial_calls`, `post_denial_tokens`, `attempt_to_admitted_ratio`, `retry_amplification_count`, `top_rules`), `budgets` (`configured`, `remaining`, `token_overshoot`, `breached_dimensions`, `would_breach_dimensions`), `dns`, and `integrity`. Maps 1:1 to OpenTelemetry Resource/Span attributes (`bulkhead.*`, `gen_ai.request.model`).

### 8.2 Deterministic Exit Codes (`bulkhead run`)

| Exit Code | Meaning | `outcome.termination_reason` |
| :---: | :--- | :--- |
| **`0..=119`** | Agent exit code pass-through (`0` = completed, `1..=119` = agent error) | `completed` / `agent_error` |
| **`120`** | Policy/config parse error, safety-floor violation, state-dir overlap, or audit genesis `DiskBarrier` failure (including macOS `F_FULLFSYNC` `ENOTTY`/`ENOTSUP` on unsupported non-local mounts per RFC-004 §6.2; sandbox not launched) | `config_error` |
| **`121`** | Audit sink fault (`EIO`/`ENOSPC`) or saturation under `failure_mode = "fail_closed"` (writer immediately triggers `lease.revoke_now(RevocationReason::AuditFailed)` + Phase 2 kill to cut off in-flight streams inside the bounded `<= channel_capacity` async window; `sync_data()` uses `F_FULLFSYNC` on macOS and `fdatasync()` on Linux) | `audit_fail_closed` |
| **`122`** | Policy budget exceeded under `on_exhausted = "hard_stop"` (Phase 1+2 kill) | `budget_exceeded` |
| **`123`** | Security tripwire fired (Phase 1+2 kill) | `tripwire_killed` |
| **`124`** | External supervisor wall-clock timeout | `timeout` |
| **`125`** | Internal Bulkhead runtime/broker failure (fail-closed) | `runtime_error` |
| **`126` / `127`** | POSIX pass-through: command not executable / command not found | `runtime_error` |
| **`128 + sig`** | Agent terminated by external signal (e.g., `130` `SIGINT`, `143` `SIGTERM`) | `signal_terminated` |

*(Non-`run` subcommands return `0` on success, `1` on failed verification/readiness `--strict`, `2` on CLI syntax errors, and `120` on missing/corrupt files.)*

---

## 9. Conformance & Implementation Handoff (Stages 0–4)

All critical-path v0.1 RFCs (`RFC-001`, `RFC-004`, `RFC-002`, `RFC-006`) are now specified cleanly enough to begin **Stage 0 (`bulkhead-core` + `bulkhead-policy` Cargo workspace)**:

1. **Stage 0 (`bulkhead-core` + `bulkhead-policy`):** Implement `PolicyConfig` TOML parser (`#[serde(deny_unknown_fields)]`), fail-closed validator (overlapping routes, forbidden sandbox/audit paths, safety floors), `(policy_digest, structural_digest)` canonicalizer, `CompiledPolicy`, affine `CallReservation` + `BudgetManager`, and zero-I/O `LlmUsageExtractor` / `SessionSummary` types with golden unit tests.
2. **Stage 1 (`bulkhead-watch`):** Out-of-band `runs/<run_id>/` state layout, `.create_new(true)` `RawValue` SHA-256 `JsonlAuditSink`, per-record `Durability::{PageCache, DiskBarrier}`, interactive/headless `TurnActivityClock` (`MockClock` unit tests covering 3-minute `cargo test` reconciliation), and `Supervisor` two-phase kill switch.
3. **Stage 2 (`bulkhead-broker`):** Reverse-proxy Pattern A + `LlmUsageExtractor` golden conformance fixtures (Anthropic, OpenAI Chat/Responses, Gemini; 1-byte chunk splits, `gzip`/`br`/`zstd`/`deflate`, decompression bombs, `stream_options.include_usage` opt-in guard) + `StreamWithRollingAbort` Aho-Corasick canary.
4. **Stage 3 (`bulkhead-broker` MITM) & Stage 4 (`bulkhead-runtime` + `bulkhead-cli`):** Ephemeral-CA TLS MITM (`AKI`/`SKI`, bounded leaf cache, `CONNECT`/SNI/`:authority` check), embedded `nono` re-exec adapter, and `bulkhead run` / `policy` / `audit verify` / `report` / `compare` / `rollout-readiness`.
