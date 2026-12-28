# RFC-004: Thin L7 Broker Seam, Atomic Lease Revocation, Configurable Budgets & Telemetry

- **Status:** Accepted (Spike 2 Complete; Production Refinements Locked)
- **Date:** 2026-12-08 (Updated 2026-12-11)
- **Depends On:** [RFC-001 (`nono` & `nono-proxy` Evaluation)](001-nono-evaluation.md)
- **Test Environment:** macOS `27.2.1` (`Build 26B131`, `arm64`), `rustc 1.100.1` (`2026-11-25`, edition `2024`), `nono` rev `e36593a86e7af5b11f4282864a8fece36c19ba95` (`v0.83.0`, `default-features = false`)

---

## 1. Summary & Decisions

[RFC-001](001-nono-evaluation.md) decided to embed the `nono` crate (`default-features = false`) for local OS sandboxing while building Bulkhead's own thin L7 broker seam instead of embedding `nono-proxy`. Spike 2 validated that seam in a standalone Rust reverse proxy + supervisor prototype composed with `nono` (`proxy_only(port).block_dns()`) and measured every invariant `nono-proxy` lacked in RFC-001 Probe 7.

| Invariant / Seam | RFC-001 `nono-proxy` Baseline | Spike 2 Bulkhead Broker Result | Decision for Production (`bulkhead-*`) |
| :--- | :--- | :--- | :--- |
| **Phase 1 logical lease revocation** | No active-stream cancellation; `shutdown()` only stopped `accept_loop` | `revoke_now()`: `p50 = 0.009 ms`, `max = 0.018 ms` (atomic flip + `ZeroizeOnDrop` credential eviction + `CancellationToken::cancel`) | Adopt two-tier `CancellationToken` + per-connection registry + `RwLock<Option<CredentialTable>>` eviction |
| **Active SSE cutoff on revocation** | Stream stayed open `1005.13 ms`, delivered `16` chunks post-shutdown | `p50 = 0.208 ms` (`min = 0.065 ms`, `max = 2.219 ms`), **`0` chunks post-revocation across `20/20` runs**; idle keep-alive dropped in `p50 = 0.136 ms` | Abort `hyper` connection tasks directly via `tokio::select! { biased; ... }` + `CancellableMeteredBody`; never use `graceful_shutdown()` for kill paths |
| **Policy-configurable budgets** | Refilling RPM token bucket hardcoding `429`; no retry metrics | Lock-free `AtomicU64::try_update` CAS (`20`-way stampede: exact `3` admitted / `17` rejected); partitioned `llm` vs. `external`; `429` (`5.00x` raw/admitted, `9` retries, `628.7 ms`) vs. `403` (`2.00x`, `0` retries, `114.2 ms`) vs. `hard_stop` (`1.33x`, kill in `1.66 ms`) | Make budgets & accounting **declaratively configurable in policy** across calls, LLM tokens (`LlmUsageExtractor`), and autonomous minutes (`audit` shadow mode, `403`, `429`, or `hard_stop`) |
| **Placeholder swap & exfil canary** | Static route validation only; no session kill switch on cross-host/body smuggling | Constant-time (`subtle`) swap on approved route; scanning headers + URI + bounded body caught all 4 vectors (`unapproved_route`, `cross_slot_route`, `uri_or_query`, `request_body`) with `0` upstream hits, `403`, `<0.32 ms` concurrent SSE cutoff, `<0.18 ms` Phase 2 kill | Require valid placeholders on credentialed routes (`require_placeholder = true`), and run literal placeholder scanning **before** policy deny as a high-signal confused-deputy / accidental-leak tripwire |
| **Fail-closed hash-chained audit** | Fail-open (`HTTP 200 OK` when sink returned `Err`); no latency/byte fields | Write `EIO` (`3/3` requests -> `503`) and bounded-queue saturation (`503`) both blocked with `0` upstream hits; per-phase latency + exact bytes recorded; 1-byte mutation detected at exact `seq = 1` | Move `OwnedPermit` pre-flight ahead of policy/budget stages (so denials/tripwires never drop silently), encode per-record `Durability::{PageCache, DiskBarrier}`, open with `.create_new(true)`, and hash raw `RawValue` payload bytes |
| **Footprint (with embedded `nono`)** | `22 MB` unstripped, `362` normal crates, pinned `rustls = "=0.23.46"`, dual crypto (`ring` + `aws-lc-sys`) | **`3.1 MB`** unstripped release binary, **`195`** normal crates (`+44` above `nono`'s `151`), zero `rustls` pin | Keep `nono` isolated in `bulkhead-runtime` and keep `bulkhead-broker` minimal over `tokio` + `hyper` v1 |

---

## 2. Production Request Pipeline, Fail-Closed Ordering & Shadow Mode

Every inbound request crossing `bulkhead-broker` executes a strict 7-stage pipeline. Ordering is security- and accounting-critical: changing stage order creates blind spots (e.g., an unhealthy audit sink silently dropping denial/tripwire events, or a quiet policy `403` masking a placeholder sent to an unapproved host) or accounting drift (e.g., policy-denied requests burning budget).

```mermaid
flowchart TD
    In["Inbound HTTP Request (t_recv)"] --> S1{"1. lease.is_revoked()?"}
    S1 -->|"Yes (~1 ns)"| R1["403 session_revoked + Connection: close"]
    S1 -->|"No"| S2{"2. Audit Pre-Flight (is_healthy + OwnedPermit)"}
    S2 -->|"Faulted / Buffer Full (fail_closed)"| R2["503 audit_fail_closed (0 Upstream Hits)"]
    S2 -->|"Permit Reserved"| S3{"3. Placeholder & Metadata Safety Floor"}
    S3 -->|"Metadata IP or Placeholder Misbound"| R3["Strip -> DiskBarrier Audit (Tripwire) -> Phase 1 Revoke + 5ms 403 Grace -> Phase 2 Kill"]
    S3 -->|"Clean"| S4{"4. Host, Route/Method & Credential Presence Policy"}
    S4 -->|"Deny (mode: enforce)"| R4["Commit Audit -> 400/401/403 Policy Deny (No Budget Consumed)"]
    S4 -->|"Allow (or WouldDeny in mode: audit)"| S5{"5. Configurable Budget Check (Calls / Tokens / Minutes)"}
    S5 -->|"Exhausted (mode: enforce)"| R5["Commit Audit -> 403 / 429 / hard_stop (Phase 1+2 Kill)"]
    S5 -->|"Admitted (or WouldExceed in mode: audit)"| S6["6. Constant-Time Placeholder Swap (SecretString)"]
    S6 --> S7["7. Biased select! Pooled Upstream Forward + Metered Body & Usage Extraction (Commit via OwnedPermit)"]
```

### Key Pipeline Invariants (Refined from Spike 2 for Production `bulkhead-broker`)
1. **Audit pre-flight precedes security, policy, and budget decisions:** Spike 2 initially reserved `OwnedPermit` after route/method checks and re-acquired a sync slot on budget rejections. Moving `preflight_reserve()` to Stage 2—and reusing that single reserved `OwnedPermit` across tripwire, policy-deny, budget-reject, and allowed paths—guarantees that `audit_failure: fail_closed` blocks *all* unaudited activity (including attacker route probing) when the audit sink faults.
2. **Placeholder & metadata safety floor precedes policy deny (and holds even in `mode: audit`):** Sending a session placeholder to `/evil/collect` or `/external/...`—or dialing `169.254.169.254`—must never return a quiet policy `403` or pass through in shadow mode (`mode: audit`). In `mode: audit`, route/method/budget violations record `Decision::WouldDeny` / `Decision::WouldExceedBudget` and continue, while metadata blocks and placeholder-to-host binding remain hard-enforced.
3. **Credentialed routes reject unauthenticated or foreign auth headers:** Routes bound to a `CredentialSlot` default to `require_placeholder = true`. Missing or non-matching `Authorization` headers are rejected at Stage 4 (`401`/`403`) without burning budget or forwarding arbitrary sandbox strings upstream.
4. **Policy denies never consume budgets, and budget retries never fire security tripwires:** Rejected methods/routes increment `policy_denied_requests` only; repeated SDK `429` retries increment `retry_amplification_count` without tripping security kill switches.

---

## 3. Atomic Two-Phase Kill Switch & Cancellation Topology

### 3.1 Why `hyper::Connection::graceful_shutdown()` Fails for Kill Switches
`hyper`'s `graceful_shutdown()` waits for the active HTTP request/response to finish before sending `Connection: close`. On an active LLM SSE stream (`text/event-stream`), the stream stays open indefinitely.

To guarantee `<1ms` logical cutoff and immediate socket teardown:
- **In-process revocation (`SessionLease::revoke_now`):**
  1. `revoked.swap(true, Ordering::AcqRel)` (idempotent once-only gate).
  2. `creds.revoke_and_zeroize()` (`RwLock<Option<CredentialTable>>::write().take()`, invoking `ZeroizeOnDrop` on every `secrecy::SecretString`).
  3. `stream_token.cancel()` (immediately wakes all `CancellableMeteredBody` pollers and upstream connection drivers).
  4. Cancel every per-connection `CancellationToken` in the active connection map, exiting `tokio::select! { biased; _ = conn_token.cancelled() => {}, _ = conn => {} }` and dropping `TokioIo<TcpStream>` immediately (closing the kernel socket fd).
- **Biased polling (`tokio::select! { biased; ... }`):** Cancellation branches are always polled first so a revoked session cannot lose a pseudo-random `select!` coin flip to a ready upstream chunk.
- **Logical cutoff vs. kernel TCP delivery tail:** Because `CancellableMeteredBody::poll_frame` checks `lease.is_revoked()` *before* polling the upstream body, zero additional bytes can be written to any agent socket once `revoke_now()` completes (`p50 = 9 µs`, `max = 18 µs`). Client-observed TCP `EOF` takes `p50 = 0.208 ms` on loopback, with occasional OS scheduler preemption tails (`1–2.2 ms` uncontended, `~5 ms` under heavy parallel CPU load), and **zero post-revocation chunks delivered** in every run.

### 3.2 In-Band `403` Flush Grace vs. Slow-Loris Containment
When revocation is triggered **in-band** by an offending request (`Tripwire` or `BudgetHardStop`), cancelling the caller's own `serve_connection` task synchronously inside `handle_request` would drop the socket before `hyper` flushes the `403` headers (`X-Bulkhead-Reason`, `X-Bulkhead-Event-Id`), yielding an opaque `ConnectionReset`.

`SessionLease::revoke_except_caller(reason, caller_conn_id)` resolves this without weakening containment:
1. Flips `revoked = true`, evicts/zeroizes `CredentialTable`, cancels `stream_token`, and cancels **every other** active connection immediately (`<1ms`).
2. Sends `KillSignal` to the supervisor immediately so Phase 2 `kill(-pgid, SIGKILL)` begins without waiting on the client.
3. Sets `Connection: close` on the `403` response and attaches a hard **`5 ms` cancellation timer** to `caller_conn_id` so a hostile client refusing to read from its TCP receive buffer cannot stall teardown.

### 3.3 `hyper` v1 Fixed-Length Body Completion Subtlety
During Spike 2, inspecting the audit log revealed a subtle `hyper` v1 behavior: for responses with a known `Content-Length`, `hyper`'s HTTP/1.1 encoder stops calling `Body::poll_frame()` as soon as all `Content-Length` bytes are emitted and drops the `Body` without a trailing `poll_frame() -> Poll::Ready(None)`.

`CancellableMeteredBody` therefore tracks both `expected_len = resp_incoming.size_hint().exact()` and `body_eof_seen` (updated via `inner.as_mut().poll_frame(cx)` followed by `inner.is_end_stream()`). Inside `PinnedDrop`, `upstream_completed` is recorded whenever `body_eof_seen || expected_len == Some(bytes_ingress)`, reserving `client_disconnected_mid_stream` and `RevokedMidStream` strictly for truncated responses.

---

## 4. Policy-Configurable Budgets, Permission-Subset Governance & Autonomy Telemetry

### 4.1 Multi-Dimensional Configurable Budgets & Accounting Rules
Different teams and SecOps directors need different budget boundaries when rolling out or restricting runtime agents. Rather than hardcoding one accounting rule in Rust, `bulkhead-policy` makes both **limits** and **accounting semantics** declarative per policy profile:

- **Configurable budget dimensions:**
  1. **Per-class API / tool call caps (`max_calls`):** Lock-free `AtomicU64::try_update` CAS per logical `TrafficClass` (`llm`, `scm`, `cloud`, `registry`, `internal`), preventing TOCTOU overshoot under concurrent tool bursts.
  2. **LLM token budgets (`max_input_tokens`, `max_output_tokens`, `max_total_tokens`):** Updated in-flight via passive L7 response inspection (`LlmUsageExtractor` parsing JSON/SSE `usage` payloads from Anthropic, OpenAI, Gemini, or internal gateways without modifying the agent).
  3. **Autonomous duration & byte caps (`max_autonomous_minutes`, `max_egress_bytes`):** Enforced jointly by the supervisor timer and metered stream wrappers.
- **Configurable accounting knobs (owned by the policy author):**
  - `count_auxiliary_llm_calls: bool` (default `false` so `/v1/models` or `count_tokens` metadata calls do not burn inference turn budgets alongside `POST /v1/messages` or `/v1/responses`).
  - `charge_on_upstream_5xx: bool` (default `false`, refunding the reserved call slot on transient upstream `502`/`503`/`529` errors so provider blips do not skew agent comparisons).

### 4.2 Rollout & Exhaustion Modes
Every budget rejection returns structured headers (`X-Bulkhead-Budget-Exhausted: true`, `X-Bulkhead-Traffic-Class: <class>`, `X-Bulkhead-Event-Id: <audit_seq>`, `X-Bulkhead-Reason: ...`):

| Mode | HTTP Status / Action | Standard SDK Behavior | Governance & Evaluation Use Case |
| :--- | :---: | :--- | :--- |
| **`audit` (Shadow mode)** | Forward normally (`WouldExceedBudget` logged) | Normal execution | Baselining real developer/agent token, minute, and tool-call usage on a candidate policy before enforcing caps |
| **`403` (`soft_deny` default)** | `403 Forbidden` | Non-retryable; immediately surfaces structured budget error to the agent/tool | Measuring how an agent adapts, synthesizes from partial context, or finishes cleanly when a permission or call subset is tightened |
| **`429`** | `429 Too Many Requests` (+ `Retry-After`) | Automatically retries `N` times with exponential backoff | Testing SDK backoff resilience and wall-clock stall sensitivity |
| **`hard_stop`** | `403 Forbidden` + `Connection: close` | Session immediately terminated (Phase 1 revoke + Phase 2 kill, `termination_reason = budget_exceeded`) | Hard cost / runaway ceiling in production CI or unattended autonomous runs |

### 4.3 Boundary Telemetry for Permission-Subset Rollouts
To let a SecOps director or platform team compare agent behavior across evolving permission subsets (e.g., *"full repo + shell tools"* vs. *"read-only GitHub subset"*), every run emits a summary keyed by `(run_id, policy_id, policy_version, mode, model, harness, runtime)` (plus optional `experiment_id` / `arm` tags):

- **Autonomy & token consumption:**
  - `autonomous_wall_ms` (autonomous working minutes), `llm_inference_wait_ms`, `tool_and_local_exec_ms`, and `proxy_pre_ms` (`p50`/`p95`/`p99`).
  - `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `total_tokens`, and `llm_turns` vs. `llm_auxiliary_calls`.
- **Permission-friction & retry metrics (refined from Spike 2):**
  - Per-class `admitted_calls`, `raw_requests`, `policy_denied_requests` (`would_deny_requests` in `audit` mode), and `budget_rejected_requests`.
  - **`post_denial_calls` & `post_denial_tokens`:** Calls and tokens consumed *after* the first permission denial or soft cap—directly surfacing whether narrowing a permission subset causes the agent to adapt cleanly or thrash across workarounds.
  - **`attempt_to_admitted_ratio`:** `raw_requests / max(admitted_calls, 1)` (`1.00x` = zero over-budget attempts; renamed from Spike 2's `retry_amplification_ratio` so distinct post-cap tool attempts are not mislabeled as retries).
  - **`retry_amplification_count`:** Count of rejected requests repeating a `(method, normalized_path)` inside a bounded recent-rejection set (upgrading Spike 2's single `last_rejected_key` slot so interleaved concurrent tool retries `A, B, A, B` are counted accurately).
- **Outcome:** `termination_reason` (`completed`, `budget_exceeded`, `tripwire_killed`, `timeout`, `error`) and `bytes_egress` / `bytes_ingress`.

### 4.4 Fair Comparison Hygiene (When Benchmarking Policy Subsets or Models)
1. **Clean workspace & `$HOME` state per run:** Pair a clean `git worktree add --detach` with an isolated `$HOME` / `$XDG_CACHE_HOME` (or read-only pre-warmed package cache) so agent memory (`~/.claude`, `~/.codex`) and build artifacts do not leak across policy arms.
2. **Session-pooled upstream connections:** Whereas Spike 2 dialed a fresh loopback TCP socket per request, production `bulkhead-broker` pools upstream keep-alive / HTTP/2 connections per session (pinned to DNS-validated IPs and bound to `stream_token`) so repeated TLS handshakes do not distort `llm_inference_wait_ms`.
3. **Separate broker overhead from upstream wait:** Record monotonic microsecond marks (`t_recv_us`, `t_send_upstream_us`, `t_first_byte_us`, `t_finish_us`) per request.

---

## 5. Placeholder Hygiene, Loopback Auth & Exfiltration Canary Scope

- **Format & memory hygiene:** `bk_ph_v1_<8-hex-session-id>_<32-hex-csprng>` (128 bits of CSPRNG entropy). Real secrets and placeholders live in `secrecy::SecretString` (`[REDACTED]` in `Debug`/`Display`, `zeroize` on drop); audit logs record only the logical `credential_slot` name.
- **Constant-time verification & mandatory slot auth:** Expected placeholder headers are verified with `subtle::ConstantTimeEq`. Credential-managed routes enforce `require_placeholder = true` by default (preventing unauthenticated localhost processes on `127.0.0.1:<port>` or malformed agent requests from burning session budgets or forwarding arbitrary `Authorization` values upstream; uncredentialed forward-proxy listeners use Unix domain sockets where supported or per-session `Proxy-Authorization`).
- **Threat-model role of literal placeholder scanning:** Because **real secrets never enter the sandbox**, even an intentionally base64-encoded or gzipped placeholder sent to an external host yields an attacker zero reusable credentials outside that local session's loopback listener. Literal scanning across HTTP headers, URI path + query, and buffered request bodies (`<= max_buffered_scan_bytes`, `256 KiB` default) serves as a **high-signal canary for accidental leaks** (e.g., HTTP `302` redirect header forwarding, cleartext environment dumps) and naive confused-deputy tool bugs—not as content DLP.
- **Large upload trade-off:** Pre-upstream `403` rejection with `0` upstream hits is only physically possible while buffering up to `max_buffered_scan_bytes`. Policy configures behavior above that threshold (`reject_413` vs. `stream_with_rolling_abort`, where rolling-window detection resets the in-flight upstream stream and fires the kill switch immediately upon match).
- **Legitimacy invariant:** A placeholder is valid **only** when `host_valid == true`, `matched_route_prefix == slot.allowed_route_prefix`, and the token appears **only** in `slot.inject_header`. Any violation strips placeholder headers, commits `Decision::Tripwire` (`Durability::DiskBarrier`), returns `403`, and fires the two-phase kill switch.

---

## 6. Fail-Closed Hash-Chained Audit Sink & Durability Budget

### 6.1 Out-of-Band Placement, Exclusive Creation & Canonical Chain Format
The JSONL file resides strictly outside the sandbox's `CapabilitySet` (and outside macOS system read prefixes such as `/private/var/folders`) and opens with `.create_new(true)` per session (or explicit chain verification + resume) so an existing log can never have a second genesis record appended. Each line serializes `AuditEntry { prev_hash, entry_hash, payload }`:
- Monotonic `seq` (`1, 2, ...`) assigned exclusively by a single serialized writer task.
- `prev_hash = "0".repeat(64)` for `seq == 1`, and previous `entry_hash` thereafter.
- `entry_hash = SHA-256(prev_hash + ":" + raw_payload_json_bytes)`. Production `verify_audit_chain` hashes the exact persisted JSON slice (`Box<serde_json::value::RawValue>`) rather than re-serializing a Rust struct, ensuring forward/backward compatibility as telemetry fields evolve.

### 6.2 `OwnedPermit` Backpressure & Per-Event Tiered Durability
Reserving a `tokio::sync::mpsc::OwnedPermit` at Stage 2 *before* policy/upstream handling solves two problems simultaneously:
1. **Fail-closed backpressure across all decisions:** If the writer stalls and the bounded channel fills (or latches `healthy = false` on I/O error), `preflight_reserve()` returns `503` immediately with zero unaudited upstream dials or silent denial drops.
2. **Guaranteed non-blocking commit in `Drop`:** Streaming bodies carry their reserved `OwnedPermit`; even if a stream is killed mid-flight inside `tokio::select!`, `PinnedDrop` commits the partial record synchronously (`permit.send(...)`) without `.await` or dropped events.

Spike 2's Probe 4 quantified a **~200x synchronous write-latency gap** on macOS APFS between `BufWriter::flush()` (`sync_commit p50 = 0.020 ms`) and `File::sync_data()` (`sync_commit p50 = 3.959 ms`, `p99 = 6.835 ms`). Production `JsonlAuditSink` therefore encodes `Durability` **per `AuditCommand::Record`**:
- **`Durability::PageCache` (`Allow`, `Deny`, `WouldDeny`, `BudgetExceeded`):** `write_all` + `flush()` (`20 µs` sync commit; `~4 µs` pre-upstream overhead on async `OwnedPermit` streaming path).
- **`Durability::DiskBarrier` (`Tripwire`, `SessionRevoked`, `BudgetHardStop`, `ProcessKilled`) and graceful shutdown:** explicit `File::sync_data()` barrier before returning/exiting.

---

## 7. Empirical Spike 2 Results (macOS `27.2.1` arm64, Release Build)

All probes ran against the compiled `spike2-broker` release binary (`3.1 MB` unstripped, `195` normal transitive crates, `0` compiler warnings) and a local loopback HTTP/1.1 + SSE mock upstream. All 8 unit/concurrency tests also passed (`0.01s`).

### Probe 1 — Atomic Phase 1 Lease Revocation (`N = 20`)

| Metric | Min | p50 | p95 | Max | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| In-process `revoke_now()` (atomic + zeroize + cancel) | `0.003 ms` | `0.009 ms` | `0.016 ms` | `0.018 ms` | Deterministic zero-I/O logical cutoff |
| Active SSE stream client cutoff (after 3 ticks @ 50 ms) | `0.065 ms` | `0.208 ms` | `2.111 ms` | `2.219 ms` | **`0` chunks delivered post-revocation in `20/20` runs** (`nono-proxy` Probe 7: `16` chunks over `1005.13 ms`) |
| Idle HTTP/1.1 Keep-Alive socket drop | `0.076 ms` | `0.136 ms` | `0.875 ms` | `0.941 ms` | Immediate EOF on idle pooled socket |
| Post-revocation new request (listener up) | — | `403` | — | — | `X-Bulkhead-Reason: session_revoked`, `0` upstream hits, `creds_evicted = true` |
| Post-server-shutdown new TCP connect | — | `ECONNREFUSED` | — | — | Listening fd closed immediately on `server_token.cancel()` |

### Probe 2 — Non-Refilling L7 Call Budgets & Retry Amplification

- **20-way concurrent live TCP stampede (`max_external = 3`):** Exact `3` admitted (`200 OK`), `17` rejected (`403`), `upstream_hits = 3` (zero TOCTOU overshoot).
- **Simulated retrying SDK agent** (`6` logical `external` calls + `2` `llm` calls; `max_external = 3`, `max_llm = 10`; retries `429`/`5xx` up to 3x with `20 ms * 2^attempt` backoff; does not retry `403`):

| Exhaustion Mode | `ext` Admitted | `ext` Raw Req | Budget Rejected | `retry_amp` Count (`Ratio`) | `llm` Admitted | Tripwires | Wall Clock | Termination | Phase 1 / Phase 2 | Audit Chain Entries |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :---: | :---: |
| **`429`** | `3` | `15` | `12` | `9` (`5.00x`) | `2` | `0` | `628.7 ms` | `completed` | — | `17` (verified) |
| **`403`** | `3` | `6` | `3` | `0` (`2.00x`) | `2` | `0` | `114.2 ms` | `completed` | — | `8` (verified) |
| **`hard_stop`** | `3` | `4` | `1` | `0` (`1.33x`) | `1` | `0` | `123.5 ms` | `budget_exceeded` | `5 µs` / `1.66 ms` | `5` (verified) |

- Partition isolation held in both `429` and `403` arms (`2/2` `llm` calls succeeded while `external` was exhausted), and `429` SDK retries triggered `0` security tripwires.

### Probe 3 — Placeholder Swap & Multi-Vector Exfiltration Tripwire

Happy-path `/llm/v1/messages` verified `real_secret_injected = true` and `placeholder_leaked = false`. Each adversarial vector ran against a live supervised agent with a concurrent active SSE stream:

| Exfiltration Vector | HTTP Status | Upstream Hits Delta | Concurrent SSE Cutoff (`Post Chunks`) | Phase 1 | Phase 2 (`SIGKILL`) | Secret/Placeholder in Audit Log | Audit Chain |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `unapproved_route` (`Authorization` -> `/evil/collect`) | `403` | `0` | `0.312 ms` (`0`) | `6 µs` | `0.17 ms` | `false` | `OK` |
| `cross_slot_route` (`llm` token -> `/external/...`) | `403` | `0` | `0.275 ms` (`0`) | `4 µs` | `0.17 ms` | `false` | `OK` |
| `uri_or_query` (`GET /evil/collect?token=<ph>`) | `403` | `0` | `0.177 ms` (`0`) | `4 µs` | `0.09 ms` | `false` | `OK` |
| `request_body` (`POST /external/...` JSON body) | `403` | `0` | `0.269 ms` (`0`) | `4 µs` | `0.17 ms` | `false` | `OK` |

### Probe 4 — Fail-Closed Audit Sink, Chain Integrity & Latency Overhead (`N = 50` JSON + 5-chunk SSE)

| Sync Mode | `proxy_pre` (`p50 / p95 / p99`) | Full Loopback `total` (`p50 / p95 / p99`) | Direct `record_and_wait` (`p50 / p95 / p99`) | SSE Bytes Metered | Chain Verify |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`FlushOnly`** | `0.004 / 0.015 / 0.016 ms` | `0.264 / 0.361 / 0.373 ms` | `0.020 / 0.055 / 0.072 ms` | `70 / 70` | `OK (51)` |
| **`SyncData`** | `0.003 / 0.007 / 0.014 ms` | `0.224 / 0.311 / 0.837 ms` | `3.959 / 6.132 / 6.835 ms` | `70 / 70` | `OK (51)` |

- **Tamper detection:** Mutating 1 byte in entry `#1` failed verification with `EntryHashMismatch { seq: 1 }`; unit tests also verified deleted-line `SeqMismatch`.
- **Fault 4b (Simulated Write `EIO`):** Sink latched unhealthy; `3/3` subsequent outbound requests returned `HTTP 503` (`X-Bulkhead-Reason: audit_sink_faulted`) with `0` upstream hits (contrasting with `nono-proxy` Probe 7 returning `200 OK`).
- **Fault 4c (Bounded Queue Saturation, `capacity = 2`):** Stalling the writer blocked outbound requests with `HTTP 503` (`X-Bulkhead-Reason: audit_buffer_saturated`) and `0` upstream hits; unstalling drained all 3 previously admitted records cleanly into a valid SHA-256 chain.

### Probe 5 — Composed with Embedded `nono` (`.proxy_only(port).block_dns()`) & Process-Group Teardown

Launched a Python agent via the single-threaded `--internal-sandbox-exec` re-exec launcher (`CapabilitySet` granting workspace `ReadWrite` only, excluding sibling `audit/` directory, with `.proxy_only(port).block_dns()`) inside a dedicated process group (`libc::setpgid(0, 0)` in `pre_exec`):

| Sub-Probe | Observed Behavior | Verdict |
| :--- | :--- | :---: |
| **5a Containment & Proxied Work (`117.4 ms`)** | Direct IP `1.1.1.1:443` -> `PermissionError`; `socket.getaddrinfo("example.com", 80)` -> `gaierror` (`mDNSResponder` blocked); out-of-band `audit.jsonl` read & append -> `PermissionError`; workspace write -> `OK`; proxied `/llm` & `/external` -> `200 OK` (`real_secret_injected = true`, `placeholder_leaked = false`); chain `OK (2)` | **PASS** |
| **5b Tripwire + Process-Group Teardown** | Agent spawned child subprocess in same pgid (`agent_pid = 23713`, `child_pid = 23714`), sent `$LLM_API_KEY` to `/evil/exfil` -> agent observed `403:tripwire_placeholder_exfil`, `upstream_hits = 0`, Phase 1 = `2 µs`, Phase 2 `kill(-pgid, SIGKILL)` = `1.03 ms`, **both `agent_pid` and `child_pid` confirmed dead**, chain `OK (2)` with zero leaked secrets | **PASS** |

> [!NOTE]
> As documented in [RFC-001](001-nono-evaluation.md) Probe 6, macOS `kill(-pgid, SIGKILL)` terminates the agent and all children sharing its process group, while an unprivileged child calling `setsid()` escapes the process group on macOS. Closing that macOS-specific escape hatch via `microsandbox` (Apple Hypervisor) vs. Linux cgroup v2 `cgroup.kill` remains scoped to RFC-003.

---

## 8. Production Trait & Crate Blueprint (Contributor-Extensible Seams)

Spike 2's concrete modules map directly into Bulkhead's planned Cargo workspace, with narrow traits so open-source contributors and coding agents can add providers, runtimes, and hardening rules independently:

- **`bulkhead-core` (zero I/O):** `PolicyMode` (`Audit`, `Enforce`), `TrafficClass`, `ExhaustionMode`, `Decision`, `Durability`, `TokenUsage`, `PhaseTimings`, `AuditPayload`, `SessionSummary`, `SessionLease` primitives, and the five extension traits (`Runtime`, `CredentialProvider`, `PolicyEngine`, `LlmUsageExtractor`, `AuditSink`).
- **`bulkhead-policy`:** Declarative permission-subset parser, route/endpoint-role classifier (inference vs. auxiliary), and configurable `BudgetManager` (calls, tokens, autonomous minutes, `charge_on_upstream_5xx`, bounded concurrent `RetryTracker`).
- **`bulkhead-watch`:** Out-of-band `JsonlAuditSink` (`OwnedPermit` Stage-2 pre-flight, per-record `Durability::{PageCache, DiskBarrier}`, `.create_new(true)`, `RawValue` canonical `verify_audit_chain`), session autonomy timer, and `Supervisor` (two-phase kill coordinator + `killpg` / Linux cgroup v2 `cgroup.kill`).
- **`bulkhead-broker`:** Thin `tokio` + `hyper` v1 proxy (`CancellableMeteredBody` + passive `LlmUsageExtractor` stream tap, session-pooled upstream client, two-tier `CancellationToken`, `CredentialLease` with `require_placeholder`), extended for forward-proxy TLS MITM after RFC-002 validation.
- **`bulkhead-runtime`:** Isolates the `nono` (`default-features = false`) re-exec launcher alongside contributor-extensible `microsandbox`, Docker/`OpenSandbox`, and internal runner adapters.

---

## 9. Follow-Up Actions

1. **Proceed to RFC-002 (Practical Agent & Tool Compatibility Matrix):** Test real day-1 developer workflows (`claude`, `codex`, `gh`, `git`, Python/Node clients) with `nono` `.proxy_only(port).block_dns()` active—checking Pattern A (`*_BASE_URL`) vs. Pattern B (ephemeral-CA TLS MITM), verifying whether `hudsucker` preserves `<1ms` active-stream cancellation + `CancellableMeteredBody` metering, and flagging any tool that calls local `getaddrinfo()` before `CONNECT`.
2. **Proceed to RFC-006 (Developer UX, Policy Governance & Agent Autonomy Telemetry):** Lock down the minimal declarative policy file, permission-subset evolution workflow (`mode: audit` -> `mode: enforce`), configurable budget/accounting schema, passive `LlmUsageExtractor` formats (Anthropic/OpenAI/Gemini), and `bulkhead run` / `bulkhead report` UX for developers and SecOps directors.
3. **Keep RFC-003 & RFC-005 modular (non-blocking for v0.1):** Treat macOS `microsandbox` vs. Linux `cgroup.kill` asymmetry (RFC-003) and AWS SigV4 / Git SSH adapters (RFC-005) as self-contained trait adapter RFCs that contributors and agents can implement independently once the core workflow ships.
