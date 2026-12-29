# RFC-004: Thin L7 Broker Seam, Atomic Lease Revocation, Configurable Budgets & Telemetry

- **Status:** Accepted (Spike 2 Complete; Production Specifications Locked)
- **Date:** 2026-12-08 (Updated 2026-12-29)
- **Depends On:** [RFC-001 (`nono` & `nono-proxy` Evaluation)](001-nono-evaluation.md)
- **Test Environment:** macOS `27.2.1` (`Build 26B131`, `arm64`), `rustc 1.100.1` (`2026-11-25`, edition `2024`), `nono` rev `e36593a86e7af5b11f4282864a8fece36c19ba95` (`v0.83.0`, `default-features = false`)

---

## 1. Summary & Decisions

[RFC-001](001-nono-evaluation.md) decided to embed the `nono` crate (`default-features = false`) for local OS sandboxing while building Bulkhead's own thin L7 broker seam instead of embedding `nono-proxy`. Spike 2 validated that seam in a standalone Rust reverse proxy + supervisor prototype composed with `nono` (`proxy_only(port).block_dns()`) and measured every invariant `nono-proxy` lacked in RFC-001 Probe 7.

| Invariant / Seam | RFC-001 `nono-proxy` Baseline | Spike 2 Bulkhead Broker Result | Decision for Production (`bulkhead-*`) |
| :--- | :--- | :--- | :--- |
| **Phase 1 logical lease revocation** | No active-stream cancellation; `shutdown()` only stopped `accept_loop` | `revoke_now()`: `p50 = 0.009 ms`, `max = 0.018 ms` (atomic flip + `ZeroizeOnDrop` credential eviction + `CancellationToken::cancel`) | Adopt single-mutex `LeaseState` (`revoked` + connection map) with `revoked_fast` atomic hint, two-tier `CancellationToken`, and `RwLock<Option<CredentialTable>>` eviction |
| **Active SSE cutoff on revocation** | Stream stayed open `1005.13 ms`, delivered `16` chunks post-shutdown | `p50 = 0.208 ms` (`min = 0.065 ms`, `max = 2.219 ms`), **`0` chunks post-revocation across `20/20` runs**; idle keep-alive dropped in `p50 = 0.136 ms` | Abort `hyper` connection tasks directly via `tokio::select! { biased; ... }` + `CancellableMeteredBody`; skip `5 ms` flush grace on multiplexed HTTP/2 (`active_streams > 1`); never use `graceful_shutdown()` for kill paths |
| **Policy-configurable budgets** | Refilling RPM token bucket hardcoding `429`; no retry metrics | Lock-free `AtomicU64::try_update` CAS (`20`-way stampede: exact `3` admitted / `17` rejected); partitioned `llm` vs. `external`; `429` (`5.00x` raw/admitted, `9` retries, `628.7 ms`) vs. `403` (`2.00x`, `0` retries, `114.2 ms`) vs. `hard_stop` (`1.33x`, kill in `1.66 ms`) | Make budgets & accounting **declaratively configurable in policy** across calls, LLM tokens (`LlmUsageExtractor`), and autonomous minutes (`audit` shadow mode, `403`, `429`, or `hard_stop`) |
| **Placeholder swap & exfil canary** | Static route validation only; no session kill switch on cross-host/body smuggling | Constant-time (`subtle`) swap on approved route; scanning headers + URI + bounded body caught all 4 vectors (`unapproved_route`, `cross_slot_route`, `uri_or_query`, `request_body`) with `0` upstream hits, `403`, `<0.32 ms` concurrent SSE cutoff, `<0.18 ms` Phase 2 kill | Run pure Pre-Stage-3 canonical parse & target classification once, run literal placeholder scanning **before** policy deny, require valid placeholders on credentialed routes (`require_placeholder = true`), and execute `Phase 1 Revoke -> DiskBarrier` on tripwire |
| **Fail-closed hash-chained audit** | Fail-open (`HTTP 200 OK` when sink returned `Err`); no latency/byte fields | Post-latch write `EIO` (`3/3` requests -> `503`) and bounded-queue saturation (`503`) both blocked with `0` upstream hits; per-phase latency + exact bytes recorded; 1-byte mutation detected at exact `seq = 1` | Move `OwnedPermit` pre-flight ahead of policy/budget stages, trigger `lease.revoke_now(AuditFailed)` + Phase 2 kill on writer `EIO` under `fail_closed`, encode per-record `Durability::{PageCache, DiskBarrier}`, open with `.create_new(true)` + parent-dir `sync_all()`, and hash raw `RawValue` payload bytes |
| **Footprint (with embedded `nono`)** | `22 MB` unstripped, `262` distinct normal crates (`362` raw w/ `(*)`), pinned `rustls = "=0.23.46"`, dual crypto (`ring` + `aws-lc-sys`) | **`3.1 MB`** unstripped release binary (plaintext HTTP/1.1 reverse proxy only, pre-TLS/MITM), **`151`** distinct normal crates (`+34` above `nono`'s `117` in spike; `195` raw w/ `(*)`), zero `rustls` pin | Keep `nono` isolated in `bulkhead-runtime` and keep `bulkhead-broker` minimal over `tokio` + `hyper` v1 (see [RFC-002](002-agent-tool-compatibility.md) for the `9.3 MB` / `163` distinct-crate footprint once TLS MITM + HTTP/2 + `gzip`/`br` are added) |

> [!NOTE]
> **Validation scope — empirically validated in Spike 2 vs. locked production specifications:**
> - **Empirically validated in Spike 2 (§7):** Plaintext HTTP/1.1 reverse-proxy Phase 1 revocation (`revoke_now()`, `0` post-revocation SSE chunks), lock-free `AtomicU64` call budgets (`403`/`429`/`hard_stop` and retry amplification), constant-time placeholder swap + 4-vector literal exfiltration tripwires, hash-chained `JsonlAuditSink` (tamper detection, post-latch `EIO`/backpressure `503`, `FlushOnly` vs. `SyncData` latency), and embedded `nono` (`.proxy_only(port).block_dns()`) + `kill(-pgid, SIGKILL)` composition.
> - **Locked as production specifications (pending Stage 1–2 conformance tests):** Pre-Stage-3 pure canonicalization & Pattern A/B target classification (§2, §5), Stage-2 `OwnedPermit` pre-flight across all paths (§2, §6.2), `Phase 1 Revoke -> DiskBarrier` kill ordering (§2, §5, §6.2), single-mutex `LeaseState` connection registration (§3.1), multiplexed HTTP/2 `active_streams > 1` immediate-revoke bypass of the `5 ms` `403` grace (§3.2), strict 4-branch `CancellableMeteredBody::PinnedDrop` classification (§3.3), writer `EIO` -> `revoke_now(AuditFailed)` + Phase 2 kill (§6.2), per-record `Durability::{PageCache, DiskBarrier}` and parent-directory `sync_all()` (§6.1–6.2), `RawValue` canonical chain verification (§6.1), session-pooled upstream connections (§4.4), uniform `ProcessKilled` emission on every Phase 2 kill (§7), and `LlmUsageExtractor` token/minute budgets (§4.1).

---

## 2. Production Request Pipeline, Fail-Closed Ordering & Shadow Mode

Every inbound request crossing `bulkhead-broker` executes a strict 7-stage pipeline. Ordering is security- and accounting-critical: changing stage order creates blind spots (e.g., an unhealthy audit sink silently dropping denial/tripwire events, or a quiet policy `403` masking a placeholder sent to an unapproved host) or accounting drift (e.g., policy-denied requests burning budget).

```mermaid
flowchart TD
    In["Inbound HTTP Request (t_recv)"] --> S1{"1. lease.is_revoked()?"}
    S1 -->|"Yes (~1 ns)"| R1["403 session_revoked + Connection: close"]
    S1 -->|"No"| S2{"2. Audit Pre-Flight (is_healthy + OwnedPermit)"}
    S2 -->|"Faulted / Buffer Full (fail_closed)"| R2["503 audit_fail_closed (0 Upstream Hits)"]
    S2 -->|"Permit Reserved"| P3["Pre-Stage-3: Pure Canonical Parse & Target Classification (Host, URI, CONNECT/SNI/:authority, Route & Slot; Zero Rejections)"]
    P3 --> S3{"3. Placeholder & Metadata Safety Floor"}
    S3 -->|"Metadata IP or Placeholder Misbound"| R3["Strip -> Phase 1 Revoke (<1ms, Zero I/O) -> DiskBarrier Audit (Tripwire, yields event_id) -> 403 + 5ms Grace (H1/H2 single-stream only) -> Phase 2 Kill"]
    S3 -->|"Clean"| S4{"4. Host, Route/Method & Credential Presence Policy"}
    S4 -->|"Hard Reject (!host_valid / Unmatched Pattern A Prefix) or Deny (mode: enforce)"| R4["PageCache Audit -> 400/401/403/404 Deny (No Budget Consumed)"]
    S4 -->|"Allow (or Resolvable WouldDeny in mode: audit)"| S5{"5. Configurable Budget Check (Calls / Tokens / Minutes)"}
    S5 -->|"Soft Exhausted (mode: enforce)"| R5A["PageCache Audit -> 403 / 429"]
    S5 -->|"hard_stop (mode: enforce)"| R5B["Phase 1 Revoke (<1ms, Zero I/O) -> DiskBarrier Audit (yields event_id) -> 403 + 5ms Grace (if eligible) -> Phase 2 Kill"]
    S5 -->|"Admitted (or WouldExceed in mode: audit)"| S6["6. Constant-Time Placeholder Swap (SecretString)"]
    S6 --> S7["7. Biased select! Pooled Upstream Forward + Metered Body & Usage Extraction (Commit via OwnedPermit)"]
```

### Key Pipeline Invariants (Refined from Spike 2 for Production `bulkhead-broker`)
1. **Audit pre-flight precedes security, policy, and budget decisions:** Spike 2 initially reserved `OwnedPermit` after route/method checks and re-acquired a sync slot on budget rejections. Moving `preflight_reserve()` to Stage 2—and reusing that single reserved `OwnedPermit` across tripwire, policy-deny, budget-reject, and allowed paths—guarantees that once `audit.failure_mode = "fail_closed"` latches unhealthy or the bounded audit channel saturates, zero new outbound requests are dispatched (`503`, `0` upstream hits) and no denials or tripwires are silently dropped (see §6.2 for the exact bounded-inflight and crash durability contract).
2. **Pure Pre-Stage-3 canonicalization eliminates Stage 3 vs. Stage 4 ordering ambiguity and parser differentials:** Before Stage 3 inspects placeholders or metadata targets, a pure, side-effect-free parser canonicalizes host, URI, Pattern B `CONNECT`/SNI/`:authority`, and the candidate target/route + bound `CredentialSlot` exactly once (emitting zero rejections). Stage 3 uses that single canonical classification to evaluate the placeholder and metadata safety floor. At Stage 4, **`!host_valid`** (missing/malformed host, Pattern B `CONNECT`/SNI/`:authority` mismatch, HTTP/1.1 absolute-form mismatch, HTTP/2 `:authority` vs. `Host` mismatch per RFC 9113 §8.3.1), **unmatched Pattern A `local_prefix`** (no upstream `origin` to dial), and **`require_placeholder = true` failures** on credentialed routes (missing or foreign auth headers) are **always hard-rejected (`400`/`401`/`403`/`404`, `Decision::Deny`) even in `mode: audit`**—never `WouldDeny`, and Stage 6 never injects a real credential unless a valid session placeholder matched (or the policy explicitly configured `require_placeholder = false`). Only requests targeting a resolvable upstream origin that pass safety floors and placeholder auth (such as a disallowed method/sub-path under a matched Pattern A `local_prefix` or an unallowlisted Pattern B host) record `Decision::WouldDeny` and shadow-forward in `mode: audit`, whereas `mode: enforce` returns `Deny`.
3. **Placeholder & metadata safety floor precedes policy deny (and holds even in `mode: audit`):** Sending a session placeholder to `/evil/collect` or `/external/...`—or dialing `169.254.169.254`—must never return a quiet policy `403` or pass through in shadow mode (`mode: audit`). In `mode: audit`, route/method/budget violations record `Decision::WouldDeny` / `Decision::WouldExceedBudget` and continue, while metadata blocks and placeholder-to-host binding remain hard-enforced.
4. **Kill paths (`R3` tripwire and `R5` `hard_stop`) execute Phase 1 revocation *before* `DiskBarrier`:** Both `R3` and `R5` (`hard_stop`) run zero-I/O Phase 1 revocation (`<1 ms`: latch `revoked = true`, zeroize credentials, cancel streams and sibling connections) *before* awaiting `Durability::DiskBarrier` (`4–7 ms` on APFS NVMe), preventing sibling connections or active streams from reading/writing during disk sync. `KillSignal` may fire in parallel with `DiskBarrier`, with the supervisor awaiting `DiskBarrier` completion before exiting; when the `5 ms` `403` flush grace is eligible (§3.2), the `5 ms` caller drop timer starts only *after* `DiskBarrier` yields `event_id` and the `403` is ready to flush so `sync_data()` cannot prematurely drop the `403`.
5. **Credentialed routes reject unauthenticated or foreign auth headers (even in `mode: audit`):** Routes bound to a `CredentialSlot` default to `require_placeholder = true`. Missing or non-matching `Authorization` (or configured `inject_header`) values are hard-rejected at Stage 4 (`401`/`403`) in both `enforce` and `audit` modes without burning budget, forwarding arbitrary sandbox strings upstream, or injecting real credentials.
6. **Policy denies never consume budgets, and budget retries never fire security tripwires:** Rejected methods/routes increment `policy_denied_calls` only; repeated SDK `429` retries increment `retry_amplification_count` without tripping security kill switches.

---

## 3. Atomic Two-Phase Kill Switch & Cancellation Topology

### 3.1 Why `hyper::Connection::graceful_shutdown()` Fails for Kill Switches
`hyper`'s `graceful_shutdown()` waits for the active HTTP request/response to finish before sending `Connection: close`. On an active LLM SSE stream (`text/event-stream`), the stream stays open indefinitely.

To guarantee `<1ms` logical cutoff and immediate socket teardown without accept-vs-revoke races:
- **Single-mutex `LeaseState` + lock-free fast path:** `revoked: bool` and `connections: HashMap<u64, CancellationToken>` live inside the **same `std::sync::Mutex<LeaseState>`**, paired with a `revoked_fast: AtomicBool` updated with `Ordering::Release` under that mutex (read with `Ordering::Acquire` in `is_revoked()` as a lock-free fast-path hint).
  - **`register_connection(conn_id, token)`** locks `LeaseState`: if `state.revoked == true`, it returns `ConnRegistration::AlreadyRevoked` without inserting (and the accept loop drops the socket immediately); otherwise it inserts `(conn_id, token)`.
  - **`revoke_now()` / `revoke_except_caller()`** acquires the same `LeaseState` lock, checks/sets `state.revoked = true` (idempotent once-only gate), updates `revoked_fast.store(true, Ordering::Release)`, and drains the connection map (except `caller_conn_id` when grace is eligible) atomically under the lock—eliminating the check-then-insert race where a newly accepted connection could register after revocation drained the map.
- **In-process revocation (`SessionLease::revoke_now`):**
  1. Acquire `LeaseState` mutex, transition `state.revoked = true`, store `revoked_fast = true` (`Ordering::Release`), and drain all per-connection `CancellationToken` entries atomically.
  2. `creds.revoke_and_zeroize()` (`RwLock<Option<CredentialTable>>::write().take()`, invoking `ZeroizeOnDrop` on every `secrecy::SecretString`).
  3. `stream_token.cancel()` (immediately wakes all `CancellableMeteredBody` pollers and upstream connection drivers).
  4. Cancel every drained per-connection `CancellationToken`, exiting `tokio::select! { biased; _ = conn_token.cancelled() => {}, _ = conn => {} }` and dropping `TokioIo<TcpStream>` immediately (closing the kernel socket fd).
- **Biased polling (`tokio::select! { biased; ... }`):** Cancellation branches are always polled first so a revoked session cannot lose a pseudo-random `select!` coin flip to a ready upstream chunk.
- **Logical cutoff vs. kernel TCP delivery tail:** Because `CancellableMeteredBody::poll_frame` checks `lease.is_revoked()` *before* polling the upstream body, zero additional bytes can be written to any agent socket once `revoke_now()` completes (`p50 = 9 µs`, `max = 18 µs`). Client-observed TCP `EOF` takes `p50 = 0.208 ms` on loopback, with occasional OS scheduler preemption tails (`1–2.2 ms` uncontended, `~5 ms` under heavy parallel CPU load), and **zero post-revocation chunks delivered** in every run.

### 3.2 In-Band `403` Flush Grace vs. Slow-Loris & Multiplexed HTTP/2 Containment
When revocation is triggered **in-band** by an offending request (`Tripwire` or `BudgetHardStop`), cancelling the caller's own `serve_connection` task synchronously inside `handle_request` would drop the socket before `hyper` flushes the `403` headers (`X-Bulkhead-Reason`, `X-Bulkhead-Event-Id`), yielding an opaque `ConnectionReset`.

`SessionLease::revoke_except_caller(reason, caller_conn_id)` is eligible **only on HTTP/1.1** (strictly 1 active request per connection) or **HTTP/2 with `active_streams <= 1`** (tracked per H2 connection via an `AtomicUsize` RAII guard). On **multiplexed HTTP/2 with active sibling streams (`active_streams > 1`)**, the broker **skips the `5 ms` grace and executes immediate `revoke_now()`** (dropping the TCP socket in `<1 ms`) so `h2`'s per-stream `SendBuf` cannot drain already-queued frames on sibling streams during the grace window.

When grace is eligible:
1. Under the `LeaseState` mutex, flips `state.revoked = true` and `revoked_fast = true`, evicts/zeroizes `CredentialTable`, cancels `stream_token`, and drains/cancels **every other** active connection immediately (`<1 ms`, zero I/O).
2. Commits the `Durability::DiskBarrier` audit entry (yielding `event_id`) and sends `KillSignal` to the supervisor (which may fire in parallel with `DiskBarrier`, with the supervisor awaiting `DiskBarrier` completion before final exit; Phase 2 `SIGKILL` intentionally races with the `5 ms` flush grace so the `403` is strictly best-effort diagnostic output).
3. Sets `Connection: close` on HTTP/1.1 responses (omitting `Connection: close` on HTTP/2 per RFC 9113 §8.2.2) and starts the hard **`5 ms` cancellation timer** on `caller_conn_id` *only after* the `403` response is ready to flush (so a `4–7 ms` `sync_data()` cannot prematurely cut off the `403`, while a hostile client refusing to read from its TCP receive buffer still cannot stall teardown).

### 3.3 `hyper` v1 Fixed-Length Body Completion & `PinnedDrop` Classification Ordering
During Spike 2, inspecting the audit log revealed a subtle `hyper` v1 behavior: for responses with a known `Content-Length`, `hyper`'s HTTP/1.1 encoder stops calling `Body::poll_frame()` as soon as all `Content-Length` bytes are emitted and drops the `Body` without a trailing `poll_frame() -> Poll::Ready(None)`.

`CancellableMeteredBody` therefore tracks `expected_len = resp_incoming.size_hint().exact()`, `body_eof_seen` (updated via `inner.as_mut().poll_frame(cx)` followed by `inner.is_end_stream()`), `headers_or_frame_polled: bool`, and `revoked_in_poll: bool`, separating upstream completion (`upstream_complete = body_eof_seen || (headers_or_frame_polled && expected_len == Some(bytes_ingress))`) from revocation cause. Inside `PinnedDrop`, classification is evaluated in strict order:
1. `revoked_in_poll || (lease.is_revoked() && !upstream_complete)` -> `Decision::RevokedMidStream` (`session_revoked_stream_dropped`)
2. `lease.is_revoked() && upstream_complete` -> `Decision::RevokedMidStream` (`session_revoked_after_upstream_eof`, keeping `upstream_complete = true` for billing/token telemetry)
3. `upstream_complete` -> `Decision::Allow` (`upstream_completed`)
4. Otherwise -> `Decision::Allow` (`client_disconnected_mid_stream`)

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
  - `autonomous_active_ms` (active autonomous working duration; `session_wall_ms = autonomous_active_ms + human_idle_ms`), `llm_inference_wait_ms`, `tool_and_local_exec_ms`, cumulative `proxy_overhead_ms` (disjoint interval-union bucket), and per-request `proxy_pre_us` (`p50`/`p95`/`p99`).
  - `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `total_tokens`, and `llm_turns` vs. `llm_auxiliary_calls`.
- **Permission-friction & retry metrics (refined from Spike 2):**
  - Per-class `admitted_calls`, `raw_requests`, `policy_denied_calls` (`would_deny_calls` in `audit` mode), and `budget_rejected_calls`.
  - **`post_denial_calls` & `post_denial_tokens`:** Calls and tokens consumed *after* the first permission denial or soft cap—directly surfacing whether narrowing a permission subset causes the agent to adapt cleanly or thrash across workarounds.
  - **`attempt_to_admitted_ratio`:** `raw_requests / max(admitted_calls, 1)` (`1.00x` = zero over-budget attempts; renamed from Spike 2's `retry_amplification_ratio` so distinct post-cap tool attempts are not mislabeled as retries).
  - **`retry_amplification_count`:** Count of rejected requests repeating a `(method, normalized_path)` inside a bounded recent-rejection set (upgrading Spike 2's single `last_rejected_key` slot so interleaved concurrent tool retries `A, B, A, B` are counted accurately).
- **Outcome:** `termination_reason` (`completed`, `agent_error`, `config_error`, `audit_fail_closed`, `budget_exceeded`, `tripwire_killed`, `timeout`, `runtime_error`, `signal_terminated`) and `bytes_egress` / `bytes_ingress`.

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
- **Legitimacy invariant:** Using the single Pre-Stage-3 canonical parse (§2), a placeholder is valid **only** when `host_valid == true`, the canonical target matches the slot's binding—Pattern A `(origin, local_prefix)` or Pattern B `(host)`—and the token appears **only** in `slot.inject_header`. Any violation strips placeholder headers, executes **Phase 1 revocation (`<1 ms`, zero I/O)**, commits `Decision::Tripwire` (`Durability::DiskBarrier`, yielding `event_id`), returns `403` (with `5 ms` flush grace only if eligible per §3.2), and triggers Phase 2 process-group/cgroup kill.

---

## 6. Fail-Closed Hash-Chained Audit Sink & Durability Budget

### 6.1 Out-of-Band Placement, Exclusive Creation & Canonical Chain Format
The JSONL file resides strictly outside the sandbox's `CapabilitySet` (and outside macOS system read prefixes such as `/private/var/folders`) and opens with `.create_new(true)` per session (or explicit chain verification + resume) so an existing log can never have a second genesis record appended. Immediately after creating `audit.jsonl` (and again after the atomic `summary.json` rename at shutdown), `bulkhead-watch` issues a one-time `sync_all()` on the parent run directory fd for directory-entry durability. Each line serializes `AuditEnvelope { seq, prev_hash, entry_hash, payload }`:
- Monotonic `seq` (`1, 2, ...`) assigned exclusively by a single serialized writer task.
- `prev_hash = "0".repeat(64)` for `seq == 1`, and previous `entry_hash` thereafter.
- `entry_hash = SHA-256("{seq}:{prev_hash}:{raw_payload_json_bytes}")` (authenticating `seq`, `prev_hash`, and exact payload bytes). Production `verify_audit_chain` deserializes `AuditEnvelope<Box<serde_json::value::RawValue>>` and hashes the exact persisted JSON slice rather than re-serializing a Rust struct, ensuring forward/backward compatibility as telemetry fields evolve.

### 6.2 `OwnedPermit` Fail-Closed Contract, Writer `EIO` Kill & Platform `sync_data()` Semantics
Reserving a `tokio::sync::mpsc::OwnedPermit` at Stage 2 *before* policy/upstream handling provides bounded backpressure and non-blocking stream finalization, with an explicit fail-closed durability contract:
- **Post-latch guarantee:** Once the writer latches `healthy = false` or the bounded channel fills, `preflight_reserve()` returns `HTTP 503` immediately—zero new outbound requests are dispatched (`0` upstream hits) and no post-latch denials or tripwires are silently dropped.
- **Guaranteed non-blocking commit in `Drop`:** Streaming bodies carry their reserved `OwnedPermit`; even if a stream is killed mid-flight inside `tokio::select!`, `PinnedDrop` commits the partial record synchronously (`permit.send(...)`) without `.await` or dropped events.
- **Explicitly bounded gaps:**
  1. **Concurrent in-flight requests on async `EIO`/`ENOSPC`:** Up to `channel_capacity` already-admitted requests may be in flight when an asynchronous write error strikes the writer task. Under `audit.failure_mode = "fail_closed"`, **a writer `EIO` immediately invokes `lease.revoke_now(RevocationReason::AuditFailed)` + Phase 2 kill** (matching [RFC-006](006-ux-policy-governance-telemetry.md) exit code `121`) so active dials and open streams are severed in `<1 ms` rather than running to completion unaudited.
  2. **Broker `SIGKILL` / OOM crash mid-request:** Post-response commit on `PinnedDrop` does not survive an ungraceful broker crash while a request is in flight. This gap is accepted under Bulkhead's trusted-broker threat model (pre-dispatch `Intent` journaling is deferred as an optional post-v0.1 extension).

Spike 2's Probe 4 quantified a **~200x synchronous write-latency gap** on macOS APFS NVMe between `BufWriter::flush()` (`sync_commit p50 = 0.020 ms`) and `File::sync_data()` (`sync_commit p50 = 3.959 ms`, `p99 = 6.835 ms`). Production `JsonlAuditSink` therefore encodes `Durability` **per `AuditCommand::Record`**:
- **`Durability::PageCache` (`Allow`, `Deny`, `WouldDeny`, `BudgetExceeded`):** `write_all` + `flush()` (`20 µs` sync commit; `~4 µs` pre-upstream overhead on the async `OwnedPermit` streaming path).
- **`Durability::DiskBarrier` (`Tripwire`, `SessionRevoked`, `BudgetHardStop`, `ProcessKilled`) and graceful shutdown:** explicit `File::sync_data()` barrier. On kill paths (`Tripwire`, `BudgetHardStop`), **Phase 1 logical revocation runs first (`<1 ms`, zero I/O)** before awaiting `DiskBarrier`; `KillSignal` may fire in parallel while the supervisor awaits `DiskBarrier` completion before exiting.
- **Platform `File::sync_data()` semantics & caveats:** On macOS/Apple targets, Rust's `std::fs::File::sync_data()` invokes **`fcntl(fd, F_FULLFSYNC)`** (driving full NVMe controller flush, which explains the `3.959 ms` p50 APFS latency), whereas on Linux it calls **`fdatasync()`**. Two operational caveats apply:
  1. `F_FULLFSYNC` returns `ENOTTY`/`ENOTSUP` on non-local mounts (VirtioFS, SMB, NFS) with no fallback in `std`, causing the sink to fail closed on genesis if the audit directory is placed on an unsupported mount.
  2. `sync_data()`/`F_FULLFSYNC` flushes file data and size metadata, not parent directory entries—hence the one-time `sync_all()` on the parent run directory fd after creating `audit.jsonl` and after atomic `summary.json` rename (§6.1).

---

## 7. Empirical Spike 2 Results (macOS `27.2.1` arm64, Release Build)

All probes ran against the compiled `spike2-broker` release binary (`3.1 MB` unstripped—plaintext HTTP/1.1 reverse proxy only, pre-TLS/MITM; `151` distinct normal crates excluding root and `(*)` duplicates, `+34` above `nono`'s `117` in spike, `195` raw `cargo tree` lines w/ `(*)`, `0` compiler warnings; compare [RFC-002](002-agent-tool-compatibility.md)'s `9.3 MB` / `163` distinct crates once TLS MITM + HTTP/2 + `gzip`/`br` are added) and a local loopback HTTP/1.1 + SSE mock upstream. All 8 unit/concurrency tests also passed (`0.01s`).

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
- *Audit count note (Probe 2 vs. Probe 5b):* Spike 2's Probe 2 `hard_stop` harness did not emit a separate `EventKind::ProcessKilled` entry (`4 ext + 1 llm = 5`), whereas Probe 5b explicitly emitted `ProcessKilled` (`1 tripwire + 1 kill = 2`); production `bulkhead-watch` emits `ProcessKilled` uniformly on every Phase 2 kill.

### Probe 3 — Placeholder Swap & Multi-Vector Exfiltration Tripwire

Happy-path `/llm/v1/messages` verified `real_secret_injected = true` and `placeholder_leaked = false`. Each adversarial vector ran against a live supervised agent with a concurrent active SSE stream:

| Exfiltration Vector | HTTP Status | Upstream Hits Delta | Concurrent SSE Cutoff (`Post Chunks`) | Phase 1 | Phase 2 (`SIGKILL`) | Secret/Placeholder in Audit Log | Audit Chain |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `unapproved_route` (`Authorization` -> `/evil/collect`) | `403` | `0` | `0.312 ms` (`0`) | `6 µs` | `0.17 ms` | `false` | `OK` |
| `cross_slot_route` (`llm` token -> `/external/...`) | `403` | `0` | `0.275 ms` (`0`) | `4 µs` | `0.17 ms` | `false` | `OK` |
| `uri_or_query` (`GET /evil/collect?token=<ph>`) | `403` | `0` | `0.177 ms` (`0`) | `4 µs` | `0.09 ms` | `false` | `OK` |
| `request_body` (`POST /external/...` JSON body) | `403` | `0` | `0.269 ms` (`0`) | `4 µs` | `0.17 ms` | `false` | `OK` |

- *Ordering & sync-mode note:* Spike 2 Probe 3 ran under `SyncMode::FlushOnly` and timed `sse_cutoff` from `phase1_done_at`. Production enforces the corrected `Phase 1 Revoke -> DiskBarrier` order (§2, §5) so `<1 ms` logical cutoff holds even with `Durability::DiskBarrier` enabled.

### Probe 4 — Fail-Closed Audit Sink, Chain Integrity & Latency Overhead (`N = 50` JSON + 5-chunk SSE)

| Sync Mode | `proxy_pre` (`p50 / p95 / p99`) | Full Loopback `total` (`p50 / p95 / p99`) | Direct `record_and_wait` (`p50 / p95 / p99`) | SSE Bytes Metered | Chain Verify |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`FlushOnly`** | `0.004 / 0.015 / 0.016 ms` | `0.264 / 0.361 / 0.373 ms` | `0.020 / 0.055 / 0.072 ms` | `70 / 70` | `OK (51)` |
| **`SyncData`** | `0.003 / 0.007 / 0.014 ms` | `0.224 / 0.311 / 0.837 ms` | `3.959 / 6.132 / 6.835 ms` | `70 / 70` | `OK (51)` |

- **`SyncData` latency interpretation:** `Full Loopback total` (`0.224 ms` p50 under `SyncData`) measures `t_finish_us - t_recv_us` up to *async `mpsc` enqueue* (`permit.commit()`), which avoided backpressure because `N = 50 < channel_capacity = 128`. `Direct record_and_wait` (`3.959 ms` p50 / `6.835 ms` p99) is the true synchronous `fcntl(F_FULLFSYNC)` barrier latency paid by `Durability::DiskBarrier` callers.
- **Tamper detection:** Mutating 1 byte in entry `#1` failed verification with `EntryHashMismatch { seq: 1 }`; unit tests also verified deleted-line `SeqMismatch`.
- **Fault 4b (Simulated Write `EIO`):** Sink latched unhealthy, verifying *post-latch* blocking: `3/3` subsequent outbound requests returned `HTTP 503` (`X-Bulkhead-Reason: audit_sink_faulted`) with `0` upstream hits (contrasting with `nono-proxy` Probe 7 returning `200 OK`). Production additionally triggers `lease.revoke_now(AuditFailed)` + Phase 2 kill on writer `EIO` to cut off any concurrent in-flight requests (§6.2).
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
