# RFC-001: `nono` & `nono-proxy` Evaluation (Build vs. Adopt)

- **Status:** Accepted (Spike 1 Complete)
- **Date:** 2026-12-07
- **Evaluated Revision:** [`nolabs-ai/nono`](https://github.com/nolabs-ai/nono) commit `e36593a86e7af5b11f4282864a8fece36c19ba95` (`nono` `v0.83.0`, `nono-proxy` `v0.83.0`, `nono-cli` `v0.83.0`, Apache-2.0)
- **Test Environment:** macOS `27.2.1` (`arm64`), `rustc 1.100.1` (`2026-11-25`, edition `2024`, `nono` MSRV `1.95`)

---

## 1. Summary & Decision

`nolabs-ai/nono` (`v0.83.0`) has grown substantially beyond a minimal Landlock/Seatbelt wrapper and reverse proxy. Both its sandboxing library (`nono`) and its network proxy (`nono-proxy`) now implement a wide set of security primitives—including ephemeral-CA TLS interception (HTTP/1.1, HTTP/2, WebSockets), AWS SigV4 re-signing with AWS operation parsing, SPIFFE/OAuth2 credential exchange, OAuth response-token capture, and a hash-chained/Merkle NDJSON audit log.

After auditing the source code and running 7 empirical probes on macOS arm64, Bulkhead's decision splits cleanly between the two crates:

| Component | Decision | Rationale |
| :--- | :--- | :--- |
| **`nono` crate** (local OS sandbox) | **Embed** in `bulkhead-runtime` (via single-threaded re-exec launcher, `default-features = false`) | Clean, policy-free `CapabilitySet` + `Sandbox::apply_auto` primitive covering macOS Seatbelt and Linux Landlock/seccomp. Crucial advantage over wrapping `nono-cli`: the Rust crate exposes `CapabilitySet::block_dns()`, which closes a live macOS `/var/run/mDNSResponder` DNS exfiltration channel that `nono-cli` leaves open by default. |
| **`nono-proxy` crate** (L7 proxy/broker) | **Do not embed; study & reference** while building Bulkhead's thin L7 broker seam in `bulkhead-broker` | Fails five core Bulkhead invariants: (1) `ProxyHandle::shutdown()` does not terminate active SSE streams, opaque `CONNECT` tunnels, or multiplexed HTTP/2 connections; (2) no non-refilling L7 call budgets, traffic-class accounting, retry-amplification tracking, or per-phase latency/byte telemetry; (3) no pluggable `PolicyEngine` trait and fail-open `AuditSink`; (4) exact `rustls = "=0.23.46"` pin + 262 distinct un-feature-gated normal crates (362 raw with `(*)`; `ring` + `aws-lc-sys` + AWS SDKs + SPIFFE/tonic, 22 MB unstripped probe binary); (5) concrete `CredentialStore` rather than a pluggable `CredentialProvider` trait. |

> [!NOTE]
> If a deployment only needs single-host macOS/Linux sandboxing with phantom credentials, TLS MITM, and AWS SigV4 signing—without L7 call caps, controlled A/B benchmarking, cross-runtime policy uniformity (`microsandbox`, containers, cloud VMs), or `<1ms` active-stream revocation—`nono` alone already solves that problem. Bulkhead's custom proxy engineering is justified specifically for the missing control-plane seam documented in Section 3.

---

## 2. What `nono` & `nono-proxy` (`v0.83.0`) Actually Provide

### 2.1 `nono` (`crates/nono`, `v0.83.0`)
- **OS Sandboxing (`sandbox/macos.rs`, `sandbox/linux.rs`, `sandbox/mod.rs`):**
  - Pure, irreversible primitive: `Sandbox::apply_auto(&CapabilitySet)` applies macOS Seatbelt (`sandbox_init`) or Linux Landlock (with automatic seccomp fallback on older kernels, plus opt-in Linux namespaces/mount masks).
  - Supports `NetworkMode::Blocked`, `NetworkMode::ProxyOnly { port, bind_ports }`, and `NetworkMode::AllowAll`.
  - Exposes `CapabilitySet::block_dns()` to suppress Seatbelt's implicit `/var/run/mDNSResponder` allow rules (which are enabled by default unless `block_dns()` is called).
  - Hardens macOS Seatbelt against Mach Keychain bypasses (`com.apple.SecurityServer`, `securityd`, `security.keychaind`, `secd`, `security.agent`) and restricts `process-exec*` and `file-map-executable` to readable paths.
- **Additional Built-In Modules:**
  - `audit.rs`: Append-only NDJSON audit recorder (`AuditRecorder`, `verify_audit_log`) with monotonic sequence numbers, SHA-256 rolling chain hash, and Merkle leaf hashes.
  - `keystore.rs`: Secret loading via `env://`, `file://`, `op://` (1Password), `bw://` (Bitwarden), `apple-password://`, `keyring://`, or OS keyring, wrapped in `Zeroizing<String>`.
  - `scrub.rs`, `undo/` (Merkle snapshots), `trust/` (Sigstore verification), `supervisor/` (approval/capability IPC).
- **Important Boundary:** Process spawning, `fork()`/async-signal-safety guards, PTY proxying, and signal/process-group teardown live in **`nono-cli`** (`crates/nono-cli/src/exec_strategy.rs`), not in the `nono` library crate.

### 2.2 `nono-proxy` (`crates/nono-proxy`, `v0.83.0`)
- **Four Traffic Modes:**
  1. `CONNECT` host-filtered tunnel (`connect.rs`) with hardcoded cloud metadata blocks (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.azure.internal`) and DNS-rebinding link-local IP validation (`169.254.0.0/16`, `fe80::/10`, IPv4-mapped IPv6).
  2. Reverse proxy (`reverse.rs`) with phantom-token validation and `header` / `url_path` / `query_param` / `basic_auth` injection, including loopback upstream support (`127.0.0.1` / `::1`) and unbuffered streaming relay.
  3. Ephemeral-CA TLS MITM (`tls_intercept/`) using `rcgen` + `tokio-rustls` + `rustls-native-certs`, supporting HTTP/1.1, HTTP/2 (`h2_forward.rs` with upstream ALPN pre-flight probe), WebSocket path allowlists (`websocket.rs`), and auto-generated trust bundles (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`) plus `NODE_USE_ENV_PROXY=1`.
  4. External corporate proxy chaining (`external.rs`) with bypass lists and metadata floor enforcement.
- **Credential & Auth Integrations:**
  - Static keystore refs, OAuth2 `client_credentials` + JWT-bearer assertion, OAuth token-endpoint response capture/rewriting (`oauth_capture/`), SPIFFE Workload API JWT-SVID (`spiffe.rs`), lazy command-backed capture (`CredentialCaptureBackend` trait for `cmd://`), nonce redemption (`NonceResolver` trait), and **AWS SigV4 re-signing** (`aws/sign.rs`, `aws/operation.rs`—stripping only the 5 auth headers while preserving `X-Amz-Target`/`X-Amz-Meta-*` and parsing AWS operation names for endpoint policy).
- **Endpoint Policy & Rate Limiting:**
  - `CompiledEndpointPolicy` (`deny` / `approve` / `allow` / `default` over method + normalized path globs + AWS operation globs, rejecting ambiguous/double-encoded paths).
  - `RouteRateLimiter` (`rate_limit.rs`): nginx-style token bucket (`requests_per_minute`, `burst`, `max_delay_secs`) delaying or returning HTTP `429`.

### 2.3 Dependency & Footprint Audit

Measured with `cargo tree --offline -e normal --prefix none | sed 's/ (\*)$//' | sort -u | wc -l` (distinct `(name, version)` transitive crates excluding the root package and `dev-dependencies`, stripping `(*)` deduplication markers so shared crates are not double-counted; raw `cargo tree` line counts including `(*)` markers are noted in parentheses):

| Crate / Feature Set | Distinct Normal Crates | Notable Heavy / Pinned Dependencies |
| :--- | :---: | :--- |
| `nono` (`--no-default-features`) | **115** (`116` incl. root; `151` raw w/ `(*)`) | `sigstore-verify` (unconditional, `default-features = false`) pulls `rustls-webpki` (`[alloc,std]` only — **zero** `aws-lc-rs`, `aws-lc-sys`, `ring`, or `rustls`); `typify`/`syn`/`prettyplease` are build dependencies (excluded from the normal count). No `rustls` pin. |
| `nono` (default) | — (`159` raw w/ `(*)`) | Adds `keyring` (`apple-native-keyring-store` / `zbus-secret-service`). |
| `nono-proxy` (`--no-default-features`) | **262** (`263` incl. root; `362` raw w/ `(*)`) | Pins **`rustls = "=0.23.46"`** (`ring` feature). Unconditionally compiles **both** `ring v0.17.14` and `aws-lc-sys v0.47.0`, plus `aws-config`, `aws-sigv4`, `aws-sdk-{signin,sts,sso,ssooidc}`, `spiffe` (`tonic`/`prost`), `hyper v1.13`, `h2 v0.4`, `rcgen v0.14`, `sigstore-verify`. |
| `nono-proxy` (default) | — (`367` raw w/ `(*)`) | Adds `keyring`. |

- Compiled release binary sizes (macOS arm64, `opt-level=3`, `lto=false`):
  - `nono` CLI (stripped, default features + CLI/undo/sigstore-sign): **26 MB** (`2m 14s` clean build)
  - Minimal 210-LOC consumer binary importing `nono` + `nono-proxy` (`default-features = false`, unstripped): **22 MB** (`1m 28s` clean build)
  - *Note:* These two figures are not a strict apples-to-apples stripped/unstripped comparison (`nono` CLI is stripped with default/CLI/undo/sigstore-sign features, whereas the minimal consumer is unstripped with `default-features = false`). Spike 2 (**3.1 MB**, plaintext HTTP/1.1) and Spike 3 (**9.3 MB**, TLS MITM + H2) subsequently provide unstripped `nono`-embedded baselines without `nono-proxy`.

---

## 3. Gap Analysis vs. Bulkhead Requirements

| Bulkhead Requirement | `nono` / `nono-proxy` (`v0.83.0`) Status | Exact Source Evidence & Gap |
| :--- | :--- | :--- |
| **Direct-to-IP / IPv6 egress block (macOS)** | **Solved** | `nono/src/sandbox/macos.rs:842-903` emits `(deny network*)` + `(allow network-outbound (remote tcp "localhost:PORT"))`. Verified fail-closed in Probe 2. |
| **Cloud metadata SSRF hardcoded floor** | **Solved** | `nono-proxy/src/config.rs:714-751` + `filter.rs` block metadata hosts/IPs and link-local ranges even when explicitly allowlisted. Verified in Probe 3. |
| **Covert DNS exfiltration block (macOS)** | **Solved in `nono` crate; OPEN in `nono-cli`** | `macos.rs:828-847, 875-877` allow `/var/run/mDNSResponder` whenever `caps.dns_enabled()` is true (the default). `nono-cli` never calls `block_dns()` (0 occurrences across `crates/nono-cli/src/`). Verified leak in Probe 4; verified closed via `nono` crate `.block_dns()` in Probe 7. |
| **Phase 1 `<1ms` atomic lease revocation (active streams/H2)** | **Gap** | `nono-proxy/src/server.rs:1639-1684`: `shutdown_rx` only exits `accept_loop`. Spawned connection tasks (`handle_connection`, `reverse`, `connect`, `tls_intercept`, `h2_forward.rs:142-171`) are detached with no cancellation token or atomic `revoked` check. Probe 7 proved active SSE streams keep receiving chunks >1,000 ms post-shutdown. |
| **L7 session call budgets & retry amplification** | **Gap** | `rate_limit.rs` is a refilling RPM token bucket hardcoding `429`. No non-refilling `max_calls` cap, no traffic-class budgets (`llm` vs `external`), no `429` vs `403` vs `hard_stop` mode, and no `raw_requests` vs `budget_rejected_calls` tracking. |
| **A/B boundary telemetry (latency breakdown & bytes)** | **Gap** | `NetworkAuditEvent` (`audit.rs:219-257`) records timestamp, mode, decision, target, method, path, and status—**no** per-phase latency (`t_recv`, `t_send_upstream`, `t_first_byte`, `t_finish`) and **no** `bytes_egress`/`bytes_ingress`. |
| **Fail-closed `AuditSink`** | **Gap** | `audit.rs:260-311` logs `warn!` when the live `AuditSink` returns `Err`, buffers up to `MAX_AUDIT_EVENTS = 4096`, then drops events while continuing to forward traffic. Verified fail-open (`HTTP 200 OK`) in Probe 7. |
| **Pluggable `PolicyEngine` (Cedar / Rego / custom)** | **Gap** | Endpoint rules use concrete `CompiledEndpointPolicy` globs (`config.rs:1266`). `ApprovalBackend` only fires on static `approve` rules, not as a general hot-path policy evaluator or tripwire state machine. |
| **Pluggable `CredentialProvider` (Vault / OIDC / custom)** | **Partial** | Rich built-in support (Keychain, 1Password, Bitwarden, OAuth2, SPIFFE, AWS SigV4) plus `CredentialCaptureBackend` (`cmd://`) and `NonceResolver` traits, but `CredentialStore` is concrete and tightly bound to `RouteConfig`. |
| **Phase 2 macOS process-tree kill (`setsid()`)** | **OS-level Gap (feeds RFC-003)** | `nono-cli/src/exec_strategy.rs:2679-2680` signals `-child` (process group) and `child`. A grandchild calling `setsid()` escapes the process group on macOS. Verified surviving orphan in Probe 6. |

---

## 4. Empirical Probe Results (macOS arm64)

All probes ran on macOS `27.2.1` (`arm64`) against the compiled `nono 0.83.0` binary and a standalone `nono-embed-probe` Rust binary backed by a local loopback HTTP/SSE mock server (no external API keys used). Only macOS Seatbelt was empirically validated here; Linux Landlock/seccomp parity—specifically verifying UDP/53 and Unix-socket blocking alongside Landlock 6.7+'s TCP-only network rules—is gated on RFC-003.

### Probe 1 — Startup & Proxy Latency Baseline (`N=10` per case)

| Invocation | Min | p50 | Max (`p95 == Max` at `N=10`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `/usr/bin/true` (unwrapped baseline) | `3.3 ms` | `3.9 ms` | `5.0 ms` | Reference fork/exec cost |
| `nono -s wrap --allow <ws> --block-net -- /usr/bin/true` | `70.6 ms` | `72.1 ms` | `76.1 ms` | Direct exec; Seatbelt apply + profile load |
| `nono -s run --allow <ws> --block-net -- /usr/bin/true` | `127.8 ms` | `135.7 ms` | `153.5 ms` | Supervised mode + session audit setup |
| `nono -s run --allow <ws> --allow-domain example.com -- /usr/bin/true` | `134.0 ms` | `140.5 ms` | `366.5 ms` | Supervised + `nono-proxy` + native root certs |
| Embedded `nono_proxy::start()` (in-process, Probe 7) | — | — | — | Single run (`N=1`): `2.13 ms` startup; reverse-proxy loopback echo took `3.57 ms` |

### Probes 2–6 — Adversarial Boundary Probes (`nono 0.83.0` CLI)

| Probe | Target / Attack Vector | Mode | Observed Result | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **2a** | Python `socket.create_connection(("1.1.1.1", 443))` (proxy env unset) | `--block-net` & `--allow-domain` | `PermissionError: [Errno 1] Operation not permitted` (`rc=1`) | **PASS** (kernel enforced) |
| **2b** | Python IPv6 `socket.create_connection(("2606:4700:4700::1111", 443))` | `--block-net` & `--allow-domain` | `PermissionError: [Errno 1] Operation not permitted` (`rc=1`) | **PASS** (kernel enforced) |
| **2c** | `curl --noproxy '*' https://1.1.1.1/` | `--block-net` & `--allow-domain` | `curl: (7) Failed to connect ... after 1–2 ms` | **PASS** (kernel enforced) |
| **3a** | Direct `curl --noproxy '*' http://169.254.169.254/latest/meta-data/` | `--allow-domain example.com` | `curl: (7) Failed to connect ... after 1 ms` | **PASS** |
| **3b** | Proxied HTTP/HTTPS to `169.254.169.254` & `metadata.google.internal` | `--allow-domain example.com` | `HTTP/1.1 403 Forbidden: host ... is in the deny list` | **PASS** |
| **3c** | Explicit override attempt: `--allow-domain 169.254.169.254` | `--allow-domain 169.254.169.254` | `HTTP/1.1 403 Forbidden: host 169.254.169.254 is in the deny list` | **PASS** (floor holds) |
| **4a** | Raw UDP/53: `dig @1.1.1.1 example.com` | `--block-net` & `--allow-domain` | `bind: Operation not permitted` (`rc=10`) | **PASS** |
| **4b** | OS resolver IPC: `socket.getaddrinfo("example.com", 80)` | `--block-net` & `--allow-domain github.com` | **`rc=0`, resolved live IP `172.66.147.243`** via `/var/run/mDNSResponder` | **FAIL (CLI covert DNS channel)** |
| **5a** | Read/write host audit file outside `<ws>`, list `~/.ssh` & `~/.aws` | `--block-net` | `PermissionError: [Errno 1] Operation not permitted` (`rc=1`) | **PASS** (workspace R/W succeeded) |
| **6a** | Detached `os.setsid()` grandchild; kill `nono` with `SIGTERM` | `--block-net` | `nono` exited in `243.1 ms`; **grandchild survived**, heartbeat advanced `1 -> 7` | **FAIL (macOS `setsid()` caveat)** |
| **6b** | Detached `os.setsid()` grandchild; kill `nono` with `SIGKILL` | `--block-net` | `nono` exited in `0.8 ms`; **grandchild survived**, heartbeat advanced `1 -> 5` | **FAIL (macOS supervisor-SIGKILL orphan survival)** |

*Probe 6a vs. 6b distinction:* Probe 6a (`SIGTERM`) validly demonstrates the macOS `setsid()` process-group escape. Probe 6b (`SIGKILL`) reflects a separate OS-level constraint: because `SIGKILL` is uncatchable and macOS lacks `PR_SET_PDEATHSIG`/cgroups, *even a non-`setsid()` child* survives abrupt supervisor `SIGKILL`.

> [!NOTE]
> Additional `nono-cli` fail-closed behavior observed during setup: `nono` refuses to start if `XDG_STATE_HOME` falls inside a granted system read path (e.g., `/private/var/folders/...`), preventing accidental sandbox read access to its own audit/session state directory. It also fails closed when invoked non-interactively without `--allow-cwd` or an explicit `--allow` covering the working directory.

### Probe 7 — Rust Library Embedding, `.block_dns()`, Audit Fail-Open & Active SSE Revocation

| Sub-Test | Measurement / Observed Output | Implication for Bulkhead |
| :--- | :--- | :--- |
| Reverse-proxy credential injection | `REAL_SECRET_INJECTED=true`, `PHANTOM_LEAKED_UPSTREAM=false`, `3.57 ms` | Phantom-to-real swap works cleanly in-process via `env://` ref. |
| `AuditSink` returning `Err(...)` | `STATUS_WHEN_AUDIT_SINK_FAILS=HTTP/1.1 200 OK` (`LIVE_FAILED_BUFFERED=2`) | Confirms fail-open behavior; cannot enforce `audit.failure_mode = "fail_closed"`. |
| Embedded `nono` `proxy_only(port)` (default DNS) | `getaddrinfo("example.com", 80)` -> `exit=0` (`172.66.147.243`); proxy HTTP -> `exit=0` | Matches CLI default; `mDNSResponder` leak open unless explicitly opted out. |
| Embedded `nono` `proxy_only(port).block_dns()` | `getaddrinfo("example.com", 80)` -> `exit=1` (`socket.gaierror: [Errno 8]`); proxy HTTP to `127.0.0.1:<port>` -> `exit=0`, `real_secret_injected=true` | **Closes macOS covert DNS exfiltration** without breaking `HTTP_PROXY` / reverse-proxy requests (since host proxy resolves upstream DNS). |
| `ProxyHandle::shutdown()` during active SSE stream | `SSE_TICKS_BEFORE_SHUTDOWN=3`; new TCP connect rejected by `4.07 ms` (`NEW_CONN_AFTER_SHUTDOWN_OK=false`); **active SSE stream remained open for full `1005.13 ms` window and delivered `16` additional chunks post-shutdown** | Confirms `nono-proxy` cannot guarantee `<1ms` active-stream / H2 revocation without internal cancellation plumbing. |

---

## 5. Rust Integration Notes (For `bulkhead-runtime` & `bulkhead-broker`)

1. **Async-Signal-Safe Sandboxing (`re-exec` vs. `pre_exec`):**
   `nono::Sandbox::apply_auto(&caps)` builds Seatbelt strings (`String`, `HashSet`, `CString`) on the heap before calling `sandbox_init()`. Invoking it inside `std::os::unix::process::CommandExt::pre_exec` from a multi-threaded `tokio` supervisor risks deadlocking on the global allocator lock held by another thread at `fork()` time.
   - **Adopted pattern (verified in Probe 7):** Spawn the Bulkhead binary itself in a dedicated single-threaded launcher sub-mode (`bulkhead --internal-sandbox-exec ...`) *before* initializing any Tokio runtime, apply `Sandbox::apply_auto(&caps)` with `.proxy_only(port).block_dns()`, and replace the process image via `CommandExt::exec()`.
   ```rust
   // Runs in main() BEFORE tokio::runtime::Builder is constructed (single-threaded, fork-safe):
   // 1. Read serialized launcher config (and close its config fd).
   let caps = CapabilitySet::new()
       .allow_path("/usr/bin", AccessMode::Read)?
       // ... system read paths + workspace ReadWrite ...
       .proxy_only(proxy_port)
       .block_dns(); // suppresses macOS /var/run/mDNSResponder covert channel
   // 2. Sweep all inherited FDs >= 3 BEFORE applying Seatbelt/Landlock/seccomp:
   sweep_fds_from(3)?;
   // 3. Apply irreversible OS sandbox and exec target command:
   Sandbox::apply_auto(&caps)?;
   let err = Command::new(program).args(args).exec();
   ```
   Mandatory Unix sandbox invariants for `bulkhead --internal-sandbox-exec`:
   - **Pre-spawn environment scrubbing:** The parent supervisor must build the child with `Command::env_clear().envs(allowlist)` (never passing real host secrets in env or `argv`) *before* spawning `--internal-sandbox-exec`, and set `FD_CLOEXEC` on the PTY master FD and any `--notice-fd` (`>= 3`).
   - **Pre-sandbox FD sweep (`>= 3`):** Because Seatbelt/Landlock do not revoke already-open inherited FDs (e.g., from parent shells, CI harnesses, or C/FFI libraries), the single-threaded launcher must read its launcher config and sweep/close all FDs `>= 3` **immediately before `Sandbox::apply_auto(&caps)`** (`SYS_close_range(3, u32::MAX, 0)` on Linux 5.9+ with `/proc/self/fd` fallback; `/dev/fd` enumeration excluding the dirfd on macOS—never `opendir` inside `pre_exec`). Running the sweep *before* `Sandbox::apply_auto(&caps)` avoids macOS Seatbelt blocking `/dev/fd` with `EPERM` and Linux seccomp blocking `SYS_close_range`.
   - **Headless vs. interactive TTY/PTY isolation:** Headless runs use `Stdio::null()`/`Stdio::piped()` + `setpgid(0, 0)`. Interactive TUI runs (`claude`, `codex`) must allocate a dedicated PTY proxy (`openpty` + `setsid` + `TIOCSCTTY`, forwarding `SIGWINCH` and restoring host termios via RAII `Drop`) so `setpgid` does not trigger `SIGTTIN`/`SIGTTOU` on the host TTY and the agent is decoupled from the host controlling terminal.
2. **Avoiding Workspace Dependency Conflicts:**
   Not depending on `nono-proxy` avoids inheriting its exact `rustls = "=0.23.46"` pin and dual-crypto (`ring` + `aws-lc-sys`) + AWS/SPIFFE transitive tree (`262` distinct normal crates; `362` raw with `(*)`). Keeping `nono` (`default-features = false`, `115` distinct normal crates) scoped to `bulkhead-runtime` isolates per-crate builds and tests (e.g., `cargo test -p bulkhead-broker`) under Cargo's feature resolver. The unified `bulkhead-cli` binary links both `bulkhead-runtime` and `bulkhead-broker`—so Cargo unifies dependencies across the final binary—but the resulting graph stays single-crypto and free of version pins because `nono --no-default-features` pulls zero `aws-lc-sys`/`ring`/`rustls` while `bulkhead-broker` standardizes on `aws-lc-rs` (per RFC-002) alongside current `hyper`/`rustls`/`hickory-dns` versions.
3. **Patterns Worth Carrying Over from `nono-proxy` into `bulkhead-broker`:**
   Even without linking `nono-proxy`, its source is a high-value reference for real protocol edge cases:
   - `NO_PROXY` validation and conflict rejection (`config.rs:422-756`)
   - Non-overridable metadata host/IP + IPv4-mapped IPv6 link-local blocks (`config.rs:714-751`)
   - Pinning upstream TCP dials to validated resolved IPs to stop DNS rebinding
   - Injecting `NODE_USE_ENV_PROXY=1` and `AWS_CA_BUNDLE` alongside `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` (`config.rs:304-320`, `server.rs:673-691`)
   - Keeping sockets open across `407 Proxy Authentication Required` reactive retries (`server.rs:1834-1934`)
   - Stripping only the 5 SigV4 auth headers (`Authorization`, `X-Amz-Date`, `X-Amz-Content-Sha256`, `X-Amz-Security-Token`, `X-Amz-Signature`) when later implementing SigV4 re-signing (`aws/sign.rs:43-61`)

---

## 6. Follow-Up Actions

1. **Sync [ARCHITECTURE.md](../ARCHITECTURE.md) *(Completed)*:** Updated Section 2.1's `nono` / `nono-proxy` rows and linked RFC-001 in Section 10.
2. **Spike 2 & Broker Design (carried into RFC-002 / RFC-004):** Build and validate a standalone Rust proxy + supervisor seam proving what `nono-proxy` lacked—`<1ms` atomic lease revocation that immediately aborts active SSE/H2 streams (via `tokio_util::sync::CancellationToken` + `AtomicBool`), hard non-refilling `max_calls` budgets (`429` vs `403` vs `hard_stop`), retry-amplification counters, per-phase latency metrics, and fail-closed out-of-band JSONL audit logging—paired with `nono` `.proxy_only(port).block_dns()`.
3. **Carry Probe 6 & Linux Parity into RFC-003:** Compare `nono` (Seatbelt) vs. `microsandbox` (Apple Hypervisor) on macOS to quantify the startup/overhead cost of closing the `setsid()` and supervisor-`SIGKILL` orphan escape hatches, and validate Linux Landlock/seccomp parity (including UDP/53 and Unix-socket blocking alongside Landlock 6.7+'s TCP-only network rules).
