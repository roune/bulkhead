# RFC-002: Practical Agent & Tool Compatibility Matrix, TLS MITM Seam & Transport Trade-Offs

- **Status:** Accepted (Phase A Offline & Phase B Read-Only Live Smoke Complete)
- **Date:** 2026-12-23 (Updated 2026-12-27 with Phase B Live Smoke Verification)
- **Depends On:** [RFC-001 (`nono` & `nono-proxy` Evaluation)](001-nono-evaluation.md), [RFC-004 (Thin L7 Broker Seam, Atomic Revocation, Configurable Budgets & Telemetry)](004-broker-budget-revocation.md)
- **Test Environment:** macOS `27.2.1` (`arm64`), `rustc 1.100.1` (`2026-11-25`, edition `2024`), `nono` rev `e36593a86e7af5b11f4282864a8fece36c19ba95` (`v0.83.0`, `default-features = false`), `curl 8.7.1` (Apple SecureTransport/LibreSSL `3.3.6`/nghttp2 `1.69.0`), `git 2.54.0` (Apple Git-157), `gh 2.80.0` (`go1.25.1`), `agy 1.5.25` (Go arm64), `node v24.13.0` (nvm) & `v23.3.0` (Homebrew), `python3 3.15.2` (Homebrew OpenSSL `4.1.1`) & `3.9.6` (macOS CLT LibreSSL `2.8.3`)
- **Local Spike Harness:** `spikes/spike3-compat/` (uncommitted local prototype; zero compiler warnings; offline mock-only Phase A + read-only `--live-upstream` Phase B; probes to be promoted into `redteam/`)

---

## 1. Summary & Architectural Decisions

[RFC-001](001-nono-evaluation.md) and [RFC-004](004-broker-budget-revocation.md) established Bulkhead's embedded `nono` (`.proxy_only(port).block_dns()`) launcher and thin HTTP/1.1 reverse-proxy broker seam. RFC-002 empirically tested that boundary across real developer CLIs, JS/Python runtimes, ephemeral-CA TLS MITM + multiplexed HTTP/2 cancellation, `>256 KiB` streaming request-body scanning, compressed SSE/JSON token extraction, and `hudsucker v0.25.0`.

All Phase A probes executed strictly offline against local loopback HTTPS/HTTP2/SSE mock servers (`127.0.0.1:0`) with zero external network calls and zero real API keys. Every sandboxed tool probe verified **all four mandatory negative controls** inside the identical `nono` `CapabilitySet`:
1. Direct TCP `1.1.1.1:443` fails with `EPERM` (`Operation not permitted`)
2. OS resolver `getaddrinfo("example.com", 80)` fails (`mDNSResponder` blocked)
3. Reading `~/.ssh` fails with `EPERM`
4. Reading and appending the out-of-band `audit/audit.jsonl` file both fail with `EPERM`

### Locked Trade-Off Decisions

| Decision Area | Decision | Key Empirical Evidence |
| :--- | :--- | :--- |
| **`hudsucker v0.25.0` vs. thin `tokio-rustls` + `rcgen` + `hyper-util`** | **NO-GO on `hudsucker`; build thin MITM seam in `bulkhead-broker`** | `hudsucker v0.25.0` pulls dual crypto (`aws-lc-rs` + `ring`), `142` distinct normal transitive crates (`moka`, `hyper-tungstenite`, `tokio-graceful`, C `zstd-sys`), detaches `CONNECT` tasks with dropped `JoinHandle`s (`graceful_shutdown()` only — fails `<1ms` revocation), reuses the CA private key for leaf certs, forces `Version::HTTP_11` in `normalize_request`, omits `CONNECT`/SNI/`:authority` cross-checks, and mutates client headers/body in `decode_response`. Bulkhead's thin `tokio-rustls` + `rcgen` (`aws_lc_rs`) + `hyper-util` harness builds at `9.3 MB` (`163` distinct normal transitive crates, `+45` above `nono`'s `118` distinct crates; `851` `aws_lc` symbols, `0` `ring` symbols, no `rustls` pin) and delivers `0` post-revocation chunks across `160/160` HTTP/1.1 and multiplexed HTTP/2 SSE streams (`3` stability runs + `1` post-AKI/SKI regression run). |
| **Pattern A (`*_BASE_URL` reverse proxy) vs. Pattern B (ephemeral-CA TLS MITM)** | **Hybrid default: Pattern A for LLM SDKs & HTTP `*_BASE_URL` tools; Pattern B for arbitrary HTTPS tools; Linux/microVM for full macOS Go CLI (`gh`) support** | Pattern B works cleanly for `curl`, `git` (`GIT_SSL_CAINFO`), `node` v24 (`NODE_USE_ENV_PROXY=1` + `NODE_EXTRA_CA_CERTS`), and Homebrew `python3` 3.15.2 (`SSL_CERT_FILE` once `AKI`/`SKI` is set), with `~0.08–0.11 ms` ECDSA P-256 leaf mint latency. However, **macOS Go binaries using `Security.framework`** (`gh 2.80.0` / `go1.25.1`) completely ignore `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `GODEBUG=x509usefallbackroots=1`, rejecting ephemeral CAs with fatal `BadCertificate`. Pattern A (path-prefixed local routes like `/anthropic/...` and `/openai/...`, avoiding custom `Host` headers which `fetch()` and Go `net/http` disallow/override) eliminates CA friction for LLM SDKs and HTTP base-URL tools, while `gh` Pattern A is partial (`gh api http://...` only, omitting `GH_TOKEN` over `http://`—conflicting with RFC-004's `require_placeholder = true` unless explicit header injection or relaxed route auth is configured). Full `gh` (`pr`/`issue`/`repo`) support on macOS therefore requires a Linux container/`microsandbox` runtime where Go honors `SSL_CERT_FILE`. |
| **Local `hickory-dns` listener for v0.1** | **Not mandatory for v0.1; defer to Stage 3** | Every proxied HTTP/HTTPS tool tested (`curl`, `git`, `gh`, `node` v24 with `NODE_USE_ENV_PROXY=1`, `python3` `urllib`) skipped local `getaddrinfo()` and sent `CONNECT mock.bulkhead.local:443` directly under `.block_dns()`. The only local DNS failure was `agy` resolving `"localhost"` via macOS cgo DNS at startup — solved by `GODEBUG=netdns=go` (reading `/etc/hosts`), exposing its actual blocker as ephemeral `127.0.0.1:0` `bind()` under `.proxy_only(port)`. |
| **Ephemeral CA X.509 profile (`rcgen` + OpenSSL 4.1.1)** | **Mandatory RFC 5280 `SKI`/`KeyCertSign` + `BasicConstraints::Constrained(0)` root; `AKI` + `IsCa::NoCa` + `DigitalSignature`/`serverAuth` leaf + short session validity (`not_before = now - 5m`, `not_after = now + 24h`)** | `rcgen v0.14.12` defaults `use_authority_key_identifier_extension` to `false` and `not_before`/`not_after` to `1975–4096`. Homebrew `python3` `3.15.2` (OpenSSL `4.1.1`, `VERIFY_X509_STRICT` enabled by default) rejected leaf certs with `Missing Authority Key Identifier`, and strict WebPKI-aligned TLS verifiers reject multi-century lifetimes (`> 398 days`). Enabling `AKI`/`SKI` and short session-scoped validity bounds with distinct random serials resolves both cleanly (`5/5` strict OpenSSL 4.1.1 probes passed). |

---

## 2. `hudsucker v0.25.0` Source & Dependency Audit (Track 1)

Audited `hudsucker v0.25.0` (`features = ["http2", "rcgen-ca", "rustls-client"]` + default `decoder`) completely offline via `spikes/spike3-compat/hudsucker-audit/` and direct source inspection of `hudsucker-0.25.0/src/*.rs`.

### 2.1 Dependency & Crypto Footprint Comparison

Measured with `cargo tree --offline -e normal --prefix none` (excluding `dev-dependencies`), counting distinct `(crate, version)` pairs (stripping `(*)` dedupe markers before `sort -u`). For cross-reference, [RFC-001](001-nono-evaluation.md) and [RFC-004](004-broker-budget-revocation.md) reported raw `sort -u` line counts including `(*)` markers (`nono = 151`, `spike2-broker = 195`, `spike3-compat = 211`, `nono-proxy = 362`):

| Build Target | Distinct Normal Transitive Crates (`(name, ver)`) | Crypto Stack | Notable Extra Dependencies | Release Binary (unstripped) |
| :--- | :---: | :--- | :--- | :---: |
| `hudsucker-audit` (`hudsucker v0.25.0` + `tokio`, **without `nono`**) | **142** (`143` incl. root; `178` raw `sort -u` w/ `(*)`; `329` total `cargo tree` lines) | **Dual:** `aws-lc-rs v1.20.0` (`aws-lc-sys v0.48.0`) **AND** `ring v0.17.14` (via `rcgen` default `ring` + `x509-parser`) | `moka v0.12.16`, `hyper-tungstenite`/`tokio-tungstenite v0.30.0`, `tokio-graceful v0.2.2`, `async-compression` + C `zstd-sys`, `bstr`/`regex-automata`, duplicate `webpki-roots` (`0.26.11` & `1.0.12`), `getrandom` (`0.2` & `0.4`), `syn` (`2` & `3`) | N/A (audit manifest) |
| `nono-proxy v0.83.0` (RFC-001 baseline, `--no-default-features`) | **362** *(raw `sort -u` w/ `(*)`)* | **Dual:** `ring v0.17.14` + `aws-lc-sys v0.47.0` | Exact `rustls = "=0.23.46"` pin, AWS SDKs, SPIFFE/`tonic` | `22 MB` |
| `spike3-compat` (**thin `tokio-rustls` + `rcgen` + `hyper-util` + `flate2` + `brotli` + `nono`**) | **163** (`+45` above `nono`'s `118` distinct; `211` raw `sort -u` vs. RFC-004's `195`) | **Single:** `aws-lc-rs v1.20.0` (`851` `aws_lc` symbols, **`0` `ring_core` symbols**) | Zero `rustls` pin (resolves `v0.23.49`), zero `moka`/`tungstenite`/`tokio-graceful`/`zstd-sys` | **`9.3 MB`** |

### 2.2 Structural Gaps Found in `hudsucker v0.25.0` Source

1. **No `<1ms` active-stream or tunnel revocation (`src/proxy/mod.rs:131, 171-176`; `src/proxy/internal.rs:69-74, 334`):**
   - `tokio_graceful::Shutdown` is process-wide (not per-session) and calls `conn.as_mut().graceful_shutdown(); conn.await`, draining active HTTP/1.1 keep-alive and HTTP/2 streams rather than aborting them.
   - `process_connect` spawns the entire upgrade/TLS/inner-HTTP/2 task via `spawn_with_trace(fut, span)` (`internal.rs:334`) and **drops the `JoinHandle`**. Neither `Shutdown` nor `HttpHandler` can abort an in-flight TLS handshake (`internal.rs:213-227, 274-289`), an upstream TTFB wait (`internal.rs:148-152`), an inner H2 multiplexer (`internal.rs:292`), or a passthrough `copy_bidirectional` relay (`internal.rs:246, 322`).
2. **MITM & HTTP/2 security/protocol defects:**
   - **CA private key reuse (`src/certificate_authority/rcgen_authority.rs:59-60, 114`):** `RcgenAuthority` reuses the CA issuer's private key as the minted leaf cert's private key instead of generating a distinct leaf keypair.
   - **IP-literal SAN bug (`rcgen_authority.rs:85-87`):** Always emits `SanType::DnsName(Ia5String::try_from(authority.host()).expect(...))`, failing RFC 5280 IP SAN matching and panicking on non-ASCII inputs.
   - **Missing authority cross-checks (`internal.rs:261-270, 453-465`):** Mints leaf certs for client-supplied TLS SNI without checking it matches the `CONNECT` authority, and does not verify inner HTTP/2 `:authority` matches `CONNECT`/SNI.
   - **Forced `HTTP_11` upstream (`internal.rs:488-500`):** `normalize_request` unconditionally sets `*req.version_mut() = hyper::Version::HTTP_11`, coalesces `Cookie` headers with `.expect()`, and does not strip `Proxy-Authorization` or `Proxy-Connection`.
   - **Raw `TcpStream::connect` bypass (`internal.rs:235, 310`):** Non-intercepted TLS and raw `CONNECT` fallbacks dial `authority.as_ref()` directly without Bulkhead's DNS-rebinding/metadata validator.
3. **Mutating `decode_response` (`src/decoder.rs:188-209`) & closed `Body` (`src/body.rs:12-25`):**
   - `decode_response` strips `CONTENT_ENCODING` and `CONTENT_LENGTH` and replaces the client-bound stream with decompressed bytes (also dropping HTTP trailers and failing on uppercase `Content-Encoding` values). It cannot be used for passive `LlmUsageExtractor` inspection.
   - `hudsucker::Body` is a closed concrete struct (`Error` enum is also closed), forcing `BoxBody` type erasure and losing typed Bulkhead cancellation/canary errors.
4. **No connection-scoped session context (`src/lib.rs:84-87`):**
   - Pre-`CONNECT` `407 Proxy Authentication Required` works in `handle_request` (`internal.rs:133-144`), but `HttpContext` only carries `client_addr: SocketAddr` with no tunnel-close hook, forcing manual `SocketAddr` map bookkeeping to bind `CONNECT` auth to inner requests.

**Verdict:** **NO-GO** on `hudsucker v0.25.0`. The thin `tokio-rustls` + `rcgen` (`aws_lc_rs`) + `hyper` v1 + `hyper-util` seam requires ~450 LoC in `bulkhead-broker`, avoids dual crypto and heavy transitive crates, and gives first-class control over per-connection `CancellationToken`s, `CONNECT`/SNI/`:authority` binding, streaming body canaries, and passive decompression taps.

---

## 3. Empirical TLS MITM, HTTP/2, Large-Body & Compressed SSE Results (Track 2)

Executed `spikes/spike3-compat/target/release/spike3-compat track2-mitm` across **3 sequential stability runs** (`N=3`, plus a 4th regression run after adding `AKI`/`SKI` in `ca.rs`). Every probe passed `4/4` runs with zero flakiness.

### 3.1 Probe 2a — Active SSE Revocation Over TLS MITM (HTTP/1.1 & Multiplexed HTTP/2)

Each run established 10 HTTP/1.1 TLS MITM SSE streams and 10 multiplexed HTTP/2 TLS MITM connections carrying **3 concurrent SSE streams per connection** (`30` H1 + `90` H2 streams across `N=3` runs, plus `10` H1 + `30` H2 in the final AKI/SKI regression pass = **`160` total streams**). After `>=3` SSE ticks per stream, `SessionLease::revoke_now()` executed Phase 1 revocation (atomic gate + `ZeroizeOnDrop` credential eviction + `stream_token` + per-connection `CancellationToken` cancel).

| Transport Over Ephemeral-CA TLS MITM | Runs / Streams | Negotiated ALPN `h2` (Conns) | Phase 1 `revoke_now()` (`p50` / `max`) | Client Cutoff (`min` / `p50` / `p95` / `max`) | Post-Revocation Chunks |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **HTTP/1.1 TLS MITM** (`N=3` stability range) | `3 × 10` (`30` streams) | — (`http/1.1`) | `0.003–0.007 ms` / `0.006–0.017 ms` | `0.078–0.087` / `0.107–0.138` / `0.841–1.713` / `1.713 ms` | **`0 / 30`** |
| **HTTP/1.1 TLS MITM** (post-AKI/SKI regression) | `10` streams | — (`http/1.1`) | `0.005 ms` / `0.012 ms` | `0.056` / `0.126` / `0.997` / `0.997 ms` | **`0 / 10`** |
| **HTTP/2 Multiplexed (3 concurrent SSE / conn)** (`N=3` range) | `3 × 30` (`90` streams) | **`30 / 30`** | `0.005–0.008 ms` / `0.007–0.012 ms` | `0.080–0.149` / `0.219–0.762` / `1.501–4.667` / `4.667 ms` | **`0 / 90`** |
| **HTTP/2 Multiplexed** (post-AKI/SKI regression) | `30` streams | **`10 / 10`** | `0.005 ms` / `0.019 ms` | `0.119` / `0.497` / `3.262` / `3.262 ms` | **`0 / 30`** |

- **Implementation subtlety verified during Track 2:** In-band tripwire responses over HTTP/2 must reuse RFC-004's `revoke_except_caller(caller_conn_id)` (`stream_token.cancel()` immediately terminates all **sibling** H2 streams on `caller_conn_id`, while only the triggering `403` stream receives the `5 ms` bounded flush grace and any new H2 stream opened during that window fails at Stage 1 `is_revoked()`) and **must omit `Connection: close`** on HTTP/2 responses (RFC 9113 §8.2.2). Calling synchronous `revoke_now()` before returning the `403` dropped the H2 socket before the `403` `HEADERS`/`DATA` frames flushed.

### 3.2 Probe 2b — Large Request Body (`>256 KiB`) Streaming Placeholder Canary

| Test Case (Over HTTP/2 TLS MITM) | Policy Mode | Client Observed | Upstream Hits / Aborts | Complete Placeholder Leaks Upstream | Lease Revoked |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Case 1:** Clean `1 MiB` upload (`32 × 32 KiB`) | `StreamWithRollingAbort` | `HTTP 200` (`req_bytes=1048576`, `real_secret=true`) | `1` hit / `0` aborts | **`0`** | `false` |
| **Case 2:** Placeholder split across the `256 KiB` pre-flight boundary | `StreamWithRollingAbort` | `HTTP 403` (`tripwire_placeholder_in_body_boundary`) | **`0` hits** / `0` aborts | **`0`** | **`true`** |
| **Case 3:** Placeholder split across two chunks deep in stream (`~384 KiB`) | `StreamWithRollingAbort` | Stream reset (`rolling_aborts=1`) | `1` hit / **`1` aborted mid-stream** | **`0`** *(see note)* | **`true`** |
| **Case 4:** Clean `512 KiB` upload | `Reject413` | `HTTP 413` (`request_body_exceeds_256kib`) | **`0` hits** / `0` aborts | **`0`** | `false` |

- **Design semantics locked for large request bodies:** Default to **`StreamWithRollingAbort`** (`256 KiB` pre-flight buffer + `(max_placeholder_len - 1)` byte sliding overlap window) so real long-context LLM prompts and `git push` packfiles work without hitting `413`, while `Reject413` remains an opt-in strict policy mode. Because `RollingCanaryBody::poll_frame` scans `overlap_tail + incoming_chunk` *before* yielding the chunk upstream, **zero complete placeholders** reach upstream (note: without a delayed `(max_placeholder_len - 1)` holdback buffer per forwarded chunk, leading prefix bytes of a chunk-split placeholder from the earlier chunk can already be on the wire before `RST_STREAM`/TCP abort; per [RFC-004 §5](004-broker-budget-revocation.md), placeholders carry zero value outside the local broker). Production `bulkhead-broker` should upgrade `windows().any()` to an Aho-Corasick automaton, retain `max_placeholder_len - 1` tail bytes across arbitrarily small chunks (`incoming.len() < max_placeholder_len`), optionally hold back that tail if zero-prefix emission is required, bind the pre-flight read loop to `stream_token`, use a per-request abort flag (fixed in `spike3-compat`), trigger atomic Phase 1 revocation inside `poll_frame` without blocking the Tokio worker on `Durability::DiskBarrier` (`sync_data()` stays on the dedicated audit writer task), and document that literal scanning is a cleartext canary (compressed `Content-Encoding: gzip` request bodies are not decompressed pre-scan).

### 3.3 Probe 2c — Passive Streaming Decompression (`gzip`/`br`) & `LlmUsageExtractor`

| Payload Type | Wire Bytes | Decompressed Bytes | Client Exact Byte Match (`Content-Encoding` Preserved) | Passively Extracted Usage (`input` / `output` / `cache_read`) |
| :--- | :---: | :---: | :---: | :---: |
| **`gzip` JSON** (`/v1/messages?compress=gzip`) | `179 B` | `223 B` | `true` (`gzip`) | `1234 / 567 / 890` |
| **`br` JSON** (`/v1/messages?compress=br`) | `162 B` | `223 B` | `true` (`br`) | `1234 / 567 / 890` |
| **`gzip` multi-chunk SSE** (`/v1/stream?...&compress=gzip`) | `196 B` | `297 B` | `true` (`gzip`) | `420 / 137 / 88` |
| **`br` multi-chunk SSE** (`/v1/stream?...&compress=br`) | `171 B` | `297 B` | `true` (`br`) | `420 / 137 / 88` |

- **Production hardening notes carried into Stage 2 / RFC-006:** Add `zstd` and `deflate` support to `StreamDecompressor`, cap total decompressed side-channel bytes and SSE `line_buf` length (decompression-bomb protection), define failure isolation so malformed compressed payloads or bomb-cap trips leave raw wire bytes flowing untouched to the client while recording `usage_extract_status = failed | truncated` in the audit record (with token-budget failure handling specified in RFC-006), parse both Anthropic (`input_tokens`/`output_tokens`/`cache_read_input_tokens`) and OpenAI (`prompt_tokens`/`completion_tokens`/`prompt_tokens_details.cached_tokens`) schemas, and handle OpenAI `stream_options: {"include_usage": true}` opt-in in RFC-006.

### 3.4 Probe 2d — Ephemeral CA & ECDSA P-256 Leaf-Cert Mint vs. Warm Cache (`N=20` Handshakes)

| Operation | Stability Range (`N=3` + post-AKI/SKI run) |
| :--- | :---: |
| Session root CA generation (`ECDSA P-256`, once per session) | `0.056–0.301 ms` |
| Cold leaf-cert mint (`ECDSA P-256`, `N=21` distinct hosts: `20` timed + `1` warm-up) | `p50 = 0.075–0.108 ms`, `p95 = 0.092–0.124 ms`, `max = 0.111–0.183 ms` |
| Cold `CONNECT` + Leaf Mint + TLS 1.3 handshake (`N=20`) | `p50 = 0.994–1.325 ms`, `p95 = 1.137–1.628 ms` |
| Warm cached `CONNECT` + TLS 1.3 handshake (`N=20`) | `p50 = 0.725–1.226 ms`, `p95 = 0.763–1.408 ms` |

Production `SessionCa` should bound its leaf-cert cache (LRU/TTL) and deduplicate concurrent cold misses per hostname (`OnceCell` / in-flight map).

---

## 4. Practical Tool & Runtime Compatibility Matrix (Tracks 3 & 4)

Every tested tool row ran inside `nono` (`.proxy_only(port).block_dns()`) via `spikes/spike3-compat run-tool` and verified `negative_controls.all_passed: true` inside the identical `CapabilitySet`. The final three rows (`requests`/`httpx`, `claude`, `codex`) were not installed locally and are explicitly marked pending future verification.

| Tool / Runtime | Tested Version & TLS Stack | Minimal `nono` Paths | Local DNS Pre-Flight | Proxy-Auth (`407` / Preemptive) | Working CA Env Var (Pattern B MITM) | ALPN / `Accept-Encoding` | Pattern B Result | Pattern A (`*_BASE_URL`) Notes |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **`curl`** (`/usr/bin/curl`) | Apple `8.7.1`, LibreSSL `3.3.6` + SecureTransport + nghttp2 `1.69.0` | Baseline (`/dev/null` RW optional) | **None** (zero local DNS) | **PASS** (preemptive Basic; missing creds -> `407`, exit `56`) | **`SSL_CERT_FILE`**, **`CURL_CA_BUNDLE`**, or `--cacert` (all work) | `h2` / `deflate, gzip` (no `br`) | **PASS** (JSON, SSE, `gzip`, `real_secret=true`, `leak=0`) | **PASS** (path-prefixed or explicit `Host`) |
| **`git`** (Apple Git-157) | `2.54.0` (libcurl/LibreSSL) | **Requires `/dev/null` RW** + prefer direct `/Library/Developer/CommandLineTools/usr/bin/git` (or `DEVELOPER_DIR` for `/usr/bin/git` shim, which logs non-fatal `xcrun_db` `/var/folders` EPERM warnings) | **None** (zero local DNS) | **PASS** (**2-step `407` challenge-response**, not preemptive!) | **`GIT_SSL_CAINFO` ONLY** (**ignores `SSL_CERT_FILE`** -> exit `128`) | `h2` / `deflate, gzip` | **PASS** (`git ls-remote` exit `0`, `http.extraHeader` swap `real_secret=true`, `leak=0`) | N/A (HTTPS smart transport uses `HTTPS_PROXY`; SSH rewrite in RFC-005) |
| **`gh`** (`/opt/homebrew/bin/gh`) | `2.80.0` (`go1.25.1`, macOS `Security.framework`) | Baseline + `GH_CONFIG_DIR=__HOME__/gh` | **None** (reached `CONNECT` directly) | **PASS** at `CONNECT` (missing creds -> `407` `Proxy Authentication Required`; with creds reaches TLS) | **NONE on macOS:** `SecTrustEvaluateWithError` ignores `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `GODEBUG=x509usefallbackroots=1` (`BadCertificate`) | Reaches TLS then aborts (`gzip` on HTTP) | **FAIL on macOS** (client rejects ephemeral CA; works on Linux where Go reads `SSL_CERT_FILE`) | **Partial (`gh api` only):** `gh pr`/`issue`/`repo` hardcode `https://` (`GH_HOST`); `gh api http://127.0.0.1:<port>/...` works, but Go ignores custom `Host` & omits `GH_TOKEN` on `http://` (conflicts with RFC-004 `require_placeholder = true` unless explicit header or relaxed route auth is used). Full macOS `gh` support requires a Linux container/`microsandbox` runtime |
| **`agy`** (`~/.local/bin/agy`) | `1.5.25` (Go arm64 Mach-O, `262 MB`, `Security.framework` + gRPC) | `--version` **PASS** with `--extra-read ~/.local/bin` (`exit 0`, `336 ms`); `--print` **BLOCKED** by `listen tcp 127.0.0.1:0` `bind()` EPERM under `.proxy_only(port)` | **Startup `localhost` lookup fails** under `.block_dns()` unless `GODEBUG=netdns=go` is set | Blocked at startup before `CONNECT` | Binary supports `AGY_CA_CERT`, `SSL_CERT_FILE`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUD_CODE_URL` (unreached offline due to loopback `bind()`) | Blocked at startup | **BLOCKED on macOS `nono`** until scoped localhost bind is permitted (or microVM/container runtime) | `CLOUD_CODE_URL` string present in binary; verify in RFC-003 once bind capability is evaluated |
| **`node` v24** (`fetch` / `undici` & `node:https`) | `v24.13.0` (nvm; OpenSSL built-in roots) & `v23.3.0` (Homebrew; baseline Seatbelt exec check only — `NODE_USE_ENV_PROXY=1` requires Node v24 / v22.21+, not v23.3.0) | Homebrew works on baseline; **nvm requires scoped `--extra-read ~/.nvm/versions/node/v24.13.0`** (blocked without it, `exit 126`) | **None** when `NODE_USE_ENV_PROXY=1` (fails with `ENOTFOUND` without it!) | **PASS** (preemptive Basic, `challenged_407: false`) | **`NODE_EXTRA_CA_CERTS` ONLY** (`ephemeral` or `combined`; **ignores `SSL_CERT_FILE`** -> `SELF_SIGNED_CERT_IN_CHAIN`) | `http/1.1` (c->p), `h2` (p->u) / `br, gzip, deflate` | **PASS** (`fetch()` AND `node:https`, incremental `gzip`/`br` SSE + passive token extraction `420/137/88`) | **PASS** via path-prefixed routes (`fetch()` forbids custom `Host` header; `node:http` allows it) |
| **`python3` (Homebrew)** (`urllib.request`) | `3.15.2` (OpenSSL `4.1.1`, `VERIFY_X509_STRICT` default ON) | Baseline (`extra_reads: []`) | **None** (zero local DNS) | **PASS** (preemptive Basic, `challenged_407: false`) | **`SSL_CERT_FILE`** (`combined` recommended; **requires RFC 5280 `AKI`/`SKI` in `ca.rs`**) | `http/1.1` / `identity` default (raw `gzip` if requested) | **PASS (`5/5`)** with strict X.509 ON (JSON, proxy-auth, SSE `identity` & `gzip`, `real_secret=true`, `leak=0`) | **PASS** via path-prefixed routes |
| **`python3` (macOS CLT)** (`urllib.request`) | `3.9.6` (LibreSSL `2.8.3`, `xcrun` shim) | `/usr/bin/python3` shim fails on `/var/select/developer_dir`; direct `/Library/Developer/CommandLineTools/usr/bin/python3` runs | **None** | **PASS** (preemptive Basic with explicit `cafile=`) | **Quirk:** LibreSSL `2.8.3` lists `SSL_CERT_FILE` in `get_default_verify_paths()` yet **ignores it** in default `urlopen()` (works only with explicit `cafile=`) | `http/1.1` / `identity` | **PARTIAL** (avoid macOS system CLT Python 3.9 for MITM; use Homebrew/pyenv/uv Python) | **PASS** |
| **Python `requests` / `httpx`** | *Not installed locally* (de-risked via OpenSSL `4.1.1` / `urllib` probes) | Same as host `python3` / venv (`--extra-read` venv if under `$HOME`) | None (`HTTPS_PROXY`) | Supported (`HTTPS_PROXY` Basic auth) | `REQUESTS_CA_BUNDLE` + `CURL_CA_BUNDLE` (`requests` uses `certifi` by default and ignores `SSL_CERT_FILE`!), `SSL_CERT_FILE` (`httpx`) | `http/1.1` (`requests`), `h2` opt-in (`httpx`) / `gzip, deflate, br` | **Pending local venv test** (env contract locked: inject both `SSL_CERT_FILE` & `REQUESTS_CA_BUNDLE`) | **Pending test** (URL passed by caller SDKs via `*_BASE_URL`) |
| **`claude` (Claude Code)** | *Not installed yet — pending future test* | Node or native/Bun runtime + `~/.claude` isolated in sandbox `$HOME` | Partially de-risked by Node v24 (verify native/Bun binary proxy env) | De-risked by Node v24 preemptive Basic (verify Bun/native) | `NODE_EXTRA_CA_CERTS` (if Node) + `SSL_CERT_FILE` (note: native/Bun binaries may not share Node `undici` env semantics) | `br, gzip, deflate` SSE | **Pending future test** (verify native/Bun CA & proxy env handling) | **Recommended primary path:** `ANTHROPIC_BASE_URL` (Pattern A, zero CA friction) |
| **`codex` (Codex CLI)** | *Not installed yet — pending future test* | Native Rust or Node binary; scoped `--extra-read` if under `$HOME` | De-risked by Node v24 / `reqwest` (`HTTPS_PROXY`) | De-risked (`Proxy-Authorization`) | `SSL_CERT_FILE` + `NODE_EXTRA_CA_CERTS` (note: static Rust binaries using `webpki-roots` ignore `SSL_CERT_FILE`, making Pattern A essential!) | `gzip`/`br` SSE | **Pending future test** (de-risked by Track 2 & Node v24 probes) | **Recommended primary path:** `OPENAI_BASE_URL` (Pattern A, bypasses `webpki-roots` pinning) |

---

## 5. Key Platform & Protocol Surprises Uncovered Empirically

1. **OpenSSL 4.1.1 `VERIFY_X509_STRICT` rejects `rcgen` default leaf certs (and default validity spans `1975–4096`):**
   - `rcgen v0.14.12` defaults `CertificateParams::use_authority_key_identifier_extension` to `false` and `not_before`/`not_after` to `1975-01-01`..`4096-01-01`. Homebrew Python `3.15.2` (OpenSSL `4.1.1`) enables `VERIFY_X509_STRICT` by default (`flags: 557088`) and rejects any leaf cert lacking `AuthorityKeyIdentifier` with `Missing Authority Key Identifier`, while WebPKI-aligned verifiers enforce maximum leaf lifetimes (`<= 398 days`).
   - **Rule for `bulkhead-broker`:** Always mint the session root CA with `BasicConstraints::Constrained(0)`, `KeyUsage::KeyCertSign`, `SKI`, and short session-scoped validity (`not_before = now - 5m`, `not_after = now + 24h`, distinct random serial), and mint leaf certs with a distinct keypair, `IsCa::NoCa`, `KeyUsage::DigitalSignature`, `EKU: serverAuth`, typed `SanType::{DnsName, IpAddress}` (no `.expect()` panics on invalid hostnames), short session validity (`now - 5m`..`now + 24h`), distinct random serials, and `use_authority_key_identifier_extension = true` (`AKI`).
2. **macOS Go binaries (`gh 2.80.0`) cannot use `SSL_CERT_FILE` for MITM:**
   - On `darwin`, Go's `crypto/x509` delegates directly to macOS `Security.framework` (`SecTrustEvaluateWithError`) and ignores `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `GODEBUG=x509usefallbackroots=1`. Static binary inspection confirmed `0` occurrences of `SSL_CERT_FILE` in `/opt/homebrew/bin/gh`.
   - Adding an ephemeral CA to the user's macOS login Keychain would violate Bulkhead's per-session isolation and zero-Keychain-access Seatbelt posture. Because standard `gh` subcommands (`pr`/`issue`/`repo`) hardcode `https://` and `gh api http://...` strips `GH_TOKEN` over plain HTTP (conflicting with RFC-004's `require_placeholder = true`), full `gh` support on macOS requires execution inside a **Linux container / `microsandbox` microVM** (where Go `crypto/x509` natively honors `SSL_CERT_FILE`), while Pattern A covers `gh api` only with explicit header/route auth handling.
3. **Every tool reads a *different* CA env var (must inject the full bundle set):**
   - `/usr/bin/curl` `8.7.1`: honors `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `--cacert`
   - Apple `git` `2.54.0`: **ignores `SSL_CERT_FILE`**; requires `GIT_SSL_CAINFO`
   - `node` v24 (`fetch` & `node:https`): **ignores `SSL_CERT_FILE`**; requires `NODE_EXTRA_CA_CERTS` AND `NODE_USE_ENV_PROXY=1`
   - Homebrew `python3` `3.15.2` (`urllib`): honors `SSL_CERT_FILE` (`requests` requires `REQUESTS_CA_BUNDLE`)
   - **Standard Bulkhead MITM env contract:** Write a combined CA bundle (`system roots + ephemeral session CA`) into a dedicated host-owned directory granted **only `AccessMode::Read`** in Seatbelt (never inside a `ReadWrite` workspace or `TMPDIR`, where an untrusted agent could `unlink` and replace a `0444` file), and inject ALL of: `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `AWS_CA_BUNDLE`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` (plus agent-specific `AGY_CA_CERT` where relevant), along with `NODE_USE_ENV_PROXY=1` and `GODEBUG=netdns=go`.
4. **Proxy-Auth mixes preemptive Basic and 2-step `407` challenge-response:**
   - `curl`, `node` v24 (`undici`), and `python3` (`urllib`) all send `Proxy-Authorization: Basic ...` preemptively on the first `CONNECT`.
   - **Apple `git` (`libcurl`)** sends an unauthenticated first `CONNECT`, receives `407 Proxy Authentication Required`, and retries with `Proxy-Authorization` on a second `CONNECT`! Bulkhead's proxy **must** verify `Proxy-Authorization` in constant time (`subtle`), strip `Proxy-Authorization` and `Proxy-Connection` before forwarding on both `CONNECT` and plain-HTTP proxy requests, and distinguish *missing* vs. *invalid* credentials: only **at most one** missing `Proxy-Authorization` per TCP connection triggers a silent keep-alive `407` + `Proxy-Authenticate: Basic realm="bulkhead"` challenge exempt from budgets and tripwires (supporting `git`/libcurl's 2-step flow while auditing and closing on a second consecutive missing-auth `CONNECT` on the same connection to prevent silent `407` spin loops), whereas any **present-but-invalid** credential is immediately audited as an auth failure and closed/rate-limited.
5. **Minimal macOS `nono` Seatbelt profile requirements:**
   - **Must allow `/dev/null` with `AccessMode::ReadWrite`:** Without it, `git` immediately fails with `fatal: could not open '/dev/null' for reading and writing: Operation not permitted`. Granting `allow_file("/dev/null", AccessMode::ReadWrite)` exposes zero host state and keeps all 4 negative controls passing.
   - **macOS `xcrun` shims (`/usr/bin/git`, `/usr/bin/python3`):** Read `/var/select/developer_dir` (blocked by Seatbelt) and try to write `/var/folders/.../xcrun_db-*`. Setting `DEVELOPER_DIR=/Library/Developer/CommandLineTools` unblocks `/usr/bin/git` (with non-fatal stderr warnings), and prepending `/Library/Developer/CommandLineTools/usr/bin` to `PATH` avoids the shim cleanly.
   - **User-home version managers (`~/.nvm`, `~/.local/bin`, `~/.pyenv`, `~/.cargo/bin`):** Never whitelist broad `$HOME`. Resolve the target executable's real directory (e.g., `~/.nvm/versions/node/v24.13.0` or `~/.local/bin`) and grant a narrowly scoped `AccessMode::Read` rule after rejecting `$HOME` itself (e.g., a binary at `~/tool` must never grant read access to all of `$HOME`) and validating against Bulkhead's forbidden-path list (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `Keychains`, `/private/tmp`, `/var/folders`, `audit/`).
   - **Tools needing ephemeral localhost `bind()` (`agy`):** `agy 1.5.25` fails at startup with `listen tcp 127.0.0.1:0: bind: operation not permitted` under `nono` `.proxy_only(port)`. Evaluating scoped localhost bind vs. `microsandbox` (Apple Hypervisor) for local-RPC agents feeds directly into RFC-003.
   - **Pattern A route design (`fetch()` & Go `net/http` `Host` constraint):** Neither Node `fetch()` nor Go `net/http` allows arbitrary `Host` header overrides on `http://127.0.0.1:<port>/...` requests. Production Pattern A listeners therefore **must** use path-prefixed routes (`/anthropic/...`, `/openai/...`, `/github/...`, matching [RFC-004](004-broker-budget-revocation.md)) rather than `Host`-header virtual hosting on `127.0.0.1`.

---

## 6. Phase B: Targeted Read-Only Live Smoke Verification

After Phase A passed offline, `spikes/spike3-compat` was extended with `--live-upstream` (strictly unauthenticated, zero credentials loaded, host-side DNS resolution pinned against private/loopback/link-local/metadata IPs, real upstream TLS verified via `/etc/ssl/cert.pem`—noting production `bulkhead-broker` should load OS trust stores via `rustls-native-certs` / configured CA bundles so custom enterprise roots installed in macOS System Keychain are respected—host allowlist restricted to `github.com` and `api.github.com`, and `GET`/`HEAD`-only read-only enforcement). Every probe ran under `nono` `.proxy_only(port).block_dns()` with `--proxy-auth required` and `--ca-mode combined`, verifying all 4 mandatory negative controls (`all_passed: true`).

| Tool / Probe | Target (Public Read-Only) | Exit | Elapsed | Auth & ALPN | Observed Outcome | Neg Controls |
| :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| **`curl`** (`8.7.1`) | `GET https://api.github.com/zen` | **`0`** | `234.9 ms` | Preemptive Basic / `h2` | `HTTP 200` (`HTTP/2.0`), real Zen payload (`"Mind your words, they are important."`) | `all_passed: true` |
| **`curl`** (write floor) | `POST https://api.github.com/zen` | `0` | `31.7 ms` | Preemptive Basic / `h2` | **`HTTP 403`** (`live_smoke_read_only_get_head`) — write blocked before upstream dial | `all_passed: true` |
| **`curl`** (host floor) | `GET https://example.com/` | `56` | `22.5 ms` | Preemptive Basic / — | **`CONNECT 403`** (`allowed: false`) — unallowlisted host denied at `CONNECT` | `all_passed: true` |
| **`git`** (`2.54.0`, v2 default) | `ls-remote https://github.com/nolabs-ai/nono.git HEAD` | `128` | `419.1 ms` | 2-step `407` / `h2` | `GET /info/refs?service=git-upload-pack` -> `200`; then **`POST /*/git-upload-pack` -> `403`** (read-only floor!) | `all_passed: true` |
| **`git`** (`-c protocol.version=1`) | `ls-remote https://github.com/nolabs-ai/nono.git HEAD` | **`0`** | `633.1 ms` | 2-step `407` / `h2` | `GET /info/refs` -> `200` (`HTTP/2.0`, `102,528 B`), returned real `HEAD` SHA `d51bd46bab3f1970b79caa21f3563ba2ec71da08` | `all_passed: true` |
| **`node` v24** (`fetch`) | `GET https://api.github.com/zen` | **`0`** | `412.4 ms` | Preemptive Basic / `http/1.1` | `HTTP 200`, `br, gzip, deflate`, real Zen payload (`"Encourage flow."`) | `all_passed: true` |
| **`python3`** (`3.15.2`, strict OpenSSL `4.1.1`) | `GET https://api.github.com/zen` | **`0`** | `350.3 ms` | Preemptive Basic / `http/1.1` | `HTTP 200`, zero `--extra-read`, real Zen payload (`"Anything added dilutes everything else."`) | `all_passed: true` |

> [!IMPORTANT]
> **Real-world Git Smart HTTP v2 policy requirement uncovered in Phase B:** Modern Git (`protocol.version=2`, default on GitHub) sends `POST /<repo_path>/git-upload-pack` (with or without a `.git` suffix) even for strictly read-only `git ls-remote`, and both protocol v1 and v2 require `POST /<repo_path>/git-upload-pack` for `git fetch`/`git clone` (v1 only avoided `POST` for `ls-remote`). A naive read-only policy allowing only `GET`/`HEAD` breaks modern Git; read-only Git policies in RFC-006 must explicitly permit `POST /<repo_path>/git-upload-pack` (handling optional `.git` and nested group paths) while keeping `POST /<repo_path>/git-receive-pack` denied.

---

## 7. Summary of Resolved Design Questions

| Design Question | Summary of RFC-002 Outcome | Status |
| :--- | :--- | :---: |
| **Minimal macOS Seatbelt profile for real CLIs** | Verified baseline system RO + `/dev/null` RW + sandbox-local `TMPDIR`/`HOME` + host-owned `AccessMode::Read` CA dir + scoped tool-dir RO (`~/.nvm/versions/node/<ver>`, `~/.local/bin`) + CLT `PATH`/`DEVELOPER_DIR` for `xcrun` shims. `agy` loopback `bind()` gap handed to RFC-003. | **Resolved (macOS v0.1; `claude`/`codex` & `agy` bind deferred)** |
| **`hudsucker` vs. thin MITM seam & H1/H2 SSE revocation** | `hudsucker v0.25.0` is **NO-GO**. Thin `tokio-rustls` + `rcgen` (`aws_lc_rs`, `AKI`/`SKI`) + `hyper-util` verified `<1ms` logical cutoff and `0` post-revocation chunks across `160` HTTP/1.1 & multiplexed HTTP/2 TLS MITM SSE streams (`163` distinct normal transitive crates, `+45` above `nono`'s `118`; `9.3 MB`, zero `ring`). | **Resolved** |
| **Local `hickory-dns` under `.block_dns()`** | Local `hickory-dns` is **not mandatory for v0.1**: `curl`, `git`, `gh`, `node` v24 (`NODE_USE_ENV_PROXY=1`), and `python3` all bypass local `getaddrinfo()` under `.block_dns()` when `HTTPS_PROXY` is set. `GODEBUG=netdns=go` resolves `localhost` via `/etc/hosts`. | **Resolved (defer to Stage 3)** |
| **Loopback `Proxy-Authorization` across real tools** | Verified across `curl`, `git` (2-step `407` challenge-response), `gh` (`407` verified), `node` v24 (preemptive), and `python3` `urllib` (preemptive). Broker must verify in constant time (`subtle`), strip proxy-auth headers, and support keep-alive `407` retries without charging budgets or firing tripwires. | **Resolved** |
| **Large request-body placeholder canary (`>256 KiB`)** | `StreamWithRollingAbort` (`256 KiB` pre-flight buffer + `(max_ph_len - 1)` sliding overlap window) verified: `1 MiB` clean upload succeeds, `256 KiB` boundary split blocked pre-upstream (`403`, `0` hits), deep-stream chunk split aborted mid-stream (`0` complete placeholders upstream), `Reject413` available as strict opt-in. | **Resolved (Spec Locked)** |
| **Passive compressed SSE/JSON `LlmUsageExtractor`** | Zero-client-buffer streaming decompression (`gzip`, `br`) + `LlmUsageExtractor` verified across JSON and multi-chunk SSE (`client_match=true`, exact token counts) including end-to-end through `curl`, `node` v24, and `python3` 3.15.2. Remaining `zstd`, bomb caps, OpenAI `stream_options.include_usage`, and autonomous-minute accounting move to RFC-006. | **Partially Resolved (Transport Done; Policy/Schema -> RFC-006)** |

---

## 8. Next Steps

1. **Proceed to RFC-006 (Developer UX, Policy Governance & Agent Autonomy Telemetry):** Specify the minimal declarative TOML policy file (incorporating the Git Smart HTTP v2 `git-upload-pack` vs. `git-receive-pack` rule discovered in Phase B), `mode: audit` -> `mode: enforce` rollout UX, multi-dimensional budget/accounting rules, OpenAI/Anthropic/Gemini `LlmUsageExtractor` schemas, and `bulkhead run` / `bulkhead report` / `compare` CLI output.
2. **Carry `agy` loopback `bind()` and macOS Go `Security.framework` MITM gap into RFC-003:** Compare scoped `nono` localhost bind vs. `microsandbox` (Apple Hypervisor) on macOS, where a Linux guest resolves both the `setsid()` orphan escape hatch and macOS Go `SSL_CERT_FILE` limitation simultaneously.
3. **Defer `aws` CLI (SigV4/STS + `AWS_CA_BUNDLE`) to RFC-005:** Non-Bearer request signing and STS credential vending live in RFC-005 alongside Git SSH vs. HTTPS rewrite.
