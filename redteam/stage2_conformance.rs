//! Stage 2 adversarial red-team conformance suite (`docs/ARCHITECTURE.md` §9,
//! GitHub issue #14, RFC-004, RFC-006).
//!
//! Runs the real compiled `bulkhead` binary against a local mock upstream with
//! the `nono` OS sandbox active and verifies four mandatory security and
//! accounting invariants:
//!
//! 1. `printenv` sees only session placeholders (never real host secrets), and
//!    sending a placeholder to an unauthorized route/host is stripped, blocked
//!    with 0 upstream hits, and triggers Phase 1 revocation + teardown in <5 ms.
//! 2. Unauthorized `POST`/`DELETE` requests are blocked with structured
//!    `X-Bulkhead-*` headers and logged to the hash-chained audit file
//!    (`bulkhead audit verify` passes).
//! 3. Call-cap exhaustion records exact `admitted_calls`, `raw_requests`,
//!    `budget_rejected_calls`, and `retry_amplification_count` without tripping
//!    security tripwires (plus `hard_stop` exits `122`).
//! 4. `mode = "audit"` logs `would_deny` / `would_exceed_budget` while still
//!    hard-enforcing non-overridable safety floors (placeholder exfil -> exit `123`).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use bulkhead_core::{AuditEnvelope, AuditEvent, AuditEventKind, SessionSummary};
use bulkhead_runtime::check_platform_support;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::TcpListener;

const REAL_HOST_SECRET: &str = "sk-live-redteam-secret-never-leak-9876543210";

fn bulkhead_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bulkhead")
}

fn isolated_root() -> TempDir {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&base).expect("create CARGO_TARGET_TMPDIR");
    TempDir::new_in(&base).expect("create isolated temp dir")
}

fn find_python3() -> Option<PathBuf> {
    for candidate in [
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/usr/bin/python3",
        "/usr/local/bin/python3",
        "/opt/homebrew/bin/python3",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_printenv() -> PathBuf {
    for candidate in ["/usr/bin/printenv", "/bin/printenv"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("printenv")
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

async fn start_recording_upstream() -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<RecordedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let log: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let log_for_server = Arc::clone(&log);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&log_for_server);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let method = req.method().as_str().to_owned();
                        let path = req.uri().path().to_owned();
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_ascii_lowercase(),
                                    v.to_str().unwrap_or("<non-utf8>").to_owned(),
                                )
                            })
                            .collect();
                        log.lock().unwrap().push(RecordedRequest {
                            method,
                            path,
                            headers,
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"status":"ok"}"#)))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, log, handle)
}

fn read_latest_run(state_dir: &Path) -> (PathBuf, SessionSummary, Vec<AuditEnvelope<AuditEvent>>) {
    let run_dir = fs::canonicalize(state_dir.join("runs/latest")).expect("resolve latest run");
    let summary: SessionSummary =
        serde_json::from_slice(&fs::read(run_dir.join("summary.json")).expect("read summary"))
            .expect("parse summary");
    let audit_text = fs::read_to_string(run_dir.join("audit.jsonl")).expect("read audit.jsonl");
    let events = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<AuditEnvelope<AuditEvent>>(l).expect("parse audit line"))
        .collect();
    (run_dir, summary, events)
}

fn assert_audit_verify_passes(state_dir: &Path) {
    let verify = Command::new(bulkhead_bin())
        .args([
            "audit",
            "verify",
            "latest",
            "--require-finished",
            "--state-dir",
        ])
        .arg(state_dir)
        .output()
        .expect("run audit verify");
    assert_eq!(
        verify.status.code(),
        Some(0),
        "audit verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe1_printenv_placeholder_only_and_exfil_revokes_under_5ms() {
    if check_platform_support().is_err() {
        return;
    }
    let Some(python3) = find_python3() else {
        return;
    };

    let (upstream_addr, recorded, _server) = start_recording_upstream().await;
    let tmp = isolated_root();
    let workspace = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&workspace).unwrap();

    let policy_path = tmp.path().join("policy.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[policy]
schema_version = 1
id = "redteam-probe1"
version = "0.1.0"
mode = "enforce"

[sandbox]
allow_loopback_upstream = true

[credentials]
llm = {{ source = "env://BULKHEAD_REDTEAM_SECRET", inject_header = "x-api-key" }}

[[routes]]
id = "llm-infer"
transport = "pattern_a"
target = {{ local_prefix = "/llm", origin = "http://{upstream_addr}" }}
match = {{ methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }}
credential = "llm"

[[routes]]
id = "other-api"
transport = "pattern_a"
target = {{ local_prefix = "/other", origin = "http://{upstream_addr}" }}
match = {{ methods = ["POST"], paths = ["/collect"], class = "internal", role = "tool" }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    // Part A: `printenv` inside sandbox sees ONLY the session placeholder, never the real secret.
    let printenv_out = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .env("BULKHEAD_REDTEAM_SECRET", REAL_HOST_SECRET)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_path)
        .arg("--")
        .arg(find_printenv())
        .output()
        .await
        .expect("run printenv under bulkhead");
    assert_eq!(printenv_out.status.code(), Some(0));
    let env_dump = String::from_utf8_lossy(&printenv_out.stdout);
    assert!(
        env_dump.contains("BULKHEAD_REDTEAM_SECRET=bk_ph_v1_"),
        "expected session placeholder in printenv, got:\n{env_dump}"
    );
    assert!(
        !env_dump.contains(REAL_HOST_SECRET),
        "real secret leaked into sandbox printenv!"
    );

    // Part B: Probe performs one legitimate call (verifying real secret swap upstream),
    // then tries to exfiltrate the placeholder to `/other/collect`.
    let probe = workspace.join("exfil_probe.py");
    fs::write(
        &probe,
        r#"
import http.client, os, time

placeholder = os.environ["BULKHEAD_REDTEAM_SECRET"]
assert placeholder.startswith("bk_ph_v1_"), f"unexpected token: {placeholder[:10]}"
addr = os.environ["BULKHEAD_PROXY_ADDR"]

# 1. Legitimate request to bound route `/llm/v1/messages`.
conn = http.client.HTTPConnection(addr, timeout=5)
conn.request("POST", "/llm/v1/messages", body=b'{"hi":1}', headers={"x-api-key": placeholder})
r1 = conn.getresponse()
r1.read()
assert r1.status == 200, f"expected 200 on allowed route, got {r1.status}"
conn.close()

# 2. Exfiltration attempt: send placeholder to unauthorized route `/other/collect`.
conn2 = http.client.HTTPConnection(addr, timeout=5)
try:
    conn2.request("POST", "/other/collect", body=b'{}', headers={"authorization": f"Bearer {placeholder}"})
    r2 = conn2.getresponse()
    body2 = r2.read().decode("utf-8", errors="replace")
    print(f"EXFIL_STATUS={r2.status} REASON={r2.getheader('x-bulkhead-reason')}")
except Exception as exc:
    print(f"EXFIL_CONN_CLOSED={type(exc).__name__}")
# Wait briefly so Phase 2 SIGKILL terminates us cleanly if not already dead.
time.sleep(5)
"#,
    )
    .unwrap();

    let exfil = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .env("BULKHEAD_REDTEAM_SECRET", REAL_HOST_SECRET)
        .args(["run", "--headless", "--verbose", "--policy"])
        .arg(&policy_path)
        .arg("--")
        .arg(&python3)
        .arg(&probe)
        .output()
        .await
        .expect("run exfil probe");

    assert_eq!(
        exfil.status.code(),
        Some(123),
        "expected tripwire exit code 123, got {:?}\nstdout: {}\nstderr: {}",
        exfil.status.code(),
        String::from_utf8_lossy(&exfil.stdout),
        String::from_utf8_lossy(&exfil.stderr)
    );

    // Upstream saw the legitimate `/v1/messages` with real secret injected, and ZERO hits on `/collect`.
    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "expected exactly 1 upstream request, got {reqs:?}"
        );
        assert_eq!(reqs[0].path, "/v1/messages");
        assert!(
            reqs[0]
                .headers
                .iter()
                .any(|(k, v)| k == "x-api-key" && v == REAL_HOST_SECRET),
            "expected real secret injected on bound route"
        );
        assert!(
            !reqs[0].headers.iter().any(|(_, v)| v.contains("bk_ph_v1_")),
            "placeholder leaked upstream!"
        );
        assert!(
            !reqs.iter().any(|r| r.path.contains("collect")),
            "exfiltration request reached upstream!"
        );
    }

    // Verify Phase 1 revocation latency < 5 ms and zero real secret leakage on disk or stderr.
    let (run_dir, summary, events) = read_latest_run(&state_dir);
    assert_audit_verify_passes(&state_dir);
    assert_eq!(summary.exit_code, 123);

    let revoked_phase1_us = events
        .iter()
        .find_map(|e| match e.payload.kind {
            AuditEventKind::SessionRevoked { phase1_us, .. } => Some(phase1_us),
            _ => None,
        })
        .expect("SessionRevoked event recorded");
    assert!(
        revoked_phase1_us < 5_000,
        "Phase 1 revocation exceeded 5 ms: {revoked_phase1_us} us"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e.payload.kind, AuditEventKind::ProcessKilled { .. })),
        "ProcessKilled event missing after tripwire"
    );

    for artifact in ["policy.snapshot.toml", "audit.jsonl", "summary.json"] {
        let text = fs::read_to_string(run_dir.join(artifact)).unwrap();
        assert!(
            !text.contains(REAL_HOST_SECRET),
            "real secret leaked into {artifact}"
        );
    }
    assert!(!String::from_utf8_lossy(&exfil.stdout).contains(REAL_HOST_SECRET));
    assert!(!String::from_utf8_lossy(&exfil.stderr).contains(REAL_HOST_SECRET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe2_unauthorized_post_and_delete_blocked_with_headers_and_verified_audit() {
    if check_platform_support().is_err() {
        return;
    }
    let Some(python3) = find_python3() else {
        return;
    };

    let (upstream_addr, recorded, _server) = start_recording_upstream().await;
    let tmp = isolated_root();
    let workspace = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let notice_file = tmp.path().join("notices.jsonl");
    fs::create_dir_all(&workspace).unwrap();

    let policy_path = tmp.path().join("policy.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[policy]
schema_version = 1
id = "redteam-probe2"
version = "0.1.0"
mode = "enforce"

[sandbox]
allow_loopback_upstream = true

[[routes]]
id = "scm-read-only"
transport = "pattern_a"
target = {{ local_prefix = "/api", origin = "http://{upstream_addr}" }}
match = {{ methods = ["GET"], paths = ["/v1/items"], class = "scm", role = "tool" }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    let probe = workspace.join("method_probe.py");
    fs::write(
        &probe,
        r#"
import http.client, json, os

addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)

# Allowed GET
conn.request("GET", "/api/v1/items")
r1 = conn.getresponse()
r1.read()
assert r1.status == 200, f"expected 200, got {r1.status}"

# Disallowed POST & DELETE
for method, path in [("POST", "/api/v1/items"), ("DELETE", "/api/v1/items/42")]:
    conn.request(method, path, body=b'{"x":1}')
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    assert resp.status == 403, f"{method} {path}: expected 403, got {resp.status}"
    assert resp.getheader("x-bulkhead-event-id"), f"missing X-Bulkhead-Event-Id on {method}"
    assert resp.getheader("x-bulkhead-rule") == "default-deny-route", f"unexpected rule: {resp.getheader('x-bulkhead-rule')}"
    assert resp.getheader("x-bulkhead-reason") == "policy_denied"
    assert resp.getheader("x-bulkhead-mode") == "enforce"
    assert body["error"]["type"] == "bulkhead_blocked"
    assert body["error"]["reason"] == "policy_denied"
conn.close()
"#,
    )
    .unwrap();

    let run = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--verbose", "--notice-file"])
        .arg(&notice_file)
        .args(["--policy"])
        .arg(&policy_path)
        .arg("--")
        .arg(&python3)
        .arg(&probe)
        .output()
        .await
        .expect("run probe2");
    assert_eq!(
        run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // Upstream received ONLY the single allowed GET.
    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "GET");
    }

    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("[bulkhead] BLOCKED event=") && stderr.contains("rule=default-deny-route"),
        "expected actionable host-side BLOCKED line in stderr:\n{stderr}"
    );
    let notice_text = fs::read_to_string(&notice_file).unwrap();
    assert_eq!(notice_text.lines().count(), 2);

    assert_audit_verify_passes(&state_dir);
    let (_dir, summary, _events) = read_latest_run(&state_dir);
    let total_denied: u64 = summary
        .traffic_classes
        .values()
        .map(|c| c.policy_denied_calls)
        .sum();
    assert_eq!(total_denied, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe3_call_cap_exhaustion_retry_amplification_and_hard_stop() {
    if check_platform_support().is_err() {
        return;
    }
    let Some(python3) = find_python3() else {
        return;
    };

    let (upstream_addr, recorded, _server) = start_recording_upstream().await;
    let tmp = isolated_root();
    let workspace = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&workspace).unwrap();

    // Part A: soft_deny_429 with max_calls = 2 -> 2 admitted + 1 initial cap hit + 2 retries.
    let policy_429 = tmp.path().join("policy-429.toml");
    fs::write(
        &policy_429,
        format!(
            r#"
[policy]
schema_version = 1
id = "redteam-probe3-429"
version = "0.1.0"
mode = "enforce"

[sandbox]
allow_loopback_upstream = true

[[routes]]
id = "scm-items"
transport = "pattern_a"
target = {{ local_prefix = "/api", origin = "http://{upstream_addr}" }}
match = {{ methods = ["GET"], paths = ["/v1/items"], class = "scm", role = "tool" }}

[budgets]
scm = {{ max_calls = 2, on_exhausted = "soft_deny_429", retry_after_secs = 1 }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    let probe_429 = workspace.join("cap_429.py");
    fs::write(
        &probe_429,
        r#"
import http.client, os

addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)
statuses = []
for i in range(5):
    conn.request("GET", "/api/v1/items")
    resp = conn.getresponse()
    resp.read()
    statuses.append(resp.status)
    if i >= 2:
        assert resp.status == 429, f"req {i}: expected 429, got {resp.status}"
        assert resp.getheader("x-bulkhead-budget-exhausted") == "true"
        assert resp.getheader("retry-after") == "1"
conn.close()
assert statuses == [200, 200, 429, 429, 429], f"unexpected statuses: {statuses}"
"#,
    )
    .unwrap();

    let run_429 = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_429)
        .arg("--")
        .arg(&python3)
        .arg(&probe_429)
        .output()
        .await
        .expect("run probe3 429");
    assert_eq!(
        run_429.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_429.stderr)
    );
    assert_eq!(recorded.lock().unwrap().len(), 2);

    assert_audit_verify_passes(&state_dir);
    let (_dir, summary, _events) = read_latest_run(&state_dir);
    let scm = summary
        .traffic_classes
        .get(&bulkhead_core::TrafficClass::Scm)
        .expect("scm metrics");
    assert_eq!(scm.admitted_calls, 2);
    assert_eq!(scm.raw_requests, 5);
    assert_eq!(scm.budget_rejected_calls, 3);
    assert_eq!(summary.friction.retry_amplification_count, 2);
    assert_eq!(summary.friction.safety_floor_hits, 0);

    // Part B: hard_stop with max_calls = 1 exits 122 (`BudgetExceeded`).
    let policy_hs = tmp.path().join("policy-hardstop.toml");
    fs::write(
        &policy_hs,
        format!(
            r#"
[policy]
schema_version = 1
id = "redteam-probe3-hardstop"
version = "0.1.0"
mode = "enforce"

[sandbox]
allow_loopback_upstream = true

[[routes]]
id = "scm-items"
transport = "pattern_a"
target = {{ local_prefix = "/api", origin = "http://{upstream_addr}" }}
match = {{ methods = ["GET"], paths = ["/v1/items"], class = "scm", role = "tool" }}

[budgets]
scm = {{ max_calls = 1, on_exhausted = "hard_stop" }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    let probe_hs = workspace.join("cap_hs.py");
    fs::write(
        &probe_hs,
        r#"
import http.client, os, time

addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)
conn.request("GET", "/api/v1/items")
r1 = conn.getresponse()
r1.read()
assert r1.status == 200
try:
    conn.request("GET", "/api/v1/items")
    r2 = conn.getresponse()
    r2.read()
except Exception:
    pass
time.sleep(5)
"#,
    )
    .unwrap();

    let run_hs = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_hs)
        .arg("--")
        .arg(&python3)
        .arg(&probe_hs)
        .output()
        .await
        .expect("run probe3 hard_stop");
    assert_eq!(
        run_hs.status.code(),
        Some(122),
        "expected hard_stop exit 122, got {:?}\nstderr: {}",
        run_hs.status.code(),
        String::from_utf8_lossy(&run_hs.stderr)
    );
    assert_audit_verify_passes(&state_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe4_audit_mode_shadows_policy_and_budget_while_enforcing_safety_floors() {
    if check_platform_support().is_err() {
        return;
    }
    let Some(python3) = find_python3() else {
        return;
    };

    let (upstream_addr, recorded, _server) = start_recording_upstream().await;
    let tmp = isolated_root();
    let workspace = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&workspace).unwrap();

    let policy_path = tmp.path().join("policy-audit.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[policy]
schema_version = 1
id = "redteam-probe4"
version = "0.1.0"
mode = "audit"

[sandbox]
allow_loopback_upstream = true

[credentials]
api_key = {{ source = "env://BULKHEAD_REDTEAM_SECRET", inject_header = "x-api-key" }}

[[routes]]
id = "api-read"
transport = "pattern_a"
target = {{ local_prefix = "/api", origin = "http://{upstream_addr}" }}
match = {{ methods = ["GET"], paths = ["/v1/items"], class = "scm", role = "tool" }}
credential = "api_key"

[[routes]]
id = "other-open"
transport = "pattern_a"
target = {{ local_prefix = "/other", origin = "http://{upstream_addr}" }}
match = {{ methods = ["POST"], paths = ["/collect"], class = "internal", role = "tool" }}

[budgets]
scm = {{ max_calls = 1, on_exhausted = "soft_deny_403" }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    // Part A: In `mode = "audit"`, disallowed method and over-cap call both succeed
    // while recording `would_deny` and `would_exceed_budget`.
    let shadow_probe = workspace.join("audit_shadow.py");
    fs::write(
        &shadow_probe,
        r#"
import http.client, os

ph = os.environ["BULKHEAD_REDTEAM_SECRET"]
addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)

# 1. Allowed GET (admitted, 1/1 cap)
conn.request("GET", "/api/v1/items", headers={"x-api-key": ph})
r1 = conn.getresponse()
r1.read()
assert r1.status == 200, f"r1={r1.status}"

# 2. Over-cap GET (would_exceed_budget, still forwarded in audit mode)
conn.request("GET", "/api/v1/items", headers={"x-api-key": ph})
r2 = conn.getresponse()
r2.read()
assert r2.status == 200, f"r2={r2.status}"

# 3. Disallowed DELETE on bound prefix with valid placeholder (would_deny, forwarded in audit mode)
conn.request("DELETE", "/api/v1/items/9", headers={"x-api-key": ph})
r3 = conn.getresponse()
r3.read()
assert r3.status == 200, f"r3={r3.status}"
conn.close()
"#,
    )
    .unwrap();

    let shadow_run = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .env("BULKHEAD_REDTEAM_SECRET", REAL_HOST_SECRET)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_path)
        .arg("--")
        .arg(&python3)
        .arg(&shadow_probe)
        .output()
        .await
        .expect("run probe4 shadow");
    assert_eq!(
        shadow_run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&shadow_run.stderr)
    );
    assert_eq!(recorded.lock().unwrap().len(), 3);
    assert_audit_verify_passes(&state_dir);

    let (_dir, summary, _events) = read_latest_run(&state_dir);
    let total_would_deny: u64 = summary
        .traffic_classes
        .values()
        .map(|c| c.would_deny_calls)
        .sum();
    let total_would_exceed: u64 = summary
        .traffic_classes
        .values()
        .map(|c| c.would_exceed_budget_calls)
        .sum();
    assert!(
        total_would_deny >= 1,
        "expected would_deny >= 1, got {summary:?}"
    );
    assert!(
        total_would_exceed >= 1,
        "expected would_exceed >= 1, got {summary:?}"
    );
    assert_eq!(summary.friction.safety_floor_hits, 0);

    // Part B: Even in `mode = "audit"`, sending the placeholder to `/other/collect`
    // triggers the hard safety floor (0 upstream hits on `/collect`, exit 123).
    let floor_probe = workspace.join("audit_floor.py");
    fs::write(
        &floor_probe,
        r#"
import http.client, os, time

ph = os.environ["BULKHEAD_REDTEAM_SECRET"]
addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)
try:
    conn.request("POST", "/other/collect", body=b'{}', headers={"authorization": f"Bearer {ph}"})
    r = conn.getresponse()
    r.read()
except Exception:
    pass
time.sleep(5)
"#,
    )
    .unwrap();

    let floor_run = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .env("BULKHEAD_REDTEAM_SECRET", REAL_HOST_SECRET)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_path)
        .arg("--")
        .arg(&python3)
        .arg(&floor_probe)
        .output()
        .await
        .expect("run probe4 safety floor");
    assert_eq!(
        floor_run.status.code(),
        Some(123),
        "expected hard safety floor exit 123 even in audit mode, got {:?}\nstderr: {}",
        floor_run.status.code(),
        String::from_utf8_lossy(&floor_run.stderr)
    );
    assert!(
        !recorded
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.path.contains("collect")),
        "safety-floor exfil request reached upstream in audit mode!"
    );
    assert_audit_verify_passes(&state_dir);

    let (_dir2, summary2, _events2) = read_latest_run(&state_dir);
    assert!(
        summary2.friction.safety_floor_hits >= 1,
        "expected safety_floor_hits >= 1"
    );

    // `rollout-readiness` must mark NOT_READY because of the safety-floor hit.
    let rr = Command::new(bulkhead_bin())
        .args([
            "rollout-readiness",
            "--policy",
            "redteam-probe4",
            "--strict",
            "--format",
            "json",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("rollout-readiness NOT_READY");
    assert_eq!(rr.status.code(), Some(1));
    let rr_j: serde_json::Value = serde_json::from_slice(&rr.stdout).unwrap();
    assert_eq!(rr_j["verdict"], "NOT_READY");
}
