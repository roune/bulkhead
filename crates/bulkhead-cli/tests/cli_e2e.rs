//! Compiled-binary end-to-end integration tests for `bulkhead` CLI commands:
//! `run`, `policy check`, `policy diff`, `audit verify`, `report`, `compare`,
//! and `rollout-readiness` (RFC-006 §7–8).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use bulkhead_runtime::check_platform_support;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn bulkhead_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bulkhead")
}

/// Creates a TempDir outside `/tmp` and `/var/folders` (under Cargo's
/// `CARGO_TARGET_TMPDIR`) so `audit.state_dir` passes RFC-006 disjointness
/// checks on macOS and Linux.
fn isolated_root() -> TempDir {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&base).expect("create CARGO_TARGET_TMPDIR");
    TempDir::new_in(&base).expect("create isolated temp dir")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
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

async fn start_mock_upstream() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    if path == "/v1/messages" {
                        let body = serde_json::json!({
                            "id": "msg_01",
                            "type": "message",
                            "model": "claude-sonnet-4-5",
                            "usage": {
                                "input_tokens": 120,
                                "output_tokens": 45,
                                "cache_read_input_tokens": 20,
                                "cache_creation_input_tokens": 10
                            }
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body.to_string())))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    } else {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (addr, handle)
}

#[test]
fn policy_check_validates_example_and_rejects_bad_policies() {
    let example = repo_root().join("examples/bulkhead.toml");
    let ok = Command::new(bulkhead_bin())
        .args(["policy", "check", "--format", "json"])
        .arg(&example)
        .output()
        .expect("run policy check");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).expect("valid json");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["policy_id"], "eng-dev-minimal");
    assert_eq!(parsed["mode"], "audit");
    assert!(
        parsed["policy_digest"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(
        parsed["structural_digest"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );

    // Unknown field rejected (exit 1).
    let tmp = isolated_root();
    let bad_path = tmp.path().join("bad.toml");
    fs::write(
        &bad_path,
        r#"
[policy]
schema_version = 1
id = "bad-policy"
version = "0.1.0"
unknown_key = true
"#,
    )
    .unwrap();
    let bad = Command::new(bulkhead_bin())
        .args(["policy", "check", "--format", "json"])
        .arg(&bad_path)
        .output()
        .expect("run policy check on bad toml");
    assert_eq!(bad.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);

    // Safety-floor metadata host rejected (exit 1).
    let ssrf_path = tmp.path().join("ssrf.toml");
    fs::write(
        &ssrf_path,
        r#"
[policy]
schema_version = 1
id = "ssrf-policy"
version = "0.1.0"

[[routes]]
id = "meta"
transport = "pattern_b"
target = { host = "169.254.169.254" }
match = { methods = ["GET"], paths = ["/**"], class = "cloud" }
"#,
    )
    .unwrap();
    let ssrf = Command::new(bulkhead_bin())
        .args(["policy", "check"])
        .arg(&ssrf_path)
        .output()
        .expect("run policy check on metadata policy");
    assert_eq!(ssrf.status.code(), Some(1));

    // Missing file exits 120.
    let missing = Command::new(bulkhead_bin())
        .args(["policy", "check"])
        .arg(tmp.path().join("nonexistent.toml"))
        .output()
        .expect("run policy check on missing file");
    assert_eq!(missing.status.code(), Some(120));
}

#[test]
fn policy_diff_detects_clean_mode_promotion_and_semantic_deltas() {
    let tmp = isolated_root();
    let audit_toml = tmp.path().join("audit.toml");
    let enforce_toml = tmp.path().join("enforce.toml");
    let widened_toml = tmp.path().join("widened.toml");

    let base = |mode: &str, max_calls: u64, extra_route: &str| {
        format!(
            r#"
[policy]
schema_version = 1
id = "team-dev"
version = "0.1.0"
mode = "{mode}"

[[routes]]
id = "llm-main"
transport = "pattern_a"
target = {{ local_prefix = "/anthropic", origin = "https://api.anthropic.com" }}
match = {{ methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }}
usage_format = "anthropic_messages"
{extra_route}

[budgets]
llm = {{ max_calls = {max_calls}, on_exhausted = "soft_deny_403" }}
"#
        )
    };

    fs::write(&audit_toml, base("audit", 10, "")).unwrap();
    fs::write(&enforce_toml, base("enforce", 10, "")).unwrap();
    fs::write(
        &widened_toml,
        base(
            "enforce",
            50,
            r#"
[[routes]]
id = "scm-read"
transport = "pattern_b"
target = { host = "github.com" }
match = { methods = ["GET"], paths = ["/org/*/info/refs"], class = "scm", role = "tool" }
"#,
        ),
    )
    .unwrap();

    // 1. Clean audit -> enforce promotion: identical structural_digest.
    let promo = Command::new(bulkhead_bin())
        .args(["policy", "diff", "--format", "json"])
        .arg(&audit_toml)
        .arg(&enforce_toml)
        .output()
        .expect("policy diff promotion");
    assert_eq!(promo.status.code(), Some(0));
    let pj: Value = serde_json::from_slice(&promo.stdout).unwrap();
    assert_eq!(pj["structural_digest_match"], true);
    assert_eq!(pj["policy_digest_match"], false);
    assert_eq!(pj["clean_mode_promotion"], true);
    assert_eq!(pj["changes"][0]["target"], "policy.mode");
    assert_eq!(pj["changes"][0]["direction"], "narrowing");

    // 2. Widening changes: added route + raised call cap.
    let wide = Command::new(bulkhead_bin())
        .args(["policy", "diff", "--format", "json"])
        .arg(&enforce_toml)
        .arg(&widened_toml)
        .output()
        .expect("policy diff widening");
    assert_eq!(wide.status.code(), Some(0));
    let wj: Value = serde_json::from_slice(&wide.stdout).unwrap();
    assert_eq!(wj["structural_digest_match"], false);
    assert_eq!(wj["clean_mode_promotion"], false);
    let changes = wj["changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["target"] == "route:scm-read" && c["direction"] == "widening")
    );
    assert!(
        changes
            .iter()
            .any(|c| c["target"] == "budget:llm.max_calls" && c["direction"] == "widening")
    );
}

#[test]
fn run_exit_codes_stdout_transparency_and_audit_verify() {
    if check_platform_support().is_err() {
        return;
    }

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
id = "cli-e2e"
version = "0.1.0"
mode = "enforce"

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        ),
    )
    .unwrap();

    // 1. Clean run: zero stdout pollution, exit 0, verified audit chain.
    let out = Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--verbose", "--policy"])
        .arg(&policy_path)
        .args(["--", "/bin/sh", "-c", "printf '{\"ok\":true}\\n'"])
        .output()
        .expect("run clean command");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"{\"ok\":true}\n");
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.contains("[bulkhead] --- summary"),
        "{stderr_str}"
    );
    assert!(stderr_str.contains("chain=ok"), "{stderr_str}");

    // Verify audit chain via CLI (`audit verify latest --require-finished`).
    let verify_ok = Command::new(bulkhead_bin())
        .args([
            "audit",
            "verify",
            "latest",
            "--require-finished",
            "--format",
            "json",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("audit verify");
    assert_eq!(
        verify_ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let vj: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["session_finished"], true);

    // 2. Agent non-zero exit pass-through (42).
    let agent_err = Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_path)
        .args(["--", "/bin/sh", "-c", "exit 42"])
        .output()
        .expect("run agent exit 42");
    assert_eq!(agent_err.status.code(), Some(42));

    // 3. Invalid policy exits 120.
    let bad_policy = tmp.path().join("invalid.toml");
    fs::write(&bad_policy, "not valid toml = [").unwrap();
    let cfg_err = Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--policy"])
        .arg(&bad_policy)
        .args(["--", "/bin/sh", "-c", "true"])
        .output()
        .expect("run invalid policy");
    assert_eq!(cfg_err.status.code(), Some(120));

    // 4. Overlapping state_dir == workspace exits 120.
    let overlap_policy = tmp.path().join("overlap.toml");
    fs::write(
        &overlap_policy,
        format!(
            r#"
[policy]
schema_version = 1
id = "overlap"
version = "0.1.0"
mode = "enforce"

[audit]
state_dir = "{}"
"#,
            workspace.display()
        ),
    )
    .unwrap();
    let overlap = Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--policy"])
        .arg(&overlap_policy)
        .args(["--", "/bin/sh", "-c", "true"])
        .output()
        .expect("run overlapping state_dir");
    assert_eq!(overlap.status.code(), Some(120));

    // 5. External wall-clock timeout exits 124.
    let timed_out = Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--quiet", "--timeout", "1", "--policy"])
        .arg(&policy_path)
        .args(["--", "/bin/sleep", "10"])
        .output()
        .expect("run timeout");
    assert_eq!(timed_out.status.code(), Some(124));

    // 6. Tampering 1 byte in audit.jsonl fails `audit verify` (exit 1).
    let latest_dir = fs::canonicalize(state_dir.join("runs/latest")).unwrap();
    let audit_path = latest_dir.join("audit.jsonl");
    let mut raw = fs::read(&audit_path).unwrap();
    let pos = raw.iter().position(|&b| b == b'0').unwrap_or(10);
    raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' };
    fs::write(&audit_path, raw).unwrap();

    let verify_bad = Command::new(bulkhead_bin())
        .args(["audit", "verify", "--format", "json"])
        .arg(&audit_path)
        .output()
        .expect("audit verify tampered");
    assert_eq!(verify_bad.status.code(), Some(1));
    let vbj: Value = serde_json::from_slice(&verify_bad.stdout).unwrap();
    assert_eq!(vbj["verified"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_reconstruction_compare_and_rollout_readiness_end_to_end() {
    if check_platform_support().is_err() {
        return;
    }
    let Some(python3) = find_python3() else {
        return;
    };

    let (upstream_addr, _server) = start_mock_upstream().await;
    let tmp = isolated_root();
    let workspace = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&workspace).unwrap();

    let policy_audit = tmp.path().join("policy-audit.toml");
    let policy_enforce = tmp.path().join("policy-enforce.toml");
    let make_policy = |mode: &str, version: &str| {
        format!(
            r#"
[policy]
schema_version = 1
id = "gov-e2e"
version = "{version}"
mode = "{mode}"

[sandbox]
allow_loopback_upstream = true

[[routes]]
id = "llm-messages"
transport = "pattern_a"
target = {{ local_prefix = "/anthropic", origin = "http://{upstream_addr}" }}
match = {{ methods = ["POST"], paths = ["/v1/messages"], class = "llm", role = "inference" }}
usage_format = "anthropic_messages"

[budgets]
llm = {{ max_calls = 10, on_exhausted = "soft_deny_403" }}

[audit]
state_dir = "{}"
failure_mode = "fail_closed"
"#,
            state_dir.display()
        )
    };
    fs::write(&policy_audit, make_policy("audit", "1.0.0")).unwrap();
    fs::write(&policy_enforce, make_policy("enforce", "1.0.0")).unwrap();

    // Probe script issuing one allowed POST /anthropic/v1/messages and an optional disallowed DELETE.
    let probe_script = workspace.join("probe.py");
    fs::write(
        &probe_script,
        r#"
import http.client, os, sys
addr = os.environ["BULKHEAD_PROXY_ADDR"]
conn = http.client.HTTPConnection(addr, timeout=5)
conn.request("POST", "/anthropic/v1/messages", body=b'{"messages":[]}', headers={"content-type": "application/json"})
resp = conn.getresponse()
resp.read()
assert resp.status == 200, f"expected 200, got {resp.status}"
if len(sys.argv) > 1 and sys.argv[1] == "trigger_deny":
    conn.request("DELETE", "/anthropic/v1/forbidden")
    resp2 = conn.getresponse()
    resp2.read()
conn.close()
"#,
    )
    .unwrap();

    // Run 1: clean shadow run (`mode = "audit"`).
    let r1 = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args([
            "run",
            "--headless",
            "--quiet",
            "--experiment-id",
            "exp-1",
            "--experiment-arm",
            "baseline",
            "--policy",
        ])
        .arg(&policy_audit)
        .arg("--")
        .arg(&python3)
        .arg(&probe_script)
        .output()
        .await
        .expect("run 1");
    assert_eq!(
        r1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&r1.stderr)
    );

    // Rollout readiness on clean shadow run -> READY (exit 0 under --strict).
    let ready = Command::new(bulkhead_bin())
        .args([
            "rollout-readiness",
            "--policy",
            "gov-e2e",
            "--version",
            "1.0.0",
            "--strict",
            "--format",
            "json",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("rollout-readiness READY");
    assert_eq!(ready.status.code(), Some(0));
    let ready_j: Value = serde_json::from_slice(&ready.stdout).unwrap();
    assert_eq!(ready_j["verdict"], "READY");
    assert_eq!(ready_j["shadow_runs"], 1);
    assert_eq!(ready_j["verified_runs"], 1);

    // Run 2: shadow run with would_deny -> rollout-readiness becomes REVIEW (exit 1 under --strict).
    let r2 = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args(["run", "--headless", "--quiet", "--policy"])
        .arg(&policy_audit)
        .arg("--")
        .arg(&python3)
        .arg(&probe_script)
        .arg("trigger_deny")
        .output()
        .await
        .expect("run 2");
    assert_eq!(r2.status.code(), Some(0));

    let review = Command::new(bulkhead_bin())
        .args([
            "rollout-readiness",
            "--policy",
            "gov-e2e",
            "--strict",
            "--format",
            "json",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("rollout-readiness REVIEW");
    assert_eq!(review.status.code(), Some(1));
    let review_j: Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(review_j["verdict"], "REVIEW");
    assert_eq!(review_j["would_deny_runs"], 1);

    // Run 3: enforce arm with denial for `bulkhead compare`.
    let r3 = tokio::process::Command::new(bulkhead_bin())
        .current_dir(&workspace)
        .args([
            "run",
            "--headless",
            "--quiet",
            "--experiment-id",
            "exp-1",
            "--experiment-arm",
            "candidate",
            "--policy",
        ])
        .arg(&policy_enforce)
        .arg("--")
        .arg(&python3)
        .arg(&probe_script)
        .arg("trigger_deny")
        .output()
        .await
        .expect("run 3");
    assert_eq!(r3.status.code(), Some(0));

    // Verify `bulkhead report latest` normal mode.
    let rep = Command::new(bulkhead_bin())
        .args(["report", "latest", "--format", "json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("report latest");
    assert_eq!(rep.status.code(), Some(0));
    let rep_j: Value = serde_json::from_slice(&rep.stdout).unwrap();
    assert_eq!(rep_j["integrity"]["reconstructed"], false);
    assert_eq!(rep_j["llm"]["input_tokens"], 150); // 120 + 20 + 10 canonical inclusive
    assert_eq!(rep_j["llm"]["output_tokens"], 45);
    assert_eq!(rep_j["models_observed"][0], "claude-sonnet-4-5");

    // Simulate crash by removing summary.json and verifying offline reconstruction.
    let latest_dir = fs::canonicalize(state_dir.join("runs/latest")).unwrap();
    fs::remove_file(latest_dir.join("summary.json")).unwrap();
    let recon = Command::new(bulkhead_bin())
        .args(["report", "latest", "--format", "json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("report reconstructed");
    assert_eq!(recon.status.code(), Some(0));
    let recon_j: Value = serde_json::from_slice(&recon.stdout).unwrap();
    assert_eq!(recon_j["integrity"]["reconstructed"], true);
    assert_eq!(recon_j["integrity"]["chain_verified"], true);
    assert_eq!(recon_j["llm"]["input_tokens"], 150);
    assert_eq!(recon_j["llm"]["output_tokens"], 45);

    // Verify `bulkhead compare --baseline ... --candidate ...`.
    let cmp = Command::new(bulkhead_bin())
        .args([
            "compare",
            "--baseline",
            "exp:exp-1,arm:baseline",
            "--candidate",
            "exp:exp-1,arm:candidate",
            "--format",
            "json",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("compare arms");
    assert_eq!(
        cmp.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cmp.stderr)
    );
    let cmp_j: Value = serde_json::from_slice(&cmp.stdout).unwrap();
    assert_eq!(cmp_j["baseline"]["runs"], 1);
    assert_eq!(cmp_j["candidate"]["runs"], 1);
    assert_eq!(cmp_j["baseline"]["policy_denied_median"], 0.0);
    assert_eq!(cmp_j["candidate"]["policy_denied_median"], 1.0);
}
