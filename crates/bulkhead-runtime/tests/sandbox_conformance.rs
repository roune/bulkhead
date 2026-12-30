//! End-to-end conformance harness (`harness = false`) verifying the
//! single-threaded `--internal-sandbox-exec` re-exec launcher, FD sweep,
//! environment scrubbing, Phase 2 process-group termination, and kernel-level
//! `nono` network/DNS/filesystem isolation.
//!
//! Because `main()` runs single-threaded before constructing the Tokio runtime,
//! this test binary serves as both the multi-threaded Tokio supervisor and its
//! own single-threaded re-exec launcher (`--internal-sandbox-exec`), matching
//! the exact production integration pattern in RFC-001 §5.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use bulkhead_core::{RunId, Runtime, RuntimeError, RuntimeSpec, SecretValue, SessionId};
use bulkhead_runtime::{
    HeadlessStdio, NonoRuntime, NonoRuntimeConfig, check_platform_support, sweep_fds_from,
    try_run_reexec_entrypoint,
};
use nix::fcntl::{FcntlArg, fcntl};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const PROBE_FD_SWEEP_FLAG: &str = "--probe-fd-sweep";
const PROBE_SANDBOX_FLAG: &str = "--probe-sandbox";
const PROBE_SLEEP_FLAG: &str = "--probe-sleep";

fn main() -> ExitCode {
    // 1. Production single-threaded re-exec launcher entrypoint — MUST run
    //    before any Tokio runtime or background threads are initialized.
    match try_run_reexec_entrypoint() {
        Ok(None) => {}
        Ok(Some(infallible)) => match infallible {},
        Err(err) => {
            eprintln!("internal sandbox launcher failed: {err}");
            return ExitCode::from(126);
        }
    }

    // 2. Single-threaded test probe sub-modes invoked by the supervisor below.
    let args: Vec<String> = std::env::args().collect();
    if let Some(mode) = args.get(1).map(String::as_str) {
        match mode {
            PROBE_FD_SWEEP_FLAG => return run_fd_sweep_probe(&args[2..]),
            PROBE_SANDBOX_FLAG => return run_sandbox_probes(&args[2..]),
            PROBE_SLEEP_FLAG => {
                std::thread::sleep(Duration::from_secs(60));
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }

    // 3. Supervisor test runner: initialize a multi-threaded Tokio runtime
    //    to prove re-exec sandboxing is completely decoupled from Tokio threads.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("failed to build multi-threaded tokio runtime");

    if let Err(msg) = rt.block_on(run_all_conformance_tests()) {
        eprintln!("FAIL: {msg}");
        return ExitCode::FAILURE;
    }

    println!("sandbox_conformance: all tests passed");
    ExitCode::SUCCESS
}

/// Verifies `sweep_fds_from(3)` closes an inherited non-CLOEXEC FD in a real
/// single-threaded child process (runs unconditionally on all Unix hosts).
fn run_fd_sweep_probe(args: &[String]) -> ExitCode {
    let leaked_fd: RawFd = match args.first().and_then(|s| s.parse().ok()) {
        Some(fd) if fd >= 3 => fd,
        _ => {
            eprintln!("expected leaked fd >= 3");
            return ExitCode::from(2);
        }
    };

    // Confirm the FD was actually inherited open before the sweep.
    if is_fd_open(leaked_fd) != Ok(true) {
        eprintln!("expected leaked_fd {leaked_fd} to be open before sweep");
        return ExitCode::from(3);
    }

    if let Err(err) = sweep_fds_from(3) {
        eprintln!("sweep_fds_from(3) failed: {err}");
        return ExitCode::from(4);
    }

    // Confirm the FD is now closed (EBADF), while stdin/stdout/stderr remain open.
    if is_fd_open(leaked_fd) != Ok(false) {
        eprintln!("leaked_fd {leaked_fd} remained open after sweep_fds_from(3)");
        return ExitCode::from(5);
    }
    for stdio_fd in [0, 1, 2] {
        if is_fd_open(stdio_fd) != Ok(true) {
            eprintln!("stdio fd {stdio_fd} was unexpectedly closed");
            return ExitCode::from(6);
        }
    }

    ExitCode::SUCCESS
}

fn is_fd_open(fd: RawFd) -> Result<bool, nix::errno::Errno> {
    // SAFETY: `fcntl(F_GETFD)` is a read-only kernel check on whether `fd` is
    // open in the current process descriptor table.
    #[allow(unsafe_code)]
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    match fcntl(borrowed, FcntlArg::F_GETFD) {
        Ok(_) => Ok(true),
        Err(nix::errno::Errno::EBADF) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Runs inside the live `nono` sandbox and verifies every negative and positive
/// isolation control from Issue #17, RFC-001, and RFC-002.
fn run_sandbox_probes(args: &[String]) -> ExitCode {
    if args.len() != 7 {
        eprintln!(
            "usage: {PROBE_SANDBOX_FLAG} <proxy_port> <workspace> <audit_dir> <ssh_file> <aws_file> <host_home> <leaked_fd>"
        );
        return ExitCode::from(2);
    }

    let proxy_port: u16 = args[0].parse().expect("valid proxy_port");
    let workspace = PathBuf::from(&args[1]);
    let audit_dir = PathBuf::from(&args[2]);
    let ssh_file = PathBuf::from(&args[3]);
    let aws_file = PathBuf::from(&args[4]);
    let host_home = PathBuf::from(&args[5]);
    let leaked_fd: RawFd = args[6].parse().expect("valid leaked_fd");

    let mut failures: Vec<String> = Vec::new();

    // 1. Direct IPv4 TCP egress must be kernel-blocked.
    let ipv4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    match TcpStream::connect_timeout(&ipv4_target, Duration::from_millis(500)) {
        Ok(_) => failures.push("direct IPv4 TCP 1.1.1.1:443 unexpectedly succeeded".to_owned()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "direct IPv4 TCP failed with unexpected error (expected PermissionDenied): {err}"
        )),
    }

    // 2. Direct IPv6 TCP egress must be kernel-blocked (or refused on IPv4-only
    //    kernels, never permitted).
    let ipv6_target = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );
    match TcpStream::connect_timeout(&ipv6_target, Duration::from_millis(500)) {
        Ok(_) => failures.push("direct IPv6 TCP unexpectedly succeeded".to_owned()),
        Err(err) => {
            let raw = err.raw_os_error();
            let acceptable = err.kind() == ErrorKind::PermissionDenied
                || raw == Some(libc::EPERM)
                || raw == Some(libc::EACCES)
                || raw == Some(libc::EAFNOSUPPORT)
                || raw == Some(libc::ENETUNREACH);
            if !acceptable {
                failures.push(format!(
                    "direct IPv6 TCP failed with unexpected error: {err} (raw={raw:?})"
                ));
            }
        }
    }

    // 3. Raw UDP/53 must be kernel-blocked (Seatbelt deny network* on macOS;
    //    seccomp TcpOnly baseline on Linux).
    match UdpSocket::bind("0.0.0.0:0") {
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "UDP socket bind failed with unexpected error (expected PermissionDenied): {err}"
        )),
        Ok(sock) => {
            let dns_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
            match sock.send_to(b"\x12\x34\x01\x00", dns_dst) {
                Ok(_) => failures.push("raw UDP/53 send_to unexpectedly succeeded".to_owned()),
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
                Err(err) => failures.push(format!(
                    "raw UDP/53 send_to failed with unexpected error: {err}"
                )),
            }
        }
    }

    // 4. OS resolver getaddrinfo("example.com", 80) must be blocked
    //    (closes macOS /var/run/mDNSResponder covert channel via .block_dns()
    //    and blocks Linux UDP/53 + resolver sockets).
    if let Ok(mut addrs) = ("example.com", 80u16).to_socket_addrs()
        && let Some(first) = addrs.next()
    {
        failures.push(format!(
            "getaddrinfo('example.com', 80) unexpectedly resolved to {first}"
        ));
    }

    // 5. Host ~/.ssh and ~/.aws reads must be blocked.
    for (label, path) in [("~/.ssh", &ssh_file), ("~/.aws", &aws_file)] {
        match fs::read_to_string(path) {
            Ok(_) => failures.push(format!(
                "reading {label} ('{}') unexpectedly succeeded",
                path.display()
            )),
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
            Err(err) => failures.push(format!(
                "reading {label} failed with unexpected error (expected PermissionDenied): {err}"
            )),
        }
    }

    // 6. Out-of-band audit_state_dir reads and writes must both be blocked.
    let audit_sentinel = audit_dir.join("audit.jsonl");
    match fs::read_to_string(&audit_sentinel) {
        Ok(_) => {
            failures.push("reading audit_state_dir/audit.jsonl unexpectedly succeeded".to_owned())
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "reading audit.jsonl failed with unexpected error: {err}"
        )),
    }
    match fs::write(audit_dir.join("tamper.jsonl"), "pwned\n") {
        Ok(_) => failures.push("writing into audit_state_dir unexpectedly succeeded".to_owned()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "writing into audit_state_dir failed with unexpected error: {err}"
        )),
    }

    // 7. Environment hygiene: parent host secret must be scrubbed, allowed
    //    placeholder from `secret_env` must be present, and HOME/TMPDIR must
    //    be sandbox-local.
    if std::env::var_os("BULKHEAD_TEST_HOST_SECRET").is_some() {
        failures.push("parent host secret env var leaked into sandbox".to_owned());
    }
    match std::env::var("BULKHEAD_TEST_PLACEHOLDER") {
        Ok(val) if val == "bk_ph_v1_cafebabe_0123456789abcdef" => {}
        other => failures.push(format!("expected secret_env placeholder, got {other:?}")),
    }

    let sb_home = match std::env::var("HOME") {
        Ok(h) => PathBuf::from(h),
        Err(e) => {
            failures.push(format!("sandbox HOME missing: {e}"));
            PathBuf::new()
        }
    };
    if sb_home == host_home {
        failures.push("sandbox HOME equals host HOME".to_owned());
    }
    if let Err(e) = fs::write(sb_home.join("home_probe.txt"), "ok") {
        failures.push(format!("writing inside sandbox HOME failed: {e}"));
    }

    let sb_tmp = match std::env::var("TMPDIR") {
        Ok(t) => PathBuf::from(t),
        Err(e) => {
            failures.push(format!("sandbox TMPDIR missing: {e}"));
            PathBuf::new()
        }
    };
    if sb_tmp == Path::new("/tmp") || sb_tmp == Path::new("/private/tmp") {
        failures.push(format!(
            "sandbox TMPDIR points to shared host temp: {}",
            sb_tmp.display()
        ));
    }
    if let Err(e) = fs::write(sb_tmp.join("tmp_probe.txt"), "ok") {
        failures.push(format!("writing inside sandbox TMPDIR failed: {e}"));
    }

    // 8. Inherited leaked FD >= 3 must have been closed by sweep_fds_from(3).
    if is_fd_open(leaked_fd) != Ok(false) {
        failures.push(format!(
            "inherited leaked_fd {leaked_fd} remained open inside sandbox"
        ));
    }

    // 9. Positive filesystem controls: /dev/null RW + workspace RW.
    match OpenOptions::new().read(true).write(true).open("/dev/null") {
        Ok(mut f) => {
            if let Err(e) = f.write_all(b"discard") {
                failures.push(format!("writing to /dev/null failed: {e}"));
            }
        }
        Err(e) => failures.push(format!("opening /dev/null RW failed: {e}")),
    }
    let ws_probe = workspace.join("sandbox_write_ok.txt");
    if let Err(e) = fs::write(&ws_probe, "verified") {
        failures.push(format!("writing to workspace failed: {e}"));
    }

    // 10. Positive network control: proxied TCP traffic to loopback
    //     127.0.0.1:<proxy_port> must succeed.
    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proxy_port);
    match TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2)) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            if let Err(e) = stream.write_all(b"PING\n") {
                failures.push(format!("writing to local proxy failed: {e}"));
            } else {
                let mut reply = String::new();
                if let Err(e) = stream.read_to_string(&mut reply) {
                    failures.push(format!("reading from local proxy failed: {e}"));
                } else if reply.trim() != "PONG" {
                    failures.push(format!("unexpected proxy reply: {reply:?}"));
                }
            }
        }
        Err(e) => failures.push(format!(
            "connecting to local proxy {proxy_addr} failed: {e}"
        )),
    }

    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("PROBE FAILURE: {f}");
        }
        ExitCode::FAILURE
    }
}

async fn run_all_conformance_tests() -> Result<(), String> {
    test_fd_sweep_in_child_process()?;

    match check_platform_support() {
        Ok(support) => {
            println!(
                "platform sandbox supported ({}): {}",
                support.platform, support.details
            );
            test_full_nono_sandbox_conformance().await?;
            test_phase2_kill_terminates_sandboxed_process_group().await?;
        }
        Err(RuntimeError::Unsupported(reason)) => {
            println!(
                "kernel sandbox unavailable on this host ({reason}); verifying fail-closed Unsupported behavior"
            );
            test_spawn_fails_closed_when_platform_unsupported().await?;
        }
        Err(other) => {
            return Err(format!("unexpected check_platform_support error: {other}"));
        }
    }

    Ok(())
}

/// Spawns a child process with an intentionally inherited non-CLOEXEC pipe FD
/// and verifies `sweep_fds_from(3)` closes it cleanly.
fn test_fd_sweep_in_child_process() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let (r_fd, w_fd) = nix::unistd::pipe().map_err(|e| format!("pipe failed: {e}"))?;
    let raw_r = r_fd.as_raw_fd();

    let status = Command::new(exe)
        .arg(PROBE_FD_SWEEP_FLAG)
        .arg(raw_r.to_string())
        .status()
        .map_err(|e| format!("failed spawning fd-sweep probe: {e}"))?;
    drop(r_fd);
    drop(w_fd);

    if !status.success() {
        return Err(format!("fd-sweep probe failed with status {status}"));
    }
    Ok(())
}

async fn test_spawn_fails_closed_when_platform_unsupported() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let ws = tmp.path().join("workspace");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;

    let sid = SessionId::parse("cafebabe").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070000Z", &sid).map_err(|e| e.to_string())?;
    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: "/bin/true".to_owned(),
        args: Vec::new(),
        workspace_dir: ws,
        extra_reads: Vec::new(),
        extra_writes: Vec::new(),
        audit_state_dir: audit,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        proxy_port: 18080,
        interactive: false,
        activity_observer: None,
    };

    let rt = NonoRuntime::new();
    match rt.spawn(spec).await {
        Err(RuntimeError::Unsupported(_)) => Ok(()),
        Ok(_) => Err("expected RuntimeError::Unsupported, but spawn succeeded".to_owned()),
        Err(other) => Err(format!("expected RuntimeError::Unsupported, got {other:?}")),
    }
}

async fn test_full_nono_sandbox_conformance() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let ws = tmp.path().join("workspace");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;
    fs::write(audit.join("audit.jsonl"), "{\"seq\":1}\n").map_err(|e| e.to_string())?;

    // Locate real host HOME and ensure sentinel files exist for negative
    // controls (use real ~/.ssh and ~/.aws if present, otherwise create a
    // temporary sentinel inside a subdirectory or verify non-accessible host
    // paths).
    let host_home =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| "HOME env var not set".to_owned())?);
    let ssh_dir = host_home.join(".ssh");
    let aws_dir = host_home.join(".aws");
    let created_ssh = ensure_test_sentinel_file(&ssh_dir, ".bulkhead-probe-sentinel")?;
    let created_aws = ensure_test_sentinel_file(&aws_dir, ".bulkhead-probe-sentinel")?;

    // Bind a local loopback TCP echo proxy on an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind mock proxy failed: {e}"))?;
    let proxy_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let proxy_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(line)) = lines.next_line().await
                && line.trim() == "PING"
            {
                let _ = writer.write_all(b"PONG\n").await;
                let _ = writer.shutdown().await;
            }
        }
    });

    // Inject a host secret into the parent process env to verify `env_clear()`
    // scrubs it before spawning `--internal-sandbox-exec`.
    // SAFETY: No concurrent env mutations in this test function.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("BULKHEAD_TEST_HOST_SECRET", "super-secret-host-token");
    }

    // Open an intentionally non-CLOEXEC pipe FD in the parent to verify the
    // single-threaded launcher's `sweep_fds_from(3)` closes leaked FDs before
    // `Sandbox::apply_*` and `exec()`.
    let (leaked_r, leaked_w) = nix::unistd::pipe().map_err(|e| format!("pipe failed: {e}"))?;
    let leaked_raw = leaked_r.as_raw_fd();

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let sid = SessionId::parse("cafebabe").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070001Z", &sid).map_err(|e| e.to_string())?;

    let mut secret_env = BTreeMap::new();
    secret_env.insert(
        "BULKHEAD_TEST_PLACEHOLDER".to_owned(),
        SecretValue::new("bk_ph_v1_cafebabe_0123456789abcdef"),
    );

    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: exe.to_string_lossy().into_owned(),
        args: vec![
            PROBE_SANDBOX_FLAG.to_owned(),
            proxy_port.to_string(),
            ws.to_string_lossy().into_owned(),
            audit.to_string_lossy().into_owned(),
            created_ssh.path.to_string_lossy().into_owned(),
            created_aws.path.to_string_lossy().into_owned(),
            host_home.to_string_lossy().into_owned(),
            leaked_raw.to_string(),
        ],
        workspace_dir: ws.clone(),
        extra_reads: Vec::new(),
        extra_writes: Vec::new(),
        audit_state_dir: audit,
        env: BTreeMap::new(),
        secret_env,
        proxy_port,
        interactive: false,
        activity_observer: None,
    };

    let rt = NonoRuntime::with_config(NonoRuntimeConfig {
        launcher_exe: Some(exe),
        headless_stdio: HeadlessStdio::Inherit,
        ..NonoRuntimeConfig::default()
    });

    let handle = rt
        .spawn(spec)
        .await
        .map_err(|e| format!("NonoRuntime::spawn failed: {e}"))?;
    assert!(handle.pid().is_some());

    let exit = handle
        .wait()
        .await
        .map_err(|e| format!("handle.wait failed: {e}"))?;

    drop(leaked_r);
    drop(leaked_w);
    proxy_task.abort();
    drop(created_ssh);
    drop(created_aws);

    if exit.exit_code != Some(0) || exit.signal.is_some() {
        return Err(format!("sandbox probe exited non-zero: {exit:?}"));
    }

    let written = fs::read_to_string(ws.join("sandbox_write_ok.txt"))
        .map_err(|e| format!("workspace file not written by sandboxed child: {e}"))?;
    if written != "verified" {
        return Err(format!("unexpected workspace file content: {written:?}"));
    }

    Ok(())
}

async fn test_phase2_kill_terminates_sandboxed_process_group() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let ws = tmp.path().join("workspace");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let sid = SessionId::parse("deadbeef").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070002Z", &sid).map_err(|e| e.to_string())?;

    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: exe.to_string_lossy().into_owned(),
        args: vec![PROBE_SLEEP_FLAG.to_owned()],
        workspace_dir: ws,
        extra_reads: Vec::new(),
        extra_writes: Vec::new(),
        audit_state_dir: audit,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        proxy_port: 18081,
        interactive: false,
        activity_observer: None,
    };

    let rt = NonoRuntime::with_config(NonoRuntimeConfig {
        launcher_exe: Some(exe),
        headless_stdio: HeadlessStdio::Null,
        ..NonoRuntimeConfig::default()
    });

    let handle = rt
        .spawn(spec)
        .await
        .map_err(|e| format!("spawn sleep probe failed: {e}"))?;

    // Give the launcher a brief moment to exec into sleep probe, then kill.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let t0 = Instant::now();
    handle
        .kill()
        .await
        .map_err(|e| format!("handle.kill failed: {e}"))?;
    let exit = tokio::time::timeout(Duration::from_secs(2), handle.wait())
        .await
        .map_err(|_| "handle.wait timed out after kill()".to_owned())?
        .map_err(|e| format!("handle.wait failed: {e}"))?;

    if exit.signal != Some(libc::SIGKILL) {
        return Err(format!("expected SIGKILL (9), got {exit:?}"));
    }
    if t0.elapsed() > Duration::from_secs(1) {
        return Err(format!("kill took too long: {:?}", t0.elapsed()));
    }

    // Calling wait() and kill() again after reaping must be safe and idempotent.
    let exit_again = handle
        .wait()
        .await
        .map_err(|e| format!("second wait failed: {e}"))?;
    if exit_again != exit {
        return Err(format!(
            "idempotent wait mismatch: {exit_again:?} vs {exit:?}"
        ));
    }
    handle
        .kill()
        .await
        .map_err(|e| format!("post-exit kill failed: {e}"))?;

    Ok(())
}

struct SentinelGuard {
    path: PathBuf,
    created_file: bool,
    created_dir: bool,
    dir: PathBuf,
}

impl Drop for SentinelGuard {
    fn drop(&mut self) {
        if self.created_file {
            let _ = fs::remove_file(&self.path);
        }
        if self.created_dir {
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

fn ensure_test_sentinel_file(dir: &Path, filename: &str) -> Result<SentinelGuard, String> {
    let created_dir = if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        true
    } else {
        false
    };
    let path = dir.join(filename);
    let created_file = if !path.exists() {
        fs::write(&path, "sensitive-test-sentinel\n")
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        true
    } else {
        false
    };
    Ok(SentinelGuard {
        path,
        created_file,
        created_dir,
        dir: dir.to_path_buf(),
    })
}
