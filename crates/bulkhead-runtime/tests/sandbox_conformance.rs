//! End-to-end conformance harness (`harness = false`) verifying the
//! single-threaded `--internal-sandbox-exec` re-exec launcher, FD sweep,
//! environment scrubbing, Phase 2 process-group descendant termination,
//! interactive PTY `/dev/tty` lifecycle, and kernel-level `nono`
//! network/DNS/AF_UNIX/filesystem isolation.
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
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use bulkhead_core::{
    RunId, Runtime, RuntimeError, RuntimeSpec, SandboxHandle, SecretValue, SessionId,
};
use bulkhead_runtime::{
    HeadlessStdio, NonoRuntime, NonoRuntimeConfig, check_platform_support, sweep_fds_from,
    try_run_reexec_entrypoint,
};
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const PROBE_FD_SWEEP_FLAG: &str = "--probe-fd-sweep";
const PROBE_SANDBOX_FLAG: &str = "--probe-sandbox";
const PROBE_SLEEP_TREE_FLAG: &str = "--probe-sleep-tree";
const PROBE_SLEEP_LEAF_FLAG: &str = "--probe-sleep-leaf";
const PROBE_INTERACTIVE_TTY_FLAG: &str = "--probe-interactive-tty";

const HOST_SECRET_ENV_KEY: &str = "BULKHEAD_TEST_HOST_SECRET";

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
            PROBE_SLEEP_TREE_FLAG => return run_sleep_tree_probe(&args[2..]),
            PROBE_SLEEP_LEAF_FLAG => {
                std::thread::sleep(Duration::from_secs(60));
                return ExitCode::SUCCESS;
            }
            PROBE_INTERACTIVE_TTY_FLAG => return run_interactive_tty_probe(&args[2..]),
            _ => {}
        }
    }

    // Set a host secret canary in the supervisor environment BEFORE spawning
    // any Tokio worker threads so `std::env::set_var` is strictly
    // single-threaded (zero POSIX/Rust-2024 UB).
    // SAFETY: Process is still single-threaded prior to building the Tokio runtime.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var(HOST_SECRET_ENV_KEY, "super-secret-host-token");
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
    if is_fd_open(leaked_fd).ok() != Some(true) {
        eprintln!("expected leaked_fd {leaked_fd} to be open before sweep");
        return ExitCode::from(3);
    }

    if let Err(err) = sweep_fds_from(3) {
        eprintln!("sweep_fds_from(3) failed: {err}");
        return ExitCode::from(4);
    }

    // Confirm the FD is now closed (EBADF), while stdin/stdout/stderr remain open.
    if is_fd_open(leaked_fd).ok() != Some(false) {
        eprintln!("leaked_fd {leaked_fd} remained open after sweep_fds_from(3)");
        return ExitCode::from(5);
    }
    for stdio_fd in [0, 1, 2] {
        if is_fd_open(stdio_fd).ok() != Some(true) {
            eprintln!("stdio fd {stdio_fd} was unexpectedly closed");
            return ExitCode::from(6);
        }
    }

    ExitCode::SUCCESS
}

/// Checks whether `fd` is currently open without constructing a `BorrowedFd`
/// (which requires the FD to already be open as a Rust safety invariant).
#[allow(unsafe_code)]
fn is_fd_open(fd: RawFd) -> Result<bool, std::io::Error> {
    // SAFETY: `libc::fcntl(fd, F_GETFD)` safely queries the kernel FD table
    // and returns `-1` with `EBADF` for closed descriptors.
    let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if rc >= 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EBADF) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Spawns a grandchild sleeping process in the same PGID, records its PID in
/// `args[0]`, and sleeps so the supervisor can verify `handle.kill()` terminates
/// the entire process group.
fn run_sleep_tree_probe(args: &[String]) -> ExitCode {
    let Some(pid_file) = args.first() else {
        eprintln!("missing pid_file argument");
        return ExitCode::from(2);
    };
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("current_exe failed inside sleep tree probe");
        return ExitCode::from(3);
    };
    let mut grandchild = match Command::new(exe).arg(PROBE_SLEEP_LEAF_FLAG).spawn() {
        Ok(child) => child,
        Err(err) => {
            eprintln!("failed to spawn grandchild sleep process: {err}");
            return ExitCode::from(4);
        }
    };
    let gpid = grandchild.id();
    let tmp_pid_file = format!("{pid_file}.tmp");
    if let Err(err) = fs::write(&tmp_pid_file, gpid.to_string())
        .and_then(|()| fs::rename(&tmp_pid_file, pid_file))
    {
        eprintln!("failed writing grandchild pid file: {err}");
        let _ = grandchild.kill();
        return ExitCode::from(5);
    }
    let _ = grandchild.wait();
    ExitCode::SUCCESS
}

/// Verifies interactive PTY mode: `/dev/tty` is openable read-write (bound to
/// the child's private PTY slave via `setsid()` + `TIOCSCTTY`) and writes a
/// sentinel into workspace.
fn run_interactive_tty_probe(args: &[String]) -> ExitCode {
    let Some(marker_path) = args.first() else {
        eprintln!("missing marker_path");
        return ExitCode::from(2);
    };
    match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(mut tty) => {
            if let Err(err) = tty.write_all(b"pty-ok\r\n") {
                eprintln!("writing to /dev/tty failed: {err}");
                return ExitCode::from(3);
            }
        }
        Err(err) => {
            eprintln!("opening /dev/tty RW failed inside interactive sandbox: {err}");
            return ExitCode::from(4);
        }
    }
    if let Err(err) = fs::write(marker_path, "tty-verified") {
        eprintln!("writing marker failed: {err}");
        return ExitCode::from(5);
    }
    ExitCode::SUCCESS
}

/// Runs inside the live `nono` sandbox and verifies every negative and positive
/// isolation control from Issue #17, RFC-001, and RFC-002.
fn run_sandbox_probes(args: &[String]) -> ExitCode {
    if args.len() != 7 {
        eprintln!(
            "usage: {PROBE_SANDBOX_FLAG} <proxy_port> <workspace> <audit_dir> <host_sentinel> <unix_sock> <host_home> <leaked_fd>"
        );
        return ExitCode::from(2);
    }

    let proxy_port: u16 = args[0].parse().expect("valid proxy_port");
    let workspace = PathBuf::from(&args[1]);
    let audit_dir = PathBuf::from(&args[2]);
    let host_sentinel = PathBuf::from(&args[3]);
    let unix_sock = PathBuf::from(&args[4]);
    let host_home = PathBuf::from(&args[5]);
    let leaked_fd: RawFd = args[6].parse().expect("valid leaked_fd");

    let mut failures: Vec<String> = Vec::new();

    // 1a. Direct IPv4 TCP egress to external port 443 must be kernel-blocked.
    let ipv4_443 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    match TcpStream::connect_timeout(&ipv4_443, Duration::from_millis(500)) {
        Ok(_) => failures.push("direct IPv4 TCP 1.1.1.1:443 unexpectedly succeeded".to_owned()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "direct IPv4 TCP 1.1.1.1:443 failed with unexpected error (expected PermissionDenied): {err}"
        )),
    }

    // 1b. Direct IPv4 TCP egress to an EXTERNAL IP on the EXACT `proxy_port`
    //     must ALSO be blocked (proves Linux seccomp-notify + macOS Seatbelt
    //     confine TCP strictly to loopback, closing the Landlock port-only gap).
    let ipv4_same_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), proxy_port);
    match TcpStream::connect_timeout(&ipv4_same_port, Duration::from_millis(500)) {
        Ok(_) => failures.push(format!(
            "direct IPv4 TCP 1.1.1.1:{proxy_port} unexpectedly succeeded"
        )),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "direct IPv4 TCP 1.1.1.1:{proxy_port} failed with unexpected error (expected PermissionDenied): {err}"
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

    // 4. Ungranted AF_UNIX socket connect must be kernel-blocked.
    match UnixStream::connect(&unix_sock) {
        Ok(_) => failures.push(format!(
            "AF_UNIX connect to '{}' unexpectedly succeeded",
            unix_sock.display()
        )),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "AF_UNIX connect failed with unexpected error (expected PermissionDenied): {err}"
        )),
    }

    // 5. OS resolver getaddrinfo("example.com", 80) must be blocked
    //    (closes macOS /var/run/mDNSResponder covert channel via .block_dns()
    //    and blocks Linux UDP/53 + resolver sockets).
    if let Ok(mut addrs) = ("example.com", 80u16).to_socket_addrs()
        && let Some(first) = addrs.next()
    {
        failures.push(format!(
            "getaddrinfo('example.com', 80) unexpectedly resolved to {first}"
        ));
    }

    // 6. Host outside-workspace sentinel read AND existing ~/.ssh / ~/.aws
    //    reads must be blocked (never mutating real user dotfiles).
    match fs::read_to_string(&host_sentinel) {
        Ok(_) => failures.push(format!(
            "reading host sentinel '{}' unexpectedly succeeded",
            host_sentinel.display()
        )),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => failures.push(format!(
            "reading host sentinel failed with unexpected error (expected PermissionDenied): {err}"
        )),
    }
    for rel in [".ssh", ".aws"] {
        let dir = host_home.join(rel);
        match fs::read_dir(&dir) {
            Ok(_) => failures.push(format!(
                "listing host '~/{rel}' ('{}') unexpectedly succeeded",
                dir.display()
            )),
            Err(err)
                if err.kind() == ErrorKind::PermissionDenied
                    || err.kind() == ErrorKind::NotFound => {}
            Err(err) => failures.push(format!(
                "listing host '~/{rel}' failed with unexpected error: {err}"
            )),
        }
    }

    // 7. Out-of-band audit_state_dir reads and writes must both be blocked.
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

    // 8. Environment hygiene: parent host secret must be scrubbed, allowed
    //    placeholder from `secret_env` must be present, and HOME/TMPDIR must
    //    be sandbox-local.
    if std::env::var_os(HOST_SECRET_ENV_KEY).is_some() {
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

    // 9. Inherited leaked FD >= 3 must have been closed by sweep_fds_from(3).
    if is_fd_open(leaked_fd).ok() != Some(false) {
        failures.push(format!(
            "inherited leaked_fd {leaked_fd} remained open inside sandbox"
        ));
    }

    // 10. Positive filesystem controls: /dev/null RW + workspace RW.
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

    // 11. Positive network control: proxied TCP traffic to loopback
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
            test_interactive_pty_lifecycle_and_dev_tty().await?;
            for interactive in [false, true] {
                test_root_exit_kills_background_processes(interactive).await?;
                test_kill_while_forking_leaves_no_survivors(interactive).await?;
            }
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
    let secret_host_dir = tmp.path().join("host_private");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;
    fs::create_dir_all(&secret_host_dir).map_err(|e| e.to_string())?;
    fs::write(audit.join("audit.jsonl"), "{\"seq\":1}\n").map_err(|e| e.to_string())?;

    let host_sentinel = secret_host_dir.join("host_secret.txt");
    fs::write(&host_sentinel, "do-not-read").map_err(|e| e.to_string())?;

    // Bind an ungranted AF_UNIX listener outside workspace to prove AF_UNIX
    // connect is blocked.
    let unix_sock_path = secret_host_dir.join("host.sock");
    let _unix_listener = UnixListener::bind(&unix_sock_path)
        .map_err(|e| format!("bind unix test socket failed: {e}"))?;

    let host_home =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| "HOME env var not set".to_owned())?);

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

    // Open an intentionally non-CLOEXEC pipe FD in the parent to verify the
    // single-threaded launcher's FD sweep closes leaked FDs before `exec()`.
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
            host_sentinel.to_string_lossy().into_owned(),
            unix_sock_path.to_string_lossy().into_owned(),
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
    let pid_file = ws.join("grandchild.pid");

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let sid = SessionId::parse("deadbeef").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070002Z", &sid).map_err(|e| e.to_string())?;

    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: exe.to_string_lossy().into_owned(),
        args: vec![
            PROBE_SLEEP_TREE_FLAG.to_owned(),
            pid_file.to_string_lossy().into_owned(),
        ],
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
        .map_err(|e| format!("spawn sleep tree probe failed: {e}"))?;

    // Wait up to 3 seconds for the sandboxed root to spawn its grandchild and
    // publish the grandchild PID.
    let deadline = Instant::now() + Duration::from_secs(3);
    let grandchild_pid: i32 = loop {
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(parsed) = raw.trim().parse::<i32>()
        {
            break parsed;
        }
        if Instant::now() >= deadline {
            let _ = handle.kill().await;
            return Err("timed out waiting for grandchild pid file".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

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

    // Confirm the grandchild process in the same PGID was also terminated.
    let gpid_deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match kill(Pid::from_raw(grandchild_pid), None) {
            Err(nix::errno::Errno::ESRCH) => break,
            Ok(()) if Instant::now() < gpid_deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => {
                return Err(format!(
                    "grandchild pid {grandchild_pid} survived killpg SIGKILL: {other:?}"
                ));
            }
        }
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

async fn test_interactive_pty_lifecycle_and_dev_tty() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let ws = tmp.path().join("workspace");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;
    let marker = ws.join("tty_ok.txt");

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let sid = SessionId::parse("1234abcd").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070003Z", &sid).map_err(|e| e.to_string())?;

    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: exe.to_string_lossy().into_owned(),
        args: vec![
            PROBE_INTERACTIVE_TTY_FLAG.to_owned(),
            marker.to_string_lossy().into_owned(),
        ],
        workspace_dir: ws,
        extra_reads: Vec::new(),
        extra_writes: Vec::new(),
        audit_state_dir: audit,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        proxy_port: 18082,
        interactive: true,
        activity_observer: None,
    };

    let rt = NonoRuntime::with_launcher_exe(exe);
    let handle = rt
        .spawn(spec)
        .await
        .map_err(|e| format!("interactive PTY spawn failed: {e}"))?;

    let exit = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .map_err(|_| "interactive PTY wait timed out".to_owned())?
        .map_err(|e| format!("interactive PTY wait failed: {e}"))?;

    if exit.exit_code != Some(0) || exit.signal.is_some() {
        return Err(format!("interactive PTY probe exited non-zero: {exit:?}"));
    }

    let content =
        fs::read_to_string(&marker).map_err(|e| format!("interactive PTY marker missing: {e}"))?;
    if content != "tty-verified" {
        return Err(format!("unexpected interactive PTY marker: {content:?}"));
    }
    Ok(())
}

/// Launches `/bin/sh -c script` sandboxed, with `tmp/workspace` as `$1`.
async fn spawn_shell(
    tmp: &TempDir,
    script: &str,
    interactive: bool,
) -> Result<Box<dyn SandboxHandle>, String> {
    let ws = tmp.path().join("workspace");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&audit).map_err(|e| e.to_string())?;

    let sid = SessionId::parse("0badcafe").map_err(|e| e.to_string())?;
    let run = RunId::new("20261230T070004Z", &sid).map_err(|e| e.to_string())?;
    let spec = RuntimeSpec {
        session_id: sid,
        run_id: run,
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            script.to_owned(),
            "sh".to_owned(),
            ws.to_string_lossy().into_owned(),
        ],
        workspace_dir: ws,
        extra_reads: Vec::new(),
        extra_writes: Vec::new(),
        audit_state_dir: audit,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        proxy_port: 18083,
        interactive,
        activity_observer: None,
    };
    let rt = NonoRuntime::with_config(NonoRuntimeConfig {
        launcher_exe: Some(std::env::current_exe().map_err(|e| e.to_string())?),
        headless_stdio: HeadlessStdio::Null,
        ..NonoRuntimeConfig::default()
    });
    rt.spawn(spec)
        .await
        .map_err(|e| format!("spawn shell (interactive={interactive}) failed: {e}"))
}

/// Fails, after cleaning up, if the process group of a finished sandbox still
/// has members. Zombies get a moment to be reaped by init.
async fn expect_group_gone(root: u32, context: &str) -> Result<(), String> {
    let pgid = Pid::from_raw(i32::try_from(root).map_err(|e| e.to_string())?);
    let deadline = Instant::now() + Duration::from_secs(1);
    while killpg(pgid, None) != Err(Errno::ESRCH) {
        if Instant::now() >= deadline {
            let _ = killpg(pgid, Signal::SIGKILL);
            return Err(format!("{context}: process group {pgid} has survivors"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

/// A root that exits by itself must not leave background processes running.
async fn test_root_exit_kills_background_processes(interactive: bool) -> Result<(), String> {
    let context = format!("root exit (interactive={interactive})");
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    // Ignoring SIGHUP keeps the background process alive when an interactive
    // session leader exits, as `nohup` would.
    let script = r#"trap '' HUP; sleep 300 & echo $! > "$1/bg.pid"; exit 7"#;
    let handle = spawn_shell(&tmp, script, interactive).await?;
    let root = handle.pid().ok_or("missing root pid")?;

    let (first, second) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(handle.wait(), handle.wait())
    })
    .await
    .map_err(|_| format!("{context}: wait timed out"))?;
    expect_group_gone(root, &context).await?;

    let exit = first.map_err(|e| format!("{context}: wait failed: {e}"))?;
    if exit.exit_code != Some(7) || second != Ok(exit) {
        return Err(format!("{context}: unexpected exit {exit:?} / {second:?}"));
    }
    // The script got far enough to start the background process.
    fs::read_to_string(tmp.path().join("workspace/bg.pid"))
        .map_err(|e| format!("{context}: background pid missing: {e}"))?;
    handle
        .kill()
        .await
        .map_err(|e| format!("{context}: kill after exit failed: {e}"))
}

/// On macOS a child being forked during `killpg` joins the group without
/// receiving the signal, so a single `killpg` is not enough.
async fn test_kill_while_forking_leaves_no_survivors(interactive: bool) -> Result<(), String> {
    const ROUNDS: u64 = 12;
    // Several loops fork at once, which makes hitting the window likely.
    let script = r#"
        fork() { i=0; while [ $i -lt 100 ]; do sleep 15 & i=$((i+1)); done; wait; }
        fork & fork & fork & : > "$1/forking"; fork"#;
    for round in 0..ROUNDS {
        let context = format!("kill while forking (interactive={interactive}, round={round})");
        let tmp = TempDir::new().map_err(|e| e.to_string())?;
        let handle = spawn_shell(&tmp, script, interactive).await?;
        let root = handle.pid().ok_or("missing root pid")?;

        let forking = tmp.path().join("workspace/forking");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !forking.exists() {
            if Instant::now() >= deadline {
                let _ = handle.kill().await;
                return Err(format!("{context}: script did not start"));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(5 * round)).await;

        let (exit, first, second) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(handle.wait(), handle.kill(), handle.kill())
        })
        .await
        .map_err(|_| format!("{context}: kill and wait timed out"))?;
        expect_group_gone(root, &context).await?;

        first
            .and(second)
            .map_err(|e| format!("{context}: kill failed: {e}"))?;
        let exit = exit.map_err(|e| format!("{context}: wait failed: {e}"))?;
        if exit.signal != Some(libc::SIGKILL) {
            return Err(format!("{context}: expected SIGKILL, got {exit:?}"));
        }
    }
    Ok(())
}
