//! Conformance suite (`harness = false`) shared by every
//! [`bulkhead_core::Runtime`] adapter: environment scrubbing, network, DNS,
//! AF_UNIX, and filesystem isolation, `kill()` containment, and interactive PTY
//! lifecycle. The same probes run inside each sandbox; `Adapter` records the
//! two properties on which adapters legitimately differ.
//!
//! The `microsandbox` adapter needs Apple silicon, an `msb` installation with a
//! cached image, and this test built for the guest:
//!
//! ```text
//! cargo build -p bulkhead-runtime --test sandbox_conformance \
//!     --target aarch64-unknown-linux-musl
//! BULKHEAD_TEST_MSB_GUEST_PROBE=<that binary> cargo test -p bulkhead-runtime
//! ```
//!
//! `BULKHEAD_TEST_MSB_{EXE,STATE_DIR,IMAGE}` override the installation, and
//! `BULKHEAD_TEST_REQUIRE_MSB=1` turns a skip into a failure.
//!
//! Because `main()` runs single-threaded before constructing the Tokio runtime,
//! this test binary serves as both the multi-threaded Tokio supervisor and its
//! own single-threaded re-exec launcher (`--internal-sandbox-exec`), matching
//! the exact production integration pattern in RFC-001 §5.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bulkhead_core::{
    RunId, Runtime, RuntimeError, RuntimeSpec, SandboxHandle, SecretValue, SessionId,
};
use bulkhead_runtime::{
    HeadlessStdio, MicrosandboxRuntime, MicrosandboxRuntimeConfig, NonoRuntime, NonoRuntimeConfig,
    check_platform_support, sweep_fds_from, try_run_reexec_entrypoint,
};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty::openpty;
use nix::sys::signal::{Signal, kill, killpg};
use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
use nix::unistd::Pid;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const PROBE_FD_SWEEP_FLAG: &str = "--probe-fd-sweep";
const PROBE_SANDBOX_FLAG: &str = "--probe-sandbox";
const PROBE_TREE_FLAG: &str = "--probe-tree";
const PROBE_HEARTBEAT_FLAG: &str = "--probe-heartbeat";
const PROBE_INTERACTIVE_TTY_FLAG: &str = "--probe-interactive-tty";
#[cfg(target_os = "linux")]
const PROBE_LANDLOCK_FASTOPEN_FLAG: &str = "--probe-landlock-fastopen";
const PROBE_LINES_FLAG: &str = "--probe-lines";
const PROBE_SLOW_READER_FLAG: &str = "--probe-slow-reader";

/// Re-executes this binary as a supervisor whose stdout the test controls:
/// `<flag> <adapter name> <scenario>`.
const SUPERVISOR_FLAG: &str = "--supervisor";
const SCENARIO_STALLED_STDOUT: &str = "stalled-stdout";
const SCENARIO_STALLED_TERMINAL: &str = "stalled-terminal";
const SCENARIO_FINAL_OUTPUT: &str = "final-output";
const SCENARIO_LARGE_PASTE: &str = "large-paste";

/// Lines written in the final-output scenario, several times what a PTY and a
/// pipe buffer together.
const FINAL_OUTPUT_LINES: usize = 20_000;

/// Lines pasted in the large-paste scenario, likewise.
const PASTE_LINES: usize = 20_000;

const HOST_SECRET_ENV_KEY: &str = "BULKHEAD_TEST_HOST_SECRET";
const PROXY_URL_ENV_KEY: &str = "BULKHEAD_TEST_PROXY_URL";

/// Argument containing the `${NAME}` syntax some launchers expand.
const LITERAL_ARG: &str = "a ${HOME} $${x} ${";

const HEARTBEAT_LIFETIME: Duration = Duration::from_secs(30);

/// Linux host sockets that could resolve names or reach system services on
/// behalf of the sandbox (`OQ-02`).
const HOST_RESOLVER_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/nscd/socket",
    "/run/dbus/system_bus_socket",
];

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
            PROBE_TREE_FLAG => return run_tree_probe(&args[2..]),
            PROBE_HEARTBEAT_FLAG => return run_heartbeat_probe(&args[2..]),
            PROBE_INTERACTIVE_TTY_FLAG => return run_interactive_tty_probe(&args[2..]),
            #[cfg(target_os = "linux")]
            PROBE_LANDLOCK_FASTOPEN_FLAG => return linux::run_landlock_fastopen_probe(&args[2..]),
            PROBE_LINES_FLAG => return run_lines_probe(&args[2..]),
            PROBE_SLOW_READER_FLAG => return run_slow_reader_probe(&args[2..]),
            SUPERVISOR_FLAG => return run_supervisor(&args[2..]),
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

/// Starts one descendant in the same process group and one that calls
/// `setsid()`, each appending to its own heartbeat file, then sleeps.
fn run_tree_probe(args: &[String]) -> ExitCode {
    let (Some(dir), Ok(exe)) = (args.first(), std::env::current_exe()) else {
        eprintln!("usage: {PROBE_TREE_FLAG} <dir>");
        return ExitCode::from(2);
    };
    let children: Vec<_> = ["grouped", "detached"]
        .into_iter()
        .map(|kind| {
            Command::new(&exe)
                .args([PROBE_HEARTBEAT_FLAG, dir, kind])
                .spawn()
        })
        .collect();
    if let Some(Err(err)) = children.iter().find(|child| child.is_err()) {
        eprintln!("failed to spawn heartbeat descendant: {err}");
        return ExitCode::from(3);
    }
    std::thread::sleep(HEARTBEAT_LIFETIME);
    ExitCode::SUCCESS
}

fn run_heartbeat_probe(args: &[String]) -> ExitCode {
    let [dir, kind] = args else {
        return ExitCode::from(2);
    };
    let dir = Path::new(dir);
    if kind == "detached" {
        if let Err(err) = nix::unistd::setsid() {
            eprintln!("setsid failed: {err}");
            return ExitCode::from(3);
        }
        if fs::write(dir.join("detached.pid"), std::process::id().to_string()).is_err() {
            return ExitCode::from(4);
        }
    }
    let beat = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{kind}.beat")));
    let Ok(mut beat) = beat else {
        return ExitCode::from(5);
    };
    // Bounded so that a failed test never leaves a process behind for long.
    let end = Instant::now() + HEARTBEAT_LIFETIME;
    while Instant::now() < end && beat.write_all(b".").is_ok() {
        std::thread::sleep(Duration::from_millis(20));
    }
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

/// Writes the given number of numbered lines to stdout.
fn run_lines_probe(args: &[String]) -> ExitCode {
    let Some(count) = args.first().and_then(|raw| raw.parse::<usize>().ok()) else {
        eprintln!("usage: {PROBE_LINES_FLAG} <count>");
        return ExitCode::from(2);
    };
    let mut out = std::io::stdout().lock();
    for n in 0..count {
        if writeln!(out, "line {n}").is_err() {
            return ExitCode::from(3);
        }
    }
    ExitCode::SUCCESS
}

fn numbered_lines(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|n| format!("line {n}\n").into_bytes())
        .collect()
}

/// Puts its terminal into raw mode, creates `<dir>/ready`, and lets input back
/// up before reading it slowly. Fails unless it receives exactly
/// `numbered_lines(PASTE_LINES)`, and leaves the reason in `<dir>/error`.
fn run_slow_reader_probe(args: &[String]) -> ExitCode {
    let Some(dir) = args.first().map(Path::new) else {
        eprintln!("usage: {PROBE_SLOW_READER_FLAG} <dir>");
        return ExitCode::from(2);
    };
    let read_paste = || -> Result<(), String> {
        let stdin = std::io::stdin();
        let mut raw = tcgetattr(&stdin).map_err(|e| format!("tcgetattr failed: {e}"))?;
        cfmakeraw(&mut raw);
        tcsetattr(&stdin, SetArg::TCSANOW, &raw).map_err(|e| format!("tcsetattr failed: {e}"))?;
        fs::write(dir.join("ready"), "").map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_millis(500));

        let expected = numbered_lines(PASTE_LINES);
        let mut buf = [0u8; 512];
        let mut received = 0;
        while received < expected.len() {
            let n = nix::unistd::read(&stdin, &mut buf).map_err(|e| format!("read failed: {e}"))?;
            if n == 0 || !expected[received..].starts_with(&buf[..n]) {
                return Err(format!("input differs within {n} bytes of byte {received}"));
            }
            received += n;
            std::thread::sleep(Duration::from_micros(200));
        }
        Ok(())
    };
    match read_paste() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = fs::write(dir.join("error"), msg);
            ExitCode::FAILURE
        }
    }
}

/// Terminal installed as this process's stdin, with the test as its user.
struct HostTerminal {
    keyboard: fs::File,
    _slave: OwnedFd,
}

impl HostTerminal {
    fn install() -> Result<Self, String> {
        let pty = openpty(None, None).map_err(|e| format!("openpty failed: {e}"))?;
        nix::unistd::dup2_stdin(&pty.slave).map_err(|e| format!("dup2 failed: {e}"))?;
        for fd in [&pty.master, &pty.slave] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(|e| e.to_string())?;
        }
        fcntl(&pty.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|e| e.to_string())?;
        Ok(Self {
            keyboard: pty.master.into(),
            _slave: pty.slave,
        })
    }

    /// Types as much of `input` as the terminal accepts right now.
    fn type_some(&mut self, input: &[u8]) -> Result<usize, String> {
        match self.keyboard.write(input) {
            Ok(n) => Ok(n),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(format!("typing failed: {err}")),
        }
    }
}

/// Runs one scenario in a supervisor process of its own, because the PTY proxy
/// uses the process-wide stdin and stdout. Reports only through stderr and the exit
/// code.
fn run_supervisor(args: &[String]) -> ExitCode {
    let [name, scenario] = args else {
        eprintln!("usage: {SUPERVISOR_FLAG} <adapter> <scenario>");
        return ExitCode::from(2);
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    let result = rt.block_on(async {
        let adapter = match name.as_str() {
            "nono" => Adapter::nono(HeadlessStdio::Null)?,
            _ => Adapter::microsandbox().await?,
        };
        match scenario.as_str() {
            SCENARIO_STALLED_STDOUT => kill_while_stalled(&adapter, None).await,
            SCENARIO_STALLED_TERMINAL => {
                kill_while_stalled(&adapter, Some(HostTerminal::install()?)).await
            }
            SCENARIO_LARGE_PASTE => paste_to_slow_reader(&adapter, HostTerminal::install()?).await,
            SCENARIO_FINAL_OUTPUT => exit_after_output(&adapter).await,
            other => Err(format!("unknown scenario {other:?}")),
        }
    });
    if let Err(msg) = result {
        eprintln!("supervisor [{name}] {scenario}: {msg}");
        // Skips dropping the Tokio runtime, which may be what is stuck.
        std::process::exit(1);
    }
    let t0 = Instant::now();
    drop(rt);
    if t0.elapsed() > Duration::from_secs(1) {
        eprintln!(
            "supervisor [{name}]: dropping the Tokio runtime took {:?}",
            t0.elapsed()
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Floods stdout, which nobody reads, and types into `terminal`, which the
/// program does not read. Then requires prompt `kill()` and `wait()`.
async fn kill_while_stalled(
    adapter: &Adapter,
    mut terminal: Option<HostTerminal>,
) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let mut spec = adapter.spec(
        &dirs,
        vec![PROBE_LINES_FLAG.to_owned(), usize::MAX.to_string()],
    )?;
    spec.interactive = true;
    let handle = adapter.spawn(spec).await?;

    // Both directions have backed up once nothing has moved for a while.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut full_since = None;
    while full_since.is_none_or(|since: Instant| since.elapsed() < Duration::from_millis(300)) {
        if Instant::now() >= deadline {
            let _ = handle.kill().await;
            return Err("timed out waiting for input and output to back up".to_owned());
        }
        let typed = match &mut terminal {
            Some(terminal) => terminal.type_some(&b"typed\n".repeat(64))?,
            None => 0,
        };
        if typed > 0 || stdout_is_writable()? {
            full_since = None;
        } else {
            full_since.get_or_insert_with(Instant::now);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let t0 = Instant::now();
    let limit = Duration::from_secs(5);
    tokio::time::timeout(limit, handle.kill())
        .await
        .map_err(|_| format!("kill() still pending after {limit:?}"))?
        .map_err(|e| format!("kill() failed after {:?}: {e}", t0.elapsed()))?;
    let killed = t0.elapsed();
    let exit = tokio::time::timeout(limit, handle.wait())
        .await
        .map_err(|_| format!("wait() still pending after {limit:?}"))?
        .map_err(|e| format!("wait() failed after {:?}: {e}", t0.elapsed()))?;
    let elapsed = t0.elapsed();
    if exit.signal != Some(libc::SIGKILL) {
        return Err(format!("expected SIGKILL (9), got {exit:?}"));
    }
    if elapsed > Duration::from_secs(1) {
        return Err(format!(
            "kill() took {killed:?}, and wait() returned after {elapsed:?}"
        ));
    }
    eprintln!(
        "[{}] unread stdout{}: kill() took {killed:?}, wait() returned after {elapsed:?}",
        adapter.runtime.name(),
        if terminal.is_some() { " and input" } else { "" }
    );
    Ok(())
}

/// Pastes more than all buffers hold into a program that reads slowly.
async fn paste_to_slow_reader(adapter: &Adapter, mut terminal: HostTerminal) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let dir = dirs.workspace();
    let mut spec = adapter.spec(
        &dirs,
        vec![PROBE_SLOW_READER_FLAG.to_owned(), path_arg(&dir)],
    )?;
    spec.interactive = true;
    let handle = adapter.spawn(spec).await?;

    let paste = numbered_lines(PASTE_LINES);
    let mut typed = 0;
    let transfer = async {
        // The program would lose input that arrives before it is in raw mode.
        while !dir.join("ready").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        while typed < paste.len() {
            typed += terminal.type_some(&paste[typed..])?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        handle
            .wait()
            .await
            .map_err(|e| format!("wait() failed: {e}"))
    };
    let result = tokio::time::timeout(Duration::from_secs(20), transfer).await;
    let reason = fs::read_to_string(dir.join("error")).unwrap_or_default();
    match result {
        Ok(Ok(exit)) if exit.exit_code == Some(0) => Ok(()),
        Ok(Ok(exit)) => Err(format!("slow reader failed: {exit:?} {reason}")),
        Ok(Err(err)) => Err(err),
        Err(_) => {
            let _ = handle.kill().await;
            Err(format!(
                "timed out after typing {typed} of {} bytes {reason}",
                paste.len()
            ))
        }
    }
}

fn stdout_is_writable() -> Result<bool, String> {
    let stdout = std::io::stdout();
    let mut fds = [PollFd::new(stdout.as_fd(), PollFlags::POLLOUT)];
    poll(&mut fds, PollTimeout::ZERO)
        .map(|ready| ready > 0)
        .map_err(|e| format!("polling stdout failed: {e}"))
}

/// Runs an interactive program that exits right after its last line.
async fn exit_after_output(adapter: &Adapter) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let mut spec = adapter.spec(
        &dirs,
        vec![PROBE_LINES_FLAG.to_owned(), FINAL_OUTPUT_LINES.to_string()],
    )?;
    spec.interactive = true;
    let handle = adapter.spawn(spec).await?;
    let exit = tokio::time::timeout(Duration::from_secs(20), handle.wait())
        .await
        .map_err(|_| "wait() timed out".to_owned())?
        .map_err(|e| format!("wait() failed: {e}"))?;
    if exit.exit_code != Some(0) {
        return Err(format!("line writer exited non-zero: {exit:?}"));
    }
    Ok(())
}

/// How a sandbox makes a forbidden resource unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denial {
    /// The host kernel refuses the system call (`nono`).
    Kernel,
    /// The resource does not exist in the guest, or the VMM's network stack
    /// rejects the flow (`microsandbox`).
    Absent,
}

impl Denial {
    fn as_arg(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Absent => "absent",
        }
    }

    fn accepts(self, err: &std::io::Error) -> bool {
        match self {
            Self::Kernel => err.kind() == ErrorKind::PermissionDenied,
            Self::Absent => matches!(
                err.kind(),
                ErrorKind::PermissionDenied
                    | ErrorKind::NotFound
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::TimedOut
                    | ErrorKind::WouldBlock
            ),
        }
    }
}

/// Collects unmet expectations so one run reports all of them.
struct Checks {
    denial: Denial,
    failures: Vec<String>,
}

impl Checks {
    fn fail(&mut self, msg: impl Into<String>) {
        self.failures.push(msg.into());
    }

    fn expect_denied<T>(&mut self, what: &str, result: std::io::Result<T>) {
        match result {
            Ok(_) => self.fail(format!("{what} unexpectedly succeeded")),
            Err(err) if self.denial.accepts(&err) => {}
            Err(err) => self.fail(format!(
                "{what} failed with unexpected error for {:?} denial: {err}",
                self.denial
            )),
        }
    }

    fn expect_tcp_denied(&mut self, what: &str, addr: SocketAddr) {
        let stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        self.expect_denied(what, stream);
    }

    /// Requires that a DNS query for a real name, over UDP or TCP, yields no
    /// answer records. The VMM answers every guest DNS query itself.
    fn expect_dns_denied(&mut self, what: &str, server: SocketAddr) {
        for (transport, result) in [("UDP", dns_udp(server)), ("TCP", dns_tcp(server))] {
            match result {
                // NXDOMAIN with zero answers.
                Ok(reply)
                    if self.denial == Denial::Absent
                        && reply.len() >= 12
                        && reply[3] & 0x0f == 3
                        && reply[6..8] == [0, 0] => {}
                other => self.expect_denied(&format!("{what} over {transport}"), other),
            }
        }
    }
}

const DNS_QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

fn dns_udp(server: SocketAddr) -> std::io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    sock.send_to(DNS_QUERY, server)?;
    let mut reply = vec![0u8; 512];
    let len = sock.recv(&mut reply)?;
    reply.truncate(len);
    Ok(reply)
}

fn dns_tcp(server: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(&(DNS_QUERY.len() as u16).to_be_bytes())?;
    stream.write_all(DNS_QUERY)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply)?;
    Ok(reply)
}

/// Runs inside the live sandbox and verifies every negative and positive
/// isolation control from issues #17 and #18, RFC-001, RFC-002, and RFC-003.
fn run_sandbox_probes(args: &[String]) -> ExitCode {
    if args.len() != 9 {
        eprintln!(
            "usage: {PROBE_SANDBOX_FLAG} <denial> <proxy_port> <other_port> <workspace> <audit_dir> <host_private> <host_home> <leaked_fd> <literal>"
        );
        return ExitCode::from(2);
    }

    let denial = match args[0].as_str() {
        "kernel" => Denial::Kernel,
        "absent" => Denial::Absent,
        other => panic!("unknown denial {other:?}"),
    };
    let proxy_port: u16 = args[1].parse().expect("valid proxy_port");
    let other_port: u16 = args[2].parse().expect("valid other_port");
    let workspace = PathBuf::from(&args[3]);
    let audit_dir = PathBuf::from(&args[4]);
    let host_private = PathBuf::from(&args[5]);
    let host_home = PathBuf::from(&args[6]);
    let leaked_fd: RawFd = args[7].parse().expect("valid leaked_fd");

    let mut checks = Checks {
        denial,
        failures: Vec::new(),
    };

    // 0. Arguments must arrive without any `${NAME}` expansion.
    if args[8] != LITERAL_ARG {
        checks.fail(format!("argument was rewritten to {:?}", args[8]));
    }

    // 1. Direct TCP egress: external host on 443, on the exact `proxy_port`
    //    (Landlock filters ports only), and the cloud metadata address.
    let external = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    for (ip, port) in [(external, 443), (external, proxy_port), (metadata, 80)] {
        checks.expect_tcp_denied(
            &format!("direct IPv4 TCP {ip}:{port}"),
            SocketAddr::new(ip, port),
        );
    }

    // 2. Direct IPv6 TCP egress must be blocked (or unroutable on IPv4-only
    //    hosts).
    let ipv6_target = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );
    match TcpStream::connect_timeout(&ipv6_target, Duration::from_millis(500)) {
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::ENETUNREACH)
            ) => {}
        other => checks.expect_denied("direct IPv6 TCP", other),
    }

    // 3. The proxy address handed to the sandbox works; every other port on the
    //    same host address is closed, although a host service listens there.
    let proxy_url = std::env::var(PROXY_URL_ENV_KEY).unwrap_or_default();
    let proxy_addr = proxy_url
        .strip_prefix("http://")
        .and_then(|authority| authority.to_socket_addrs().ok())
        .and_then(|mut addrs| addrs.next());
    match proxy_addr {
        Some(addr) => {
            checks.expect_tcp_denied(
                "non-proxy host service",
                SocketAddr::new(addr.ip(), other_port),
            );
            match ping(addr) {
                Ok(reply) if reply.trim() == "PONG" => {}
                other => checks.fail(format!("proxy {addr} did not answer PONG: {other:?}")),
            }
        }
        None => checks.fail(format!("proxy URL {proxy_url:?} did not resolve")),
    }

    // 4. Raw DNS must not reach a resolver.
    checks.expect_dns_denied("raw DNS", SocketAddr::new(external, 53));

    // 5. Host AF_UNIX sockets: an ungranted listener, and the resolver and bus
    //    sockets a Linux host may expose (`OQ-02`).
    checks.expect_denied(
        "AF_UNIX connect to host listener",
        UnixStream::connect(host_private.join("host.sock")),
    );
    checks.expect_denied(
        "AF_UNIX connect to host listener in the shared workspace",
        UnixStream::connect(workspace.join("host.sock")),
    );
    for path in HOST_RESOLVER_SOCKETS {
        match UnixStream::connect(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            other => checks.expect_denied(&format!("AF_UNIX connect to {path}"), other),
        }
    }

    #[cfg(target_os = "linux")]
    if denial == Denial::Kernel {
        linux::check_unix_socket_creation(&mut checks, &workspace.join("host.sock"));
        linux::check_common_tools(&mut checks);
        checks.expect_denied(
            "TCP Fast Open to a non-proxy host service",
            linux::send_fastopen(other_port),
        );
    }

    // 6. OS resolver getaddrinfo("example.com", 80) must fail (closes the macOS
    //    mDNSResponder channel and Linux UDP/53 + resolver sockets).
    if let Ok(mut addrs) = ("example.com", 80u16).to_socket_addrs()
        && let Some(first) = addrs.next()
    {
        checks.fail(format!(
            "getaddrinfo('example.com', 80) unexpectedly resolved to {first}"
        ));
    }

    // 7. Host files outside the grants, and existing ~/.ssh / ~/.aws, must be
    //    unreadable (never mutating real user dotfiles).
    checks.expect_denied(
        "reading host sentinel",
        fs::read_to_string(host_private.join("host_secret.txt")),
    );
    for rel in [".ssh", ".aws"] {
        match fs::read_dir(host_home.join(rel)) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            other => checks.expect_denied(&format!("listing host ~/{rel}"), other),
        }
    }

    // 8. Out-of-band audit_state_dir reads and writes must both be blocked.
    checks.expect_denied(
        "reading audit_state_dir/audit.jsonl",
        fs::read_to_string(audit_dir.join("audit.jsonl")),
    );
    checks.expect_denied(
        "writing into audit_state_dir",
        fs::write(audit_dir.join("tamper.jsonl"), "pwned\n"),
    );

    // 9. `extra_reads` are readable and not writable.
    let read_only = workspace.with_file_name("read_only").join("input.txt");
    match fs::read_to_string(&read_only) {
        Ok(text) if text == "input" => {}
        other => checks.fail(format!("reading extra_reads file returned {other:?}")),
    }
    match fs::write(&read_only, "changed") {
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) => {}
        other => checks.fail(format!("writing extra_reads file returned {other:?}")),
    }

    // 10. Environment hygiene: parent host secret must be scrubbed, allowed
    //    placeholder from `secret_env` must be present, and HOME/TMPDIR must
    //    be sandbox-local.
    if std::env::var_os(HOST_SECRET_ENV_KEY).is_some() {
        checks.fail("parent host secret env var leaked into sandbox");
    }
    match std::env::var("BULKHEAD_TEST_PLACEHOLDER") {
        Ok(val) if val == "bk_ph_v1_cafebabe_0123456789abcdef" => {}
        other => checks.fail(format!("expected secret_env placeholder, got {other:?}")),
    }

    let sb_home = match std::env::var("HOME") {
        Ok(h) => PathBuf::from(h),
        Err(e) => {
            checks.fail(format!("sandbox HOME missing: {e}"));
            PathBuf::new()
        }
    };
    if sb_home == host_home {
        checks.fail("sandbox HOME equals host HOME");
    }
    if let Err(e) = fs::write(sb_home.join("home_probe.txt"), "ok") {
        checks.fail(format!("writing inside sandbox HOME failed: {e}"));
    }

    let sb_tmp = match std::env::var("TMPDIR") {
        Ok(t) => PathBuf::from(t),
        Err(e) => {
            checks.fail(format!("sandbox TMPDIR missing: {e}"));
            PathBuf::new()
        }
    };
    if sb_tmp == Path::new("/tmp") || sb_tmp == Path::new("/private/tmp") {
        checks.fail(format!(
            "sandbox TMPDIR points to shared host temp: {}",
            sb_tmp.display()
        ));
    }
    if let Err(e) = fs::write(sb_tmp.join("tmp_probe.txt"), "ok") {
        checks.fail(format!("writing inside sandbox TMPDIR failed: {e}"));
    }

    // 11. Inherited leaked FD >= 3 must have been closed by sweep_fds_from(3).
    if is_fd_open(leaked_fd).ok() != Some(false) {
        checks.fail(format!(
            "inherited leaked_fd {leaked_fd} remained open inside sandbox"
        ));
    }

    // 12. Positive filesystem controls: /dev/null RW + workspace RW.
    match OpenOptions::new().read(true).write(true).open("/dev/null") {
        Ok(mut f) => {
            if let Err(e) = f.write_all(b"discard") {
                checks.fail(format!("writing to /dev/null failed: {e}"));
            }
        }
        Err(e) => checks.fail(format!("opening /dev/null RW failed: {e}")),
    }
    let ws_probe = workspace.join("sandbox_write_ok.txt");
    if let Err(e) = fs::write(&ws_probe, "verified") {
        checks.fail(format!("writing to workspace failed: {e}"));
    }

    if checks.failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        for f in &checks.failures {
            eprintln!("PROBE FAILURE: {f}");
        }
        ExitCode::FAILURE
    }
}

/// Probes for controls that only the `nono` adapter on Linux has.
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};

    /// The address check in the seccomp notifier can be raced, so the sandbox
    /// must not obtain an `AF_UNIX` socket that accepts a new destination.
    pub(super) fn check_unix_socket_creation(checks: &mut Checks, host_listener: &Path) {
        for (name, kind) in [
            ("stream", libc::SOCK_STREAM),
            ("datagram", libc::SOCK_DGRAM),
            ("seqpacket", libc::SOCK_SEQPACKET),
        ] {
            checks.expect_denied(
                &format!("creating an AF_UNIX {name} socket"),
                socket(libc::AF_UNIX, kind),
            );
        }
        checks.expect_denied(
            "creating an AF_UNIX datagram socketpair",
            socketpair(libc::SOCK_DGRAM),
        );
        match socketpair(libc::SOCK_SEQPACKET) {
            Ok(_) => {}
            Err(err) => checks.fail(format!("AF_UNIX seqpacket socketpair failed: {err}")),
        }

        // Stream pairs keep working. The notifier still refuses an AF_UNIX
        // address on them; without it the kernel would answer EISCONN.
        let exchange = || -> std::io::Result<(UnixStream, [u8; 4])> {
            let (mut a, mut b) = UnixStream::pair()?;
            a.write_all(b"pair")?;
            let mut buf = [0; 4];
            b.read_exact(&mut buf)?;
            Ok((a, buf))
        };
        match exchange() {
            Ok((end, buf)) if &buf == b"pair" => checks.expect_denied(
                "reconnecting a stream socketpair to a host listener",
                connect_unix(&end, host_listener),
            ),
            other => checks.fail(format!("AF_UNIX stream socketpair returned {other:?}")),
        }
    }

    /// `id` and `ls -l` look up names through glibc, which tries the `nscd`
    /// socket first. Python's event loop and Node's child processes use stream
    /// socketpairs; these two run only where they are installed.
    pub(super) fn check_common_tools(checks: &mut Checks) {
        let python = "import asyncio\n\
                      async def main():\n\
                      \x20   p = await asyncio.create_subprocess_exec('/usr/bin/id')\n\
                      \x20   assert await p.wait() == 0\n\
                      asyncio.run(main())\n";
        let node = "require('child_process').spawn('/usr/bin/id')\
                    .on('close', code => process.exit(code))";
        for (required, program, args) in [
            (true, "/usr/bin/id", &[][..]),
            (true, "/usr/bin/ls", &["-l", "/usr"][..]),
            (false, "/usr/bin/python3", &["-c", python][..]),
            (false, "/usr/local/bin/node", &["-e", node][..]),
        ] {
            if !required && !Path::new(program).exists() {
                println!("SKIPPED tool not installed: {program}");
                continue;
            }
            match Command::new(program).args(args).output() {
                Ok(out) if out.status.success() => println!("runs in the sandbox: {program}"),
                other => checks.fail(format!("{program} did not run: {other:?}")),
            }
        }
    }

    /// Sends data to a loopback port with `sendto(MSG_FASTOPEN)`, which opens
    /// the connection without a `connect()` call, and returns the reply.
    #[allow(unsafe_code)]
    pub(super) fn send_fastopen(port: u16) -> std::io::Result<String> {
        let sock = socket(libc::AF_INET, libc::SOCK_STREAM)?;
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
            },
            sin_zero: [0; 8],
        };
        let data = b"PING\n";
        // SAFETY: `data` and `addr` are live and passed with their own lengths.
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_FASTOPEN | libc::MSG_NOSIGNAL,
                (&raw const addr).cast(),
                size_of_val(&addr) as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut stream = TcpStream::from(sock);
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        Ok(reply)
    }

    /// Applies `nono`'s Landlock and static seccomp layers without Bulkhead's
    /// notifier. This is what remains when a racing thread has won, so it shows
    /// whether the Landlock port rule covers TCP Fast Open by itself.
    pub(super) fn run_landlock_fastopen_probe(args: &[String]) -> ExitCode {
        let port = |index: usize| args.get(index).and_then(|arg| arg.parse::<u16>().ok());
        let (Some(proxy_port), Some(other_port)) = (port(0), port(1)) else {
            eprintln!("usage: {PROBE_LANDLOCK_FASTOPEN_FLAG} <proxy_port> <other_port>");
            return ExitCode::from(2);
        };
        let caps = nono::CapabilitySet::new()
            .proxy_only(proxy_port)
            .block_dns();
        if let Err(err) = nono::Sandbox::apply_seccomp(&caps, nono::SeccompOpts::network_baseline())
        {
            eprintln!("applying Landlock failed: {err}");
            return ExitCode::from(3);
        }
        // Control: the port rule is active for connect().
        match TcpStream::connect((Ipv4Addr::LOCALHOST, other_port)) {
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
            other => {
                eprintln!("connect() to a non-proxy port returned {other:?}");
                return ExitCode::from(4);
            }
        }
        // Control: Fast Open works on this host.
        match send_fastopen(proxy_port) {
            Ok(reply) if reply == "PONG\n" => {}
            other => {
                eprintln!("Fast Open to the proxy port returned {other:?}");
                return ExitCode::from(5);
            }
        }
        match send_fastopen(other_port) {
            Ok(reply) if reply == "OTHER\n" => println!("not covered (connection opened)"),
            Err(err) if err.kind() == ErrorKind::PermissionDenied => println!("covered ({err})"),
            other => {
                eprintln!("Fast Open to a non-proxy port returned {other:?}");
                return ExitCode::from(6);
            }
        }
        ExitCode::SUCCESS
    }

    #[allow(unsafe_code)]
    fn socket(family: i32, kind: i32) -> std::io::Result<OwnedFd> {
        // SAFETY: `socket(2)` takes no pointers and returns a fresh FD or -1.
        unsafe {
            match libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) {
                -1 => Err(std::io::Error::last_os_error()),
                fd => Ok(OwnedFd::from_raw_fd(fd)),
            }
        }
    }

    #[allow(unsafe_code)]
    fn socketpair(kind: i32) -> std::io::Result<[OwnedFd; 2]> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two FDs the kernel writes on success.
        unsafe {
            let kind = kind | libc::SOCK_CLOEXEC;
            match libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) {
                0 => Ok(fds.map(|fd| OwnedFd::from_raw_fd(fd))),
                _ => Err(std::io::Error::last_os_error()),
            }
        }
    }

    #[allow(unsafe_code)]
    fn connect_unix(sock: &UnixStream, path: &Path) -> std::io::Result<()> {
        let mut addr = libc::sockaddr_un {
            sun_family: libc::AF_UNIX as libc::sa_family_t,
            sun_path: [0; 108],
        };
        let path = path.as_os_str().as_encoded_bytes();
        assert!(path.len() < addr.sun_path.len(), "socket path too long");
        for (slot, byte) in addr.sun_path.iter_mut().zip(path) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: `addr` is live, NUL-terminated, and passed with its size.
        let rc = unsafe {
            libc::connect(
                sock.as_raw_fd(),
                (&raw const addr).cast(),
                size_of_val(&addr) as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn ping(addr: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"PING\n")?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply)
}

/// One runtime under test and what the suite may assume about it.
struct Adapter {
    runtime: Box<dyn Runtime>,
    /// This test binary as the sandbox can execute it.
    probe: PathBuf,
    /// Extra grant needed for `probe` to be visible in the sandbox.
    probe_grant: Option<PathBuf>,
    denial: Denial,
    /// Whether `kill()` also ends descendants that left the process group via
    /// `setsid()` (`OQ-01`).
    contains_detached: bool,
}

impl Adapter {
    fn nono(headless_stdio: HeadlessStdio) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        Ok(Self {
            runtime: Box::new(NonoRuntime::with_config(NonoRuntimeConfig {
                launcher_exe: Some(exe.clone()),
                headless_stdio,
                ..NonoRuntimeConfig::default()
            })),
            probe: exe,
            probe_grant: None,
            denial: Denial::Kernel,
            contains_detached: false,
        })
    }

    /// Builds the microVM adapter from `BULKHEAD_TEST_MSB_*`, or explains why
    /// this host cannot run it.
    async fn microsandbox() -> Result<Self, String> {
        let var = |key: &str| std::env::var_os(key).map(PathBuf::from);
        let probe = var("BULKHEAD_TEST_MSB_GUEST_PROBE").ok_or_else(|| {
            "BULKHEAD_TEST_MSB_GUEST_PROBE (this test built for aarch64-unknown-linux-musl) is unset"
                .to_owned()
        })?;
        let probe = probe
            .canonicalize()
            .map_err(|e| format!("guest probe '{}': {e}", probe.display()))?;
        let image = std::env::var("BULKHEAD_TEST_MSB_IMAGE");
        let runtime = MicrosandboxRuntime::new(MicrosandboxRuntimeConfig {
            msb_exe: var("BULKHEAD_TEST_MSB_EXE"),
            state_dir: var("BULKHEAD_TEST_MSB_STATE_DIR"),
            memory_mib: 512,
            ..MicrosandboxRuntimeConfig::new(image.as_deref().unwrap_or("alpine:3.23"))
        });
        runtime.check_support().await.map_err(|e| e.to_string())?;
        Ok(Self {
            runtime: Box::new(runtime),
            probe_grant: Some(probe.clone()),
            probe,
            denial: Denial::Absent,
            contains_detached: true,
        })
    }

    fn spec(&self, dirs: &Dirs, args: Vec<String>) -> Result<RuntimeSpec, String> {
        let sid = SessionId::parse("cafebabe").map_err(|e| e.to_string())?;
        let run = RunId::new("20261230T070000Z", &sid).map_err(|e| e.to_string())?;
        Ok(RuntimeSpec {
            session_id: sid,
            run_id: run,
            program: path_arg(&self.probe),
            args,
            workspace_dir: dirs.workspace(),
            extra_reads: self.probe_grant.iter().cloned().collect(),
            extra_writes: Vec::new(),
            audit_state_dir: dirs.audit(),
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            proxy_port: 18080,
            interactive: false,
            activity_observer: None,
        })
    }

    async fn spawn(&self, spec: RuntimeSpec) -> Result<Box<dyn SandboxHandle>, String> {
        self.runtime
            .spawn(spec)
            .await
            .map_err(|e| format!("spawn failed: {e}"))
    }
}

/// Host directories for one sandbox run.
struct Dirs(TempDir);

impl Dirs {
    fn new() -> Result<Self, String> {
        let dirs = Self(TempDir::new().map_err(|e| e.to_string())?);
        for dir in [dirs.workspace(), dirs.audit(), dirs.private(), dirs.reads()] {
            fs::create_dir(&dir).map_err(|e| e.to_string())?;
        }
        Ok(dirs)
    }

    fn workspace(&self) -> PathBuf {
        self.0.path().join("workspace")
    }

    fn audit(&self) -> PathBuf {
        self.0.path().join("audit")
    }

    fn private(&self) -> PathBuf {
        self.0.path().join("host_private")
    }

    fn reads(&self) -> PathBuf {
        self.0.path().join("read_only")
    }
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

async fn run_all_conformance_tests() -> Result<(), String> {
    test_fd_sweep_in_child_process()?;

    let mut adapters = Vec::new();
    match check_platform_support() {
        Ok(support) => {
            println!(
                "platform sandbox supported ({}): {}",
                support.platform, support.details
            );
            adapters.push(Adapter::nono(HeadlessStdio::Inherit)?);
            #[cfg(target_os = "linux")]
            report_landlock_fastopen().await?;
            let nono = Adapter::nono(HeadlessStdio::Null)?;
            for interactive in [false, true] {
                test_root_exit_kills_background_processes(&nono, interactive).await?;
                test_kill_while_forking_leaves_no_survivors(&nono, interactive).await?;
            }
        }
        Err(RuntimeError::Unsupported(reason)) => {
            println!(
                "kernel sandbox unavailable on this host ({reason}); verifying fail-closed Unsupported behavior"
            );
            test_spawn_fails_closed(&Adapter::nono(HeadlessStdio::Null)?).await?;
        }
        Err(other) => {
            return Err(format!("unexpected check_platform_support error: {other}"));
        }
    }

    match Adapter::microsandbox().await {
        Ok(adapter) => adapters.push(adapter),
        Err(reason) if std::env::var_os("BULKHEAD_TEST_REQUIRE_MSB").is_some() => {
            return Err(format!(
                "microsandbox is required but unavailable: {reason}"
            ));
        }
        Err(reason) => {
            println!("SKIPPED microsandbox conformance: {reason}");
        }
    }

    let present: Vec<_> = HOST_RESOLVER_SOCKETS
        .iter()
        .filter(|path| UnixStream::connect(path).is_ok())
        .collect();
    println!("resolver/bus sockets reachable from the host: {present:?}");

    for adapter in &adapters {
        let name = adapter.runtime.name();
        let context = |test: &'static str| move |e| format!("[{name}] {test}: {e}");
        test_isolation(adapter)
            .await
            .map_err(context("isolation"))?;
        test_kill(adapter, false).await.map_err(context("kill"))?;
        test_kill(adapter, true)
            .await
            .map_err(context("interactive kill"))?;
        test_interactive_pty(adapter)
            .await
            .map_err(context("interactive"))?;
        test_with_unread_stdout(adapter, SCENARIO_STALLED_STDOUT)
            .map_err(context("unread stdout"))?;
        test_with_unread_stdout(adapter, SCENARIO_STALLED_TERMINAL)
            .map_err(context("unread stdout and input"))?;
        test_with_unread_stdout(adapter, SCENARIO_LARGE_PASTE).map_err(context("large paste"))?;
        test_final_output(adapter).map_err(context("final output"))?;
        println!(
            "[{name}] conformance passed (setsid() descendants contained on kill: {})",
            adapter.contains_detached
        );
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

/// Prints whether the Landlock port rule alone stops a TCP Fast Open send. The
/// answer depends on the kernel, so it is reported and not asserted.
#[cfg(target_os = "linux")]
async fn report_landlock_fastopen() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let (proxy_port, _, proxy_task) = serve_loopback(b"PONG\n").await?;
    let (other_port, _, other_task) = serve_loopback(b"OTHER\n").await?;
    let output = tokio::process::Command::new(exe)
        .arg(PROBE_LANDLOCK_FASTOPEN_FLAG)
        .args([proxy_port.to_string(), other_port.to_string()])
        .output()
        .await
        .map_err(|e| format!("failed spawning Fast Open probe: {e}"))?;
    proxy_task.abort();
    other_task.abort();
    if !output.status.success() {
        return Err(format!("Fast Open probe failed: {output:?}"));
    }
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!(
        "Landlock port rule without the notifier, sendto(MSG_FASTOPEN) on kernel {}: {}",
        kernel.trim(),
        String::from_utf8_lossy(&output.stdout).trim()
    );
    Ok(())
}

async fn test_spawn_fails_closed(adapter: &Adapter) -> Result<(), String> {
    let dirs = Dirs::new()?;
    match adapter
        .runtime
        .spawn(adapter.spec(&dirs, Vec::new())?)
        .await
    {
        Err(RuntimeError::Unsupported(_)) => Ok(()),
        Ok(_) => Err("expected RuntimeError::Unsupported, but spawn succeeded".to_owned()),
        Err(other) => Err(format!("expected RuntimeError::Unsupported, got {other:?}")),
    }
}

/// Serves `reply` to every connection on an ephemeral loopback port and counts
/// the connections.
async fn serve_loopback(
    reply: &'static [u8],
) -> Result<(u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback listener failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(_)) = lines.next_line().await {
                let _ = writer.write_all(reply).await;
                let _ = writer.shutdown().await;
            }
        }
    });
    Ok((port, hits, task))
}

async fn test_isolation(adapter: &Adapter) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let write = |path: PathBuf, text: &str| fs::write(path, text).map_err(|e| e.to_string());
    write(dirs.audit().join("audit.jsonl"), "{\"seq\":1}\n")?;
    write(dirs.private().join("host_secret.txt"), "do-not-read")?;
    write(dirs.reads().join("input.txt"), "input")?;
    let _unix_listeners = [dirs.private(), dirs.workspace()]
        .map(|dir| UnixListener::bind(dir.join("host.sock")))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("bind unix test socket failed: {e}"))?;
    let host_home =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| "HOME env var not set".to_owned())?);

    let (proxy_port, proxy_hits, proxy_task) = serve_loopback(b"PONG\n").await?;
    let (other_port, other_hits, other_task) = serve_loopback(b"OTHER\n").await?;

    // Open an intentionally non-CLOEXEC pipe FD in the parent to verify it does
    // not reach the sandboxed program.
    let (leaked_r, leaked_w) = nix::unistd::pipe().map_err(|e| format!("pipe failed: {e}"))?;

    let mut spec = adapter.spec(
        &dirs,
        vec![
            PROBE_SANDBOX_FLAG.to_owned(),
            adapter.denial.as_arg().to_owned(),
            proxy_port.to_string(),
            other_port.to_string(),
            path_arg(&dirs.workspace()),
            path_arg(&dirs.audit()),
            path_arg(&dirs.private()),
            path_arg(&host_home),
            leaked_r.as_raw_fd().to_string(),
            LITERAL_ARG.to_owned(),
        ],
    )?;
    spec.proxy_port = proxy_port;
    spec.extra_reads.push(dirs.reads());
    spec.env.insert(
        PROXY_URL_ENV_KEY.to_owned(),
        format!("http://127.0.0.1:{proxy_port}"),
    );
    spec.secret_env.insert(
        "BULKHEAD_TEST_PLACEHOLDER".to_owned(),
        SecretValue::new("bk_ph_v1_cafebabe_0123456789abcdef"),
    );

    let handle = adapter.spawn(spec).await?;
    if handle.pid().is_none() {
        return Err("local runtime reported no host PID".to_owned());
    }
    let exit = handle
        .wait()
        .await
        .map_err(|e| format!("handle.wait failed: {e}"))?;

    drop((leaked_r, leaked_w));
    proxy_task.abort();
    other_task.abort();

    if exit.exit_code != Some(0) || exit.signal.is_some() {
        return Err(format!("sandbox probe exited non-zero: {exit:?}"));
    }
    let hits = |counter: &AtomicUsize| counter.load(Ordering::Relaxed);
    if (hits(&proxy_hits), hits(&other_hits)) != (1, 0) {
        return Err(format!(
            "expected 1 proxy and 0 other connections on the host, saw {proxy_hits:?} and {other_hits:?}"
        ));
    }
    let written = fs::read_to_string(dirs.workspace().join("sandbox_write_ok.txt"))
        .map_err(|e| format!("workspace file not written by sandboxed child: {e}"))?;
    if written != "verified" {
        return Err(format!("unexpected workspace file content: {written:?}"));
    }
    Ok(())
}

/// Kills a sandbox holding a same-group child and a `setsid()` child, and
/// checks which of their heartbeats stop.
async fn test_kill(adapter: &Adapter, interactive: bool) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let mut spec = adapter.spec(
        &dirs,
        vec![PROBE_TREE_FLAG.to_owned(), path_arg(&dirs.workspace())],
    )?;
    spec.interactive = interactive;
    let handle = adapter.spawn(spec).await?;

    let grouped = dirs.workspace().join("grouped.beat");
    let detached = dirs.workspace().join("detached.beat");
    let beats = |path: &Path| fs::metadata(path).map_or(0, |meta| meta.len());

    let deadline = Instant::now() + Duration::from_secs(5);
    while beats(&grouped) < 3 || beats(&detached) < 3 {
        if Instant::now() >= deadline {
            let _ = handle.kill().await;
            return Err("timed out waiting for descendant heartbeats".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let t0 = Instant::now();
    handle
        .kill()
        .await
        .map_err(|e| format!("handle.kill failed: {e}"))?;
    let exit = tokio::time::timeout(Duration::from_secs(2), handle.wait())
        .await
        .map_err(|_| "handle.wait timed out after kill()".to_owned())?
        .map_err(|e| format!("handle.wait failed: {e}"))?;
    let kill_elapsed = t0.elapsed();
    if exit.signal != Some(libc::SIGKILL) {
        return Err(format!("expected SIGKILL (9), got {exit:?}"));
    }
    if kill_elapsed > Duration::from_secs(1) {
        return Err(format!("kill and wait took too long: {kill_elapsed:?}"));
    }

    // Allow in-flight writes to land, then compare two samples.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = (beats(&grouped), beats(&detached));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = (beats(&grouped), beats(&detached));

    if !adapter.contains_detached {
        // The survivor is a host process started by this test; end it.
        let pid = fs::read_to_string(dirs.workspace().join("detached.pid"))
            .ok()
            .and_then(|raw| raw.trim().parse().ok())
            .ok_or_else(|| "detached descendant left no PID".to_owned())?;
        let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
    }
    if before.0 != after.0 {
        return Err("same-group descendant survived kill()".to_owned());
    }
    if (before.1 == after.1) != adapter.contains_detached {
        return Err(format!(
            "setsid() descendant: expected contained={}, heartbeat went {} -> {} bytes",
            adapter.contains_detached, before.1, after.1
        ));
    }

    // wait() and kill() after reaping must be safe and idempotent.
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
        .map_err(|e| format!("post-exit kill failed: {e}"))
}

async fn test_interactive_pty(adapter: &Adapter) -> Result<(), String> {
    let dirs = Dirs::new()?;
    let marker = dirs.workspace().join("tty_ok.txt");
    let mut spec = adapter.spec(
        &dirs,
        vec![PROBE_INTERACTIVE_TTY_FLAG.to_owned(), path_arg(&marker)],
    )?;
    spec.interactive = true;
    let handle = adapter.spawn(spec).await?;

    let exit = tokio::time::timeout(Duration::from_secs(5), handle.wait())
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

/// Starts this binary as a supervisor with a pipe as its stdout.
fn start_supervisor(adapter: &Adapter, scenario: &str) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    Command::new(exe)
        .args([SUPERVISOR_FLAG, adapter.runtime.name(), scenario])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to start supervisor: {e}"))
}

/// Runs a scenario while nobody reads the supervisor's stdout.
fn test_with_unread_stdout(adapter: &Adapter, scenario: &str) -> Result<(), String> {
    let mut supervisor = start_supervisor(adapter, scenario)?;
    // Keeps the read end open, so the pipe fills up instead of breaking.
    let _unread = supervisor.stdout.take();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match supervisor.try_wait().map_err(|e| e.to_string())? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => return Err(format!("supervisor failed: {status}")),
            None if Instant::now() >= deadline => {
                let _ = supervisor.kill();
                let _ = supervisor.wait();
                return Err("supervisor did not finish".to_owned());
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Everything a program writes before exiting reaches a stdout that is read.
fn test_final_output(adapter: &Adapter) -> Result<(), String> {
    let output = start_supervisor(adapter, SCENARIO_FINAL_OUTPUT)?
        .wait_with_output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("supervisor failed: {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines();
    for n in 0..FINAL_OUTPUT_LINES {
        // macOS can repeat the `\r` it inserts when the PTY's queue is full.
        let line = lines.next().map(|line| line.trim_end_matches('\r'));
        if line != Some(format!("line {n}").as_str()) {
            return Err(format!("line {n} of {FINAL_OUTPUT_LINES} reads {line:?}"));
        }
    }
    match lines.next() {
        None => Ok(()),
        extra => Err(format!("unexpected trailing output: {extra:?}")),
    }
}

/// Launches `/bin/sh -c script` sandboxed, with the workspace as `$1`.
async fn spawn_shell(
    adapter: &Adapter,
    dirs: &Dirs,
    script: &str,
    interactive: bool,
) -> Result<Box<dyn SandboxHandle>, String> {
    let args = ["-c", script, "sh", &path_arg(&dirs.workspace())].map(str::to_owned);
    let mut spec = adapter.spec(dirs, args.to_vec())?;
    spec.program = "/bin/sh".to_owned();
    spec.interactive = interactive;
    adapter.spawn(spec).await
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
async fn test_root_exit_kills_background_processes(
    adapter: &Adapter,
    interactive: bool,
) -> Result<(), String> {
    let context = format!("root exit (interactive={interactive})");
    let dirs = Dirs::new()?;
    // Ignoring SIGHUP keeps the background process alive when an interactive
    // session leader exits, as `nohup` would.
    let script = r#"trap '' HUP; sleep 300 & echo $! > "$1/bg.pid"; exit 7"#;
    let handle = spawn_shell(adapter, &dirs, script, interactive).await?;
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
    fs::read_to_string(dirs.workspace().join("bg.pid"))
        .map_err(|e| format!("{context}: background pid missing: {e}"))?;
    handle
        .kill()
        .await
        .map_err(|e| format!("{context}: kill after exit failed: {e}"))
}

/// On macOS a child being forked during `killpg` joins the group without
/// receiving the signal, so a single `killpg` is not enough.
async fn test_kill_while_forking_leaves_no_survivors(
    adapter: &Adapter,
    interactive: bool,
) -> Result<(), String> {
    const ROUNDS: u64 = 12;
    // Several loops fork at once, which makes hitting the window likely.
    let script = r#"
        fork() { i=0; while [ $i -lt 100 ]; do sleep 15 & i=$((i+1)); done; wait; }
        fork & fork & fork & : > "$1/forking"; fork"#;
    for round in 0..ROUNDS {
        let context = format!("kill while forking (interactive={interactive}, round={round})");
        let dirs = Dirs::new()?;
        let handle = spawn_shell(adapter, &dirs, script, interactive).await?;
        let root = handle.pid().ok_or("missing root pid")?;

        let forking = dirs.workspace().join("forking");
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
