//! Interactive PTY allocation, terminal restoration, and `TurnActivityObserver`
//! human-submit detection (RFC-001 §5, RFC-006 §6.2).

use std::fmt;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::{Duration, Instant};

use bulkhead_core::{RuntimeError, TurnActivityObserver};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty::{OpenptyResult, openpty};
use nix::sys::termios::{SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr};
use tokio::task::JoinHandle as TokioJoinHandle;

use crate::fd::{create_cloexec_pipe, set_cloexec};

/// Bracketed-paste start escape sequence (`ESC [ 2 0 0 ~`).
const PASTE_START: &[u8] = b"\x1b[200~";
/// Bracketed-paste end escape sequence (`ESC [ 2 0 1 ~`).
const PASTE_END: &[u8] = b"\x1b[201~";

/// How long after shutdown the output thread may keep forwarding output the
/// PTY already holds.
const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// How long after shutdown the output thread waits for a stdout that accepts
/// nothing before dropping the remaining output.
const DRAIN_STALL_TIMEOUT: Duration = Duration::from_millis(100);

/// How long [`PtyProxy::shutdown`] waits for its threads. Longer than
/// [`DRAIN_TIMEOUT`], so it only expires if a system call blocks after `poll`
/// reported the descriptor ready.
const JOIN_TIMEOUT: Duration = Duration::from_millis(750);

/// Pause before retrying a descriptor that `poll` reports ready but that
/// transfers nothing.
const RETRY_DELAY: Duration = Duration::from_millis(5);

/// Streaming byte scanner that counts human submit events (`\r`, `\n`, or
/// coalesced `\r\n` outside bracketed paste `\x1b[200~ ... \x1b[201~`) across
/// arbitrary read chunk boundaries (RFC-006 §6.2).
#[derive(Debug, Default)]
pub struct BracketedPasteEnterParser {
    in_paste: bool,
    pending_esc: Vec<u8>,
    last_was_cr: bool,
}

impl BracketedPasteEnterParser {
    /// Creates a fresh parser starting outside bracketed paste.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a chunk of raw PTY input bytes and returns the number of human
    /// submit events observed in this chunk.
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        let mut submits = 0usize;

        for &b in bytes {
            if !self.pending_esc.is_empty() {
                self.pending_esc.push(b);
                let target = if self.in_paste {
                    PASTE_END
                } else {
                    PASTE_START
                };
                if target.starts_with(&self.pending_esc) {
                    if self.pending_esc.len() == target.len() {
                        self.in_paste = !self.in_paste;
                        self.pending_esc.clear();
                        self.last_was_cr = false;
                    }
                    continue;
                }
                // Escape sequence diverged; inspect any buffered bytes after
                // the leading ESC in case a new ESC or CR/LF arrived.
                let buffered = std::mem::take(&mut self.pending_esc);
                self.last_was_cr = false;
                for &rem in &buffered[1..] {
                    submits += self.process_plain_byte(rem);
                }
                continue;
            }

            submits += self.process_plain_byte(b);
        }

        submits
    }

    fn process_plain_byte(&mut self, b: u8) -> usize {
        if b == 0x1b {
            self.last_was_cr = false;
            self.pending_esc.push(b);
            return 0;
        }
        if self.in_paste {
            self.last_was_cr = false;
            return 0;
        }
        if b == b'\r' {
            self.last_was_cr = true;
            return 1;
        }
        if b == b'\n' {
            let was_cr = self.last_was_cr;
            self.last_was_cr = false;
            return usize::from(!was_cr);
        }
        self.last_was_cr = false;
        0
    }
}

/// RAII guard restoring host stdin terminal attributes on drop.
pub struct TermiosGuard {
    saved: Termios,
}

impl fmt::Debug for TermiosGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TermiosGuard").finish_non_exhaustive()
    }
}

impl TermiosGuard {
    /// Puts host stdin into raw mode if it is a TTY, returning a guard that
    /// restores the original attributes on drop. Returns `Ok(None)` when stdin
    /// is not a TTY (e.g., CI or piped execution).
    pub fn enter_raw_if_tty() -> Result<Option<Self>, RuntimeError> {
        let stdin = io::stdin();
        if !is_tty(stdin.as_fd()) {
            return Ok(None);
        }
        let saved = tcgetattr(stdin.as_fd())
            .map_err(|e| RuntimeError::LaunchFailed(format!("failed to read host termios: {e}")))?;
        let mut raw = saved.clone();
        cfmakeraw(&mut raw);
        tcsetattr(stdin.as_fd(), SetArg::TCSANOW, &raw).map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to set host stdin raw mode: {e}"))
        })?;
        Ok(Some(Self { saved }))
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        let stdin = io::stdin();
        let _ = tcsetattr(stdin.as_fd(), SetArg::TCSANOW, &self.saved);
    }
}

/// Allocated PTY master/slave pair ready to attach to an interactive sandboxed
/// child process.
pub struct AllocatedPty {
    /// Master end retained by the parent supervisor (`FD_CLOEXEC` and
    /// `O_NONBLOCK` set; every duplicate shares the latter).
    pub master: OwnedFd,
    /// Slave end (`FD_CLOEXEC` set; `dup2` onto FD 0/1/2 clears `FD_CLOEXEC` in
    /// the child while preventing leaks to concurrent spawns in the parent).
    pub slave: OwnedFd,
}

impl fmt::Debug for AllocatedPty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllocatedPty")
            .field("master_fd", &self.master.as_raw_fd())
            .field("slave_fd", &self.slave.as_raw_fd())
            .finish()
    }
}

/// Allocates a dedicated PTY pair with `FD_CLOEXEC` set on both ends and a
/// non-blocking master, and mirrors the host TTY window size if stdin is a TTY.
pub fn allocate_pty() -> Result<AllocatedPty, RuntimeError> {
    let OpenptyResult { master, slave } = openpty(None, None).map_err(|e| {
        RuntimeError::LaunchFailed(format!("failed to allocate interactive PTY: {e}"))
    })?;
    set_cloexec(&master)?;
    set_cloexec(&slave)?;
    // Bulkhead alone uses the master's open file description; the sandboxed
    // program gets the slave's.
    fcntl(&master, FcntlArg::F_GETFL)
        .map(|flags| OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK)
        .and_then(|flags| fcntl(&master, FcntlArg::F_SETFL(flags)))
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to make PTY master non-blocking: {e}"))
        })?;
    let _ = copy_host_winsize_to(master.as_fd());
    Ok(AllocatedPty { master, slave })
}

/// Detaches from the parent controlling terminal and acquires FD 0 (the PTY
/// slave) as the new session's controlling terminal inside the single-threaded
/// re-exec launcher (RFC-001 §5).
#[allow(unsafe_code)]
pub fn attach_controlling_tty_in_child() -> Result<(), RuntimeError> {
    nix::unistd::setsid().map_err(|e| {
        RuntimeError::LaunchFailed(format!("setsid() failed in interactive launcher: {e}"))
    })?;

    // SAFETY: `ioctl(0, TIOCSCTTY, 0)` attaches stdin (the PTY slave FD
    // inherited from `openpty`) as the controlling terminal of the newly
    // created session. Called once in the single-threaded re-exec launcher
    // before sandbox activation and exec.
    #[allow(clippy::useless_conversion)]
    let rc = unsafe { libc::ioctl(0, libc::TIOCSCTTY.into(), 0 as libc::c_int) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(RuntimeError::LaunchFailed(format!(
            "ioctl(TIOCSCTTY) failed in interactive launcher: {err}"
        )));
    }
    Ok(())
}

/// Active interactive PTY proxy owning the host raw-mode guard, `poll(2)`
/// wakeup pipes, and stoppable forwarding threads/tasks.
///
/// Uses dedicated `poll(2)`-multiplexed OS threads with wakeup pipes rather
/// than blocking `tokio::task::spawn_blocking` reads so `shutdown()` unblocks
/// promptly on child exit, even while the host's stdout is not being read,
/// without hanging Tokio `Runtime::drop()` or stealing host keystrokes.
pub struct PtyProxy {
    wakeup_writers: Vec<OwnedFd>,
    threads: Vec<ThreadJoinHandle<()>>,
    /// Disconnects once every thread has released its PTY master handle.
    threads_done: mpsc::Receiver<()>,
    async_tasks: Vec<TokioJoinHandle<()>>,
    _termios: Option<TermiosGuard>,
}

impl fmt::Debug for PtyProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtyProxy")
            .field("active_threads", &self.threads.len())
            .field("active_async_tasks", &self.async_tasks.len())
            .finish()
    }
}

impl PtyProxy {
    /// Starts forwarding PTY output to host stdout, host stdin (when stdin is
    /// a TTY) to PTY master with `TurnActivityObserver` human-submit scanning,
    /// and `SIGWINCH` window-size updates to the PTY master.
    pub fn start(
        master: OwnedFd,
        observer: Option<Arc<dyn TurnActivityObserver>>,
    ) -> Result<Self, RuntimeError> {
        let termios = TermiosGuard::enter_raw_if_tty()?;
        let mut wakeup_writers = Vec::new();
        let mut threads = Vec::new();
        let (done_tx, threads_done) = mpsc::channel::<()>();
        let mut async_tasks = Vec::new();

        // Duplicate master FD (with CLOEXEC) for independent reader/writer/resize
        // handles without sharing mutable file references across threads.
        let master_read = master.try_clone().map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to clone PTY master for reading: {e}"))
        })?;
        set_cloexec(&master_read)?;

        let master_write = master.try_clone().map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to clone PTY master for writing: {e}"))
        })?;
        set_cloexec(&master_write)?;

        // 1. PTY master -> host stdout (poll-multiplexed with wakeup pipe).
        let (out_wake_r, out_wake_w) = create_cloexec_pipe()?;
        wakeup_writers.push(out_wake_w);
        let out_done = done_tx.clone();
        threads.push(
            std::thread::Builder::new()
                .name("bulkhead-pty-out".to_owned())
                .spawn(move || {
                    let _done = out_done;
                    forward_pty_output(master_read, out_wake_r, io::stdout().as_fd());
                })
                .map_err(|e| {
                    RuntimeError::LaunchFailed(format!("failed spawning PTY output thread: {e}"))
                })?,
        );

        // 2. Host stdin -> PTY master (only when host stdin is a TTY; non-TTY
        // interactive spawns in tests/CI skip reading host stdin).
        if is_tty(io::stdin().as_fd()) {
            let (in_wake_r, in_wake_w) = create_cloexec_pipe()?;
            wakeup_writers.push(in_wake_w);
            threads.push(
                std::thread::Builder::new()
                    .name("bulkhead-pty-in".to_owned())
                    .spawn(move || {
                        let _done = done_tx;
                        forward_tty_stdin(master_write, in_wake_r, io::stdin().as_fd(), observer);
                    })
                    .map_err(|e| {
                        RuntimeError::LaunchFailed(format!("failed spawning PTY input thread: {e}"))
                    })?,
            );

            // 3. Forward SIGWINCH to PTY master.
            if let Ok(mut sigwinch) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            {
                async_tasks.push(tokio::spawn(async move {
                    while sigwinch.recv().await.is_some() {
                        let _ = copy_host_winsize_to(master.as_fd());
                    }
                }));
            }
        } else {
            // Retain `master` and `master_write` until `shutdown()` aborts this
            // future so the slave does not receive premature SIGHUP while the
            // child runs in non-TTY interactive tests.
            async_tasks.push(tokio::spawn(async move {
                let _hold = (master, master_write);
                std::future::pending::<()>().await;
            }));
        }

        Ok(Self {
            wakeup_writers,
            threads,
            threads_done,
            async_tasks,
            _termios: termios,
        })
    }

    /// Wakes all `poll(2)` forwarding threads immediately via their wakeup
    /// pipes, restores host termios immediately, aborts async tasks, and joins
    /// the I/O threads.
    ///
    /// Output the PTY still holds is forwarded first, as long as the host's
    /// stdout accepts it. Always returns within a second.
    pub fn shutdown(&mut self) {
        // Restore host terminal attributes immediately on kill/exit.
        drop(self._termios.take());
        // Closing wakeup write ends immediately triggers POLLHUP on each
        // reader thread's wakeup pipe, unblocking `poll(2)`.
        self.wakeup_writers.clear();
        for handle in self.async_tasks.drain(..) {
            handle.abort();
        }
        if !self.threads.is_empty()
            && self.threads_done.recv_timeout(JOIN_TIMEOUT) == Err(mpsc::RecvTimeoutError::Timeout)
        {
            // Detached threads end once their system call returns.
            tracing::warn!("PTY forwarding thread is blocked; continuing without it");
            self.threads.clear();
        }
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for PtyProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Host stdout as written by the PTY output thread, without ever changing the
/// open file description that the parent shell may share.
enum HostStdout<'a> {
    /// A terminal, reopened by name with `O_NONBLOCK`. Terminals can report
    /// being writable and still block, because they accept partial writes.
    Terminal(std::fs::File),
    /// Anything else, or a terminal that could not be reopened. Each write is
    /// at most `PIPE_BUF` bytes, which a pipe reported writable accepts without
    /// blocking unless another process fills it first.
    Shared(BorrowedFd<'a>),
}

impl<'a> HostStdout<'a> {
    fn new(fd: BorrowedFd<'a>) -> Self {
        reopen_terminal(fd).map_or(Self::Shared(fd), Self::Terminal)
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Terminal(file) => file.as_fd(),
            Self::Shared(fd) => *fd,
        }
    }

    /// Writes all of `bytes`. Returns `false` if stdout failed, or if it stopped
    /// accepting output after shutdown.
    fn write_all(&self, mut bytes: &[u8], stop: &mut ShutdownSignal) -> bool {
        while !bytes.is_empty() {
            if !stop.wait_ready(self.as_fd(), PollFlags::POLLOUT, DRAIN_STALL_TIMEOUT) {
                return false;
            }
            let chunk = &bytes[..bytes.len().min(libc::PIPE_BUF)];
            match nix::unistd::write(self.as_fd(), chunk) {
                Ok(n) => bytes = &bytes[n..],
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => std::thread::sleep(RETRY_DELAY),
                Err(_) => return false,
            }
        }
        true
    }
}

/// Opens the terminal behind `fd` again, giving it file status flags of its own.
fn reopen_terminal(fd: BorrowedFd<'_>) -> Option<std::fs::File> {
    let path = nix::unistd::ttyname(fd).ok()?;
    // Opening a PTY multiplexer would allocate a new terminal.
    if path.ends_with("ptmx") {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let original = std::fs::File::from(fd.try_clone_to_owned().ok()?);
    let same_device = original.metadata().ok()?.rdev() == file.metadata().ok()?.rdev();
    same_device.then_some(file)
}

/// Shutdown request as seen by the PTY output thread.
struct ShutdownSignal {
    wakeup_r: OwnedFd,
    /// End of the drain period, set once shutdown has been requested.
    deadline: Option<Instant>,
}

impl ShutdownSignal {
    /// Waits until `fd` reports any of `events` or an error condition. Once
    /// shutdown has been requested, gives up after `grace` or at the end of the
    /// drain period and returns `false`.
    fn wait_ready(&mut self, fd: BorrowedFd<'_>, events: PollFlags, grace: Duration) -> bool {
        loop {
            let mut fds = [
                PollFd::new(fd, events),
                PollFd::new(self.wakeup_r.as_fd(), PollFlags::POLLIN),
            ];
            let result = match self.deadline {
                None => poll(&mut fds, PollTimeout::NONE),
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return false;
                    }
                    let timeout = PollTimeout::try_from(grace.min(remaining));
                    poll(&mut fds[..1], timeout.unwrap_or(PollTimeout::ZERO))
                }
            };
            match result {
                Ok(0) => return false,
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(_) => return false,
            }
            // Flags `poll` does not know read as `None`; treat them as set.
            let is_set = |fd: &PollFd<'_>| fd.revents().is_none_or(|ev| !ev.is_empty());
            let ready = is_set(&fds[0]);
            if self.deadline.is_none() && is_set(&fds[1]) {
                self.deadline = Some(Instant::now() + DRAIN_TIMEOUT);
            }
            if ready {
                return true;
            }
        }
    }
}

/// Forwards PTY output to `stdout` until the PTY hangs up, `stdout` fails, or
/// shutdown is requested and the output already in the PTY has been forwarded.
fn forward_pty_output(master_read: OwnedFd, wakeup_r: OwnedFd, stdout: BorrowedFd<'_>) {
    let mut reader = std::fs::File::from(master_read);
    let stdout = HostStdout::new(stdout);
    let mut stop = ShutdownSignal {
        wakeup_r,
        deadline: None,
    };
    let mut buf = [0u8; 4096];

    while stop.wait_ready(reader.as_fd(), PollFlags::POLLIN, Duration::ZERO) {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !stdout.write_all(&buf[..n], &mut stop) {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            // The program can discard its output after `poll` reported it.
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(RETRY_DELAY),
            Err(_) => break,
        }
    }
}

/// Waits until `fd` reports any of `events` or an error condition, and returns
/// what it reported. Returns `None` as soon as shutdown is requested.
fn poll_until_wakeup(
    fd: BorrowedFd<'_>,
    events: PollFlags,
    wakeup_r: &OwnedFd,
) -> Option<PollFlags> {
    loop {
        let mut fds = [
            PollFd::new(fd, events),
            PollFd::new(wakeup_r.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(_) => return None,
        }
        if fds[1].revents().is_none_or(|ev| !ev.is_empty()) {
            return None;
        }
        match fds[0].revents() {
            Some(ev) if ev.is_empty() => {}
            ev => return ev,
        }
    }
}

/// Forwards host terminal input to the PTY until either end closes or shutdown
/// is requested. Input that the program has not made room for by then is
/// dropped.
fn forward_tty_stdin(
    master_write: OwnedFd,
    wakeup_r: OwnedFd,
    stdin: BorrowedFd<'_>,
    observer: Option<Arc<dyn TurnActivityObserver>>,
) {
    let mut parser = BracketedPasteEnterParser::new();
    let mut buf = [0u8; 1024];

    while let Some(ev) = poll_until_wakeup(stdin, PollFlags::POLLIN, &wakeup_r) {
        if !ev.contains(PollFlags::POLLIN) {
            break;
        }
        // Reads the descriptor directly: `io::Stdin` would buffer bytes that
        // `poll` cannot see.
        let chunk = match nix::unistd::read(stdin, &mut buf) {
            Ok(0) => break,
            Ok(n) => &buf[..n],
            Err(Errno::EINTR) => continue,
            Err(Errno::EAGAIN) => {
                std::thread::sleep(RETRY_DELAY);
                continue;
            }
            Err(_) => break,
        };
        if let Some(ref obs) = observer {
            for _ in 0..parser.feed(chunk) {
                obs.on_human_submit();
            }
        }
        if !write_input(&master_write, chunk, &wakeup_r) {
            break;
        }
    }
}

/// Writes all of `bytes` to the non-blocking PTY master, waiting for the program
/// to make room. Returns `false` on failure or once shutdown is requested.
fn write_input(master: &OwnedFd, mut bytes: &[u8], wakeup_r: &OwnedFd) -> bool {
    while !bytes.is_empty() {
        if poll_until_wakeup(master.as_fd(), PollFlags::POLLOUT, wakeup_r).is_none() {
            return false;
        }
        match nix::unistd::write(master, bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => std::thread::sleep(RETRY_DELAY),
            Err(_) => return false,
        }
    }
    true
}

#[allow(unsafe_code)]
fn is_tty(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: `isatty` is a read-only POSIX query on a valid borrowed FD.
    unsafe { libc::isatty(fd.as_raw_fd()) == 1 }
}

#[allow(unsafe_code)]
fn copy_host_winsize_to(master: BorrowedFd<'_>) -> io::Result<()> {
    let stdin = io::stdin();
    if !is_tty(stdin.as_fd()) {
        return Ok(());
    }
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `TIOCGWINSZ` writes into our stack-allocated `libc::winsize`,
    // and `TIOCSWINSZ` reads from it on valid borrowed FDs.
    #[allow(clippy::useless_conversion)]
    let rc_get = unsafe { libc::ioctl(stdin.as_raw_fd(), libc::TIOCGWINSZ.into(), &mut ws) };
    if rc_get < 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::useless_conversion)]
    let rc_set = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ.into(), &ws) };
    if rc_set < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parser_counts_enter_and_coalesces_crlf_outside_bracketed_paste() {
        let mut p = BracketedPasteEnterParser::new();
        assert_eq!(p.feed(b"hello\r"), 1);
        assert_eq!(p.feed(b"world\n"), 1);
        assert_eq!(p.feed(b"crlf\r\n"), 1);
        // Split CRLF across chunks also coalesces to 1 submit.
        assert_eq!(p.feed(b"split\r"), 1);
        assert_eq!(p.feed(b"\n"), 0);
        // Two consecutive LF count as 2 submits.
        assert_eq!(p.feed(b"\n\n"), 2);
        assert_eq!(p.feed(b"no enter"), 0);
    }

    #[test]
    fn parser_ignores_enter_inside_bracketed_paste_across_chunks() {
        let mut p = BracketedPasteEnterParser::new();
        // Split ESC[200~ across two chunks.
        assert_eq!(p.feed(b"prefix\x1b[20"), 0);
        assert_eq!(p.feed(b"0~line1\rline2\nline3\x1b[20"), 0);
        // Split ESC[201~ across chunks followed by real human Enter.
        assert_eq!(p.feed(b"1~\r"), 1);
    }

    #[test]
    fn parser_handles_unrelated_escape_sequences_before_enter() {
        let mut p = BracketedPasteEnterParser::new();
        // Up-arrow escape sequence followed by Enter.
        assert_eq!(p.feed(b"\x1b[A\r"), 1);
        // Diverged sequence containing an immediate CR.
        assert_eq!(p.feed(b"\x1b\r"), 1);
    }

    /// Starts the output thread, returning its shutdown trigger and a receiver
    /// that disconnects when it ends.
    fn start_output(master: OwnedFd, stdout: OwnedFd) -> (OwnedFd, mpsc::Receiver<()>) {
        let (wake_r, wake_w) = create_cloexec_pipe().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _done = done_tx;
            forward_pty_output(master, wake_r, stdout.as_fd());
        });
        (wake_w, done_rx)
    }

    fn assert_stops(done: &mpsc::Receiver<()>) {
        assert_eq!(
            done.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    /// Writes to `slave` until nothing downstream accepts more. Returns it with
    /// the number of bytes written.
    fn fill(slave: OwnedFd) -> (std::fs::File, usize) {
        fcntl(&slave, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        let mut slave = std::fs::File::from(slave);
        let mut written = 0;
        let mut last_progress = Instant::now();
        while last_progress.elapsed() < Duration::from_millis(200) {
            if let Ok(n) = slave.write(&[b'x'; 512]) {
                written += n;
                last_progress = Instant::now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        (slave, written)
    }

    fn assert_stops_while_stalled(stdout: OwnedFd) {
        let shared = stdout.try_clone().unwrap();
        let is_nonblocking = || {
            let flags = fcntl(&shared, FcntlArg::F_GETFL).unwrap();
            flags & libc::O_NONBLOCK != 0
        };
        let pty = allocate_pty().unwrap();
        let (wake, done) = start_output(pty.master, stdout);
        let _slave = fill(pty.slave);
        assert_eq!(done.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert!(!is_nonblocking(), "changed the shared file description");

        drop(wake);
        assert_stops(&done);
    }

    #[test]
    fn output_thread_stops_while_pipe_is_unread() {
        let (_unread, stdout) = create_cloexec_pipe().unwrap();
        assert_stops_while_stalled(stdout);
    }

    #[test]
    fn output_thread_stops_while_terminal_is_unread() {
        let host = allocate_pty().unwrap();
        assert!(matches!(
            HostStdout::new(host.slave.as_fd()),
            HostStdout::Terminal(_)
        ));
        assert_stops_while_stalled(host.slave);
    }

    #[test]
    fn output_thread_stops_while_program_keeps_writing() {
        let pty = allocate_pty().unwrap();
        let stdout = OwnedFd::from(std::fs::File::create("/dev/null").unwrap());
        let (wake, done) = start_output(pty.master, stdout);
        let mut slave = std::fs::File::from(pty.slave);
        std::thread::spawn(move || while slave.write_all(&[b'x'; 512]).is_ok() {});
        std::thread::sleep(Duration::from_millis(50));

        drop(wake);
        assert_stops(&done);
    }

    #[test]
    fn shutdown_forwards_output_already_in_the_pty() {
        let pty = allocate_pty().unwrap();
        let (_slave, written) = fill(pty.slave);
        let (read, stdout) = create_cloexec_pipe().unwrap();
        let (wake_r, wake_w) = create_cloexec_pipe().unwrap();
        // Shutdown is requested before anything has been forwarded.
        drop(wake_w);
        let master = pty.master;
        std::thread::spawn(move || forward_pty_output(master, wake_r, stdout.as_fd()));

        let mut out = Vec::new();
        std::fs::File::from(read).read_to_end(&mut out).unwrap();
        assert!(written > 0);
        assert_eq!(out.len(), written);
    }

    /// Starts the input thread on a program terminal in raw mode, with a pipe as
    /// the host's stdin. Returns that pipe, the program's terminal, the shutdown
    /// trigger, and a receiver that disconnects when the thread ends.
    fn start_input() -> (std::fs::File, std::fs::File, OwnedFd, mpsc::Receiver<()>) {
        let pty = allocate_pty().unwrap();
        let mut raw = tcgetattr(&pty.slave).unwrap();
        cfmakeraw(&mut raw);
        tcsetattr(&pty.slave, SetArg::TCSANOW, &raw).unwrap();
        let (stdin, keyboard) = create_cloexec_pipe().unwrap();
        let (wake_r, wake_w) = create_cloexec_pipe().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _done = done_tx;
            forward_tty_stdin(pty.master, wake_r, stdin.as_fd(), None);
        });
        (keyboard.into(), pty.slave.into(), wake_w, done_rx)
    }

    #[test]
    fn input_thread_stops_while_program_does_not_read() {
        let (keyboard, _program, wake, done) = start_input();
        let (_keyboard, _) = fill(keyboard.into());
        assert_eq!(done.try_recv(), Err(mpsc::TryRecvError::Empty));

        drop(wake);
        assert_stops(&done);
    }

    #[test]
    fn large_paste_reaches_a_slow_reader_complete() {
        let (mut keyboard, mut program, _wake, _done) = start_input();
        let paste: Vec<u8> = (0..30_000)
            .flat_map(|n| format!("line {n}\n").into_bytes())
            .collect();
        let expected = paste.clone();
        let typing = std::thread::spawn(move || {
            keyboard.write_all(&paste).unwrap();
            keyboard
        });

        std::thread::sleep(Duration::from_millis(200));
        let mut received = Vec::new();
        let mut buf = [0u8; 700];
        while received.len() < expected.len() {
            let n = program.read(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
            std::thread::sleep(Duration::from_micros(100));
        }
        assert!(received == expected, "paste was lost or reordered");
        drop(typing.join().unwrap());
    }

    #[test]
    fn allocate_pty_sets_cloexec_on_both_master_and_slave() {
        let pty = allocate_pty().unwrap();
        let master_flags = nix::fcntl::fcntl(&pty.master, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        let slave_flags = nix::fcntl::fcntl(&pty.slave, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        assert_ne!(master_flags & libc::FD_CLOEXEC, 0);
        assert_ne!(slave_flags & libc::FD_CLOEXEC, 0);
    }
}
