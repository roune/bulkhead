//! Interactive PTY allocation, terminal restoration, and `TurnActivityObserver`
//! human-submit detection (RFC-001 §5, RFC-006 §6.2).

use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::thread::JoinHandle as ThreadJoinHandle;

use bulkhead_core::{RuntimeError, TurnActivityObserver};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty::{OpenptyResult, openpty};
use nix::sys::termios::{SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr};
use tokio::task::JoinHandle as TokioJoinHandle;

use crate::fd::{create_cloexec_pipe, set_cloexec};

/// Bracketed-paste start escape sequence (`ESC [ 2 0 0 ~`).
const PASTE_START: &[u8] = b"\x1b[200~";
/// Bracketed-paste end escape sequence (`ESC [ 2 0 1 ~`).
const PASTE_END: &[u8] = b"\x1b[201~";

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
    /// Master end retained by the parent supervisor (`FD_CLOEXEC` set).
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

/// Allocates a dedicated PTY pair with `FD_CLOEXEC` set on both ends and
/// mirrors the host TTY window size if stdin is a TTY.
pub fn allocate_pty() -> Result<AllocatedPty, RuntimeError> {
    let OpenptyResult { master, slave } = openpty(None, None).map_err(|e| {
        RuntimeError::LaunchFailed(format!("failed to allocate interactive PTY: {e}"))
    })?;
    set_cloexec(&master)?;
    set_cloexec(&slave)?;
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
/// immediately on child exit without hanging Tokio `Runtime::drop()` or
/// stealing host keystrokes.
pub struct PtyProxy {
    wakeup_writers: Vec<OwnedFd>,
    threads: Vec<ThreadJoinHandle<()>>,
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
        threads.push(
            std::thread::Builder::new()
                .name("bulkhead-pty-out".to_owned())
                .spawn(move || {
                    forward_pty_output(master_read, out_wake_r);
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
                        forward_tty_stdin(master_write, in_wake_r, observer);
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
            async_tasks,
            _termios: termios,
        })
    }

    /// Wakes all `poll(2)` forwarding threads immediately via their wakeup
    /// pipes, restores host termios immediately, aborts async tasks, and joins
    /// the I/O threads cleanly.
    pub fn shutdown(&mut self) {
        // Restore host terminal attributes immediately on kill/exit.
        drop(self._termios.take());
        // Closing wakeup write ends immediately triggers POLLHUP on each
        // reader thread's wakeup pipe, unblocking `poll(2)`.
        self.wakeup_writers.clear();
        for handle in self.async_tasks.drain(..) {
            handle.abort();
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

fn forward_pty_output(master_read: OwnedFd, wakeup_r: OwnedFd) {
    let mut reader = std::fs::File::from(master_read);
    let mut stdout = io::stdout();
    let mut buf = [0u8; 4096];

    loop {
        let (ev_out, ev_wake) = {
            let mut fds = [
                PollFd::new(reader.as_fd(), PollFlags::POLLIN),
                PollFd::new(wakeup_r.as_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => (fds[0].revents(), fds[1].revents()),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
        };

        if let Some(ev) = ev_out
            && ev.contains(PollFlags::POLLIN)
        {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).is_err() || stdout.flush().is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        if let Some(ev) = ev_out
            && ev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
        {
            break;
        }
        if let Some(ev) = ev_wake
            && !ev.is_empty()
        {
            break;
        }
    }
}

fn forward_tty_stdin(
    master_write: OwnedFd,
    wakeup_r: OwnedFd,
    observer: Option<Arc<dyn TurnActivityObserver>>,
) {
    let mut writer = std::fs::File::from(master_write);
    let mut stdin = io::stdin();
    let mut parser = BracketedPasteEnterParser::new();
    let mut buf = [0u8; 1024];

    loop {
        let (ev_in, ev_wake) = {
            let mut fds = [
                PollFd::new(stdin.as_fd(), PollFlags::POLLIN),
                PollFd::new(wakeup_r.as_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => (fds[0].revents(), fds[1].revents()),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
        };

        // Exit immediately if shutdown was signaled before consuming any
        // additional host keystrokes.
        if let Some(ev) = ev_wake
            && !ev.is_empty()
        {
            break;
        }

        if let Some(ev) = ev_in {
            if ev.contains(PollFlags::POLLIN) {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        if let Some(ref obs) = observer {
                            for _ in 0..parser.feed(chunk) {
                                obs.on_human_submit();
                            }
                        }
                        if writer.write_all(chunk).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if ev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) {
                break;
            }
        }
    }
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

    #[test]
    fn allocate_pty_sets_cloexec_on_both_master_and_slave() {
        let pty = allocate_pty().unwrap();
        let master_flags = nix::fcntl::fcntl(&pty.master, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        let slave_flags = nix::fcntl::fcntl(&pty.slave, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        assert_ne!(master_flags & libc::FD_CLOEXEC, 0);
        assert_ne!(slave_flags & libc::FD_CLOEXEC, 0);
    }
}
