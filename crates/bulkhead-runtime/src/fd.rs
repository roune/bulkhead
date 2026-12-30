//! Pre-sandbox file descriptor hygiene for the single-threaded re-exec launcher.
//!
//! Because macOS Seatbelt and Linux Landlock do not revoke already-open file
//! descriptors inherited from parent shells, CI harnesses, or C/FFI libraries,
//! the single-threaded launcher sweeps all FDs `>= 3` **immediately before**
//! `Sandbox::apply_auto` / `Sandbox::apply_seccomp` (RFC-001 §5). Running the
//! sweep prior to sandbox activation avoids macOS Seatbelt denying `/dev/fd`
//! with `EPERM` and Linux seccomp blocking `SYS_close_range`.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use bulkhead_core::RuntimeError;
use nix::fcntl::{FcntlArg, FdFlag, fcntl};

/// Creates a Unix pipe with `FD_CLOEXEC` set atomically (via `pipe2` on Linux)
/// and guarantees both ends have descriptor numbers `>= 3` so they cannot be
/// clobbered by stdio wiring (`0`, `1`, `2`).
pub fn create_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), RuntimeError> {
    #[cfg(target_os = "linux")]
    let (read_fd, write_fd) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
        .map_err(|e| RuntimeError::LaunchFailed(format!("failed to create CLOEXEC pipe: {e}")))?;

    #[cfg(not(target_os = "linux"))]
    let (read_fd, write_fd) = {
        let (r, w) = nix::unistd::pipe().map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to create launcher config pipe: {e}"))
        })?;
        set_cloexec(&r)?;
        set_cloexec(&w)?;
        (r, w)
    };

    let read_fd = ensure_fd_at_least(read_fd, 3)?;
    let write_fd = ensure_fd_at_least(write_fd, 3)?;
    Ok((read_fd, write_fd))
}

/// Ensures `fd` has a descriptor number `>= min_fd`, relocating it via
/// `fcntl(F_DUPFD_CLOEXEC, min_fd)` if necessary.
pub fn ensure_fd_at_least(fd: OwnedFd, min_fd: RawFd) -> Result<OwnedFd, RuntimeError> {
    if fd.as_raw_fd() >= min_fd {
        return Ok(fd);
    }
    dup_cloexec_at_least(fd.as_fd(), min_fd)
}

#[allow(unsafe_code)]
fn dup_cloexec_at_least(fd: BorrowedFd<'_>, min_fd: RawFd) -> Result<OwnedFd, RuntimeError> {
    let duped = fcntl(fd, FcntlArg::F_DUPFD_CLOEXEC(min_fd)).map_err(|e| {
        RuntimeError::LaunchFailed(format!("fcntl(F_DUPFD_CLOEXEC, {min_fd}) failed: {e}"))
    })?;
    // SAFETY: `F_DUPFD_CLOEXEC` returned a fresh, unique open FD owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Sets `FD_CLOEXEC` on an open file descriptor.
pub fn set_cloexec(fd: &OwnedFd) -> Result<(), RuntimeError> {
    set_cloexec_borrowed(fd.as_fd())
}

/// Sets `FD_CLOEXEC` on a borrowed file descriptor.
pub fn set_cloexec_borrowed(fd: BorrowedFd<'_>) -> Result<(), RuntimeError> {
    let current = fcntl(fd, FcntlArg::F_GETFD)
        .map_err(|e| RuntimeError::LaunchFailed(format!("fcntl(F_GETFD) failed: {e}")))?;
    let flags = FdFlag::from_bits_truncate(current) | FdFlag::FD_CLOEXEC;
    fcntl(fd, FcntlArg::F_SETFD(flags)).map_err(|e| {
        RuntimeError::LaunchFailed(format!("fcntl(F_SETFD, FD_CLOEXEC) failed: {e}"))
    })?;
    Ok(())
}

/// Async-signal-safe helper intended exclusively for `CommandExt::pre_exec` to
/// clear `FD_CLOEXEC` on specific inherited pipe FDs for the re-exec child.
///
/// Uses only `libc::fcntl`, which is strictly POSIX async-signal-safe and
/// performs zero heap allocations.
#[allow(unsafe_code)]
pub fn clear_cloexec_async_signal_safe(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_SETFD, 0)` is POSIX async-signal-safe, operates on an
    // inherited pipe FD kept open by the parent across `Command::spawn()`, and
    // performs no allocation or Rust lock acquisition.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Relocates two owned descriptors to exact FD slots `3` and `4` (both marked
/// `FD_CLOEXEC`) inside the single-threaded re-exec launcher so
/// `sweep_fds_from(5)` can close every other inherited FD cleanly.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn relocate_pair_to_slots_3_4(
    first: OwnedFd,
    second: OwnedFd,
) -> Result<(OwnedFd, OwnedFd), RuntimeError> {
    // First move both >= 5 so neither can clobber the other when dup2'ing into
    // slots 3 and 4.
    let tmp_a = dup_cloexec_at_least(first.as_fd(), 5)?;
    let tmp_b = dup_cloexec_at_least(second.as_fd(), 5)?;
    drop(first);
    drop(second);

    dup3_cloexec_retry(tmp_a.as_raw_fd(), 3)?;
    // SAFETY: `dup3_cloexec_retry` installed a fresh open FD at slot 3.
    let slot_3 = unsafe { OwnedFd::from_raw_fd(3) };

    dup3_cloexec_retry(tmp_b.as_raw_fd(), 4)?;
    // SAFETY: `dup3_cloexec_retry` installed a fresh open FD at slot 4.
    let slot_4 = unsafe { OwnedFd::from_raw_fd(4) };

    drop(tmp_a);
    drop(tmp_b);
    Ok((slot_3, slot_4))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn dup3_cloexec_retry(old_fd: RawFd, new_fd: RawFd) -> Result<(), RuntimeError> {
    loop {
        // SAFETY: `old_fd` is a valid open FD >= 5 and `new_fd` is target
        // slot 3 or 4 in the single-threaded re-exec launcher.
        let rc = unsafe { libc::dup3(old_fd, new_fd, libc::O_CLOEXEC) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(RuntimeError::LaunchFailed(format!(
            "dup3({old_fd}, {new_fd}, O_CLOEXEC) failed: {err}"
        )));
    }
}

/// Closes all open file descriptors `>= min_fd` in the current single-threaded
/// launcher process.
///
/// Must be called from the single-threaded re-exec launcher **after** reading
/// and closing the launcher config FD and **before** applying Seatbelt,
/// Landlock, or seccomp (never inside `pre_exec` of a multi-threaded parent).
///
/// - On Linux: uses `SYS_close_range(min_fd, u32::MAX, 0)` (Linux 5.9+) with
///   automatic fallback to `/proc/self/fd` enumeration on `ENOSYS`, `EINVAL`,
///   or `EPERM` (e.g., restricted container seccomp profiles).
/// - On macOS: enumerates `/dev/fd` and closes all open FDs `>= min_fd`.
pub fn sweep_fds_from(min_fd: RawFd) -> Result<(), RuntimeError> {
    if min_fd < 3 {
        return Err(RuntimeError::InvalidSpec(format!(
            "refusing to sweep standard stdio descriptors (min_fd={min_fd} < 3)"
        )));
    }

    #[cfg(target_os = "linux")]
    {
        match close_range_linux(min_fd) {
            Ok(()) => return Ok(()),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EPERM)
                ) =>
            {
                // Kernel predates close_range(2) (< 5.9) or container seccomp
                // returns EPERM for close_range; fall back to /proc/self/fd.
            }
            Err(err) => {
                return Err(RuntimeError::LaunchFailed(format!(
                    "SYS_close_range({min_fd}, MAX, 0) failed: {err}"
                )));
            }
        }
        sweep_fds_via_dir("/proc/self/fd", min_fd)
    }

    #[cfg(target_os = "macos")]
    {
        sweep_fds_via_dir("/dev/fd", min_fd)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(RuntimeError::Unsupported(format!(
            "FD sweep unsupported on platform '{}'",
            std::env::consts::OS
        )))
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn close_range_linux(min_fd: RawFd) -> io::Result<()> {
    let first = libc::c_uint::try_from(min_fd)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative min_fd"))?;
    // SAFETY: `SYS_close_range(first, u32::MAX, 0)` is a direct Linux kernel
    // syscall closing every open file descriptor >= `first` in the current
    // process table. Called strictly in the single-threaded re-exec launcher
    // before sandbox activation and exec.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first as libc::c_ulong,
            u32::MAX as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Enumerates numeric FD entries in `fd_dir` (`/proc/self/fd` or `/dev/fd`),
/// closes the directory stream first so its own FD is not disturbed during
/// iteration, and then closes every collected FD `>= min_fd`.
fn sweep_fds_via_dir(fd_dir: &str, min_fd: RawFd) -> Result<(), RuntimeError> {
    let mut to_close: Vec<RawFd> = Vec::new();
    {
        let entries = std::fs::read_dir(fd_dir).map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to enumerate {fd_dir} for FD sweep: {e}"))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                RuntimeError::LaunchFailed(format!("failed reading {fd_dir} entry: {e}"))
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Ok(fd) = name.parse::<RawFd>()
                && fd >= min_fd
            {
                to_close.push(fd);
            }
        }
        // `entries` drops here, closing the directory FD cleanly before we
        // close the recorded descriptors below.
    }

    for fd in to_close {
        if let Err(err) = close_raw_fd(fd) {
            // `EBADF` is expected for the already-dropped `read_dir` dirfd.
            if err.raw_os_error() != Some(libc::EBADF) {
                return Err(RuntimeError::LaunchFailed(format!(
                    "failed to close inherited fd {fd}: {err}"
                )));
            }
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn close_raw_fd(fd: RawFd) -> io::Result<()> {
    // SAFETY: Called only on FDs >= 3 during single-threaded launcher sweep
    // immediately before sandbox apply and exec; no Rust `OwnedFd` in the
    // launcher retains ownership of swept descriptors.
    let rc = unsafe { libc::close(fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_to_sweep_stdio_fds() {
        for bad in [-1, 0, 1, 2] {
            let err = sweep_fds_from(bad).unwrap_err();
            assert!(matches!(err, RuntimeError::InvalidSpec(_)));
        }
    }

    #[test]
    fn cloexec_pipe_sets_fd_cloexec_on_both_ends_and_avoids_stdio() {
        let (r, w) = create_cloexec_pipe().unwrap();
        assert!(r.as_raw_fd() >= 3);
        assert!(w.as_raw_fd() >= 3);
        let r_flags = fcntl(&r, FcntlArg::F_GETFD).unwrap();
        let w_flags = fcntl(&w, FcntlArg::F_GETFD).unwrap();
        assert_ne!(r_flags & libc::FD_CLOEXEC, 0);
        assert_ne!(w_flags & libc::FD_CLOEXEC, 0);

        clear_cloexec_async_signal_safe(r.as_raw_fd()).unwrap();
        let r_flags_after = fcntl(&r, FcntlArg::F_GETFD).unwrap();
        assert_eq!(r_flags_after & libc::FD_CLOEXEC, 0);
        // Write end remains CLOEXEC.
        let w_flags_after = fcntl(&w, FcntlArg::F_GETFD).unwrap();
        assert_ne!(w_flags_after & libc::FD_CLOEXEC, 0);
    }
}
