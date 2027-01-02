//! Linux `seccomp-notify` destination-IP loopback mediator for `ProxyOnly` mode.
//!
//! Linux Landlock V4+ (`AccessNet::ConnectTcp`) filters TCP connections strictly
//! by destination **port**, not destination **IP**—leaving `<external_ip>:<proxy_port>`
//! reachable if Landlock is used alone. Layering `nono`'s
//! `install_seccomp_proxy_filter(false)` on top of Landlock V4+ +
//! `SeccompOpts::network_baseline()` traps `connect(2)`, `bind(2)`, `sendto(2)`,
//! `sendmsg(2)`, and `sendmmsg(2)` so the parent supervisor confines outbound
//! TCP strictly to loopback (`127.0.0.1:<proxy_port>` / `[::1]:<proxy_port>`)
//! and denies `bind(2)` and `AF_UNIX` destinations.
//!
//! # Security Boundary Note (`SECCOMP_USER_NOTIF_FLAG_CONTINUE` TOCTOU)
//!
//! Because `seccomp-notify` inspects userspace `sockaddr`/`msghdr` pointers via
//! `/proc/<tid>/mem` prior to kernel `move_addr_to_kernel`, authorizing with
//! `SECCOMP_USER_NOTIF_FLAG_CONTINUE` carries a documented multi-threaded
//! userspace TOCTOU window: another thread can replace the address after this
//! check. What the other layers leave open differs by family (RFC-003 §5.1):
//!
//! - **`AF_INET` / `AF_INET6`:** the IP address can still be raced. Landlock V4+
//!   checks the destination TCP port on the kernel's own copy, so a racing
//!   program can reach another host, but only on `proxy_port`. On the CI kernel
//!   this also holds for `sendto(MSG_FASTOPEN)`; older kernels were not tested.
//! - **`AF_UNIX`:** closed by the static filter in `unix_socket_filter`. This
//!   module does not check the socket's own domain, and Landlock V6 does not
//!   restrict pathname sockets, so the sandbox is kept from creating an
//!   `AF_UNIX` socket that accepts a destination. Refusing `AF_UNIX` addresses
//!   here is a second layer.
//!
//! Full TOCTOU-free Linux network isolation (`CLONE_NEWNET` with loopback-only
//! routing or microVM isolation) is tracked in RFC-003.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::thread::JoinHandle;

use bulkhead_core::RuntimeError;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nono::sandbox::{
    SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SeccompNotif, SockaddrInfo,
    continue_notif, deny_notif, notif_id_valid, read_mmsghdr_dests, read_msghdr_dest,
    read_notif_sockaddr, recv_notif,
};

use crate::fd::{create_cloexec_pipe, set_cloexec};

/// Acknowledgment byte sent from parent to child once `notify_fd` has been
/// extracted via `pidfd_getfd(2)` and the mediator thread is running.
pub const SECCOMP_HANDOFF_ACK: u8 = b'K';

/// Pure policy decision for a parsed `sockaddr` under `ProxyOnly(proxy_port)`.
///
/// Permits **only** loopback IPv4 (`127.0.0.1`) or IPv6 (`::1`) connections to
/// `proxy_port`. Denies external IPs on `proxy_port`, other ports, all
/// `AF_UNIX` sockets (pathname, abstract, unnamed), and all other families.
#[must_use]
pub fn is_loopback_proxy_sockaddr(info: &SockaddrInfo, proxy_port: u16) -> bool {
    let family = i32::from(info.family);
    (family == libc::AF_INET || family == libc::AF_INET6)
        && info.is_loopback
        && info.port == proxy_port
}

/// Extracts `child_raw_fd` from `child_pid` using `pidfd_open(2)` +
/// `pidfd_getfd(2)` and marks the resulting descriptor `FD_CLOEXEC`.
///
/// The caller must keep `child_pid` from being reaped during the call.
/// Otherwise the PID may have been recycled, and the descriptor would come from
/// an unrelated process.
#[allow(unsafe_code)]
pub fn extract_child_fd(child_pid: u32, child_raw_fd: RawFd) -> Result<OwnedFd, RuntimeError> {
    if child_raw_fd < 0 {
        return Err(RuntimeError::LaunchFailed(format!(
            "invalid child seccomp notify fd {child_raw_fd}"
        )));
    }
    let pid_i32 = libc::pid_t::try_from(child_pid)
        .map_err(|_| RuntimeError::LaunchFailed(format!("child pid {child_pid} out of range")))?;

    // SAFETY: `SYS_pidfd_open(pid, 0)` opens a process descriptor for our
    // direct child process; returns a new FD or -1 with errno.
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_i32, 0 as libc::c_uint) };
    if pidfd_raw < 0 {
        return Err(RuntimeError::LaunchFailed(format!(
            "pidfd_open({child_pid}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `pidfd_raw` is a fresh open FD returned by `SYS_pidfd_open`.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as RawFd) };
    set_cloexec(&pidfd)?;

    // SAFETY: `SYS_pidfd_getfd(pidfd, child_raw_fd, 0)` duplicates the child's
    // seccomp-notify listener FD into our descriptor table (Linux 5.6+).
    let extracted_raw = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            pidfd.as_raw_fd(),
            child_raw_fd,
            0 as libc::c_uint,
        )
    };
    if extracted_raw < 0 {
        return Err(RuntimeError::LaunchFailed(format!(
            "pidfd_getfd(pid={child_pid}, fd={child_raw_fd}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `extracted_raw` is a fresh open FD returned by `SYS_pidfd_getfd`.
    let extracted = unsafe { OwnedFd::from_raw_fd(extracted_raw as RawFd) };
    set_cloexec(&extracted)?;
    Ok(extracted)
}

/// Dedicated stoppable OS-thread mediator enforcing loopback-only `ProxyOnly`
/// destination IP and `AF_UNIX` denial on Linux via `nono`'s seccomp-notify
/// listener.
pub struct SeccompProxyMediator {
    wakeup_w: Option<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for SeccompProxyMediator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeccompProxyMediator")
            .field("running", &self.thread.is_some())
            .finish()
    }
}

impl SeccompProxyMediator {
    /// Spawns the background seccomp-notify mediation thread for `notify_fd`.
    pub fn start(notify_fd: OwnedFd, proxy_port: u16) -> Result<Self, RuntimeError> {
        let (wakeup_r, wakeup_w) = create_cloexec_pipe()?;
        let thread = std::thread::Builder::new()
            .name(format!("bulkhead-seccomp-{proxy_port}"))
            .spawn(move || {
                mediate_loop(notify_fd, wakeup_r, proxy_port);
            })
            .map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to spawn Linux seccomp-notify mediator thread: {e}"
                ))
            })?;

        Ok(Self {
            wakeup_w: Some(wakeup_w),
            thread: Some(thread),
        })
    }

    /// Wakes the mediator thread immediately and joins it cleanly.
    pub fn shutdown(&mut self) {
        // Closing the write end of the wakeup pipe triggers POLLHUP on
        // `wakeup_r`, unblocking `poll(2)` immediately.
        drop(self.wakeup_w.take());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SeccompProxyMediator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn mediate_loop(notify_fd: OwnedFd, wakeup_r: OwnedFd, proxy_port: u16) {
    let raw_notify = notify_fd.as_raw_fd();

    loop {
        let mut fds = [
            PollFd::new(notify_fd.as_fd(), PollFlags::POLLIN),
            PollFd::new(wakeup_r.as_fd(), PollFlags::POLLIN),
        ];

        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => {
                tracing::warn!(%err, "seccomp-notify poll failed; stopping mediator");
                break;
            }
        }

        // Shutdown requested by parent reaper.
        if let Some(revents) = fds[1].revents()
            && !revents.is_empty()
        {
            break;
        }

        let Some(notify_revents) = fds[0].revents() else {
            continue;
        };

        if notify_revents.contains(PollFlags::POLLIN) {
            match recv_notif(raw_notify) {
                Ok(notif) => handle_notification(raw_notify, &notif, proxy_port),
                Err(err) => {
                    tracing::debug!(%err, "seccomp recv_notif returned error (likely child exit)");
                }
            }
        }

        // Kernel signals POLLHUP once all sandboxed processes sharing this
        // filter have exited.
        if notify_revents.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
        {
            break;
        }
    }
}

fn handle_notification(notify_fd: RawFd, notif: &SeccompNotif, proxy_port: u16) {
    let allow = match notif.data.nr {
        SYS_CONNECT => decide_connect(notify_fd, notif, proxy_port),
        SYS_BIND => false,
        SYS_SENDTO => decide_sendto(notify_fd, notif, proxy_port),
        SYS_SENDMSG => decide_sendmsg(notify_fd, notif, proxy_port),
        SYS_SENDMMSG => decide_sendmmsg(notify_fd, notif, proxy_port),
        _ => false,
    };

    let res = if allow {
        continue_notif(notify_fd, notif.id)
    } else {
        deny_notif(notify_fd, notif.id)
    };
    if let Err(err) = res {
        tracing::debug!(notif_id = notif.id, %err, "seccomp notif response failed (child likely exited)");
    }
}

fn decide_connect(notify_fd: RawFd, notif: &SeccompNotif, proxy_port: u16) -> bool {
    let addr_ptr = notif.data.args[1];
    let addrlen = notif.data.args[2];
    let Ok(info) = read_notif_sockaddr(notif.pid, addr_ptr, addrlen) else {
        return false;
    };
    if !notif_id_valid(notify_fd, notif.id).unwrap_or(false) {
        return false;
    }
    is_loopback_proxy_sockaddr(&info, proxy_port)
}

fn decide_sendto(notify_fd: RawFd, notif: &SeccompNotif, proxy_port: u16) -> bool {
    let dest_addr = notif.data.args[4];
    let addrlen = notif.data.args[5];
    // Connected TCP sockets pass NULL/0 destination to sendto(2).
    if dest_addr == 0 && addrlen == 0 {
        return notif_id_valid(notify_fd, notif.id).unwrap_or(false);
    }
    let Ok(info) = read_notif_sockaddr(notif.pid, dest_addr, addrlen) else {
        return false;
    };
    if !notif_id_valid(notify_fd, notif.id).unwrap_or(false) {
        return false;
    }
    is_loopback_proxy_sockaddr(&info, proxy_port)
}

fn decide_sendmsg(notify_fd: RawFd, notif: &SeccompNotif, proxy_port: u16) -> bool {
    let msghdr_ptr = notif.data.args[1];
    let Ok(dest) = read_msghdr_dest(notif.pid, msghdr_ptr) else {
        return false;
    };
    let allowed = match dest {
        None => true, // Connected socket (msg_name == NULL).
        Some((addr_ptr, addrlen)) => read_notif_sockaddr(notif.pid, addr_ptr, addrlen)
            .is_ok_and(|info| is_loopback_proxy_sockaddr(&info, proxy_port)),
    };
    allowed && notif_id_valid(notify_fd, notif.id).unwrap_or(false)
}

fn decide_sendmmsg(notify_fd: RawFd, notif: &SeccompNotif, proxy_port: u16) -> bool {
    let msgvec_ptr = notif.data.args[1];
    let vlen = notif.data.args[2];
    let Ok(dests) = read_mmsghdr_dests(notif.pid, msgvec_ptr, vlen) else {
        return false;
    };
    for (addr_ptr, addrlen) in dests.into_iter().flatten() {
        let Ok(info) = read_notif_sockaddr(notif.pid, addr_ptr, addrlen) else {
            return false;
        };
        if !is_loopback_proxy_sockaddr(&info, proxy_port) {
            return false;
        }
    }
    notif_id_valid(notify_fd, notif.id).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::sandbox::UnixSocketKind;
    use std::path::PathBuf;

    #[test]
    fn allows_only_loopback_ipv4_and_ipv6_on_proxy_port() {
        let loopback_v4 = SockaddrInfo {
            family: libc::AF_INET as u16,
            port: 18080,
            is_loopback: true,
            unix_kind: None,
            unix_path: None,
        };
        assert!(is_loopback_proxy_sockaddr(&loopback_v4, 18080));
        assert!(!is_loopback_proxy_sockaddr(&loopback_v4, 18081));

        let loopback_v6 = SockaddrInfo {
            family: libc::AF_INET6 as u16,
            port: 18080,
            is_loopback: true,
            unix_kind: None,
            unix_path: None,
        };
        assert!(is_loopback_proxy_sockaddr(&loopback_v6, 18080));

        // External IP on the EXACT proxy_port MUST be denied!
        let external_same_port = SockaddrInfo {
            family: libc::AF_INET as u16,
            port: 18080,
            is_loopback: false,
            unix_kind: None,
            unix_path: None,
        };
        assert!(!is_loopback_proxy_sockaddr(&external_same_port, 18080));

        // AF_UNIX sockets must be denied.
        let unix_sock = SockaddrInfo {
            family: libc::AF_UNIX as u16,
            port: 0,
            is_loopback: false,
            unix_kind: Some(UnixSocketKind::Pathname),
            unix_path: Some(PathBuf::from("/var/run/docker.sock")),
        };
        assert!(!is_loopback_proxy_sockaddr(&unix_sock, 18080));
    }
}
