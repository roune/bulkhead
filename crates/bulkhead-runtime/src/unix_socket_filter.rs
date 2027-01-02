//! Static seccomp filter that keeps the Linux sandbox from creating `AF_UNIX`
//! sockets it could point at a host path.
//!
//! [`crate::seccomp_proxy`] decides on the address it reads from the caller's
//! memory, and another thread can replace that address before the kernel reads
//! it. Landlock up to ABI V6 does not restrict pathname sockets, so the address
//! check alone does not keep a program away from them. This filter looks only at
//! system call numbers and integer arguments, which cannot change after entry:
//!
//! | Call | Result |
//! | :--- | :--- |
//! | `socket(AF_UNIX, ..)` | `EACCES` |
//! | `socketpair(AF_UNIX, SOCK_STREAM \| SOCK_SEQPACKET, ..)` | Allowed |
//! | `socketpair(AF_UNIX, ..)` with any other type | `EACCES` |
//! | Calls through another ABI (i386, x32, 32-bit Arm) | `EACCES` |
//!
//! Both ends of a stream or sequenced-packet pair are connected for life: the
//! kernel refuses `connect()` on them and never uses a destination address when
//! sending. Node, Python, and others use such pairs for child-process pipes.
//! Datagram pairs are different. Either end accepts a new destination through
//! `connect()` or `sendto()`, which would bring the race back for host datagram
//! sockets. `SOCK_RAW` is an alias for `SOCK_DGRAM` here.
//!
//! The filter does not cover a socket the sandbox already holds. The launcher
//! closes every inherited descriptor except stdin, stdout, and stderr.

use std::io;

use bulkhead_core::RuntimeError;
use libc::{seccomp_data, sock_filter, sock_fprog};

/// `AUDIT_ARCH_X86_64` from `<linux/audit.h>`.
#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_003e;
/// `AUDIT_ARCH_AARCH64` from `<linux/audit.h>`.
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_00b7;

/// Marks x32 system calls, which report the x86-64 audit architecture.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// `SOCK_TYPE_MASK` from `<linux/net.h>`: the type without `SOCK_CLOEXEC` and
/// `SOCK_NONBLOCK`.
const SOCK_TYPE_MASK: u32 = 0xf;

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EACCES as u32;

const NR: u32 = std::mem::offset_of!(seccomp_data, nr) as u32;
const ARCH: u32 = std::mem::offset_of!(seccomp_data, arch) as u32;

/// Offset of the low 32 bits of argument `index` on little-endian targets. The
/// kernel declares the socket family and type as `int` and ignores the rest.
const fn arg(index: usize) -> u32 {
    (std::mem::offset_of!(seccomp_data, args) + index * size_of::<u64>()) as u32
}

const fn load(offset: u32) -> sock_filter {
    insn(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, offset)
}

/// Skips `jt` instructions if the loaded value equals `value`, else `jf`.
const fn if_eq(value: u32, jt: u8, jf: u8) -> sock_filter {
    insn(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, jt, jf, value)
}

const fn ret(action: u32) -> sock_filter {
    insn(libc::BPF_RET | libc::BPF_K, 0, 0, action)
}

const fn insn(code: u32, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

const FILTER: [sock_filter; 20] = [
    // Refuse every ABI whose system call numbers differ from the ones below.
    load(ARCH),
    if_eq(NATIVE_AUDIT_ARCH, 1, 0),
    ret(DENY),
    load(NR),
    insn(
        libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
        0,
        1,
        X32_SYSCALL_BIT,
    ),
    ret(DENY),
    // Dispatch on the system call.
    if_eq(libc::SYS_socket as u32, 2, 0),
    if_eq(libc::SYS_socketpair as u32, 4, 0),
    ret(ALLOW),
    // socket(family, ..)
    load(arg(0)),
    if_eq(libc::AF_UNIX as u32, 8, 0),
    ret(ALLOW),
    // socketpair(family, type, ..)
    load(arg(0)),
    if_eq(libc::AF_UNIX as u32, 0, 4),
    load(arg(1)),
    insn(
        libc::BPF_ALU | libc::BPF_AND | libc::BPF_K,
        0,
        0,
        SOCK_TYPE_MASK,
    ),
    if_eq(libc::SOCK_STREAM as u32, 1, 0),
    if_eq(libc::SOCK_SEQPACKET as u32, 0, 1),
    ret(ALLOW),
    ret(DENY),
];

/// Installs the filter on the calling thread. It is irreversible and inherited
/// by every descendant, so the launcher must not need an `AF_UNIX` socket
/// afterwards.
///
/// The kernel applies the strictest result of all installed filters. An `ALLOW`
/// here therefore never overrides `nono`'s own filters.
#[allow(unsafe_code)]
pub(crate) fn install() -> Result<(), RuntimeError> {
    let program = sock_fprog {
        len: FILTER.len() as u16,
        filter: FILTER.as_ptr().cast_mut(),
    };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes no pointers. `program` points to
    // `FILTER.len()` instructions that outlive the call; the kernel copies and
    // verifies them and does not write through the pointer.
    let installed = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0 as libc::c_uint,
                &raw const program,
            ) == 0
    };
    if installed {
        Ok(())
    } else {
        Err(RuntimeError::LaunchFailed(format!(
            "failed to install Linux AF_UNIX seccomp filter: {}",
            io::Error::last_os_error()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;

    const DENIED: Option<i32> = Some(libc::EACCES);

    /// Interprets `FILTER` so that foreign ABIs can be tested on any host.
    fn evaluate(arch: u32, nr: u32, args: [u64; 2]) -> u32 {
        let word = |offset: u32| match offset {
            NR => nr,
            ARCH => arch,
            _ if offset == arg(0) => args[0] as u32,
            _ if offset == arg(1) => args[1] as u32,
            _ => panic!("unexpected load offset {offset}"),
        };
        let (mut pc, mut acc) = (0, 0);
        loop {
            let sock_filter { code, jt, jf, k } = FILTER[pc];
            pc += 1;
            let holds = match u32::from(code) {
                c if c == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    acc = word(k);
                    continue;
                }
                c if c == libc::BPF_ALU | libc::BPF_AND | libc::BPF_K => {
                    acc &= k;
                    continue;
                }
                c if c == libc::BPF_RET | libc::BPF_K => return k,
                c if c == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => acc == k,
                c if c == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => acc & k != 0,
                other => panic!("unexpected instruction {other:#x}"),
            };
            pc += usize::from(if holds { jt } else { jf });
        }
    }

    #[test]
    fn filter_decides_on_call_family_and_type() {
        let unix = libc::AF_UNIX as u64;
        let inet = libc::AF_INET as u64;
        let flags = (libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64;
        let [stream, dgram, raw, seqpacket] = [
            libc::SOCK_STREAM,
            libc::SOCK_DGRAM,
            libc::SOCK_RAW,
            libc::SOCK_SEQPACKET,
        ]
        .map(|kind| kind as u64);
        // The kernel truncates both arguments to 32 bits, so high bits must not
        // change the result.
        let high = 1 << 32;

        for (nr, family, kind, expected) in [
            (libc::SYS_socket, unix, stream, DENY),
            (libc::SYS_socket, unix, dgram | flags, DENY),
            (libc::SYS_socket, unix | high, seqpacket, DENY),
            (libc::SYS_socket, inet, stream, ALLOW),
            (libc::SYS_socketpair, unix, stream, ALLOW),
            (libc::SYS_socketpair, unix, stream | flags, ALLOW),
            (libc::SYS_socketpair, unix, seqpacket | flags, ALLOW),
            (libc::SYS_socketpair, unix, dgram, DENY),
            (libc::SYS_socketpair, unix, dgram | flags, DENY),
            (libc::SYS_socketpair, unix, raw, DENY),
            (libc::SYS_socketpair, unix | high, dgram | high, DENY),
            (libc::SYS_connect, unix, dgram, ALLOW),
            (libc::SYS_execve, 0, 0, ALLOW),
        ] {
            assert_eq!(
                evaluate(NATIVE_AUDIT_ARCH, nr as u32, [family, kind]),
                expected,
                "nr={nr} family={family:#x} type={kind:#x}"
            );
        }
    }

    #[test]
    fn filter_refuses_foreign_abis() {
        // i386, 32-bit Arm, x86-64, and AArch64.
        for arch in [0x4000_0003, 0x4000_0028, 0xc000_003e, 0xc000_00b7] {
            if arch != NATIVE_AUDIT_ARCH {
                assert_eq!(evaluate(arch, libc::SYS_execve as u32, [0, 0]), DENY);
            }
        }
        let x32 = X32_SYSCALL_BIT | libc::SYS_socket as u32;
        assert_eq!(evaluate(NATIVE_AUDIT_ARCH, x32, [0, 0]), DENY);
    }

    #[allow(unsafe_code)]
    fn socket(family: i32, kind: i32) -> io::Result<OwnedFd> {
        // SAFETY: `socket(2)` takes no pointers and returns a fresh FD or -1.
        unsafe {
            match libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) {
                -1 => Err(io::Error::last_os_error()),
                fd => Ok(OwnedFd::from_raw_fd(fd)),
            }
        }
    }

    #[allow(unsafe_code)]
    fn socketpair(kind: i32) -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two FDs the kernel writes on success.
        unsafe {
            let kind = kind | libc::SOCK_CLOEXEC;
            match libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) {
                0 => Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }

    #[test]
    fn installed_filter_is_enforced_by_the_kernel() {
        // A filter without TSYNC applies to the installing thread only.
        std::thread::spawn(|| {
            let (before, _peer) = socketpair(libc::SOCK_DGRAM).unwrap();
            install().unwrap();

            let errno = |result: io::Result<()>| result.err().and_then(|e| e.raw_os_error());
            for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
                assert_eq!(errno(socket(libc::AF_UNIX, kind).map(drop)), DENIED);
            }
            for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW] {
                assert_eq!(errno(socketpair(kind).map(drop)), DENIED);
            }
            socketpair(libc::SOCK_STREAM).unwrap();
            socketpair(libc::SOCK_SEQPACKET).unwrap();
            socket(libc::AF_INET, libc::SOCK_STREAM).unwrap();
            // Existing sockets are outside its reach, as documented.
            UnixDatagram::from(before).send(b"x").unwrap();
        })
        .join()
        .unwrap();
    }

    /// An abstract address, so the test leaves no files behind.
    fn abstract_addr(name: &str) -> (libc::sockaddr_un, libc::socklen_t) {
        let mut addr = libc::sockaddr_un {
            sun_family: libc::AF_UNIX as libc::sa_family_t,
            sun_path: [0; 108],
        };
        for (slot, byte) in addr.sun_path[1..].iter_mut().zip(name.bytes()) {
            *slot = byte as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
        (addr, len as libc::socklen_t)
    }

    #[allow(unsafe_code)]
    fn bind(fd: &OwnedFd, (addr, len): &(libc::sockaddr_un, libc::socklen_t)) {
        // SAFETY: `addr` is a live `sockaddr_un` of at least `len` bytes.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const *addr).cast(), *len) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }

    /// Returns the errno, or `None` if the call succeeded.
    #[allow(unsafe_code)]
    fn connect(fd: &OwnedFd, (addr, len): &(libc::sockaddr_un, libc::socklen_t)) -> Option<i32> {
        // SAFETY: `addr` is a live `sockaddr_un` of at least `len` bytes.
        let rc = unsafe { libc::connect(fd.as_raw_fd(), (&raw const *addr).cast(), *len) };
        (rc != 0).then(|| io::Error::last_os_error().raw_os_error().unwrap())
    }

    #[allow(unsafe_code)]
    fn send_to(fd: &OwnedFd, (addr, len): &(libc::sockaddr_un, libc::socklen_t)) {
        // SAFETY: the buffer is one byte and `addr` is a live `sockaddr_un` of
        // at least `len` bytes. Failure is an expected outcome.
        unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                b"x".as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
                (&raw const *addr).cast(),
                *len,
            );
        }
    }

    /// The reason for the split between pair types: checks what the running
    /// kernel lets each kind of paired socket do with a new destination.
    #[test]
    #[allow(unsafe_code)]
    fn only_datagram_pairs_accept_a_new_destination() {
        let name = |kind: i32| format!("bulkhead-pair-test-{}-{kind}", std::process::id());

        let host_addr = abstract_addr(&name(libc::SOCK_DGRAM));
        let host = socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK).unwrap();
        bind(&host, &host_addr);
        let host = UnixDatagram::from(host);
        let received = || host.recv(&mut [0; 8]).is_ok();

        for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW] {
            let (end, _peer) = socketpair(kind).unwrap();
            send_to(&end, &host_addr);
            assert!(received(), "sendto() on type {kind}");
            assert_eq!(connect(&end, &host_addr), None, "connect() on type {kind}");
        }

        for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
            let listener_addr = abstract_addr(&name(kind));
            let listener = socket(libc::AF_UNIX, kind).unwrap();
            bind(&listener, &listener_addr);
            // SAFETY: `listen(2)` takes no pointers.
            assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 8) }, 0);

            let (end, peer) = socketpair(kind).unwrap();
            let check = || {
                send_to(&end, &host_addr);
                assert!(!received(), "sendto() on type {kind}");
                assert_eq!(
                    connect(&end, &listener_addr),
                    Some(libc::EISCONN),
                    "connect() on type {kind}"
                );
            };
            check();
            // Closing the other end must not make this one connectable again.
            drop(peer);
            check();
        }
    }
}
