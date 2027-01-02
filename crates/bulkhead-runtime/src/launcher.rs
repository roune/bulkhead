//! Single-threaded re-exec launcher entrypoint (`--internal-sandbox-exec`).
//!
//! Per RFC-001 §5, `nono::Sandbox::apply_auto` / `Sandbox::apply_seccomp`
//! allocates on the heap and must never run inside `CommandExt::pre_exec` of a
//! multi-threaded Tokio process. Instead, the parent supervisor spawns the
//! Bulkhead executable in a dedicated single-threaded launcher sub-mode
//! (`--internal-sandbox-exec --config-fd <N>`) executed at the very start of
//! `main()` **before** any Tokio runtime or worker threads are created:
//!
//! 1. Parse `--internal-sandbox-exec --config-fd <N>` via [`parse_reexec_args`].
//! 2. Read and deserialize [`LauncherConfig`] from FD `<N>` (bounded) and close
//!    FD `<N>`.
//! 3. Validate all paths and build [`nono::CapabilitySet`] enforcing
//!    `.proxy_only(port).block_dns()`, `/dev/null` read-write, `/dev/tty`
//!    read-write only when `interactive == true`, minimal system read-only
//!    paths, sandbox-local `HOME`/`TMPDIR`, workspace read-write, and scoped
//!    tool/extra paths.
//! 4. If `interactive`, establish a new session (`setsid`) and acquire FD 0
//!    (the PTY slave) as the controlling terminal (`TIOCSCTTY`).
//! 5. Sweep all inherited file descriptors `>= 3` (`sweep_fds_from(3)`—or
//!    relocate Linux seccomp handoff pipes to slots 3/4 and sweep `>= 5`).
//! 6. Apply the irreversible OS sandbox (macOS Seatbelt via
//!    `Sandbox::apply_auto`; Linux Landlock V4+ + static seccomp TCP-only
//!    baseline via `Sandbox::apply_seccomp(..., SeccompOpts::network_baseline())`
//!    plus a static filter refusing `AF_UNIX` socket creation and the
//!    `install_seccomp_proxy_filter` destination mediation handoff).
//! 7. Replace the process image via `CommandExt::exec()`.

use std::convert::Infallible;
use std::ffi::OsString;
use std::io::Read;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use bulkhead_core::RuntimeError;
use nono::{CapabilitySet, Sandbox};
use serde::{Deserialize, Serialize};

use crate::fd::sweep_fds_from;
use crate::profile::{
    PathValidationContext, ValidatedProfile, build_capability_set, validate_and_plan_profile,
};
use crate::pty::attach_controlling_tty_in_child;

/// CLI flag identifying the single-threaded internal sandbox re-exec sub-mode
/// (RFC-001 §5).
pub const INTERNAL_SANDBOX_EXEC_FLAG: &str = "--internal-sandbox-exec";

/// CLI flag specifying the inherited pipe file descriptor carrying the
/// serialized [`LauncherConfig`].
pub const CONFIG_FD_FLAG: &str = "--config-fd";

/// Current wire schema version for [`LauncherConfig`].
pub const LAUNCHER_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum serialized [`LauncherConfig`] size accepted by the launcher (1 MiB).
pub const MAX_LAUNCHER_CONFIG_BYTES: usize = 1024 * 1024;

/// Platform sandbox capability report returned by [`check_platform_support`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformSupport {
    /// OS platform name (`"macos"`, `"linux"`, etc.).
    pub platform: &'static str,
    /// Human-readable kernel/sandbox support details.
    pub details: String,
}

/// Checks whether the host OS supports Bulkhead's mandatory fail-closed `nono`
/// isolation boundary (Seatbelt on macOS; Landlock V4+ TCP filtering + seccomp
/// on Linux).
pub fn check_platform_support() -> Result<PlatformSupport, RuntimeError> {
    #[cfg(target_os = "macos")]
    {
        let info = Sandbox::support_info();
        if !info.is_supported {
            return Err(RuntimeError::Unsupported(format!(
                "macOS Seatbelt sandbox unavailable: {}",
                info.details
            )));
        }
        Ok(PlatformSupport {
            platform: info.platform,
            details: info.details,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let detected = Sandbox::detect_abi().map_err(|e| {
            RuntimeError::Unsupported(format!(
                "Linux Landlock unavailable (requires kernel 6.7+ with Landlock LSM enabled): {e}"
            ))
        })?;
        if !detected.has_network() {
            return Err(RuntimeError::Unsupported(format!(
                "Linux Landlock ABI {detected} lacks V4+ TCP network filtering required for proxy_only isolation"
            )));
        }
        if !detected.has_scoping() {
            tracing::warn!(
                abi = %detected,
                "Linux Landlock ABI lacks V6 signal/abstract-unix scoping; relying on seccomp proxy mediation"
            );
        }
        let info = Sandbox::support_info();
        Ok(PlatformSupport {
            platform: info.platform,
            details: info.details,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(RuntimeError::Unsupported(format!(
            "nono sandbox runtime is unsupported on platform '{}'",
            std::env::consts::OS
        )))
    }
}

/// Non-secret serialized configuration handed from the parent supervisor to
/// the single-threaded re-exec launcher over an inherited pipe FD.
///
/// Intentionally carries **no** secrets or `secret_env`: the parent supervisor
/// scrubs and populates the child process environment via
/// `Command::env_clear().envs(...)` prior to spawning `--internal-sandbox-exec`
/// (RFC-001 §5), so placeholder tokens and loopback proxy credentials never
/// appear in `argv`, config pipes, or files on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherConfig {
    /// Wire schema version (must equal [`LAUNCHER_CONFIG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Program executable or path to invoke via `exec()`.
    pub program: String,
    /// Command-line arguments forwarded to `program`.
    pub args: Vec<String>,
    /// Working directory set before `exec()` (must reside within
    /// `workspace_dir`).
    pub working_dir: PathBuf,
    /// Canonical read-write workspace directory.
    pub workspace_dir: PathBuf,
    /// Canonical sandbox-local `HOME` directory.
    pub sandbox_home: PathBuf,
    /// Canonical sandbox-local `TMPDIR` directory.
    pub sandbox_tmp: PathBuf,
    /// Protected host `audit_state_dir` verified disjoint from all sandbox
    /// grants.
    pub audit_state_dir: PathBuf,
    /// Host `$HOME` recorded by the parent before `env_clear()`, enabling
    /// full defense-in-depth re-validation inside the child launcher.
    pub host_home: Option<PathBuf>,
    /// Validated extra read-only paths (files or directories).
    pub extra_reads: Vec<PathBuf>,
    /// Validated extra read-write paths (files or directories).
    pub extra_writes: Vec<PathBuf>,
    /// Narrowly scoped read-only tool directories resolved for `program`.
    pub tool_dirs: Vec<PathBuf>,
    /// Loopback proxy TCP port enforced by `CapabilitySet::proxy_only(port)`.
    pub proxy_port: u16,
    /// Whether the child owns an interactive PTY and must call `setsid()` +
    /// `TIOCSCTTY` before sandbox activation.
    pub interactive: bool,
    /// Optional Linux seccomp-notify handoff pipe pair `(handoff_write_fd, ack_read_fd)`
    /// wired by [`crate::NonoRuntime`] to enforce destination-IP loopback
    /// confinement and `AF_UNIX` mediation on top of Landlock V4+.
    #[serde(default)]
    pub seccomp_handoff_fds: Option<(RawFd, RawFd)>,
}

impl LauncherConfig {
    /// Constructs a versioned [`LauncherConfig`] from a [`ValidatedProfile`].
    #[must_use]
    pub fn from_profile(
        program: String,
        args: Vec<String>,
        host_home: Option<PathBuf>,
        profile: &ValidatedProfile,
        interactive: bool,
    ) -> Self {
        Self {
            schema_version: LAUNCHER_CONFIG_SCHEMA_VERSION,
            program,
            args,
            working_dir: profile.workspace_dir.clone(),
            workspace_dir: profile.workspace_dir.clone(),
            sandbox_home: profile.sandbox_home.clone(),
            sandbox_tmp: profile.sandbox_tmp.clone(),
            audit_state_dir: profile.audit_state_dir.clone(),
            host_home,
            extra_reads: profile.extra_reads.clone(),
            extra_writes: profile.extra_writes.clone(),
            tool_dirs: profile.tool_dirs.clone(),
            proxy_port: profile.proxy_port,
            interactive,
            seccomp_handoff_fds: None,
        }
    }

    /// Serializes this configuration to JSON bytes for transmission over the
    /// launcher config pipe, enforcing [`MAX_LAUNCHER_CONFIG_BYTES`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, RuntimeError> {
        let bytes = serde_json::to_vec(self).map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to serialize launcher config: {e}"))
        })?;
        if bytes.len() > MAX_LAUNCHER_CONFIG_BYTES {
            return Err(RuntimeError::InvalidSpec(format!(
                "serialized launcher config ({} bytes) exceeds maximum {} bytes",
                bytes.len(),
                MAX_LAUNCHER_CONFIG_BYTES
            )));
        }
        Ok(bytes)
    }

    /// Deserializes and validates schema version from JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, RuntimeError> {
        if bytes.len() > MAX_LAUNCHER_CONFIG_BYTES {
            return Err(RuntimeError::InvalidSpec(format!(
                "launcher config payload ({} bytes) exceeds maximum {} bytes",
                bytes.len(),
                MAX_LAUNCHER_CONFIG_BYTES
            )));
        }
        let cfg: Self = serde_json::from_slice(bytes).map_err(|e| {
            RuntimeError::InvalidSpec(format!("failed to parse launcher config JSON: {e}"))
        })?;
        if cfg.schema_version != LAUNCHER_CONFIG_SCHEMA_VERSION {
            return Err(RuntimeError::InvalidSpec(format!(
                "unsupported launcher config schema_version {} (expected {})",
                cfg.schema_version, LAUNCHER_CONFIG_SCHEMA_VERSION
            )));
        }
        Ok(cfg)
    }
}

/// Builds the re-exec argument list passed to the launcher executable.
#[must_use]
pub fn build_reexec_args(config_fd: RawFd) -> [String; 3] {
    [
        INTERNAL_SANDBOX_EXEC_FLAG.to_owned(),
        CONFIG_FD_FLAG.to_owned(),
        config_fd.to_string(),
    ]
}

/// Inspects process `argv` (including `argv[0]`) before Tokio initialization to
/// determine whether the process was invoked in `--internal-sandbox-exec` mode.
///
/// - Returns `Ok(None)` when `argv[1]` is absent or is not
///   [`INTERNAL_SANDBOX_EXEC_FLAG`].
/// - Returns `Ok(Some(fd))` when `argv` matches exact form
///   `[<exe>, "--internal-sandbox-exec", "--config-fd", "<fd>"]` with `fd >= 3`.
/// - Fails closed with `Err(RuntimeError::InvalidSpec)` if
///   `--internal-sandbox-exec` is present with missing, extra, or invalid flags.
pub fn parse_reexec_args(args: &[OsString]) -> Result<Option<RawFd>, RuntimeError> {
    let Some(first) = args.get(1) else {
        return Ok(None);
    };
    if first != INTERNAL_SANDBOX_EXEC_FLAG {
        return Ok(None);
    }

    if args.len() != 4 {
        return Err(RuntimeError::InvalidSpec(format!(
            "{INTERNAL_SANDBOX_EXEC_FLAG} requires exactly '{CONFIG_FD_FLAG} <fd>' (got {} args)",
            args.len().saturating_sub(1)
        )));
    }

    if args[2] != CONFIG_FD_FLAG {
        return Err(RuntimeError::InvalidSpec(format!(
            "expected '{CONFIG_FD_FLAG}' after {INTERNAL_SANDBOX_EXEC_FLAG}"
        )));
    }

    let fd_str = args[3].to_str().ok_or_else(|| {
        RuntimeError::InvalidSpec(format!("{CONFIG_FD_FLAG} value is not valid UTF-8"))
    })?;
    let fd: RawFd = fd_str.parse().map_err(|_| {
        RuntimeError::InvalidSpec(format!(
            "{CONFIG_FD_FLAG} value '{fd_str}' is not an integer"
        ))
    })?;
    if fd < 3 {
        return Err(RuntimeError::InvalidSpec(format!(
            "{CONFIG_FD_FLAG} must be >= 3 (got {fd})"
        )));
    }

    Ok(Some(fd))
}

/// Reads and deserializes a [`LauncherConfig`] from an inherited file
/// descriptor, closing the descriptor immediately upon completion.
#[allow(unsafe_code)]
pub fn read_config_from_fd(config_fd: RawFd) -> Result<LauncherConfig, RuntimeError> {
    if config_fd < 3 {
        return Err(RuntimeError::InvalidSpec(format!(
            "config_fd must be >= 3 (got {config_fd})"
        )));
    }

    // SAFETY: `config_fd` is the inherited read end of the config pipe handed
    // exclusively to this single-threaded re-exec launcher process via
    // `--config-fd <N>`. Taking ownership here guarantees the FD is closed
    // when `file` drops at the end of this function, before FD sweep and
    // sandbox activation.
    let file = unsafe { std::fs::File::from_raw_fd(config_fd) };
    let mut limited = file.take((MAX_LAUNCHER_CONFIG_BYTES + 1) as u64);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).map_err(|e| {
        RuntimeError::LaunchFailed(format!(
            "failed reading launcher config from fd {config_fd}: {e}"
        ))
    })?;
    drop(limited);

    if buf.len() > MAX_LAUNCHER_CONFIG_BYTES {
        return Err(RuntimeError::InvalidSpec(format!(
            "launcher config on fd {config_fd} exceeded {MAX_LAUNCHER_CONFIG_BYTES} bytes"
        )));
    }

    LauncherConfig::from_json_bytes(&buf)
}

/// Validates `config`, constructs its `nono::CapabilitySet` (with
/// `.proxy_only(port).block_dns()` and minimal verified read/temp profile),
/// sweeps all inherited FDs `>= 3`, applies the irreversible OS sandbox, and
/// replaces the current process image via `CommandExt::exec()`.
///
/// **Single-threaded requirement (RFC-001 §5):** Callers MUST invoke this
/// function from a single-threaded process **before** initializing Tokio or
/// spawning background threads.
pub fn exec_sandboxed(config: &LauncherConfig) -> Result<Infallible, RuntimeError> {
    let (profile, working_dir) = validate_launcher_config(config)?;
    let caps = build_capability_set(&profile)?;

    if config.interactive {
        attach_controlling_tty_in_child()?;
    }

    #[cfg(target_os = "linux")]
    apply_linux_sandbox_and_sweep(&caps, config.seccomp_handoff_fds)?;

    #[cfg(not(target_os = "linux"))]
    {
        // Mandatory pre-sandbox FD sweep (`>= 3`), executed immediately BEFORE
        // Seatbelt activation (RFC-001 §5).
        sweep_fds_from(3)?;
        apply_os_sandbox(&caps)?;
    }

    // Replace process image with target executable. The process environment
    // was already scrubbed by the parent supervisor (`Command::env_clear().envs(...)`).
    let mut cmd = Command::new(&config.program);
    cmd.args(&config.args);
    cmd.current_dir(&working_dir);

    let err = cmd.exec();
    Err(RuntimeError::LaunchFailed(format!(
        "exec('{}') failed after sandbox activation: {err}",
        config.program
    )))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_linux_sandbox_and_sweep(
    caps: &CapabilitySet,
    seccomp_handoff_fds: Option<(RawFd, RawFd)>,
) -> Result<(), RuntimeError> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd};

    use crate::fd::relocate_pair_to_slots_3_4;
    use crate::seccomp_proxy::SECCOMP_HANDOFF_ACK;

    let Some((handoff_w_raw, ack_r_raw)) = seccomp_handoff_fds else {
        return Err(RuntimeError::InvalidSpec(
            "Linux sandbox launcher requires seccomp_handoff_fds for loopback destination-IP and AF_UNIX confinement".to_owned(),
        ));
    };

    if handoff_w_raw < 3 || ack_r_raw < 3 || handoff_w_raw == ack_r_raw {
        return Err(RuntimeError::InvalidSpec(format!(
            "invalid seccomp_handoff_fds ({handoff_w_raw}, {ack_r_raw})"
        )));
    }

    // SAFETY: `handoff_w_raw` and `ack_r_raw` are distinct inherited pipe FDs
    // >= 3 handed exclusively to this single-threaded re-exec child by
    // `NonoRuntime::spawn`.
    let handoff_w_owned = unsafe { OwnedFd::from_raw_fd(handoff_w_raw) };
    let ack_r_owned = unsafe { OwnedFd::from_raw_fd(ack_r_raw) };

    // Relocate both handoff FDs to slots 3 & 4 (with O_CLOEXEC) and sweep
    // every other inherited FD >= 5 BEFORE Landlock/seccomp activation.
    let (handoff_w_slot3, ack_r_slot4) = relocate_pair_to_slots_3_4(handoff_w_owned, ack_r_owned)?;
    sweep_fds_from(5)?;

    // 1. Apply Landlock V4+ (FS + TCP proxy_only port + V6 scopes) + static
    //    seccomp TcpOnly baseline (denies UDP/53, raw sockets, io_uring).
    apply_os_sandbox(caps)?;

    // 2. Refuse AF_UNIX socket creation (except stream/seqpacket pairs), which
    //    the address check in step 3 cannot enforce against a racing thread.
    //    The launcher itself only needs pipes from here on, and a failure still
    //    reaches `NonoRuntime::spawn` because the handoff has not happened yet.
    crate::unix_socket_filter::install()?;

    // 3. Layer seccomp-notify proxy filter trapping connect/bind/sendto/
    //    sendmsg/sendmmsg so the parent supervisor confines destination IPs
    //    strictly to loopback (127.0.0.1 / ::1) on `proxy_port`.
    let notify_fd = nono::sandbox::install_seccomp_proxy_filter(false).map_err(|e| {
        RuntimeError::LaunchFailed(format!(
            "failed to install Linux seccomp-notify proxy filter: {e}"
        ))
    })?;

    // 4. Send notify_fd number to parent (write(2) is not trapped by seccomp)
    //    and wait for parent to extract it via pidfd_getfd(2) and start the
    //    mediator thread.
    let notify_num: i32 = notify_fd.as_raw_fd();
    let mut handoff_writer = std::fs::File::from(handoff_w_slot3);
    handoff_writer
        .write_all(&notify_num.to_ne_bytes())
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed sending seccomp notify fd to parent: {e}"))
        })?;
    drop(handoff_writer);

    let mut ack_reader = std::fs::File::from(ack_r_slot4);
    let mut ack_byte = [0u8; 1];
    ack_reader.read_exact(&mut ack_byte).map_err(|e| {
        RuntimeError::LaunchFailed(format!(
            "parent failed to acknowledge seccomp notify handoff: {e}"
        ))
    })?;
    drop(ack_reader);
    drop(notify_fd);

    if ack_byte[0] != SECCOMP_HANDOFF_ACK {
        return Err(RuntimeError::LaunchFailed(format!(
            "unexpected seccomp handoff ack byte 0x{:02x}",
            ack_byte[0]
        )));
    }

    Ok(())
}

/// Convenience entrypoint combining [`read_config_from_fd`] and
/// [`exec_sandboxed`].
pub fn exec_sandboxed_from_fd(config_fd: RawFd) -> Result<Infallible, RuntimeError> {
    let config = read_config_from_fd(config_fd)?;
    exec_sandboxed(&config)
}

/// Single-line entrypoint for binaries (such as `bulkhead-cli`) to call at the
/// very start of `main()` **before** constructing any Tokio runtime.
///
/// Returns `Ok(None)` for normal CLI invocations; when `--internal-sandbox-exec`
/// is passed, either replaces the process image (never returning) or returns
/// `Err(RuntimeError)`.
pub fn try_run_reexec_entrypoint() -> Result<Option<Infallible>, RuntimeError> {
    let args: Vec<OsString> = std::env::args_os().collect();
    match parse_reexec_args(&args)? {
        None => Ok(None),
        Some(fd) => exec_sandboxed_from_fd(fd).map(Some),
    }
}

/// Re-validates a [`LauncherConfig`] inside the launcher process as
/// defense-in-depth and returns the verified profile and canonical working
/// directory.
pub(crate) fn validate_launcher_config(
    config: &LauncherConfig,
) -> Result<(ValidatedProfile, PathBuf), RuntimeError> {
    if config.schema_version != LAUNCHER_CONFIG_SCHEMA_VERSION {
        return Err(RuntimeError::InvalidSpec(format!(
            "unsupported launcher config schema_version {}",
            config.schema_version
        )));
    }
    for (idx, arg) in config.args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(RuntimeError::InvalidSpec(format!(
                "args[{idx}] contains a NUL byte"
            )));
        }
    }

    let ctx = PathValidationContext::new(config.host_home.as_deref(), &config.audit_state_dir)?;
    let path_env = std::env::var("PATH").ok();
    let profile = validate_and_plan_profile(
        &ctx,
        &config.program,
        path_env.as_deref(),
        &config.workspace_dir,
        &config.sandbox_home,
        &config.sandbox_tmp,
        &config.extra_reads,
        &config.extra_writes,
        &config.tool_dirs,
        config.proxy_port,
        config.interactive,
    )?;

    let working_dir = config.working_dir.canonicalize().map_err(|e| {
        RuntimeError::InvalidSpec(format!(
            "working_dir '{}' could not be resolved: {e}",
            config.working_dir.display()
        ))
    })?;
    if !working_dir.is_dir() {
        return Err(RuntimeError::InvalidSpec(format!(
            "working_dir '{}' is not a directory",
            working_dir.display()
        )));
    }
    if !working_dir.starts_with(&profile.workspace_dir) {
        return Err(RuntimeError::InvalidSpec(format!(
            "working_dir '{}' must reside within workspace_dir '{}'",
            working_dir.display(),
            profile.workspace_dir.display()
        )));
    }

    Ok((profile, working_dir))
}

fn apply_os_sandbox(caps: &CapabilitySet) -> Result<(), RuntimeError> {
    #[cfg(target_os = "macos")]
    {
        Sandbox::apply_auto(caps).map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to apply macOS Seatbelt sandbox: {e}"))
        })?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        // On Linux, layer `SeccompOpts::network_baseline()` underneath Landlock
        // so UDP (including raw UDP/53), raw/non-IP sockets, and `io_uring_setup`
        // are kernel-blocked alongside Landlock V4+ TCP `proxy_only(port)` and
        // filesystem isolation, failing closed if the kernel lacks V4+ TCP.
        let fallback = Sandbox::apply_seccomp(caps, nono::SeccompOpts::network_baseline())
            .map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to apply Linux Landlock + seccomp sandbox: {e}"
                ))
            })?;
        if fallback != nono::sandbox::SeccompNetFallback::None {
            return Err(RuntimeError::Unsupported(format!(
                "Linux kernel lacks Landlock V4+ TCP filtering (fallback={fallback:?}); refusing to run fail-open"
            )));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = caps;
        Err(RuntimeError::Unsupported(format!(
            "nono sandbox unsupported on platform '{}'",
            std::env::consts::OS
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::IntoRawFd;
    use tempfile::TempDir;

    use crate::fd::create_cloexec_pipe;

    fn sample_config(dir: &TempDir) -> LauncherConfig {
        let ws = dir.path().join("ws");
        let sb_home = dir.path().join("sb_home");
        let sb_tmp = dir.path().join("sb_tmp");
        let audit = dir.path().join("audit");
        let fake_home = dir.path().join("host_home");
        for p in [&ws, &sb_home, &sb_tmp, &audit, &fake_home] {
            std::fs::create_dir_all(p).unwrap();
        }
        LauncherConfig {
            schema_version: LAUNCHER_CONFIG_SCHEMA_VERSION,
            program: "/bin/true".to_owned(),
            args: vec!["--flag".to_owned(), "value".to_owned()],
            working_dir: ws.clone(),
            workspace_dir: ws,
            sandbox_home: sb_home,
            sandbox_tmp: sb_tmp,
            audit_state_dir: audit,
            host_home: Some(fake_home),
            extra_reads: Vec::new(),
            extra_writes: Vec::new(),
            tool_dirs: Vec::new(),
            proxy_port: 18080,
            interactive: false,
            seccomp_handoff_fds: None,
        }
    }

    #[test]
    fn parse_reexec_args_accepts_exact_form_and_ignores_normal_cli() {
        let normal = vec![OsString::from("bulkhead"), OsString::from("run")];
        assert_eq!(parse_reexec_args(&normal).unwrap(), None);

        let empty = vec![OsString::from("bulkhead")];
        assert_eq!(parse_reexec_args(&empty).unwrap(), None);

        let valid = vec![
            OsString::from("bulkhead"),
            OsString::from(INTERNAL_SANDBOX_EXEC_FLAG),
            OsString::from(CONFIG_FD_FLAG),
            OsString::from("5"),
        ];
        assert_eq!(parse_reexec_args(&valid).unwrap(), Some(5));
    }

    #[test]
    fn parse_reexec_args_fails_closed_on_malformed_or_stdio_fd() {
        // Missing --config-fd
        let missing = vec![
            OsString::from("bulkhead"),
            OsString::from(INTERNAL_SANDBOX_EXEC_FLAG),
        ];
        assert!(matches!(
            parse_reexec_args(&missing),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Extra trailing arg
        let extra = vec![
            OsString::from("bulkhead"),
            OsString::from(INTERNAL_SANDBOX_EXEC_FLAG),
            OsString::from(CONFIG_FD_FLAG),
            OsString::from("4"),
            OsString::from("unexpected"),
        ];
        assert!(matches!(
            parse_reexec_args(&extra),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Standard stdio FDs (0, 1, 2) and negative FDs rejected
        for bad_fd in ["-1", "0", "1", "2", "abc"] {
            let bad = vec![
                OsString::from("bulkhead"),
                OsString::from(INTERNAL_SANDBOX_EXEC_FLAG),
                OsString::from(CONFIG_FD_FLAG),
                OsString::from(bad_fd),
            ];
            assert!(
                matches!(parse_reexec_args(&bad), Err(RuntimeError::InvalidSpec(_))),
                "expected InvalidSpec for fd '{bad_fd}'"
            );
        }
    }

    #[test]
    fn launcher_config_round_trips_over_pipe_fd() {
        let dir = TempDir::new().unwrap();
        let cfg = sample_config(&dir);
        let bytes = cfg.to_json_bytes().unwrap();

        let (r_fd, w_fd) = create_cloexec_pipe().unwrap();
        let mut writer = std::fs::File::from(w_fd);
        writer.write_all(&bytes).unwrap();
        drop(writer);

        let decoded = read_config_from_fd(r_fd.into_raw_fd()).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn launcher_config_rejects_unknown_fields_and_bad_schema_version() {
        let dir = TempDir::new().unwrap();
        let mut cfg = sample_config(&dir);
        cfg.schema_version = 99;
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert!(matches!(
            LauncherConfig::from_json_bytes(&bytes),
            Err(RuntimeError::InvalidSpec(_))
        ));

        let with_unknown = br#"{"schema_version":1,"program":"/bin/true","args":[],"working_dir":"/tmp","workspace_dir":"/tmp","sandbox_home":"/tmp","sandbox_tmp":"/tmp","audit_state_dir":"/tmp","host_home":null,"extra_reads":[],"extra_writes":[],"tool_dirs":[],"proxy_port":8080,"interactive":false,"rogue_field":true}"#;
        assert!(matches!(
            LauncherConfig::from_json_bytes(with_unknown),
            Err(RuntimeError::InvalidSpec(_))
        ));
    }

    #[test]
    fn validate_launcher_config_rejects_nul_args_and_escaped_working_dir() {
        let dir = TempDir::new().unwrap();
        let mut cfg = sample_config(&dir);
        cfg.args.push("bad\0arg".to_owned());
        assert!(matches!(
            validate_launcher_config(&cfg),
            Err(RuntimeError::InvalidSpec(_))
        ));

        let mut cfg2 = sample_config(&dir);
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        cfg2.working_dir = outside;
        assert!(matches!(
            validate_launcher_config(&cfg2),
            Err(RuntimeError::InvalidSpec(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_exec_sandboxed_fails_closed_without_seccomp_handoff_fds() {
        let dir = TempDir::new().unwrap();
        let cfg = sample_config(&dir);
        assert!(cfg.seccomp_handoff_fds.is_none());
        let err = exec_sandboxed(&cfg).unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
    }
}
