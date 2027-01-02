//! [`bulkhead_core::Runtime`] adapter running the command inside a
//! `microsandbox` microVM (RFC-003).
//!
//! # Process model
//!
//! Each sandbox is one attached `msb run` process (the *leader*) plus the VMM
//! it forks (`msb machine`). Both stay in the leader's process group, and every
//! guest process, including one that called `setsid()`, exists only inside the
//! VMM's guest memory. Killing the group therefore removes the whole guest,
//! which closes the macOS orphan left open by the `nono` adapter (`OQ-01`).
//!
//! The leader runs in its own session with a private PTY as controlling
//! terminal, in headless mode too. Bulkhead holds the only master descriptor, so
//! if Bulkhead itself is `SIGKILL`ed the kernel hangs up the session and the VM
//! dies with it.
//!
//! # Network
//!
//! The guest has one virtual NIC terminated by a user-space stack in the VMM.
//! `network_rules` admits exactly one destination: TCP to the gateway address
//! on `proxy_port`, which the VMM connects to host loopback. A guest's own
//! `127.0.0.1` is not the host's, so loopback proxy URLs found in `env` and
//! `secret_env` are rewritten to [`GUEST_PROXY_HOST`].

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulkhead_core::{
    BoxFuture, Runtime, RuntimeError, RuntimeSpec, SandboxExit, SandboxHandle, SecretValue,
    Zeroizing,
};
use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::{Pid, Uid};
use serde::Serialize;
use tokio::process::{Child, Command};
use tokio::signal::unix::{Signal as Signals, SignalKind, signal};
use tokio::sync::{OnceCell, mpsc, oneshot, watch};

use crate::env::validate_env_maps;
use crate::profile::{PathValidationContext, paths_overlap, validate_program_name};
use crate::pty::{PtyProxy, allocate_pty};
use crate::runtime::{
    HeadlessStdio, SessionDirGuard, create_private_subdir, create_unique_session_dir,
    ensure_private_dir_owned_by_self, exit_status_to_sandbox_exit,
};

/// Host name that reaches the Bulkhead proxy from inside the guest. `msb`
/// writes it to the guest's `/etc/hosts`, so no DNS query is involved.
pub const GUEST_PROXY_HOST: &str = "host.microsandbox.internal";

/// `msb` release line whose process model and policy semantics RFC-003 verified.
const SUPPORTED_MSB: (u32, u32, u32) = (0, 8, 7);

/// Candidate guest address pools. The first one that contains no host interface
/// address is used.
const GUEST_POOLS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 180, 0, 0),
    Ipv4Addr::new(10, 236, 0, 0),
    Ipv4Addr::new(172, 24, 0, 0),
];

/// A `/14` holds one `/30` for each 16-bit `msb` slot.
const GUEST_POOL_PREFIX: u8 = 14;

const GUEST_ROOT: &str = "/bulkhead";
const GUEST_HOME: &str = "/bulkhead/home";
const GUEST_TMP: &str = "/bulkhead/tmp";
const GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Guest directories a host path may not be mounted over, into, or above.
const GUEST_RESERVED: &[&str] = &[
    GUEST_ROOT, "/.msb", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run",
    "/sbin", "/sys", "/usr",
];

/// `msb` expands `${NAME}` in config files from its own environment. Spelling
/// every literal `$` that precedes `{` as a reference to this variable (whose
/// value is `$`) keeps the text intact, because expansions are not rescanned.
const DOLLAR_VAR: &str = "BULKHEAD_DOLLAR";

/// Longest `MSB_HOME` for which `msb` can still bind its per-sandbox sockets
/// under the 104-byte macOS `sun_path` limit.
const MAX_STATE_DIR_BYTES: usize = 53;

/// Deadline for the process group to disappear after `SIGKILL`.
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait for the PTY proxy to flush its last output. Its output
/// thread blocks for as long as the host's stdout is not being read.
const PTY_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(200);

/// Deadline for short-lived `msb` control commands.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`MicrosandboxRuntime`].
#[derive(Debug, Clone)]
pub struct MicrosandboxRuntimeConfig {
    /// OCI image providing the guest root filesystem. It must already be cached
    /// in `state_dir`; [`Runtime::spawn`] never pulls. Prefer a digest
    /// reference.
    pub image: String,
    /// `msb` executable. Defaults to `msb` on `PATH`, then
    /// `~/.microsandbox/bin/msb`.
    pub msb_exe: Option<PathBuf>,
    /// Private `MSB_HOME` holding images and sandbox state, at most 53 bytes
    /// long. Defaults to `~/.bulkhead/msb`.
    pub state_dir: Option<PathBuf>,
    /// Parent of the per-session directory holding the launch configuration.
    /// Defaults to `<temp_dir>/bulkhead-sessions-<uid>`.
    pub sandbox_root_dir: Option<PathBuf>,
    /// Virtual CPUs given to the guest.
    pub vcpus: u8,
    /// Guest memory ceiling in MiB.
    pub memory_mib: u32,
    /// Stdio wiring for non-interactive runs.
    pub headless_stdio: HeadlessStdio,
}

impl MicrosandboxRuntimeConfig {
    /// Creates a configuration for `image` with two vCPUs and 2 GiB of memory.
    #[must_use]
    pub fn new(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            msb_exe: None,
            state_dir: None,
            sandbox_root_dir: None,
            vcpus: 2,
            memory_mib: 2048,
            headless_stdio: HeadlessStdio::Inherit,
        }
    }
}

/// Runtime adapter launching commands in `microsandbox` microVMs.
///
/// `RuntimeSpec::program` names an executable *in the guest*: a path inside the
/// image, a name on the guest `PATH`, or a Linux binary under a mounted path.
#[derive(Debug, Clone)]
pub struct MicrosandboxRuntime {
    config: MicrosandboxRuntimeConfig,
    tool: Arc<OnceCell<MsbTool>>,
}

impl MicrosandboxRuntime {
    /// Creates a runtime with the given configuration.
    #[must_use]
    pub fn new(config: MicrosandboxRuntimeConfig) -> Self {
        Self {
            config,
            tool: Arc::new(OnceCell::new()),
        }
    }

    /// Returns the active runtime configuration.
    #[must_use]
    pub fn config(&self) -> &MicrosandboxRuntimeConfig {
        &self.config
    }

    /// Checks, without launching anything, that the host, the `msb` release,
    /// the state directory, and the cached image are usable.
    pub async fn check_support(&self) -> Result<(), RuntimeError> {
        self.tool().await?.require_image(&self.config.image).await
    }

    async fn tool(&self) -> Result<&MsbTool, RuntimeError> {
        self.tool
            .get_or_try_init(|| MsbTool::discover(&self.config))
            .await
    }

    async fn spawn_inner(&self, spec: RuntimeSpec) -> Result<Box<dyn SandboxHandle>, RuntimeError> {
        // 1. Reject invalid specs before touching the host.
        if spec.proxy_port == 0 {
            return Err(RuntimeError::InvalidSpec(
                "proxy_port must be non-zero (1..=65535)".to_owned(),
            ));
        }
        if matches!(spec.proxy_port, 53 | 853) {
            return Err(RuntimeError::InvalidSpec(format!(
                "msb reserves port {} for its DNS handling; it cannot be the proxy_port",
                spec.proxy_port
            )));
        }
        validate_program_name(&spec.program)?;
        if let Some(idx) = spec.args.iter().position(|arg| arg.contains('\0')) {
            return Err(RuntimeError::InvalidSpec(format!(
                "args[{idx}] contains a NUL byte"
            )));
        }
        validate_env_maps(&spec.env, &spec.secret_env)?;
        let ctx = PathValidationContext::from_host(&spec.audit_state_dir)?;
        let mounts = plan_mounts(&ctx, &spec)?;

        // 2. Verify the host, `msb`, and image; refuse mounts that would expose
        //    `msb`'s own control sockets and database to the guest.
        let tool = self.tool().await?;
        tool.require_image(&self.config.image).await?;
        let sandbox_root = self.resolve_sandbox_root()?;
        for private in [&tool.state_dir, &sandbox_root] {
            if let Some(mount) = mounts.iter().find(|m| paths_overlap(&m.bind, private)) {
                return Err(RuntimeError::InvalidSpec(format!(
                    "mounted path '{}' overlaps runtime state directory '{}'",
                    mount.bind.display(),
                    private.display()
                )));
            }
        }

        let pool = choose_guest_pool(&host_ipv4_addresses()?)?;

        // 3. Write the launch configuration to a private per-session directory.
        //    `secret_env` travels in this 0600 file and never in `argv`.
        let session_dir = create_unique_session_dir(&sandbox_root, spec.run_id.as_str())?;
        let mut session_guard = SessionDirGuard::new(session_dir.clone(), true);
        let name = session_dir
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .map(|leaf| format!("bulkhead-{leaf}"))
            .ok_or_else(|| RuntimeError::LaunchFailed("session name is not UTF-8".to_owned()))?;
        let cli_home = create_private_subdir(&session_dir, "home")?;
        let config_path = session_dir.join("sandbox.json");
        write_private_file(&config_path, &self.sandbox_file(&spec, mounts)?)?;

        // 4. Launch `msb run` in its own session, tethered to a private PTY.
        let mut cmd = tool.command(&cli_home);
        cmd.arg("run").args(["--name", &name, "--quiet"]);
        cmd.arg("--file").arg(&config_path);
        for dir in [GUEST_ROOT, GUEST_HOME, GUEST_TMP] {
            cmd.args(["--mkdir", dir]);
        }
        cmd.args(["--net-default", "deny", "--net-ipv4-pool"]);
        cmd.arg(format!("{pool}/{GUEST_POOL_PREFIX}"));
        cmd.args(["--net-rule", &network_rules(pool, spec.proxy_port)]);

        // Registered before the spawn so no SIGCHLD can be missed.
        let sigchld = signal(SignalKind::child())
            .map_err(|e| RuntimeError::LaunchFailed(format!("failed to watch SIGCHLD: {e}")))?;
        let pty = allocate_pty()?;
        let clone_slave = || {
            pty.slave
                .try_clone()
                .map_err(|e| RuntimeError::LaunchFailed(format!("failed to clone PTY slave: {e}")))
        };
        cmd.stdin(Stdio::from(clone_slave()?));
        if spec.interactive {
            // The default detach key (Ctrl-]) ends the leader, and with it the
            // session. Replace it with a sequence that neither typing nor a held
            // key produces.
            cmd.args(["--tty", "--detach-keys", &["ctrl-@,ctrl-]"; 8].join(",")]);
            cmd.stdout(Stdio::from(clone_slave()?));
            cmd.stderr(Stdio::from(clone_slave()?));
        } else {
            cmd.args(["--no-tty", "--no-stdin"]);
            let stdio = || match self.config.headless_stdio {
                HeadlessStdio::Inherit => Stdio::inherit(),
                HeadlessStdio::Null => Stdio::null(),
            };
            cmd.stdout(stdio()).stderr(stdio());
        }
        attach_session_pre_exec(&mut cmd);

        let mut child = cmd.spawn().map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to spawn '{}': {e}", tool.exe.display()))
        })?;
        drop(cmd);
        drop(pty.slave);
        let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) else {
            let _ = child.wait().await;
            return Err(RuntimeError::LaunchFailed(
                "msb exited before its PID was recorded".to_owned(),
            ));
        };

        let (headless_tether, pty_proxy) = if spec.interactive {
            match PtyProxy::start(pty.master, spec.activity_observer) {
                Ok(proxy) => (None, Some(proxy)),
                Err(err) => {
                    let _ = finish_teardown(Pid::from_raw(pid), &mut child).await;
                    remove_sandbox_record(tool, &name, &cli_home).await;
                    return Err(err);
                }
            }
        } else {
            (Some(pty.master), None)
        };

        let session = VmSession {
            pgid: Pid::from_raw(pid),
            child,
            headless_tether,
            pty_proxy,
            tool: tool.clone(),
            name,
            cli_home,
            session_guard: session_guard.disarm_and_clone(),
        };
        Ok(Box::new(spawn_vm_actor(session, sigchld)))
    }

    fn resolve_sandbox_root(&self) -> Result<PathBuf, RuntimeError> {
        let root = match &self.config.sandbox_root_dir {
            Some(dir) => dir.clone(),
            None => std::env::temp_dir().join(format!("bulkhead-sessions-{}", Uid::effective())),
        };
        ensure_private_dir_owned_by_self(&root)?;
        canonical(&root)
    }

    fn sandbox_file(
        &self,
        spec: &RuntimeSpec,
        mounts: Vec<Mount>,
    ) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
        let mut cmd = Vec::with_capacity(spec.args.len() + 1);
        cmd.push(escape_interpolation(&spec.program));
        cmd.extend(spec.args.iter().map(escape_interpolation));

        let file = SandboxFile {
            image: escape_interpolation(&self.config.image),
            pull_policy: "never",
            entrypoint: [],
            security: "restricted",
            workdir: path_str(&canonical(&spec.workspace_dir)?).map(escape_interpolation)?,
            cpus: self.config.vcpus,
            memory: format!("{}M", self.config.memory_mib),
            env: guest_env(&spec.env, &spec.secret_env, spec.proxy_port)
                .iter()
                .map(|(k, v)| (k.clone(), EscapedSecret(escape_interpolation(v).into())))
                .collect(),
            cmd,
            mounts: mounts
                .iter()
                .map(Mount::to_entry)
                .collect::<Result<_, _>>()?,
        };
        serde_json::to_vec(&file).map(Zeroizing::new).map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to serialize sandbox config: {e}"))
        })
    }
}

impl Runtime for MicrosandboxRuntime {
    fn name(&self) -> &'static str {
        "microsandbox"
    }

    fn spawn(
        &self,
        spec: RuntimeSpec,
    ) -> BoxFuture<'_, Result<Box<dyn SandboxHandle>, RuntimeError>> {
        Box::pin(self.spawn_inner(spec))
    }
}

/// Verified `msb` installation bound to one private state directory.
#[derive(Debug, Clone)]
struct MsbTool {
    exe: PathBuf,
    libkrunfw: PathBuf,
    state_dir: PathBuf,
}

impl MsbTool {
    async fn discover(config: &MicrosandboxRuntimeConfig) -> Result<Self, RuntimeError> {
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return Err(RuntimeError::Unsupported(
                "the microsandbox adapter is verified on Apple silicon macOS only (RFC-003)"
                    .to_owned(),
            ));
        }
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from);
        let exe = locate_msb(config.msb_exe.as_deref(), home.as_deref())?;
        let libkrunfw = locate_libkrunfw(&exe)?;

        let state_dir = match (&config.state_dir, &home) {
            (Some(dir), _) => dir.clone(),
            (None, Some(home)) => home.join(".bulkhead/msb"),
            (None, None) => {
                return Err(RuntimeError::LaunchFailed(
                    "HOME is unset; configure an explicit microsandbox state_dir".to_owned(),
                ));
            }
        };
        ensure_private_dir_owned_by_self(&state_dir)?;
        let state_dir = canonical(&state_dir)?;
        let len = state_dir.as_os_str().len();
        if len > MAX_STATE_DIR_BYTES {
            return Err(RuntimeError::LaunchFailed(format!(
                "microsandbox state_dir '{}' is {len} bytes; Unix socket paths require at most {MAX_STATE_DIR_BYTES}",
                state_dir.display()
            )));
        }

        let tool = Self {
            exe,
            libkrunfw,
            state_dir,
        };
        let version = tool.control(&["--version"]).await?;
        if !is_supported_version(&version) {
            let (major, minor, patch) = SUPPORTED_MSB;
            return Err(RuntimeError::Unsupported(format!(
                "'{}' reports '{}'; RFC-003 verified msb {major}.{minor}.x from {major}.{minor}.{patch}",
                tool.exe.display(),
                version.trim()
            )));
        }
        Ok(tool)
    }

    /// Base command with a cleared environment, so host proxy settings, API
    /// keys, and `MSB_*` overrides cannot influence the launch.
    fn command(&self, cli_home: &Path) -> Command {
        let mut cmd = Command::new(&self.exe);
        cmd.env_clear()
            .env("HOME", cli_home)
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm-256color")
            .env("MSB_HOME", &self.state_dir)
            .env("MSB_BACKEND", "local")
            .env("MSB_LIBKRUNFW_PATH", &self.libkrunfw)
            .env(DOLLAR_VAR, "$");
        cmd
    }

    async fn control(&self, args: &[&str]) -> Result<String, RuntimeError> {
        let mut cmd = self.command(&self.state_dir);
        cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
        let verb = args.first().copied().unwrap_or_default();
        let output = tokio::time::timeout(CONTROL_TIMEOUT, cmd.output())
            .await
            .map_err(|_| RuntimeError::LaunchFailed(format!("`msb {verb}` timed out")))?
            .map_err(|e| {
                RuntimeError::LaunchFailed(format!("failed to run '{}': {e}", self.exe.display()))
            })?;
        if !output.status.success() {
            return Err(RuntimeError::LaunchFailed(format!(
                "`msb {verb}` failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn require_image(&self, image: &str) -> Result<(), RuntimeError> {
        if image.is_empty() || image.starts_with(['-', '.', '/']) || image.contains('\0') {
            return Err(RuntimeError::LaunchFailed(format!(
                "'{image}' is not an OCI image reference"
            )));
        }
        self.control(&["image", "inspect", image])
            .await
            .map(drop)
            .map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "image '{image}' is not available in '{}' (run `MSB_HOME={} msb pull {image}`): {e}",
                    self.state_dir.display(),
                    self.state_dir.display()
                ))
            })
    }
}

fn is_supported_version(output: &str) -> bool {
    let mut parts = output
        .trim()
        .strip_prefix("msb ")
        .unwrap_or_default()
        .split('.')
        .map(str::parse::<u32>);
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) => {
            (major, minor) == (SUPPORTED_MSB.0, SUPPORTED_MSB.1) && patch >= SUPPORTED_MSB.2
        }
        _ => false,
    }
}

fn locate_msb(explicit: Option<&Path>, home: Option<&Path>) -> Result<PathBuf, RuntimeError> {
    let found = match explicit {
        Some(path) => path.is_file().then(|| path.to_path_buf()),
        None => std::env::var_os("PATH")
            .iter()
            .flat_map(std::env::split_paths)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("msb"))
            .chain(home.map(|home| home.join(".microsandbox/bin/msb")))
            .find(|path| path.is_file()),
    };
    match found {
        Some(path) => canonical(&path),
        None => Err(RuntimeError::Unsupported(format!(
            "microsandbox executable '{}' not found",
            explicit.unwrap_or(Path::new("msb")).display()
        ))),
    }
}

/// Finds the guest kernel library next to `msb` (release bundle) or in the
/// sibling `lib/` directory (installer layout). `msb` would otherwise look for
/// it under `MSB_HOME`, which this adapter overrides.
fn locate_libkrunfw(exe: &Path) -> Result<PathBuf, RuntimeError> {
    let bin = exe.parent().unwrap_or(Path::new("/"));
    [bin.to_path_buf(), bin.join("../lib")]
        .iter()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flat_map(|entries| entries.flatten())
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("libkrunfw.") && name.ends_with(".dylib"))
        })
        .ok_or_else(|| {
            RuntimeError::Unsupported(format!("no libkrunfw found next to '{}'", exe.display()))
        })
}

/// Builds the ordered, first-match-wins egress rules.
///
/// `msb`'s `host` group matches the gateway *and* every address assigned to a
/// host interface, so `allow@host` alone would also expose a service bound to,
/// say, the LAN address on `proxy_port`. Denying everything outside the guest
/// pool first leaves the gateway as the only address the allow rule can match,
/// which holds because [`choose_guest_pool`] avoids host interface addresses.
fn network_rules(pool: Ipv4Addr, proxy_port: u16) -> String {
    let mut rules = String::from("deny@[::/0]");
    for len in 1..=GUEST_POOL_PREFIX {
        let bit = 1u32 << (32 - len);
        let sibling = (u32::from(pool) ^ bit) & !(bit - 1);
        rules.push_str(&format!(",deny@{}/{len}", Ipv4Addr::from(sibling)));
    }
    rules.push_str(&format!(",allow@host:tcp:{proxy_port}"));
    rules
}

fn pool_contains(pool: Ipv4Addr, ip: Ipv4Addr) -> bool {
    (u32::from(ip) ^ u32::from(pool)) >> (32 - GUEST_POOL_PREFIX) == 0
}

fn choose_guest_pool(host_addresses: &[Ipv4Addr]) -> Result<Ipv4Addr, RuntimeError> {
    GUEST_POOLS
        .into_iter()
        .find(|pool| !host_addresses.iter().any(|ip| pool_contains(*pool, *ip)))
        .ok_or_else(|| {
            RuntimeError::LaunchFailed(format!(
                "every guest address pool ({GUEST_POOLS:?}, /{GUEST_POOL_PREFIX}) contains a host interface address"
            ))
        })
}

/// Lists the IPv4 addresses assigned to host interfaces.
#[allow(unsafe_code)]
fn host_ipv4_addresses() -> Result<Vec<Ipv4Addr>, RuntimeError> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: On success `head` is a list owned by this function until
    // `freeifaddrs`. `ifa_addr` may be null; when its family is `AF_INET` it
    // points to a `sockaddr_in`, which is read unaligned.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(RuntimeError::LaunchFailed(format!(
                "failed to list host interfaces: {}",
                io::Error::last_os_error()
            )));
        }
        let mut next = head;
        while let Some(entry) = next.as_ref() {
            if let Some(addr) = entry.ifa_addr.as_ref()
                && i32::from(addr.sa_family) == libc::AF_INET
            {
                let addr = entry.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                found.push(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)));
            }
            next = entry.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    Ok(found)
}

/// Host path exposed at the same absolute path in the guest.
///
/// `msb` lets each writable mount grow by 4 GiB before guest writes fail with
/// `ENOSPC`. Its structured mount entries have no field for that limit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    bind: PathBuf,
    target: PathBuf,
    readonly: bool,
}

impl Mount {
    fn to_entry(&self) -> Result<MountEntry, RuntimeError> {
        Ok(MountEntry {
            bind: escape_interpolation(path_str(&self.bind)?),
            target: escape_interpolation(path_str(&self.target)?),
            readonly: self.readonly,
            host_permissions: "mirror",
        })
    }
}

/// Validates every host path and plans its guest mounts, parents first.
///
/// A path is mounted at its canonical location and, when the caller spelled it
/// differently (`/var/...` for `/private/var/...`), at that spelling as well,
/// because the guest lacks the host symlinks that would connect the two.
fn plan_mounts(
    ctx: &PathValidationContext,
    spec: &RuntimeSpec,
) -> Result<Vec<Mount>, RuntimeError> {
    let workspace = ctx.validate_workspace_dir(&spec.workspace_dir)?;
    let mut grants = vec![(workspace, spec.workspace_dir.as_path(), false)];
    for path in &spec.extra_writes {
        grants.push((ctx.validate_extra_write(path)?, path, false));
    }
    for path in &spec.extra_reads {
        grants.push((ctx.validate_extra_read(path)?, path, true));
    }

    let mut mounts: Vec<Mount> = Vec::new();
    for (canonical, spelled, readonly) in grants {
        for target in [canonical.as_path(), spelled] {
            let plain = target
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
            if !target.is_absolute() || !plain {
                continue;
            }
            check_guest_target(target)?;
            // Write grants come first, so a read grant inside one of them stays
            // writable, matching the union semantics of the `nono` adapter.
            let covered = mounts
                .iter()
                .any(|m| target.starts_with(&m.target) && (!m.readonly || readonly));
            if !covered {
                mounts.push(Mount {
                    bind: canonical.clone(),
                    target: target.to_path_buf(),
                    readonly,
                });
            }
        }
    }
    mounts.sort_by_key(|m| m.target.components().count());
    Ok(mounts)
}

fn check_guest_target(target: &Path) -> Result<(), RuntimeError> {
    if path_str(target)?.contains([':', ';', ',']) {
        return Err(RuntimeError::InvalidSpec(format!(
            "msb cannot mount path '{}', which contains ':', ';', or ','",
            target.display()
        )));
    }
    match GUEST_RESERVED
        .iter()
        .find(|reserved| paths_overlap(target, Path::new(reserved)))
    {
        Some(reserved) => Err(RuntimeError::InvalidSpec(format!(
            "path '{}' would shadow guest system path '{reserved}'",
            target.display()
        ))),
        None => Ok(()),
    }
}

/// Builds the guest environment: sandbox-local directories, a Linux `PATH`, and
/// the caller's variables with loopback proxy addresses redirected.
fn guest_env(
    env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, SecretValue>,
    proxy_port: u16,
) -> BTreeMap<String, Zeroizing<String>> {
    let mut out: BTreeMap<String, Zeroizing<String>> = [
        ("HOME", GUEST_HOME.to_owned()),
        ("TMPDIR", GUEST_TMP.to_owned()),
        ("TEMP", GUEST_TMP.to_owned()),
        ("TMP", GUEST_TMP.to_owned()),
        ("XDG_CONFIG_HOME", format!("{GUEST_HOME}/.config")),
        ("XDG_CACHE_HOME", format!("{GUEST_HOME}/.cache")),
        ("XDG_DATA_HOME", format!("{GUEST_HOME}/.local/share")),
        ("XDG_STATE_HOME", format!("{GUEST_HOME}/.local/state")),
        ("PATH", GUEST_PATH.to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), Zeroizing::new(v)))
    .collect();
    let caller = env
        .iter()
        .map(|(k, v)| (k, v.as_str()))
        .chain(secret_env.iter().map(|(k, v)| (k, v.expose())));
    for (key, value) in caller {
        out.insert(key.clone(), redirect_loopback_proxy(value, proxy_port));
    }
    out
}

/// Replaces `127.0.0.1:<port>`, `localhost:<port>`, and `[::1]:<port>` with the
/// guest's name for the host when `<port>` is the proxy port.
fn redirect_loopback_proxy(value: &str, proxy_port: u16) -> Zeroizing<String> {
    let mut out = Zeroizing::new(value.to_owned());
    for host in ["127.0.0.1", "localhost", "[::1]"] {
        let needle = format!("{host}:{proxy_port}");
        let mut next = Zeroizing::new(String::with_capacity(out.len() + 32));
        let mut rest = out.as_str();
        while let Some(at) = rest.find(&needle) {
            let (before, matched) = rest.split_at(at);
            let after = &matched[needle.len()..];
            let starts_host = !before
                .ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            let ends_port = !after.starts_with(|c: char| c.is_ascii_digit());
            next.push_str(before);
            if starts_host && ends_port {
                next.push_str(&format!("{GUEST_PROXY_HOST}:{proxy_port}"));
            } else {
                next.push_str(&needle);
            }
            rest = after;
        }
        next.push_str(rest);
        out = next;
    }
    out
}

fn escape_interpolation(text: impl AsRef<str>) -> String {
    text.as_ref().replace("${", &format!("${{{DOLLAR_VAR}}}{{"))
}

/// Subset of `msb`'s sandbox file schema. JSON is accepted as YAML.
#[derive(Serialize)]
struct SandboxFile {
    image: String,
    pull_policy: &'static str,
    entrypoint: [&'static str; 0],
    security: &'static str,
    workdir: String,
    cpus: u8,
    memory: String,
    env: BTreeMap<String, EscapedSecret>,
    cmd: Vec<String>,
    mounts: Vec<MountEntry>,
}

/// Environment value that is zeroized on drop.
struct EscapedSecret(Zeroizing<String>);

impl Serialize for EscapedSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[derive(Serialize)]
struct MountEntry {
    bind: String,
    target: String,
    readonly: bool,
    host_permissions: &'static str,
}

fn path_str(path: &Path) -> Result<&str, RuntimeError> {
    path.to_str().ok_or_else(|| {
        RuntimeError::InvalidSpec(format!("path '{}' is not valid UTF-8", path.display()))
    })
}

fn canonical(path: &Path) -> Result<PathBuf, RuntimeError> {
    path.canonicalize().map_err(|e| {
        RuntimeError::LaunchFailed(format!("failed to resolve '{}': {e}", path.display()))
    })
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to write '{}': {e}", path.display()))
        })
}

/// Makes the child a session leader whose controlling terminal is its stdin.
#[allow(unsafe_code)]
fn attach_session_pre_exec(cmd: &mut Command) {
    // SAFETY: The closure calls only `signal`, `setsid`, and `ioctl`, and builds
    // its error from `errno`; none of these allocate or take locks.
    unsafe {
        cmd.pre_exec(|| {
            // An ignored SIGHUP (e.g. under `nohup`) would survive `exec` and
            // defeat the hang-up that ends the VM when Bulkhead dies.
            if libc::signal(libc::SIGHUP, libc::SIG_DFL) == libc::SIG_ERR || libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            #[allow(clippy::useless_conversion)]
            if libc::ioctl(0, libc::TIOCSCTTY.into(), 0 as libc::c_int) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

struct VmSession {
    pgid: Pid,
    child: Child,
    /// PTY master held open, and otherwise unused, for a headless leader.
    headless_tether: Option<OwnedFd>,
    /// PTY master owner forwarding host terminal I/O for an interactive leader.
    pty_proxy: Option<PtyProxy>,
    tool: MsbTool,
    name: String,
    cli_home: PathBuf,
    session_guard: SessionDirGuard,
}

/// Handle to a running microVM sandbox.
///
/// A single Tokio task owns the leader process. It observes the leader's exit
/// without reaping it, so the process-group ID stays reserved until the final
/// `SIGKILL` has been sent and can never name an unrelated group.
pub struct MicrosandboxHandle {
    pid: u32,
    kill_tx: mpsc::Sender<oneshot::Sender<Result<(), RuntimeError>>>,
    exit_rx: watch::Receiver<Option<Result<SandboxExit, RuntimeError>>>,
}

impl fmt::Debug for MicrosandboxHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicrosandboxHandle")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl SandboxHandle for MicrosandboxHandle {
    /// Returns the `msb run` leader PID, which is also the process-group ID
    /// shared with the VMM.
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    /// Kills the VM and returns once its process group no longer exists. The
    /// sandbox record is deleted afterwards, before `wait()` returns.
    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if self.kill_tx.send(reply_tx).await.is_ok()
                && let Ok(result) = reply_rx.await
            {
                return result;
            }
            // Teardown already ran; report it if it failed to contain the VM.
            match self.wait().await {
                Err(err @ RuntimeError::TerminationFailed(_)) => Err(err),
                _ => Ok(()),
            }
        })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        let mut rx = self.exit_rx.clone();
        Box::pin(async move {
            let result = rx.wait_for(Option::is_some).await.ok();
            result.and_then(|r| r.clone()).unwrap_or_else(|| {
                Err(RuntimeError::WaitFailed(
                    "microsandbox reaper task exited without reporting status".to_owned(),
                ))
            })
        })
    }
}

fn spawn_vm_actor(mut vm: VmSession, mut sigchld: Signals) -> MicrosandboxHandle {
    let pid = vm.pgid.as_raw().unsigned_abs();
    let (kill_tx, mut kill_rx) = mpsc::channel::<oneshot::Sender<Result<(), RuntimeError>>>(8);
    let (exit_tx, exit_rx) = watch::channel(None);

    tokio::spawn(async move {
        let mut kill_replies = Vec::new();
        while !leader_has_exited(vm.pgid) {
            tokio::select! {
                Some(reply) = kill_rx.recv() => {
                    // The leader is unreaped, so its group ID is still ours.
                    match killpg(vm.pgid, Signal::SIGKILL) {
                        // macOS reports EPERM once only the zombie is left.
                        Err(err) if !leader_has_exited(vm.pgid) => {
                            let _ = reply.send(Err(RuntimeError::TerminationFailed(format!(
                                "SIGKILL of process group {} failed: {err}", vm.pgid
                            ))));
                        }
                        // The teardown below waits for the exit, with a deadline.
                        _ => {
                            kill_replies.push(reply);
                            break;
                        }
                    }
                }
                _ = sigchld.recv() => {}
                // Backstop for a coalesced or dropped signal notification.
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }

        let (contained, result) = finish_teardown(vm.pgid, &mut vm.child).await;
        kill_rx.close();
        while let Ok(reply) = kill_rx.try_recv() {
            kill_replies.push(reply);
        }
        drop(vm.headless_tether.take());
        // Restores the host terminal, so it is usable once `kill()` returns. That
        // happens before the proxy joins its threads, which may be blocked.
        if let Some(mut proxy) = vm.pty_proxy.take() {
            let shutdown = tokio::task::spawn_blocking(move || proxy.shutdown());
            let _ = tokio::time::timeout(PTY_SHUTDOWN_TIMEOUT, shutdown).await;
        }
        for reply in kill_replies {
            let _ = reply.send(contained.clone());
        }
        remove_sandbox_record(&vm.tool, &vm.name, &vm.cli_home).await;
        drop(vm.session_guard);
        let _ = exit_tx.send(Some(contained.and(result)));
    });

    MicrosandboxHandle {
        pid,
        kill_tx,
        exit_rx,
    }
}

/// Kills whatever is left of the group, reaps the leader, and waits until the
/// group is empty, all within [`TEARDOWN_TIMEOUT`].
async fn finish_teardown(
    pgid: Pid,
    child: &mut Child,
) -> (Result<(), RuntimeError>, Result<SandboxExit, RuntimeError>) {
    let deadline = Instant::now() + TEARDOWN_TIMEOUT;
    // macOS reports EPERM when only the zombie leader remains. Emptiness is
    // established below, so the outcome is not inspected here.
    let _ = killpg(pgid, Signal::SIGKILL);
    let result = match tokio::time::timeout(TEARDOWN_TIMEOUT, child.wait()).await {
        Ok(status) => status.map(exit_status_to_sandbox_exit).map_err(|e| {
            RuntimeError::WaitFailed(format!("waiting for msb pid {pgid} failed: {e}"))
        }),
        Err(_) => Err(RuntimeError::WaitFailed(format!(
            "msb pid {pgid} did not exit after SIGKILL"
        ))),
    };

    let contained = loop {
        match killpg(pgid, None) {
            Err(Errno::ESRCH) => break Ok(()),
            _ if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(1)).await,
            other => {
                break Err(RuntimeError::TerminationFailed(format!(
                    "microVM process group {pgid} still present after SIGKILL ({other:?})"
                )));
            }
        }
    };
    (contained, result)
}

/// Deletes the sandbox record, which includes the session environment.
///
/// SQLite does not overwrite freed pages, so remnants of the placeholders can
/// stay in `msb`'s database inside the private state directory.
async fn remove_sandbox_record(tool: &MsbTool, name: &str, cli_home: &Path) {
    let mut cmd = tool.command(cli_home);
    cmd.args(["rm", "--force", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(CONTROL_TIMEOUT, cmd.status()).await {
        Ok(Ok(status)) if status.success() => {}
        outcome => tracing::warn!(
            sandbox = %name,
            ?outcome,
            "could not remove microsandbox record; if one exists, it holds the session environment"
        ),
    }
}

/// Reports whether the leader has exited, leaving it unreaped.
#[allow(unsafe_code)]
fn leader_has_exited(pid: Pid) -> bool {
    let id = pid.as_raw().unsigned_abs();
    // SAFETY: `info` is a plain C struct for which all-zero is valid, and
    // `waitid` only writes to it. WNOWAIT leaves the child for `Child::wait`.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        match libc::waitid(libc::P_PID, id, &mut info, flags) {
            0 => info.si_pid() == pid.as_raw(),
            _ => Errno::last() == Errno::ECHILD,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_core::{RunId, SessionId};
    use std::fs;
    use tempfile::TempDir;

    fn fixture() -> (TempDir, RuntimeSpec) {
        let tmp = TempDir::new().unwrap();
        for dir in ["workspace/sub", "audit", "reads"] {
            fs::create_dir_all(tmp.path().join(dir)).unwrap();
        }
        let session_id = SessionId::parse("cafebabe").unwrap();
        let spec = RuntimeSpec {
            run_id: RunId::new("20261230T070000Z", &session_id).unwrap(),
            session_id,
            program: "true".to_owned(),
            args: Vec::new(),
            workspace_dir: tmp.path().join("workspace"),
            extra_reads: Vec::new(),
            extra_writes: Vec::new(),
            audit_state_dir: tmp.path().join("audit"),
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            proxy_port: 18080,
            interactive: false,
            activity_observer: None,
        };
        (tmp, spec)
    }

    fn context(spec: &RuntimeSpec) -> PathValidationContext {
        PathValidationContext::new(None, &spec.audit_state_dir).unwrap()
    }

    /// Parses `deny@a.b.c.d/len` rules into `(network, prefix length)`.
    fn denied_networks(rules: &str) -> Vec<(u32, u32)> {
        rules
            .split(',')
            .filter_map(|rule| rule.strip_prefix("deny@")?.split_once('/'))
            .filter_map(|(ip, len)| Some((ip.parse::<Ipv4Addr>().ok()?, len.parse().ok()?)))
            .map(|(ip, len)| (u32::from(ip), len))
            .collect()
    }

    #[test]
    fn network_rules_deny_exactly_the_complement_of_the_guest_pool() {
        for pool in GUEST_POOLS {
            check_network_rules(pool);
        }
    }

    fn check_network_rules(pool: Ipv4Addr) {
        let rules = network_rules(pool, 18080);
        assert!(rules.starts_with("deny@[::/0],"));
        assert!(rules.ends_with(",allow@host:tcp:18080"));
        assert_eq!(rules.matches("allow@").count(), 1);

        let denied = denied_networks(&rules);
        let covers = |ip: Ipv4Addr| {
            denied
                .iter()
                .any(|&(net, len)| (u32::from(ip) ^ net) >> (32 - len) == 0)
        };
        let first = u32::from(pool);
        let last = first + (1 << (32 - GUEST_POOL_PREFIX)) - 1;
        for outside in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::from(first - 1),
            Ipv4Addr::from(last + 1),
        ] {
            assert!(covers(outside), "{outside} is not denied");
            assert!(!pool_contains(pool, outside));
        }
        for inside in [Ipv4Addr::from(first), Ipv4Addr::from(last)] {
            assert!(!covers(inside), "{inside} is denied");
            assert!(pool_contains(pool, inside));
        }
        // Disjoint blocks whose sizes add up to everything but the pool.
        let total: u64 = denied.iter().map(|&(_, len)| 1u64 << (32 - len)).sum();
        assert_eq!(total, (1u64 << 32) - (1u64 << (32 - GUEST_POOL_PREFIX)));
    }

    #[test]
    fn lists_host_interface_addresses() {
        let found = host_ipv4_addresses().unwrap();
        assert!(found.contains(&Ipv4Addr::LOCALHOST), "{found:?}");
    }

    #[test]
    fn guest_pool_avoids_host_addresses() {
        let [first, second, third] = GUEST_POOLS;
        assert_eq!(choose_guest_pool(&[]).unwrap(), first);
        let taken = [first, second, third].map(|pool| Ipv4Addr::from(u32::from(pool) + 7));
        assert_eq!(choose_guest_pool(&taken[..1]).unwrap(), second);
        assert_eq!(choose_guest_pool(&taken[..2]).unwrap(), third);
        assert!(choose_guest_pool(&taken).is_err());
    }

    #[test]
    fn accepts_only_the_verified_release_line() {
        for ok in ["msb 0.8.7\n", "msb 0.8.12"] {
            assert!(is_supported_version(ok), "{ok:?}");
        }
        for bad in [
            "msb 0.8.6",
            "msb 0.9.0",
            "msb 1.8.7",
            "msb 0.8.7-rc1",
            "msb 0.8",
            "msb 0.8.7.1",
            "0.8.7",
            "",
        ] {
            assert!(!is_supported_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn redirects_only_loopback_addresses_on_the_proxy_port() {
        let cases = [
            (
                "http://127.0.0.1:8080/v1",
                "http://host.microsandbox.internal:8080/v1",
            ),
            (
                "http://u:p@localhost:8080,http://[::1]:8080",
                "http://u:p@host.microsandbox.internal:8080,http://host.microsandbox.internal:8080",
            ),
            ("127.0.0.1:80801", "127.0.0.1:80801"),
            ("127.0.0.1:9090", "127.0.0.1:9090"),
            ("10.127.0.0.1:8080", "10.127.0.0.1:8080"),
            ("notlocalhost:8080", "notlocalhost:8080"),
            ("localhost", "localhost"),
        ];
        for (input, want) in cases {
            assert_eq!(redirect_loopback_proxy(input, 8080).as_str(), want);
        }
    }

    #[test]
    fn escapes_every_interpolation_opener() {
        assert_eq!(
            escape_interpolation("a ${HOME} $${x} ${ $5"),
            "a ${BULKHEAD_DOLLAR}{HOME} $${BULKHEAD_DOLLAR}{x} ${BULKHEAD_DOLLAR}{ $5"
        );
    }

    #[test]
    fn mounts_are_planned_read_only_or_writable_by_grant() {
        let (tmp, mut spec) = fixture();
        let root = tmp.path().canonicalize().unwrap();
        // A read grant inside the writable workspace adds no read-only mount.
        spec.extra_reads = vec![root.join("reads"), root.join("workspace/sub")];
        let mounts = plan_mounts(&context(&spec), &spec).unwrap();

        let mode_of = |target: &Path| {
            mounts
                .iter()
                .find(|m| m.target == target)
                .map(|m| m.readonly)
        };
        assert_eq!(mode_of(&root.join("workspace")), Some(false));
        assert_eq!(mode_of(&root.join("reads")), Some(true));
        assert_eq!(mode_of(&root.join("workspace/sub")), None);
        // The caller's own spelling resolves in the guest too.
        assert_eq!(mode_of(&spec.workspace_dir), Some(false));
    }

    #[test]
    fn mounts_may_not_shadow_guest_system_paths() {
        for bad in [
            "/",
            "/usr",
            "/usr/local/share",
            "/etc/ssl",
            "/bulkhead/x",
            "/w/a:b",
            "/w/a,b",
        ] {
            assert!(
                matches!(
                    check_guest_target(Path::new(bad)),
                    Err(RuntimeError::InvalidSpec(_))
                ),
                "{bad}"
            );
        }
        for ok in ["/Users/dev/project", "/private/var/folders/x", "/opt/tool"] {
            assert!(check_guest_target(Path::new(ok)).is_ok(), "{ok}");
        }
    }

    #[test]
    fn sandbox_file_pins_the_restricted_offline_launch() {
        let (_tmp, mut spec) = fixture();
        spec.args = vec!["${HOME}".to_owned()];
        spec.secret_env.insert(
            "OPENAI_BASE_URL".to_owned(),
            SecretValue::new("http://127.0.0.1:18080/v1"),
        );
        let runtime = MicrosandboxRuntime::new(MicrosandboxRuntimeConfig::new("alpine:3.23"));
        let mounts = plan_mounts(&context(&spec), &spec).unwrap();
        let bytes = runtime.sandbox_file(&spec, mounts).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(file["pull_policy"], "never");
        assert_eq!(file["security"], "restricted");
        assert_eq!(file["entrypoint"], serde_json::json!([]));
        assert_eq!(
            file["cmd"],
            serde_json::json!(["true", "${BULKHEAD_DOLLAR}{HOME}"])
        );
        assert_eq!(
            file["env"]["OPENAI_BASE_URL"],
            "http://host.microsandbox.internal:18080/v1"
        );
        assert_eq!(file["env"]["HOME"], GUEST_HOME);
    }

    #[test]
    fn launch_configuration_is_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("sandbox.json");
        write_private_file(&path, b"{}").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(write_private_file(&path, b"{}").is_err());
    }

    #[tokio::test]
    async fn invalid_specs_are_rejected_before_msb_is_consulted() {
        let runtime = MicrosandboxRuntime::new(MicrosandboxRuntimeConfig {
            msb_exe: Some(PathBuf::from("/nonexistent/msb")),
            ..MicrosandboxRuntimeConfig::new("alpine:3.23")
        });
        let edits: [fn(&mut RuntimeSpec); 6] = [
            |spec| spec.proxy_port = 0,
            |spec| spec.proxy_port = 53,
            |spec| spec.proxy_port = 853,
            |spec| spec.program = String::new(),
            |spec| spec.args = vec!["a\0b".to_owned()],
            |spec| spec.extra_reads = vec![PathBuf::from("/etc")],
        ];
        for (idx, edit) in edits.into_iter().enumerate() {
            let (_tmp, mut spec) = fixture();
            edit(&mut spec);
            let err = runtime.spawn(spec).await.err();
            assert!(
                matches!(err, Some(RuntimeError::InvalidSpec(_))),
                "case {idx}: {err:?}"
            );
        }
        // A valid spec gets as far as the missing executable and fails closed.
        let (_tmp, spec) = fixture();
        let err = runtime.spawn(spec).await.err();
        assert!(matches!(err, Some(RuntimeError::Unsupported(_))), "{err:?}");
    }
}
