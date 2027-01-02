//! [`bulkhead_core::Runtime`] and [`bulkhead_core::SandboxHandle`] adapters
//! backed by `nono` and the single-threaded re-exec launcher.

use std::fmt;
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use bulkhead_core::{BoxFuture, Runtime, RuntimeError, RuntimeSpec, SandboxExit, SandboxHandle};
use nix::unistd::Uid;
use tokio::sync::{mpsc, oneshot, watch};

use crate::env::{build_scrubbed_env, validate_env_maps};
use crate::fd::{clear_cloexec_async_signal_safe, create_cloexec_pipe};
use crate::launcher::{LauncherConfig, build_reexec_args, check_platform_support};
use crate::process::RootProcess;
use crate::profile::{PathValidationContext, validate_and_plan_profile, validate_program_name};
use crate::pty::{PtyProxy, allocate_pty};
#[cfg(target_os = "linux")]
use crate::seccomp_proxy::{SECCOMP_HANDOFF_ACK, SeccompProxyMediator, extract_child_fd};

/// Monotonic per-process counter guaranteeing unique sandbox session directory
/// names across concurrent spawns.
static SESSION_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Stdio wiring used by the local runtime adapters when
/// `RuntimeSpec::interactive` is `false` (headless mode).
///
/// The sandboxed agent's stdin is always at end of file, so it can never read
/// from or block on the host controlling TTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeadlessStdio {
    /// Inherit parent stdout and stderr (`stdin = null`). Default for CLI runs.
    #[default]
    Inherit,
    /// Redirect stdout and stderr to `/dev/null` (`stdin = null`).
    Null,
}

/// Configuration for [`NonoRuntime`].
#[derive(Debug, Clone)]
pub struct NonoRuntimeConfig {
    /// Executable invoked with `--internal-sandbox-exec --config-fd <N>`.
    /// Defaults to `std::env::current_exe()`.
    pub launcher_exe: Option<PathBuf>,
    /// Parent directory under which per-session `home/` and `tmp/` directories
    /// are created with mode `0o700`. Defaults to
    /// `<temp_dir>/bulkhead-sessions-<uid>`.
    pub sandbox_root_dir: Option<PathBuf>,
    /// Stdio wiring for non-interactive (`interactive == false`) runs.
    pub headless_stdio: HeadlessStdio,
    /// Whether to remove the per-session sandbox `home/` and `tmp/` directory
    /// tree automatically after the sandboxed child exits. Defaults to `true`.
    pub cleanup_session_dir_on_exit: bool,
}

impl Default for NonoRuntimeConfig {
    fn default() -> Self {
        Self {
            launcher_exe: None,
            sandbox_root_dir: None,
            headless_stdio: HeadlessStdio::Inherit,
            cleanup_session_dir_on_exit: true,
        }
    }
}

/// Local OS sandbox [`Runtime`] adapter embedding `nono` via an
/// async-signal-safe single-threaded re-exec launcher (RFC-001 §5).
///
/// # Requirements on the host process
///
/// The adapter must be the only one to reap the sandbox's root process. While a
/// sandbox is running, the host process must not:
///
/// - set `SIGCHLD` to `SIG_IGN` or use `SA_NOCLDWAIT`, which makes the kernel
///   reap children by itself. [`Runtime::spawn`] replaces a disposition that was
///   in place before the first spawn, but Tokio installs its handler only once
///   per process, so a later change is not corrected.
/// - wait for arbitrary children, for example with `waitpid(-1)`.
///
/// Otherwise [`SandboxHandle::wait`] fails with [`RuntimeError::WaitFailed`],
/// and background processes of the sandbox can keep running, because its process
/// group can no longer be signalled safely.
#[derive(Debug, Clone, Default)]
pub struct NonoRuntime {
    config: NonoRuntimeConfig,
}

impl NonoRuntime {
    /// Creates a [`NonoRuntime`] with default configuration (`current_exe()`
    /// as the re-exec launcher, inherited headless stdout/stderr, automatic
    /// session-dir cleanup).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NonoRuntime`] with explicit configuration.
    #[must_use]
    pub fn with_config(config: NonoRuntimeConfig) -> Self {
        Self { config }
    }

    /// Convenience constructor overriding only the re-exec launcher binary path.
    #[must_use]
    pub fn with_launcher_exe(launcher_exe: PathBuf) -> Self {
        Self {
            config: NonoRuntimeConfig {
                launcher_exe: Some(launcher_exe),
                ..NonoRuntimeConfig::default()
            },
        }
    }

    /// Returns the active runtime configuration.
    #[must_use]
    pub fn config(&self) -> &NonoRuntimeConfig {
        &self.config
    }

    fn resolve_launcher_exe(&self) -> Result<PathBuf, RuntimeError> {
        let exe = match &self.config.launcher_exe {
            Some(path) => path.clone(),
            None => std::env::current_exe().map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to resolve current_exe() for re-exec launcher: {e}"
                ))
            })?,
        };
        if !exe.is_file() {
            return Err(RuntimeError::LaunchFailed(format!(
                "re-exec launcher executable '{}' does not exist or is not a file",
                exe.display()
            )));
        }
        Ok(exe)
    }

    fn resolve_sandbox_root(&self) -> Result<PathBuf, RuntimeError> {
        let root = match &self.config.sandbox_root_dir {
            Some(dir) => dir.clone(),
            None => std::env::temp_dir().join(format!("bulkhead-sessions-{}", Uid::effective())),
        };
        ensure_private_dir_owned_by_self(&root)?;
        Ok(root)
    }
}

impl Runtime for NonoRuntime {
    fn name(&self) -> &'static str {
        "nono"
    }

    fn spawn(
        &self,
        spec: RuntimeSpec,
    ) -> BoxFuture<'_, Result<Box<dyn SandboxHandle>, RuntimeError>> {
        Box::pin(async move { self.spawn_inner(spec).await })
    }
}

impl NonoRuntime {
    async fn spawn_inner(&self, spec: RuntimeSpec) -> Result<Box<dyn SandboxHandle>, RuntimeError> {
        // 1. Validate spec invariants fail-closed before touching the OS or
        //    creating session directories.
        if spec.proxy_port == 0 {
            return Err(RuntimeError::InvalidSpec(
                "proxy_port must be non-zero (1..=65535)".to_owned(),
            ));
        }
        validate_program_name(&spec.program)?;
        for (idx, arg) in spec.args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(RuntimeError::InvalidSpec(format!(
                    "args[{idx}] contains a NUL byte"
                )));
            }
        }
        validate_env_maps(&spec.env, &spec.secret_env)?;

        // Validate host paths before platform check so invalid specs always
        // surface deterministically as `RuntimeError::InvalidSpec`.
        let validation_ctx = PathValidationContext::from_host(&spec.audit_state_dir)?;
        let _ = validation_ctx.validate_workspace_dir(&spec.workspace_dir)?;
        for p in &spec.extra_reads {
            let _ = validation_ctx.validate_extra_read(p)?;
        }
        for p in &spec.extra_writes {
            let _ = validation_ctx.validate_extra_write(p)?;
        }

        // 2. Verify host kernel/sandbox support fail-closed (never silently
        //    launch unsandboxed).
        let _support = check_platform_support()?;
        let launcher_exe = self.resolve_launcher_exe()?;

        // 3. Create private per-session sandbox HOME and TMPDIR (0o700).
        //    Guard cleans up automatically if any subsequent step fails.
        let sandbox_root = self.resolve_sandbox_root()?;
        let session_dir = create_unique_session_dir(&sandbox_root, spec.run_id.as_str())?;
        let mut session_guard =
            SessionDirGuard::new(session_dir.clone(), self.config.cleanup_session_dir_on_exit);
        let sandbox_home = create_private_subdir(&session_dir, "home")?;
        let sandbox_tmp = create_private_subdir(&session_dir, "tmp")?;

        // 4. Build scrubbed environment and full validated profile (including
        //    narrowly scoped tool directory resolution).
        let scrubbed_env =
            build_scrubbed_env(&spec.env, &spec.secret_env, &sandbox_home, &sandbox_tmp)?;
        let path_env = scrubbed_env
            .iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_str());

        let profile = validate_and_plan_profile(
            &validation_ctx,
            &spec.program,
            path_env,
            &spec.workspace_dir,
            &sandbox_home,
            &sandbox_tmp,
            &spec.extra_reads,
            &spec.extra_writes,
            &[],
            spec.proxy_port,
            spec.interactive,
        )?;

        // 5. Create CLOEXEC pipes for LauncherConfig (and on Linux, seccomp
        //    notify handoff). Only the spawned child clears FD_CLOEXEC on its
        //    specific pipe ends inside an async-signal-safe `pre_exec` hook.
        let (config_read_fd, config_write_fd) = create_cloexec_pipe()?;
        let config_read_raw = config_read_fd.as_raw_fd();

        #[cfg(target_os = "linux")]
        let (handoff_r, handoff_w, ack_r, ack_w, seccomp_handoff_fds) = {
            let (hr, hw) = create_cloexec_pipe()?;
            let (ar, aw) = create_cloexec_pipe()?;
            let fds = Some((hw.as_raw_fd(), ar.as_raw_fd()));
            (hr, hw, ar, aw, fds)
        };
        #[cfg(not(target_os = "linux"))]
        let seccomp_handoff_fds = None;

        let launcher_cfg = LauncherConfig {
            seccomp_handoff_fds,
            ..LauncherConfig::from_profile(
                spec.program,
                spec.args,
                validation_ctx.host_home.clone(),
                &profile,
                spec.interactive,
            )
        };

        let config_bytes = launcher_cfg.to_json_bytes()?;

        // 6. Prepare the launcher command with scrubbed environment.
        let mut cmd = Command::new(&launcher_exe);
        cmd.args(build_reexec_args(config_read_raw));
        cmd.env_clear();
        for (k, v) in &scrubbed_env {
            cmd.env(k, v.as_str());
        }
        drop(scrubbed_env); // Zeroizes secret_env copies promptly.

        // Interactive PTY vs. headless stdio + process-group wiring.
        let allocated_pty = if spec.interactive {
            let pty = allocate_pty()?;
            let slave_in = pty.slave.try_clone().map_err(|e| {
                RuntimeError::LaunchFailed(format!("failed to clone PTY slave for stdin: {e}"))
            })?;
            let slave_out = pty.slave.try_clone().map_err(|e| {
                RuntimeError::LaunchFailed(format!("failed to clone PTY slave for stdout: {e}"))
            })?;
            cmd.stdin(Stdio::from(slave_in));
            cmd.stdout(Stdio::from(slave_out));
            cmd.stderr(Stdio::from(pty.slave));
            // Do NOT call `process_group(0)` here: the interactive launcher
            // calls `setsid()` + `TIOCSCTTY`, which fails with `EPERM` if the
            // process is already a process group leader.
            Some(pty.master)
        } else {
            cmd.stdin(Stdio::null());
            match self.config.headless_stdio {
                HeadlessStdio::Inherit => {
                    cmd.stdout(Stdio::inherit());
                    cmd.stderr(Stdio::inherit());
                }
                HeadlessStdio::Null => {
                    cmd.stdout(Stdio::null());
                    cmd.stderr(Stdio::null());
                }
            }
            // Safe, race-free `setpgid(0, 0)` immediately post-fork.
            cmd.process_group(0);
            None
        };

        #[cfg(target_os = "linux")]
        attach_inherited_fds_pre_exec(
            &mut cmd,
            [config_read_raw, handoff_w.as_raw_fd(), ack_r.as_raw_fd()],
        );
        #[cfg(not(target_os = "linux"))]
        attach_inherited_fds_pre_exec(&mut cmd, [config_read_raw]);

        // 7. Spawn the single-threaded re-exec launcher.
        let root = RootProcess::spawn(&mut cmd)?;

        // Parent closes its copies of child-side pipe ends immediately.
        drop(config_read_fd);
        #[cfg(target_os = "linux")]
        {
            drop(handoff_w);
            drop(ack_r);
        }

        // Feed the serialized LauncherConfig over the pipe asynchronously so
        // large configs never block on OS pipe buffer limits.
        tokio::task::spawn_blocking(move || {
            let mut writer = std::fs::File::from(config_write_fd);
            if let Err(err) = writer.write_all(&config_bytes) {
                tracing::warn!(%err, "failed writing serialized LauncherConfig to child pipe");
            }
        });

        // 8. On Linux, complete seccomp-notify handoff before returning so
        //    loopback destination-IP confinement and AF_UNIX mediation are
        //    active before the target executable runs.
        #[cfg(target_os = "linux")]
        let seccomp_mediator =
            match complete_linux_seccomp_handoff(&root, handoff_r, ack_w, spec.proxy_port).await {
                Ok(mediator) => Some(mediator),
                Err(err) => {
                    kill_and_reap(&root).await;
                    return Err(err);
                }
            };

        // 9. Start PTY proxy forwarding if interactive. If starting fails,
        //    terminate and reap the child before dropping `session_guard`.
        let pty_proxy = match allocated_pty {
            Some(master) => match PtyProxy::start(master, spec.activity_observer) {
                Ok(proxy) => Some(proxy),
                Err(err) => {
                    #[cfg(target_os = "linux")]
                    if let Some(mut m) = seccomp_mediator {
                        let _ = tokio::task::spawn_blocking(move || m.shutdown()).await;
                    }
                    kill_and_reap(&root).await;
                    return Err(err);
                }
            },
            None => None,
        };

        // Transfer session directory ownership to the child reaper actor so it
        // persists until the child has been reaped.
        let reaper_session_guard = session_guard.disarm_and_clone();
        let handle = spawn_child_actor(
            root,
            pty_proxy,
            #[cfg(target_os = "linux")]
            seccomp_mediator,
            reaper_session_guard,
        );

        Ok(Box::new(handle) as Box<dyn SandboxHandle>)
    }
}

#[cfg(target_os = "linux")]
async fn complete_linux_seccomp_handoff(
    root: &RootProcess,
    handoff_r: std::os::fd::OwnedFd,
    ack_w: std::os::fd::OwnedFd,
    proxy_port: u16,
) -> Result<SeccompProxyMediator, RuntimeError> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::time::{Duration, Instant};

    // Wait up to 5 seconds for the child launcher to install the seccomp
    // proxy filter and write its raw notify FD number over `handoff_r`,
    // retrying cleanly on `EINTR` (e.g., concurrent `SIGCHLD`/`SIGWINCH`).
    let child_notify_raw = tokio::task::spawn_blocking(move || -> Result<RawFd, RuntimeError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RuntimeError::LaunchFailed(
                    "timed out waiting for launcher seccomp-notify handoff".to_owned(),
                ));
            }
            let wait_ms = u16::try_from(remaining.as_millis().min(u128::from(u16::MAX)))
                .unwrap_or(u16::MAX)
                .max(1);
            let mut fds = [PollFd::new(handoff_r.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, PollTimeout::from(wait_ms)) {
                Ok(0) => {
                    if Instant::now() >= deadline {
                        return Err(RuntimeError::LaunchFailed(
                            "timed out waiting for launcher seccomp-notify handoff".to_owned(),
                        ));
                    }
                }
                Ok(_) => break,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => {
                    return Err(RuntimeError::LaunchFailed(format!(
                        "poll on seccomp handoff pipe failed: {e}"
                    )));
                }
            }
        }

        let mut reader = std::fs::File::from(handoff_r);
        let mut buf = [0u8; 4];
        reader.read_exact(&mut buf).map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "launcher exited before completing seccomp-notify handoff: {e}"
            ))
        })?;
        Ok(i32::from_ne_bytes(buf) as RawFd)
    })
    .await
    .map_err(|e| RuntimeError::LaunchFailed(format!("seccomp handoff task panicked: {e}")))??;

    // The launcher may have died since, so never look up a PID that was reaped.
    let notify_fd = root.with_reserved_pid(|pid| extract_child_fd(pid, child_notify_raw))?;
    let mut mediator = SeccompProxyMediator::start(notify_fd, proxy_port)?;

    // Signal the child launcher that the mediator is active and it may close
    // its notify FD and proceed to `exec()`.
    let mut ack_writer = std::fs::File::from(ack_w);
    if let Err(err) = ack_writer.write_all(&[SECCOMP_HANDOFF_ACK]) {
        let _ = tokio::task::spawn_blocking(move || mediator.shutdown()).await;
        return Err(RuntimeError::LaunchFailed(format!(
            "failed sending seccomp handoff ack to launcher: {err}"
        )));
    }
    drop(ack_writer);

    Ok(mediator)
}

async fn kill_and_reap(root: &RootProcess) {
    let _ = root.kill();
    let _ = root.wait().await;
}

#[allow(unsafe_code)]
fn attach_inherited_fds_pre_exec<const N: usize>(cmd: &mut Command, fds: [RawFd; N]) {
    // SAFETY: The closure executes ONLY `clear_cloexec_async_signal_safe`
    // (`libc::fcntl(fd, F_SETFD, 0)`) on a fixed stack array of raw FDs—
    // strictly POSIX async-signal-safe, zero heap allocations, zero locks.
    // No `nono` or sandbox logic ever runs inside `pre_exec`.
    unsafe {
        cmd.pre_exec(move || {
            for fd in fds {
                clear_cloexec_async_signal_safe(fd)?;
            }
            Ok(())
        });
    }
}

/// Handle to a running `nono`-sandboxed process tree.
///
/// Backed by a dedicated single-owner Tokio task so concurrent `kill()` and
/// `wait()` calls never deadlock, `wait()` is idempotent, and `kill()` can
/// never signal a recycled PID after reaping.
///
/// `wait()` resolves only once no live member of the sandbox's process group
/// remains, whether the root was killed or exited by itself, and fails if a
/// member survives `SIGKILL`. Descendants that leave the group with `setsid()`
/// or `setpgid()` are not tracked (`OQ-01`).
///
/// Members get one second after the root's exit to disappear. If any are left,
/// `wait()` fails. On macOS, where one signal to the group can miss members, the
/// adapter then goes on killing them in the background until none are left to
/// signal. On Linux one signal reaches them all, so it is not repeated.
///
/// Once `wait()` has a result, `kill()` sends no signal. It returns `Ok(())`
/// after a clean exit, and otherwise the error that `wait()` reports.
pub struct NonoSandboxHandle {
    pid: u32,
    kill_tx: mpsc::Sender<oneshot::Sender<Result<(), RuntimeError>>>,
    exit_rx: watch::Receiver<Option<Result<SandboxExit, RuntimeError>>>,
}

impl fmt::Debug for NonoSandboxHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonoSandboxHandle")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl SandboxHandle for NonoSandboxHandle {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if self.kill_tx.send(reply_tx).await.is_ok()
                && let Ok(res) = reply_rx.await
            {
                return res;
            }
            // The actor is gone, so nothing may be signalled from here.
            match &*self.exit_rx.borrow() {
                Some(Err(err)) => Err(err.clone()),
                Some(Ok(_)) => Ok(()),
                // The Tokio runtime shut down before the root was reaped.
                // Dropping the actor's `RootProcess` kills the group.
                None => Ok(()),
            }
        })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        let mut rx = self.exit_rx.clone();
        Box::pin(async move {
            loop {
                if let Some(result) = rx.borrow().clone() {
                    return result;
                }
                if rx.changed().await.is_err() {
                    return rx.borrow().clone().unwrap_or_else(|| {
                        Err(RuntimeError::WaitFailed(
                            "sandbox reaper task exited without reporting status".to_owned(),
                        ))
                    });
                }
            }
        })
    }
}

fn spawn_child_actor(
    root: RootProcess,
    mut pty_proxy: Option<PtyProxy>,
    #[cfg(target_os = "linux")] mut seccomp_mediator: Option<SeccompProxyMediator>,
    _session_guard: SessionDirGuard,
) -> NonoSandboxHandle {
    let pid = root.pid();
    let (kill_tx, mut kill_rx) = mpsc::channel::<oneshot::Sender<Result<(), RuntimeError>>>(8);
    let (exit_tx, exit_rx) = watch::channel::<Option<Result<SandboxExit, RuntimeError>>>(None);

    tokio::spawn(async move {
        let _guard = _session_guard;

        let final_result = loop {
            tokio::select! {
                biased;

                Some(reply) = kill_rx.recv() => {
                    let res = root.kill();
                    if let Some(mut pty) = pty_proxy.take() {
                        let _ = tokio::task::spawn_blocking(move || pty.shutdown()).await;
                    }
                    let _ = reply.send(res);
                    // Continue the loop so the root is reaped.
                }

                exit = root.wait() => break exit,
            }
        };

        // Tear down PTY proxy (restoring host termios) and seccomp mediator
        // on a blocking pool thread so Tokio workers are never stalled.
        if let Some(mut pty) = pty_proxy.take() {
            let _ = tokio::task::spawn_blocking(move || pty.shutdown()).await;
        }

        #[cfg(target_os = "linux")]
        if let Some(mut mediator) = seccomp_mediator.take() {
            let _ = tokio::task::spawn_blocking(move || mediator.shutdown()).await;
        }

        // Publish the exit status before `kill_rx` closes, so that a `kill()`
        // that finds the channel closed also finds the result.
        let _ = exit_tx.send(Some(final_result));
        drop(kill_rx);
    });

    NonoSandboxHandle {
        pid,
        kill_tx,
        exit_rx,
    }
}

pub(crate) fn exit_status_to_sandbox_exit(status: ExitStatus) -> SandboxExit {
    SandboxExit {
        exit_code: status.code(),
        signal: status.signal(),
    }
}

pub(crate) fn ensure_private_dir_owned_by_self(dir: &Path) -> Result<(), RuntimeError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RuntimeError::LaunchFailed(format!(
                    "sandbox root '{}' must be a real directory (not a symlink)",
                    dir.display()
                )));
            }
            let expected_uid = Uid::effective().as_raw();
            if meta.uid() != expected_uid {
                return Err(RuntimeError::LaunchFailed(format!(
                    "sandbox root '{}' is owned by uid {}, expected uid {expected_uid}",
                    dir.display(),
                    meta.uid()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(RuntimeError::LaunchFailed(format!(
                    "sandbox root '{}' has overly permissive mode {:o} (expected 0700)",
                    dir.display(),
                    meta.mode() & 0o777
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to create sandbox root '{}': {e}",
                    dir.display()
                ))
            })
        }
        Err(err) => Err(RuntimeError::LaunchFailed(format!(
            "failed to stat sandbox root '{}': {err}",
            dir.display()
        ))),
    }
}

pub(crate) fn create_unique_session_dir(
    sandbox_root: &Path,
    run_id: &str,
) -> Result<PathBuf, RuntimeError> {
    let seq = SESSION_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let leaf = format!("{run_id}-{pid}-{seq}");
    let path = sandbox_root.join(leaf);

    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    // Use non-recursive create so an existing symlink or colliding directory
    // fails closed instead of being silently reused.
    builder.create(&path).map_err(|e| {
        RuntimeError::LaunchFailed(format!(
            "failed to create unique sandbox session directory '{}': {e}",
            path.display()
        ))
    })?;
    Ok(path)
}

pub(crate) fn create_private_subdir(parent: &Path, name: &str) -> Result<PathBuf, RuntimeError> {
    let path = parent.join(name);
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&path).map_err(|e| {
        RuntimeError::LaunchFailed(format!(
            "failed to create sandbox directory '{}': {e}",
            path.display()
        ))
    })?;
    Ok(path)
}

pub(crate) struct SessionDirGuard {
    path: PathBuf,
    cleanup: bool,
}

impl SessionDirGuard {
    pub(crate) fn new(path: PathBuf, cleanup: bool) -> Self {
        Self { path, cleanup }
    }

    pub(crate) fn disarm_and_clone(&mut self) -> Self {
        let transferred = Self {
            path: self.path.clone(),
            cleanup: self.cleanup,
        };
        self.cleanup = false;
        transferred
    }
}

impl Drop for SessionDirGuard {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    use bulkhead_core::{RunId, SecretValue, SessionId};
    use tempfile::TempDir;

    fn base_spec(tmp: &TempDir) -> RuntimeSpec {
        let ws = tmp.path().join("workspace");
        let audit = tmp.path().join("audit");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&audit).unwrap();

        let sid = SessionId::parse("cafebabe").unwrap();
        let run = RunId::new("20261230T070000Z", &sid).unwrap();
        RuntimeSpec {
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
        }
    }

    #[test]
    fn runtime_name_is_nono_and_dyn_compatible() {
        let rt: Box<dyn Runtime> = Box::new(NonoRuntime::new());
        assert_eq!(rt.name(), "nono");
    }

    #[test]
    fn ensure_private_dir_rejects_world_or_group_accessible_mode() {
        let tmp = TempDir::new().unwrap();
        let bad = tmp.path().join("shared_root");
        std::fs::create_dir(&bad).unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = ensure_private_dir_owned_by_self(&bad).unwrap_err();
        assert!(matches!(err, RuntimeError::LaunchFailed(_)));

        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o700)).unwrap();
        ensure_private_dir_owned_by_self(&bad).unwrap();
    }

    fn handle_for(root: RootProcess) -> NonoSandboxHandle {
        spawn_child_actor(
            root,
            None,
            #[cfg(target_os = "linux")]
            None,
            SessionDirGuard::new(PathBuf::new(), false),
        )
    }

    /// Process that a recycled root PID could belong to.
    fn stranger() -> std::process::Child {
        Command::new("/bin/sleep")
            .arg("10")
            .stdin(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn kill_after_exit_repeats_a_reported_failure_without_signalling() {
        let clean = SandboxExit {
            exit_code: Some(0),
            signal: None,
        };
        let survivors = RuntimeError::TerminationFailed("survivors".to_owned());
        let mut stranger = stranger();
        for exit in [Ok(clean), Err(survivors)] {
            let handle = handle_for(RootProcess::reaped(stranger.id(), exit.clone()));
            assert_eq!(handle.wait().await, exit);
            for _ in 0..2 {
                assert_eq!(handle.kill().await, exit.clone().map(drop));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let status = stranger.try_wait().unwrap();
        let _ = stranger.kill();
        let _ = stranger.wait();
        assert_eq!(status, None, "stranger was killed");
    }

    /// Without the check this copies a descriptor out of the stranger.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn seccomp_handoff_refuses_a_root_that_was_reaped() {
        let mut stranger = stranger();
        let root = RootProcess::reaped(
            stranger.id(),
            Ok(SandboxExit {
                exit_code: Some(126),
                signal: None,
            }),
        );
        let (handoff_r, handoff_w) = create_cloexec_pipe().unwrap();
        let (_ack_r, ack_w) = create_cloexec_pipe().unwrap();
        // The launcher sent its descriptor number, then died.
        std::fs::File::from(handoff_w)
            .write_all(&0_i32.to_ne_bytes())
            .unwrap();
        let result = complete_linux_seccomp_handoff(&root, handoff_r, ack_w, 18080).await;
        let _ = stranger.kill();
        let _ = stranger.wait();
        let err = result.unwrap_err();
        assert!(err.to_string().contains("already exited"), "{err}");
    }

    #[tokio::test]
    async fn spawn_fails_closed_on_invalid_spec_before_launch() {
        let tmp = TempDir::new().unwrap();
        let rt = NonoRuntime::new();

        // 1. Overlapping env and secret_env.
        let mut spec = base_spec(&tmp);
        spec.env.insert("API_KEY".to_owned(), "a".to_owned());
        spec.secret_env
            .insert("API_KEY".to_owned(), SecretValue::new("b"));
        let err = rt.spawn(spec).await.err().unwrap();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));

        // 2. Zero proxy port.
        let mut spec = base_spec(&tmp);
        spec.proxy_port = 0;
        let err = rt.spawn(spec).await.err().unwrap();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));

        // 3. Forbidden LD_PRELOAD env injection.
        let mut spec = base_spec(&tmp);
        spec.env
            .insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
        let err = rt.spawn(spec).await.err().unwrap();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));

        // 4. Workspace overlapping audit_state_dir.
        let mut spec = base_spec(&tmp);
        spec.audit_state_dir = spec.workspace_dir.join("audit");
        let err = rt.spawn(spec).await.err().unwrap();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
    }
}
