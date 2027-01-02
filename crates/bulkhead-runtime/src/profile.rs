//! Minimal verified read/temp sandbox profile and fail-closed path validation.
//!
//! Enforces the filesystem and network safety floors from RFC-001, RFC-002
//! (`OQ-03`), and RFC-006 §2 / §8.1:
//!
//! - Network is unconditionally locked to `CapabilitySet::proxy_only(port).block_dns()`.
//! - `/dev/null` is granted `AccessMode::ReadWrite` (required by `git`, RFC-002 §5.5).
//! - `/dev/tty` is granted `AccessMode::ReadWrite` **only** when `interactive == true`
//!   (where `setsid()` + `TIOCSCTTY` binds `/dev/tty` exclusively to the child's
//!   private PTY slave).
//! - Broad host roots (`/`, `/Users`, `/home`, `$HOME`, `$HOME/Library`, `/tmp`,
//!   `/private/tmp`, `/var/folders`, `/etc`, `/var`, `/run`, `/var/run`, `/dev`)
//!   are rejected fail-closed for workspace, extra read/write, and tool grants.
//! - Forbidden host secret/control paths (`~/.ssh`, `~/.aws`, `~/.gnupg`,
//!   `~/.kube`, `~/.docker`, `~/.netrc`, `~/.git-credentials`, Keychains,
//!   `/var/run/mDNSResponder`, `/run/systemd/resolve`, `/var/run/nscd`, and
//!   `audit_state_dir`) are rejected in **both** ancestor and descendant
//!   directions—including against baseline OS system read grants—so neither
//!   direct access nor enclosing-directory grants can expose them.
//! - User-home version managers (`~/.nvm/versions/node/<ver>`, `~/.local/bin`,
//!   `~/.pyenv/versions/<ver>`, `~/.cargo/bin`) are narrowly resolved without
//!   ever granting `$HOME` itself (RFC-002 §5.5).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use bulkhead_core::RuntimeError;
use nix::unistd::{Uid, User};
use nono::{AccessMode, CapabilitySet, NetworkMode};

/// Resolved host-context used to validate every sandbox filesystem path.
#[derive(Debug, Clone)]
pub struct PathValidationContext {
    /// Canonical host home directory, if detectable.
    pub host_home: Option<PathBuf>,
    /// Canonical (or component-resolved) audit state directory that must
    /// remain strictly unreachable inside the sandbox.
    pub audit_state_dir: PathBuf,
    /// Canonical broad roots that can never be granted as workspace,
    /// extra_reads, extra_writes, or tool dirs.
    broad_roots: Vec<PathBuf>,
    /// Canonical forbidden paths that must never overlap any granted path
    /// (neither exact match, ancestor, nor descendant).
    forbidden_paths: Vec<PathBuf>,
}

impl PathValidationContext {
    /// Builds a fail-closed validation context from the current host environment
    /// (falling back to `passwd` lookup when `HOME` is unset) and the session's
    /// `audit_state_dir`.
    pub fn from_host(audit_state_dir: &Path) -> Result<Self, RuntimeError> {
        let host_home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                User::from_uid(Uid::effective())
                    .ok()
                    .flatten()
                    .map(|u| u.dir)
            });
        Self::new(host_home.as_deref(), audit_state_dir)
    }

    /// Builds a fail-closed validation context with an explicit `host_home`
    /// (useful for deterministic unit tests).
    pub fn new(host_home: Option<&Path>, audit_state_dir: &Path) -> Result<Self, RuntimeError> {
        let resolved_audit = resolve_path_allow_missing(audit_state_dir, "audit_state_dir")?;
        if resolved_audit == Path::new("/") {
            return Err(RuntimeError::InvalidSpec(
                "audit_state_dir cannot be filesystem root '/'".to_owned(),
            ));
        }

        // RFC-006 §8.1: `audit_state_dir` must never overlap any baseline
        // readable system path granted to the sandbox.
        for sys_path in baseline_system_read_dirs()
            .iter()
            .chain(baseline_system_read_files().iter())
        {
            let p = Path::new(sys_path);
            let resolved_sys = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            if paths_overlap(&resolved_audit, &resolved_sys) || paths_overlap(&resolved_audit, p) {
                return Err(RuntimeError::InvalidSpec(format!(
                    "audit_state_dir '{}' overlaps baseline sandbox read path '{sys_path}'",
                    resolved_audit.display()
                )));
            }
        }

        let resolved_home = match host_home {
            Some(home) if !home.as_os_str().is_empty() => {
                Some(resolve_path_allow_missing(home, "host HOME")?)
            }
            _ => None,
        };

        let mut broad_roots = Vec::new();
        for root in [
            "/",
            "/Users",
            "/home",
            "/root",
            "/tmp",
            "/private/tmp",
            "/var/tmp",
            "/private/var/tmp",
            "/var/folders",
            "/private/var/folders",
            "/var",
            "/private/var",
            "/etc",
            "/private/etc",
            "/dev",
            "/proc",
            "/sys",
            "/run",
            "/var/run",
            "/private/var/run",
        ] {
            push_canonical_and_lexical(&mut broad_roots, Path::new(root));
        }

        let mut forbidden_paths = Vec::new();
        for sys_forbidden in [
            "/Library/Keychains",
            "/var/run/mDNSResponder",
            "/private/var/run/mDNSResponder",
            "/run/systemd/resolve",
            "/var/run/nscd",
            "/etc/shadow",
            "/etc/sudoers",
            "/private/etc/master.passwd",
            "/private/etc/sudoers",
        ] {
            push_canonical_and_lexical(&mut forbidden_paths, Path::new(sys_forbidden));
        }

        if let Some(ref home) = resolved_home {
            push_canonical_and_lexical(&mut broad_roots, home);
            push_canonical_and_lexical(&mut broad_roots, &home.join("Library"));
            push_canonical_and_lexical(&mut broad_roots, &home.join(".local"));
            push_canonical_and_lexical(&mut broad_roots, &home.join(".config"));

            for rel in [
                ".ssh",
                ".aws",
                ".gnupg",
                ".kube",
                ".docker",
                ".netrc",
                ".git-credentials",
                "Library/Keychains",
            ] {
                push_canonical_and_lexical(&mut forbidden_paths, &home.join(rel));
            }
        }

        Ok(Self {
            host_home: resolved_home,
            audit_state_dir: resolved_audit,
            broad_roots,
            forbidden_paths,
        })
    }

    /// Validates an existing directory intended for read-write workspace access.
    pub fn validate_workspace_dir(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
        let canonical = canonicalize_existing_dir(path, "workspace_dir")?;
        self.check_path_allowed(&canonical, "workspace_dir", AccessMode::ReadWrite)?;
        Ok(canonical)
    }

    /// Validates a runtime-created sandbox-local directory (`sandbox_home` or
    /// `sandbox_tmp`).
    pub fn validate_sandbox_dir(&self, path: &Path, label: &str) -> Result<PathBuf, RuntimeError> {
        let canonical = canonicalize_existing_dir(path, label)?;
        self.check_path_allowed(&canonical, label, AccessMode::ReadWrite)?;
        Ok(canonical)
    }

    /// Validates a caller-supplied `extra_reads` entry (file or directory).
    pub fn validate_extra_read(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
        let canonical = canonicalize_existing(path, "extra_reads")?;
        self.check_path_allowed(&canonical, "extra_reads", AccessMode::Read)?;
        Ok(canonical)
    }

    /// Validates a caller-supplied `extra_writes` entry (file or directory).
    pub fn validate_extra_write(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
        let canonical = canonicalize_existing(path, "extra_writes")?;
        self.check_path_allowed(&canonical, "extra_writes", AccessMode::ReadWrite)?;
        Ok(canonical)
    }

    /// Validates a narrowly scoped read-only tool directory.
    pub fn validate_tool_dir(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
        let canonical = canonicalize_existing_dir(path, "tool_dir")?;
        self.check_path_allowed(&canonical, "tool_dir", AccessMode::Read)?;
        Ok(canonical)
    }

    fn check_path_allowed(
        &self,
        canonical: &Path,
        label: &str,
        mode: AccessMode,
    ) -> Result<(), RuntimeError> {
        // 1. Reject broad roots outright.
        if self.broad_roots.iter().any(|root| canonical == root) {
            return Err(RuntimeError::InvalidSpec(format!(
                "{label} '{}' is a forbidden broad root path",
                canonical.display()
            )));
        }

        // 2. Reject any overlap with `audit_state_dir` in either direction
        // (sandbox path cannot equal, contain, or be inside audit state).
        if paths_overlap(canonical, &self.audit_state_dir) {
            return Err(RuntimeError::InvalidSpec(format!(
                "{label} '{}' overlaps protected audit_state_dir '{}'",
                canonical.display(),
                self.audit_state_dir.display()
            )));
        }

        // 3. Reject any overlap with forbidden host secret/control paths in
        // either direction (prevents granting `~/.ssh`, `~/.ssh/id_rsa`, or a
        // parent enclosing `~/.ssh`).
        for forbidden in &self.forbidden_paths {
            if paths_overlap(canonical, forbidden) {
                return Err(RuntimeError::InvalidSpec(format!(
                    "{label} '{}' overlaps forbidden host path '{}'",
                    canonical.display(),
                    forbidden.display()
                )));
            }
        }

        // 4. For write grants, refuse granting write access to OS system trees.
        if mode != AccessMode::Read {
            for sys_ro in system_immutable_roots() {
                let p = Path::new(sys_ro);
                let resolved_sys = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
                if paths_overlap(canonical, &resolved_sys) || paths_overlap(canonical, p) {
                    return Err(RuntimeError::InvalidSpec(format!(
                        "{label} '{}' cannot grant write access to system path '{sys_ro}'",
                        canonical.display()
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Validated, canonicalized filesystem plan ready to populate a `LauncherConfig`
/// and `nono::CapabilitySet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedProfile {
    /// Canonical read-write workspace directory.
    pub workspace_dir: PathBuf,
    /// Canonical sandbox-local `HOME` directory.
    pub sandbox_home: PathBuf,
    /// Canonical sandbox-local `TMPDIR` directory.
    pub sandbox_tmp: PathBuf,
    /// Resolved `audit_state_dir` verified disjoint from all sandbox grants.
    pub audit_state_dir: PathBuf,
    /// Validated extra read-only paths (files or directories).
    pub extra_reads: Vec<PathBuf>,
    /// Validated extra read-write paths (files or directories).
    pub extra_writes: Vec<PathBuf>,
    /// Narrowly scoped read-only tool directories resolved for `program`.
    pub tool_dirs: Vec<PathBuf>,
    /// Loopback proxy TCP port (strictly non-zero).
    pub proxy_port: u16,
    /// Whether interactive PTY mode is active (gates `/dev/tty` RW grant).
    pub interactive: bool,
}

/// Validates all paths in a launch request and resolves any narrowly scoped
/// read-only tool directory needed to execute `program` (RFC-002 §5.5).
#[allow(clippy::too_many_arguments)]
pub fn validate_and_plan_profile(
    ctx: &PathValidationContext,
    program: &str,
    path_env: Option<&str>,
    workspace_dir: &Path,
    sandbox_home: &Path,
    sandbox_tmp: &Path,
    extra_reads: &[PathBuf],
    extra_writes: &[PathBuf],
    explicit_tool_dirs: &[PathBuf],
    proxy_port: u16,
    interactive: bool,
) -> Result<ValidatedProfile, RuntimeError> {
    if proxy_port == 0 {
        return Err(RuntimeError::InvalidSpec(
            "proxy_port must be non-zero (1..=65535)".to_owned(),
        ));
    }
    validate_program_name(program)?;

    let workspace = ctx.validate_workspace_dir(workspace_dir)?;
    let home = ctx.validate_sandbox_dir(sandbox_home, "sandbox_home")?;
    let tmp = ctx.validate_sandbox_dir(sandbox_tmp, "sandbox_tmp")?;

    let mut validated_reads = BTreeSet::new();
    for p in extra_reads {
        validated_reads.insert(ctx.validate_extra_read(p)?);
    }

    let mut validated_writes = BTreeSet::new();
    for p in extra_writes {
        validated_writes.insert(ctx.validate_extra_write(p)?);
    }

    let mut validated_tool_dirs = BTreeSet::new();
    for p in explicit_tool_dirs {
        validated_tool_dirs.insert(ctx.validate_tool_dir(p)?);
    }

    if let Some(resolved_tool_dir) = resolve_scoped_tool_dir(
        program,
        path_env,
        ctx,
        &workspace,
        &validated_reads,
        &validated_writes,
    )? {
        validated_tool_dirs.insert(resolved_tool_dir);
    }

    Ok(ValidatedProfile {
        workspace_dir: workspace,
        sandbox_home: home,
        sandbox_tmp: tmp,
        audit_state_dir: ctx.audit_state_dir.clone(),
        extra_reads: validated_reads.into_iter().collect(),
        extra_writes: validated_writes.into_iter().collect(),
        tool_dirs: validated_tool_dirs.into_iter().collect(),
        proxy_port,
        interactive,
    })
}

/// Validates that `program` is non-empty and free of NUL bytes.
pub fn validate_program_name(program: &str) -> Result<(), RuntimeError> {
    if program.is_empty() {
        return Err(RuntimeError::InvalidSpec(
            "program executable cannot be empty".to_owned(),
        ));
    }
    if program.contains('\0') {
        return Err(RuntimeError::InvalidSpec(
            "program executable cannot contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Resolves a narrowly scoped read-only directory for `program` when it lives
/// outside baseline OS system directories (e.g., `~/.nvm/versions/node/v24.13.0`
/// or `~/.local/bin`, per RFC-002 §5.5).
///
/// Relative paths containing `/` are resolved strictly relative to
/// `workspace_dir` (never the parent supervisor's CWD), and empty `PATH`
/// entries are ignored. Rejects binaries placed directly in `$HOME` or inside
/// forbidden paths so `$HOME` or sensitive host directories are never
/// accidentally whitelisted.
pub fn resolve_scoped_tool_dir(
    program: &str,
    path_env: Option<&str>,
    ctx: &PathValidationContext,
    workspace_dir: &Path,
    extra_reads: &BTreeSet<PathBuf>,
    extra_writes: &BTreeSet<PathBuf>,
) -> Result<Option<PathBuf>, RuntimeError> {
    let Some(exe_path) = locate_executable(program, path_env, workspace_dir) else {
        return Ok(None);
    };

    let canonical_exe = exe_path.canonicalize().map_err(|e| {
        RuntimeError::InvalidSpec(format!(
            "failed to canonicalize executable '{}': {e}",
            exe_path.display()
        ))
    })?;

    // If the resolved executable already lives under a baseline system RO path,
    // the workspace, or an explicit read/write grant, no extra tool dir is needed.
    if is_covered_by_baseline_system_reads(&canonical_exe)
        || canonical_exe.starts_with(workspace_dir)
        || extra_reads.iter().any(|p| canonical_exe.starts_with(p))
        || extra_writes.iter().any(|p| canonical_exe.starts_with(p))
    {
        return Ok(None);
    }

    let parent = canonical_exe.parent().ok_or_else(|| {
        RuntimeError::InvalidSpec(format!(
            "executable '{}' has no parent directory",
            canonical_exe.display()
        ))
    })?;

    let candidate_dir = narrow_tool_root(parent);
    let validated = ctx.validate_tool_dir(candidate_dir)?;
    Ok(Some(validated))
}

/// Determines the tightest safe read-only root for a tool binary's parent
/// directory:
///
/// - For versioned toolchain installs (`.../<version>/bin/<tool>` under
///   `.nvm/versions`, `.pyenv/versions`, `.rustup/toolchains`, `.rbenv/versions`,
///   `.asdf/installs`, `.mise/installs`, or a `venv`/`.venv`), returns the
///   version root (`.../<version>`) so sibling `lib/` assets remain readable.
/// - Otherwise returns `exe_parent` directly (e.g., `~/.local/bin` or
///   `~/.cargo/bin`), never widening to `~/.local` or `$HOME`.
fn narrow_tool_root(exe_parent: &Path) -> &Path {
    let is_bin = exe_parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "bin");
    if !is_bin {
        return exe_parent;
    }

    let Some(version_root) = exe_parent.parent() else {
        return exe_parent;
    };

    // Virtualenv (`.../.venv/bin/python` or `.../venv/bin/python`).
    if let Some(name) = version_root.file_name().and_then(|n| n.to_str())
        && (name == ".venv" || name == "venv")
    {
        return version_root;
    }

    // Versioned runtime managers (`~/.nvm/versions/node/v24.13.0/bin/node`,
    // `~/.pyenv/versions/3.12.0/bin/python`, `~/.rustup/toolchains/stable/bin/cargo`, etc.).
    let version_root_str = version_root.to_string_lossy();
    let versioned_markers = [
        "/.nvm/versions/",
        "/.pyenv/versions/",
        "/.rustup/toolchains/",
        "/.rbenv/versions/",
        "/.asdf/installs/",
        "/.mise/installs/",
        "/.fnm/node-versions/",
        "/.volta/tools/image/",
    ];
    if versioned_markers
        .iter()
        .any(|marker| version_root_str.contains(marker))
    {
        return version_root;
    }

    exe_parent
}

fn locate_executable(
    program: &str,
    path_env: Option<&str>,
    workspace_dir: &Path,
) -> Option<PathBuf> {
    if program.contains('/') {
        let as_path = Path::new(program);
        let candidate = if as_path.is_absolute() {
            as_path.to_path_buf()
        } else {
            workspace_dir.join(as_path)
        };
        return candidate.is_file().then_some(candidate);
    }

    let search_path = path_env?;
    for dir in std::env::split_paths(search_path) {
        // Ignore empty PATH entries (`:`) which POSIX interprets as CWD.
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

/// Builds a `nono::CapabilitySet` from a [`ValidatedProfile`], unconditionally
/// enforcing `.proxy_only(port).block_dns()`, `/dev/null` read-write, minimal
/// verified OS system read-only paths, sandbox-local `HOME`/`TMPDIR`,
/// workspace read-write, `/dev/tty` read-write only when `interactive == true`,
/// and validated scoped reads/writes/tool dirs.
pub fn build_capability_set(profile: &ValidatedProfile) -> Result<CapabilitySet, RuntimeError> {
    if profile.proxy_port == 0 {
        return Err(RuntimeError::InvalidSpec(
            "proxy_port must be non-zero".to_owned(),
        ));
    }

    // Always start with proxy_only + block_dns (RFC-001 mandatory invariant).
    let mut caps = CapabilitySet::new()
        .proxy_only(profile.proxy_port)
        .block_dns();

    // Baseline verified OS read-only directories & files.
    for dir in baseline_system_read_dirs() {
        let path = Path::new(dir);
        if path.is_dir() {
            caps = caps.allow_path(path, AccessMode::Read).map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to grant baseline system read dir '{dir}': {e}"
                ))
            })?;
        }
    }
    for file in baseline_system_read_files() {
        let path = Path::new(file);
        if path.exists() && !path.is_dir() {
            caps = caps.allow_file(path, AccessMode::Read).map_err(|e| {
                RuntimeError::LaunchFailed(format!(
                    "failed to grant baseline system read file '{file}': {e}"
                ))
            })?;
        }
    }

    // `/dev/null` ReadWrite is mandatory for `git` and standard CLI tools
    // while exposing zero host state (RFC-002 §5.5).
    caps = caps
        .allow_file("/dev/null", AccessMode::ReadWrite)
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!("failed to grant /dev/null read-write: {e}"))
        })?;

    // Interactive PTY runs bind `/dev/tty` exclusively to the child's private
    // PTY slave via `setsid()` + `TIOCSCTTY`; TUIs (crossterm, ratatui,
    // ncurses, readline) require read-write access to `/dev/tty`.
    if profile.interactive {
        let dev_tty = Path::new("/dev/tty");
        if dev_tty.exists() && !dev_tty.is_dir() {
            caps = caps
                .allow_file(dev_tty, AccessMode::ReadWrite)
                .map_err(|e| {
                    RuntimeError::LaunchFailed(format!(
                        "failed to grant /dev/tty read-write for interactive PTY: {e}"
                    ))
                })?;
        }
    }

    // Workspace and sandbox-local HOME / TMPDIR (ReadWrite).
    caps = caps
        .allow_path(&profile.workspace_dir, AccessMode::ReadWrite)
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant workspace_dir '{}': {e}",
                profile.workspace_dir.display()
            ))
        })?;
    caps = caps
        .allow_path(&profile.sandbox_home, AccessMode::ReadWrite)
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant sandbox_home '{}': {e}",
                profile.sandbox_home.display()
            ))
        })?;
    caps = caps
        .allow_path(&profile.sandbox_tmp, AccessMode::ReadWrite)
        .map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant sandbox_tmp '{}': {e}",
                profile.sandbox_tmp.display()
            ))
        })?;

    // Scoped tool directories (Read).
    for tool_dir in &profile.tool_dirs {
        caps = caps.allow_path(tool_dir, AccessMode::Read).map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant tool_dir '{}': {e}",
                tool_dir.display()
            ))
        })?;
    }

    // Validated extra read-only paths (file or directory).
    for path in &profile.extra_reads {
        caps = add_fs_grant(caps, path, AccessMode::Read, "extra_reads")?;
    }

    // Validated extra read-write paths (file or directory).
    for path in &profile.extra_writes {
        caps = add_fs_grant(caps, path, AccessMode::ReadWrite, "extra_writes")?;
    }

    // Defense-in-depth self-audit of the constructed CapabilitySet before
    // returning it to the launcher (RFC-001 & RFC-006 §8.1).
    debug_assert!(!caps.dns_enabled());
    if caps.dns_enabled() {
        return Err(RuntimeError::LaunchFailed(
            "invariant violation: CapabilitySet left DNS enabled".to_owned(),
        ));
    }
    match caps.network_mode() {
        NetworkMode::ProxyOnly { port, bind_ports }
            if *port == profile.proxy_port && bind_ports.is_empty() => {}
        other => {
            return Err(RuntimeError::LaunchFailed(format!(
                "invariant violation: unexpected network mode {other:?}"
            )));
        }
    }
    for cap in caps.fs_capabilities() {
        if paths_overlap(&cap.resolved, &profile.audit_state_dir)
            || paths_overlap(&cap.original, &profile.audit_state_dir)
        {
            return Err(RuntimeError::InvalidSpec(format!(
                "invariant violation: granted sandbox path '{}' overlaps audit_state_dir '{}'",
                cap.resolved.display(),
                profile.audit_state_dir.display()
            )));
        }
    }

    Ok(caps)
}

fn add_fs_grant(
    caps: CapabilitySet,
    path: &Path,
    mode: AccessMode,
    label: &str,
) -> Result<CapabilitySet, RuntimeError> {
    if path.is_dir() {
        caps.allow_path(path, mode).map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant {label} dir '{}': {e}",
                path.display()
            ))
        })
    } else {
        caps.allow_file(path, mode).map_err(|e| {
            RuntimeError::LaunchFailed(format!(
                "failed to grant {label} file '{}': {e}",
                path.display()
            ))
        })
    }
}

/// Minimal verified baseline read-only OS directories for the active platform.
///
/// Never includes `/`, `/etc`, `/var`, `/tmp`, `/private/tmp`, `/var/folders`,
/// `/run`, `/var/run`, `/dev`, or `$HOME`.
#[must_use]
pub fn baseline_system_read_dirs() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "/usr",
            "/bin",
            "/sbin",
            "/System/Library",
            "/Library/Developer/CommandLineTools",
            "/Library/Frameworks",
            "/opt/homebrew",
            "/usr/local",
            "/private/etc/ssl",
        ]
    }

    #[cfg(target_os = "linux")]
    {
        &[
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/lib32",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/alternatives",
            "/etc/ld.so.conf.d",
        ]
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        &[]
    }
}

/// Minimal verified baseline read-only OS files for the active platform.
#[must_use]
pub fn baseline_system_read_files() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "/private/etc/hosts",
            "/private/etc/localtime",
            "/private/etc/protocols",
            "/private/etc/services",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
        ]
    }

    #[cfg(target_os = "linux")]
    {
        &[
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/localtime",
            "/etc/protocols",
            "/etc/services",
            "/etc/mime.types",
            "/etc/gai.conf",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/dev/full",
        ]
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        &[]
    }
}

fn system_immutable_roots() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "/usr",
            "/bin",
            "/sbin",
            "/System",
            "/Library",
            "/opt/homebrew",
            "/private/etc",
            "/dev",
        ]
    }

    #[cfg(target_os = "linux")]
    {
        &[
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/dev", "/proc", "/sys",
            "/boot",
        ]
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        &[]
    }
}

fn is_covered_by_baseline_system_reads(canonical_exe: &Path) -> bool {
    baseline_system_read_dirs().iter().any(|dir| {
        let p = Path::new(dir);
        if let Ok(resolved) = p.canonicalize() {
            canonical_exe.starts_with(resolved)
        } else {
            canonical_exe.starts_with(p)
        }
    })
}

fn canonicalize_existing(path: &Path, label: &str) -> Result<PathBuf, RuntimeError> {
    if path.as_os_str().is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "{label} path cannot be empty"
        )));
    }
    path.canonicalize().map_err(|e| {
        RuntimeError::InvalidSpec(format!(
            "{label} path '{}' could not be resolved: {e}",
            path.display()
        ))
    })
}

fn canonicalize_existing_dir(path: &Path, label: &str) -> Result<PathBuf, RuntimeError> {
    let canonical = canonicalize_existing(path, label)?;
    if !canonical.is_dir() {
        return Err(RuntimeError::InvalidSpec(format!(
            "{label} path '{}' is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Resolves `path` component-by-component from left to right, canonicalizing
/// every existing prefix (including symlinks) **before** applying `..`, and
/// failing closed on dangling symlinks or `..` traversal across non-existent
/// segments.
///
/// This eliminates symlink+`..` bypasses (e.g., `/tmp/link/../audit` where
/// `/tmp/link -> /var/real/sub`) when `audit_state_dir` does not yet exist on
/// disk.
fn resolve_path_allow_missing(path: &Path, label: &str) -> Result<PathBuf, RuntimeError> {
    if path.as_os_str().is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "{label} path cannot be empty"
        )));
    }

    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .and_then(|d| d.canonicalize())
            .map_err(|e| {
                RuntimeError::InvalidSpec(format!(
                    "failed to resolve relative {label} path '{}': {e}",
                    path.display()
                ))
            })?
            .join(path)
    };

    let mut cur = PathBuf::new();
    let mut in_missing_tail = false;

    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if in_missing_tail {
                    return Err(RuntimeError::InvalidSpec(format!(
                        "{label} path '{}' contains '..' after a non-existent segment",
                        path.display()
                    )));
                }
                if !cur.is_dir() {
                    return Err(RuntimeError::InvalidSpec(format!(
                        "{label} path '{}' traverses '..' through non-directory '{}'",
                        path.display(),
                        cur.display()
                    )));
                }
                // `cur` is already canonicalized and verified to be a directory
                // up to this point, so popping resolves `..` against the real
                // symlink target.
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                if !in_missing_tail {
                    match std::fs::symlink_metadata(&cur) {
                        Ok(_) => {
                            // Exists (or is a symlink); canonicalize now so
                            // symlinks resolve before any subsequent `..` and
                            // dangling symlinks fail closed.
                            cur = cur.canonicalize().map_err(|e| {
                                RuntimeError::InvalidSpec(format!(
                                    "{label} path '{}' contains unresolvable or dangling symlink '{}': {e}",
                                    path.display(),
                                    cur.display()
                                ))
                            })?;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            in_missing_tail = true;
                        }
                        Err(err) => {
                            return Err(RuntimeError::InvalidSpec(format!(
                                "{label} path '{}' failed metadata lookup at '{}': {err}",
                                path.display(),
                                cur.display()
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(cur)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn push_canonical_and_lexical(list: &mut Vec<PathBuf>, path: &Path) {
    let lexical = lexical_normalize(path);
    if !list.contains(&lexical) {
        list.push(lexical);
    }
    if let Ok(canonical) = path.canonicalize()
        && !list.contains(&canonical)
    {
        list.push(canonical);
    }
}

/// Returns `true` if `a` and `b` are equal, or either is an ancestor of the
/// other.
pub(crate) fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn rejects_broad_roots_and_host_home() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("fake_home");
        let audit_dir = tmp.path().join("audit");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();

        let ctx = PathValidationContext::new(Some(&fake_home), &audit_dir).unwrap();

        assert!(ctx.validate_workspace_dir(Path::new("/")).is_err());
        assert!(ctx.validate_workspace_dir(Path::new("/tmp")).is_err());
        assert!(ctx.validate_workspace_dir(&fake_home).is_err());
        assert!(ctx.validate_extra_read(&fake_home).is_err());
        assert!(ctx.validate_extra_read(Path::new("/etc")).is_err());
    }

    #[test]
    fn rejects_forbidden_secret_paths_in_both_directions() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("fake_home");
        let ssh_dir = fake_home.join(".ssh");
        let ssh_key = ssh_dir.join("id_ed25519");
        let aws_dir = fake_home.join(".aws");
        let audit_dir = tmp.path().join("audit");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(&ssh_key, "dummy").unwrap();
        fs::create_dir_all(&aws_dir).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();

        let ctx = PathValidationContext::new(Some(&fake_home), &audit_dir).unwrap();

        // Direct forbidden dir & descendant file.
        assert!(ctx.validate_extra_read(&ssh_dir).is_err());
        assert!(ctx.validate_extra_read(&ssh_key).is_err());
        assert!(ctx.validate_extra_read(&aws_dir).is_err());

        // Ancestor enclosing fake_home (and thus ~/.ssh).
        assert!(ctx.validate_extra_read(tmp.path()).is_err());
        assert!(ctx.validate_workspace_dir(tmp.path()).is_err());
    }

    #[test]
    fn rejects_symlink_escape_into_forbidden_path() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("fake_home");
        let ssh_dir = fake_home.join(".ssh");
        let audit_dir = tmp.path().join("audit");
        let innocent_dir = tmp.path().join("work");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();
        fs::create_dir_all(&innocent_dir).unwrap();

        let link = innocent_dir.join("sneaky-link");
        std::os::unix::fs::symlink(&ssh_dir, &link).unwrap();

        let ctx = PathValidationContext::new(Some(&fake_home), &audit_dir).unwrap();
        let err = ctx.validate_extra_read(&link).unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
    }

    #[test]
    fn rejects_audit_state_dir_overlap_even_when_audit_dir_not_yet_created() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let parent = tmp.path().join("state");
        fs::create_dir_all(&parent).unwrap();
        let uncreated_audit = parent.join("bulkhead").join("audit");

        let ctx = PathValidationContext::new(Some(&fake_home), &uncreated_audit).unwrap();

        // Granting `state` would expose `state/bulkhead/audit`.
        assert!(ctx.validate_workspace_dir(&parent).is_err());
        assert!(ctx.validate_extra_read(&parent).is_err());
    }

    #[test]
    fn rejects_symlink_dotdot_bypass_on_uncreated_audit_state_dir() {
        let tmp = TempDir::new().unwrap();
        let real_root = tmp.path().join("real_root");
        let real_sub = real_root.join("sub");
        let decoy_dir = tmp.path().join("decoy");
        fs::create_dir_all(&real_sub).unwrap();
        fs::create_dir_all(&decoy_dir).unwrap();

        // `/decoy/link -> /real_root/sub`; so `/decoy/link/../audit` truly
        // resolves to `/real_root/audit`, NOT `/decoy/audit`.
        let link = decoy_dir.join("link");
        std::os::unix::fs::symlink(&real_sub, &link).unwrap();
        let sneaky_audit = link.join("..").join("audit");

        let ctx = PathValidationContext::new(None, &sneaky_audit).unwrap();
        assert_eq!(
            ctx.audit_state_dir,
            real_root.canonicalize().unwrap().join("audit")
        );
        // Therefore granting `real_root` as workspace MUST fail closed.
        assert!(ctx.validate_workspace_dir(&real_root).is_err());

        // `..` after a non-existent segment must also fail closed.
        let bad_missing = tmp.path().join("nonexistent").join("..").join("audit");
        assert!(PathValidationContext::new(None, &bad_missing).is_err());

        // `..` through an existing regular file must also fail closed.
        let regular_file = tmp.path().join("plain.txt");
        fs::write(&regular_file, "x").unwrap();
        let bad_file_dotdot = regular_file.join("..").join("audit");
        assert!(PathValidationContext::new(None, &bad_file_dotdot).is_err());
    }

    #[test]
    fn rejects_audit_state_dir_under_baseline_system_read_paths() {
        // `/usr/local/var/bulkhead` lies under `/usr` (Linux) and `/usr/local` (macOS).
        let err =
            PathValidationContext::new(None, Path::new("/usr/local/var/bulkhead")).unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
    }

    #[test]
    fn rejects_write_access_to_system_dirs() {
        let tmp = TempDir::new().unwrap();
        let audit_dir = tmp.path().join("audit");
        let ctx = PathValidationContext::new(None, &audit_dir).unwrap();

        assert!(ctx.validate_extra_write(Path::new("/usr")).is_err());
        assert!(ctx.validate_extra_write(Path::new("/usr/bin")).is_err());
    }

    #[test]
    fn relative_program_resolves_against_workspace_dir_not_parent_cwd() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        let audit = tmp.path().join("audit");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&audit).unwrap();

        let ws_script = ws.join("run.sh");
        fs::write(&ws_script, "#!/bin/sh\n").unwrap();

        let ctx = PathValidationContext::new(None, &audit).unwrap();
        let ws_canon = ctx.validate_workspace_dir(&ws).unwrap();
        let empty = BTreeSet::new();

        // `./run.sh` resolves inside `workspace_dir`, requiring no extra tool dir.
        let resolved = resolve_scoped_tool_dir(
            "./run.sh",
            Some("::/usr/bin"),
            &ctx,
            &ws_canon,
            &empty,
            &empty,
        )
        .unwrap();
        assert_eq!(resolved, None);
    }

    #[test]
    fn scoped_tool_dir_allows_nvm_and_local_bin_but_rejects_binary_in_home_root() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("fake_home");
        let workspace = tmp.path().join("workspace");
        let audit_dir = tmp.path().join("audit");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();

        // 1. Binary directly in $HOME -> MUST fail closed (never grant $HOME).
        let home_bin = fake_home.join("evil_tool");
        fs::write(&home_bin, "#!/bin/sh\n").unwrap();

        // 2. Binary in ~/.local/bin/mytool -> grants ONLY ~/.local/bin (not ~/.local).
        let local_bin = fake_home.join(".local/bin");
        fs::create_dir_all(&local_bin).unwrap();
        let local_tool = local_bin.join("mytool");
        fs::write(&local_tool, "#!/bin/sh\n").unwrap();

        // 3. Binary in ~/.nvm/versions/node/v24.13.0/bin/node -> grants version root.
        let nvm_ver = fake_home.join(".nvm/versions/node/v24.13.0");
        let nvm_bin = nvm_ver.join("bin");
        fs::create_dir_all(&nvm_bin).unwrap();
        let node_bin = nvm_bin.join("node");
        fs::write(&node_bin, "#!/bin/sh\n").unwrap();

        let ctx = PathValidationContext::new(Some(&fake_home), &audit_dir).unwrap();
        let ws = ctx.validate_workspace_dir(&workspace).unwrap();
        let empty = BTreeSet::new();

        // $HOME/evil_tool must be rejected.
        assert!(
            resolve_scoped_tool_dir(home_bin.to_str().unwrap(), None, &ctx, &ws, &empty, &empty)
                .is_err()
        );

        // ~/.local/bin/mytool resolves strictly to ~/.local/bin.
        let got_local = resolve_scoped_tool_dir(
            local_tool.to_str().unwrap(),
            None,
            &ctx,
            &ws,
            &empty,
            &empty,
        )
        .unwrap()
        .unwrap();
        assert_eq!(got_local, local_bin.canonicalize().unwrap());

        // ~/.nvm/versions/node/v24.13.0/bin/node resolves to the version root.
        let got_nvm =
            resolve_scoped_tool_dir(node_bin.to_str().unwrap(), None, &ctx, &ws, &empty, &empty)
                .unwrap()
                .unwrap();
        assert_eq!(got_nvm, nvm_ver.canonicalize().unwrap());
    }

    #[test]
    fn capability_set_enforces_proxy_only_block_dns_dev_null_and_interactive_tty() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("fake_home");
        let workspace = tmp.path().join("workspace");
        let sb_home = tmp.path().join("sb_home");
        let sb_tmp = tmp.path().join("sb_tmp");
        let audit_dir = tmp.path().join("audit");
        for d in [&fake_home, &workspace, &sb_home, &sb_tmp, &audit_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let ctx = PathValidationContext::new(Some(&fake_home), &audit_dir).unwrap();

        // Headless profile: /dev/null RW present, /dev/tty absent.
        let headless = validate_and_plan_profile(
            &ctx,
            "/usr/bin/env",
            Some("/usr/bin:/bin"),
            &workspace,
            &sb_home,
            &sb_tmp,
            &[],
            &[],
            &[],
            18080,
            false,
        )
        .unwrap();
        let caps_headless = build_capability_set(&headless).unwrap();

        assert!(!caps_headless.dns_enabled(), "block_dns() must be enforced");
        assert_eq!(
            caps_headless.network_mode(),
            &NetworkMode::ProxyOnly {
                port: 18080,
                bind_ports: Vec::new(),
            }
        );

        let dev_null = Path::new("/dev/null").canonicalize().unwrap();
        assert!(
            caps_headless
                .fs_capabilities()
                .iter()
                .any(|c| c.resolved == dev_null && c.is_file && c.access == AccessMode::ReadWrite),
            "/dev/null ReadWrite must be granted"
        );

        if let Ok(dev_tty) = Path::new("/dev/tty").canonicalize() {
            assert!(
                !caps_headless
                    .fs_capabilities()
                    .iter()
                    .any(|c| c.resolved == dev_tty),
                "/dev/tty must NOT be granted in headless mode"
            );

            // Interactive profile: /dev/tty RW granted.
            let interactive = validate_and_plan_profile(
                &ctx,
                "/usr/bin/env",
                Some("/usr/bin:/bin"),
                &workspace,
                &sb_home,
                &sb_tmp,
                &[],
                &[],
                &[],
                18080,
                true,
            )
            .unwrap();
            let caps_interactive = build_capability_set(&interactive).unwrap();
            assert!(
                caps_interactive
                    .fs_capabilities()
                    .iter()
                    .any(|c| c.resolved == dev_tty
                        && c.is_file
                        && c.access == AccessMode::ReadWrite),
                "/dev/tty ReadWrite must be granted in interactive mode"
            );
        }
    }

    #[test]
    fn rejects_zero_proxy_port() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let sb_home = tmp.path().join("home");
        let sb_tmp = tmp.path().join("tmp");
        let audit = tmp.path().join("audit");
        for d in [&workspace, &sb_home, &sb_tmp, &audit] {
            fs::create_dir_all(d).unwrap();
        }
        let ctx = PathValidationContext::new(None, &audit).unwrap();
        let err = validate_and_plan_profile(
            &ctx,
            "/bin/true",
            None,
            &workspace,
            &sb_home,
            &sb_tmp,
            &[],
            &[],
            &[],
            0,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
    }
}
