//! Local OS sandbox runtime adapter for Bulkhead (`nono` + single-threaded
//! re-exec launcher).
//!
//! This crate quarantines the `nono` dependency (`v0.83.0`,
//! `default-features = false`, MSRV `1.95`) strictly inside `bulkhead-runtime`
//! so `bulkhead-core`, policy, broker, and audit crates remain uncoupled from
//! its dependency tree and MSRV (RFC-001 `OQ-04`).
//!
//! The optional `microsandbox` feature adds `MicrosandboxRuntime`, a second
//! adapter that runs the command inside a Linux microVM on Apple's Hypervisor
//! framework (RFC-003). It drives an installed `msb` executable and pulls in no
//! additional crates.
//!
//! # Single-Threaded Re-Exec Launcher Pattern (RFC-001 §5)
//!
//! `nono::Sandbox::apply_auto` / `Sandbox::apply_seccomp` allocates on the heap
//! while compiling Seatbelt/Landlock rules and must **never** be called inside
//! `CommandExt::pre_exec` from a multi-threaded Tokio runtime.
//!
//! Binaries hosting [`NonoRuntime`] invoke [`try_run_reexec_entrypoint`] at the
//! very start of `main()` **before** constructing any Tokio runtime:
//!
//! ```no_run
//! match bulkhead_runtime::try_run_reexec_entrypoint() {
//!     Ok(None) => {
//!         // Normal CLI invocation: initialize Tokio runtime here.
//!     }
//!     Ok(Some(infallible)) => match infallible {},
//!     Err(err) => {
//!         eprintln!("bulkhead sandbox launcher failed: {err}");
//!         std::process::exit(126);
//!     }
//! }
//! ```

pub mod env;
pub mod fd;
pub mod launcher;
#[cfg(feature = "microsandbox")]
pub mod microsandbox;
mod process;
pub mod profile;
pub mod pty;
pub mod runtime;
#[cfg(target_os = "linux")]
pub mod seccomp_proxy;
#[cfg(target_os = "linux")]
mod unix_socket_filter;

pub use env::{
    build_scrubbed_env, default_sandbox_path, is_denied_env_key, is_runtime_managed_env_key,
    validate_env_maps,
};
pub use fd::sweep_fds_from;
pub use launcher::{
    CONFIG_FD_FLAG, INTERNAL_SANDBOX_EXEC_FLAG, LAUNCHER_CONFIG_SCHEMA_VERSION, LauncherConfig,
    MAX_LAUNCHER_CONFIG_BYTES, PlatformSupport, build_reexec_args, check_platform_support,
    exec_sandboxed, exec_sandboxed_from_fd, parse_reexec_args, read_config_from_fd,
    try_run_reexec_entrypoint,
};
#[cfg(feature = "microsandbox")]
pub use microsandbox::{MicrosandboxHandle, MicrosandboxRuntime, MicrosandboxRuntimeConfig};
pub use profile::{
    PathValidationContext, ValidatedProfile, baseline_system_read_dirs, baseline_system_read_files,
    build_capability_set, resolve_scoped_tool_dir, validate_and_plan_profile,
};
pub use pty::BracketedPasteEnterParser;
pub use runtime::{HeadlessStdio, NonoRuntime, NonoRuntimeConfig, NonoSandboxHandle};
