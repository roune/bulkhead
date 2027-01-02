//! End-to-end orchestration for `bulkhead run` (RFC-004, RFC-006 §7–8).

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bulkhead_broker::{ReverseProxy, ReverseProxyConfig, SessionLease};
use bulkhead_core::{
    AuditSink, PolicyEngine, PolicyMode, RevocationReason, Runtime, RuntimeSpec, SecretValue,
    TerminationReason, TurnActivityObserver,
};
use bulkhead_policy::{
    CompiledPolicy, RouteTarget, validate_runtime_path_disjointness,
    validate_runtime_sandbox_extra_path,
};
use bulkhead_runtime::{
    HeadlessStdio, MicrosandboxRuntime, MicrosandboxRuntimeConfig, NonoRuntime, NonoRuntimeConfig,
    is_denied_env_key, is_runtime_managed_env_key,
};
use bulkhead_watch::{
    AuditSinkConfig, JsonlAuditSink, KillSwitch, SessionStart, Supervisor, SystemClock,
    TurnActivity, TurnActivityConfig, TurnMode, audit::utc_timestamp_ms, verify_audit_log,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::cli::RunArgs;
use crate::credentials::default_providers;
use crate::notices::NoticeRouter;
use crate::observer::ObservingAuditSink;
use crate::state::{
    create_run_layout, expand_home_path, generate_run_id, generate_session_id, resolve_state_dir,
    update_latest_symlink, write_policy_snapshot, write_summary_atomic,
};
use crate::summary::{LiveSummaryInputs, build_live_summary};

/// Built-in safe-shadow fallback policy used when no `bulkhead.toml` is found
/// across the precedence chain (RFC-006 §7.1).
const DEFAULT_SHADOW_POLICY_TOML: &str = r#"[policy]
schema_version = 1
id = "default-shadow"
version = "0.1.0"
mode = "audit"

[sandbox]
runtime = "nono"

[audit]
state_dir = "~/.local/state/bulkhead"
failure_mode = "fail_closed"
"#;

/// Interval for polling `TurnActivity` against `max_autonomous_minutes`.
const AUTONOMOUS_BUDGET_POLL: Duration = Duration::from_millis(50);

/// Executes `bulkhead run` and returns the deterministic CLI exit code
/// (`0..=119`, `120..=127`, or `128 + sig`).
pub async fn execute_run(args: RunArgs) -> i32 {
    let notices = match NoticeRouter::new(
        args.quiet,
        args.verbose,
        args.notice_fd,
        args.notice_file.as_deref(),
    ) {
        Ok(router) => Arc::new(router),
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };

    // 1. Parse and validate session tags (`k=v`) before touching state.
    let tags = match parse_session_tags(&args.session_tags) {
        Ok(tags) => tags,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };

    // 2. Resolve and compile policy according to RFC-006 §7.1 precedence.
    let (raw_policy_bytes, policy) = match load_resolved_policy(args.policy.as_deref()) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };
    let policy = Arc::new(policy);
    let cfg = policy.config();
    let effective_mode = args.mode.map(PolicyMode::from).unwrap_or(cfg.policy.mode);

    // 3. Resolve workspace, audit state_dir, extra paths, and runtime adapter;
    //    fail closed with exit 120 on any safety-floor or disjointness violation.
    let workspace_dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] config error: cannot determine current working directory: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };
    let state_dir = match resolve_state_dir(None, Some(&cfg.audit.state_dir)) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };
    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let extra_reads = match expand_paths(&cfg.sandbox.extra_reads) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };
    let extra_writes = match expand_paths(&cfg.sandbox.extra_writes) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };

    for path in extra_reads.iter().chain(extra_writes.iter()) {
        if let Err(err) = validate_runtime_sandbox_extra_path(path, host_home.as_deref()) {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    }
    let mut sandbox_paths: Vec<&Path> =
        Vec::with_capacity(1 + extra_reads.len() + extra_writes.len());
    sandbox_paths.push(workspace_dir.as_path());
    for p in &extra_reads {
        sandbox_paths.push(p.as_path());
    }
    for p in &extra_writes {
        sandbox_paths.push(p.as_path());
    }
    if let Err(err) = validate_runtime_path_disjointness(&state_dir, &sandbox_paths) {
        eprintln!("[bulkhead] config error: {err}");
        return TerminationReason::ConfigError.exit_code(None);
    }
    if let Some(ref notice_file) = args.notice_file {
        let abs_notice = if notice_file.is_absolute() {
            notice_file.clone()
        } else {
            workspace_dir.join(notice_file)
        };
        if let Err(err) = validate_runtime_path_disjointness(&abs_notice, &sandbox_paths) {
            eprintln!("[bulkhead] config error: --notice-file overlaps sandbox paths: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    }

    let runtime_name = args
        .runtime
        .as_deref()
        .unwrap_or(cfg.sandbox.runtime.as_str());
    let runtime_adapter: Arc<dyn Runtime> =
        match build_runtime(runtime_name, args.microsandbox_image.as_deref()) {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("[bulkhead] config error: {err}");
                return TerminationReason::ConfigError.exit_code(None);
            }
        };

    // 4. Allocate session/run IDs and create exclusive `runs/<run_id>/` layout.
    let session_id = match generate_session_id() {
        Ok(id) => id,
        Err(err) => {
            eprintln!("[bulkhead] runtime error: {err}");
            return TerminationReason::RuntimeError.exit_code(None);
        }
    };
    let run_id = match generate_run_id(&session_id) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("[bulkhead] runtime error: {err}");
            return TerminationReason::RuntimeError.exit_code(None);
        }
    };
    let layout = match create_run_layout(&state_dir, &run_id) {
        Ok(layout) => layout,
        Err(err) => {
            eprintln!("[bulkhead] config error: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };
    if let Err(err) = write_policy_snapshot(&layout.policy_snapshot, &raw_policy_bytes) {
        eprintln!("[bulkhead] config error: {err}");
        return TerminationReason::ConfigError.exit_code(None);
    }

    // 5. Wire SessionLease <-> KillSwitch <-> JsonlAuditSink (fail-closed).
    let lease = SessionLease::new(session_id.clone());
    let kill_switch = {
        let lease_for_hook = lease.clone();
        KillSwitch::new(move |reason| {
            lease_for_hook.revoke_now(reason);
        })
    };
    let audit_cfg = {
        let fault_lease = lease.clone();
        let fault_switch = kill_switch.clone();
        let fault_notices = Arc::clone(&notices);
        AuditSinkConfig::new(cfg.audit.channel_capacity)
            .with_durability_default(cfg.audit.durability_default)
            .with_on_fault(move |reason| {
                // Phase 1 zero-I/O revocation executes synchronously on the
                // writer thread before triggering Phase 2 teardown.
                fault_lease.revoke_now(RevocationReason::AuditFailed);
                fault_notices.emit_audit_fault(reason);
                fault_switch.trigger(RevocationReason::AuditFailed);
            })
    };
    let raw_sink = match JsonlAuditSink::open(&layout.audit_log, audit_cfg) {
        Ok(sink) => Arc::new(sink),
        Err(err) => {
            eprintln!("[bulkhead] config error: failed opening audit log: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };

    let interactive = if args.interactive {
        true
    } else if args.headless {
        false
    } else {
        std::io::stdin().is_terminal()
    };
    let turn_mode = if interactive {
        TurnMode::Interactive
    } else {
        TurnMode::Headless
    };
    let turn_activity = TurnActivity::new(
        TurnActivityConfig::new(session_id.clone(), run_id.clone(), turn_mode)
            .with_idle_turn_timeout(Duration::from_secs(cfg.telemetry.idle_turn_timeout_secs)),
        Arc::new(SystemClock::new()),
        Arc::clone(&raw_sink) as Arc<dyn AuditSink>,
    );

    let observing_sink = Arc::new(ObservingAuditSink::new(
        Arc::clone(&raw_sink) as Arc<dyn AuditSink>,
        Arc::clone(&notices),
        Arc::clone(&turn_activity),
        cfg,
    ));

    // 6. Start the local reverse-proxy broker (resolves host credentials and
    //    mints session placeholders without ever placing real secrets in the
    //    sandbox environment).
    let mut proxy_cfg = ReverseProxyConfig::new(
        run_id.clone(),
        lease.clone(),
        Arc::clone(&policy),
        Arc::clone(&observing_sink) as Arc<dyn AuditSink>,
        default_providers(),
    );
    proxy_cfg.mode = Some(effective_mode);
    let proxy = match ReverseProxy::start(proxy_cfg).await {
        Ok(proxy) => proxy,
        Err(err) => {
            eprintln!("[bulkhead] config error: failed to start boundary proxy: {err}");
            return TerminationReason::ConfigError.exit_code(None);
        }
    };

    let program = args.command[0].clone();
    let program_args = args.command[1..].to_vec();
    let harness = args.harness.clone().or_else(|| infer_harness(&program));
    let experiment_id = args
        .experiment_id
        .clone()
        .or_else(|| cfg.telemetry.experiment_id.clone());
    let experiment_arm = args
        .experiment_arm
        .clone()
        .or_else(|| cfg.telemetry.experiment_arm.clone());

    let (sandbox_env, sandbox_secret_env) = build_sandbox_env(cfg, &proxy);

    let spec = RuntimeSpec {
        session_id: session_id.clone(),
        run_id: run_id.clone(),
        program,
        args: program_args,
        workspace_dir,
        extra_reads,
        extra_writes,
        audit_state_dir: state_dir.clone(),
        env: sandbox_env,
        secret_env: sandbox_secret_env,
        proxy_port: proxy.local_addr().port(),
        interactive,
        activity_observer: interactive
            .then(|| Arc::clone(&turn_activity) as Arc<dyn TurnActivityObserver>),
    };

    let mut effective_identity = policy.identity().clone();
    effective_identity.mode = effective_mode;

    let session_start = SessionStart {
        policy: effective_identity.clone(),
        runtime: runtime_adapter.name().to_owned(),
        harness: harness.clone(),
        experiment_id: experiment_id.clone(),
        experiment_arm: experiment_arm.clone(),
        tags: tags.clone(),
    };

    notices.emit_banner(
        run_id.as_str(),
        effective_identity.id.as_str(),
        effective_identity.version.as_str(),
        effective_mode,
        runtime_adapter.name(),
    );

    // 7. Spawn background coordinators (lease -> kill_switch bridge,
    //    autonomous-minutes budget enforcer, and SIGINT/SIGTERM handlers).
    let coord_cancel = CancellationToken::new();

    let lease_bridge = {
        let lease = lease.clone();
        let kill_switch = kill_switch.clone();
        let cancel = coord_cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                rev = lease.revoked() => {
                    kill_switch.trigger(rev.reason);
                }
            }
        })
    };

    let budget_monitor = {
        let budgets = proxy.budgets().clone();
        let activity = Arc::clone(&turn_activity);
        let kill_switch = kill_switch.clone();
        let cancel = coord_cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(AUTONOMOUS_BUDGET_POLL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let elapsed_ms = activity.snapshot().settled_autonomous_ms;
                        if let Some(decision) = budgets.record_autonomous_ms(elapsed_ms, effective_mode)
                            && decision.requires_hard_kill()
                        {
                            kill_switch.trigger(RevocationReason::BudgetHardStop);
                            break;
                        }
                    }
                }
            }
        })
    };

    let signal_watcher = {
        let kill_switch = kill_switch.clone();
        let cancel = coord_cancel.clone();
        tokio::spawn(async move {
            let mut sigint = signal(SignalKind::interrupt()).ok();
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                _ = async {
                    if let Some(s) = sigint.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    kill_switch.cancel_with_signal(2);
                }
                _ = async {
                    if let Some(s) = sigterm.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    kill_switch.cancel_with_signal(15);
                }
            }
        })
    };

    // 8. Run supervised session from genesis DiskBarrier through SessionFinished.
    let started_at_ms = utc_timestamp_ms();
    let mut supervisor = Supervisor::new(
        session_id.clone(),
        run_id.clone(),
        Arc::clone(&observing_sink) as Arc<dyn AuditSink>,
        kill_switch.clone(),
        Arc::clone(&turn_activity),
    );
    if let Some(secs) = args.timeout {
        supervisor = supervisor.with_wall_timeout(Duration::from_secs(secs));
    }

    let report = supervisor
        .run(session_start, move || async move {
            let handle = runtime_adapter.spawn(spec).await?;
            Ok(handle)
        })
        .await;
    let finished_at_ms = utc_timestamp_ms();

    // 9. Tear down coordinators and proxy cleanly so audit flush completes
    //    before chain verification and `summary.json` emission.
    coord_cancel.cancel();
    let _ = lease_bridge.await;
    let _ = budget_monitor.await;
    let _ = signal_watcher.await;

    let traffic_classes = proxy.traffic_summary();
    let friction = proxy.friction_summary();
    let budgets_summary = {
        let _ = proxy
            .budgets()
            .record_autonomous_ms(report.activity.autonomous_wall_ms, effective_mode);
        proxy.budgets().summary()
    };

    let _ = proxy.shutdown().await;
    let observed = observing_sink.snapshot();
    drop(observing_sink);
    drop(turn_activity);
    drop(raw_sink);

    // 10. Verify out-of-band hash chain, persist summary.json, update `latest`,
    //     and emit the end-of-run stderr summary.
    let verification = verify_audit_log(&layout.audit_log).ok();
    let exit_code = report.exit_code;

    let summary = build_live_summary(
        run_id.clone(),
        session_id,
        LiveSummaryInputs {
            policy: effective_identity,
            runtime: runtime_name.to_owned(),
            harness,
            experiment_id,
            experiment_arm,
            tags,
            started_at_ms,
            finished_at_ms,
            supervision: report,
            traffic_classes,
            friction,
            budgets: budgets_summary,
            observed,
            verification,
        },
    );

    if cfg.telemetry.emit_summary_json
        && let Err(err) = write_summary_atomic(&layout.summary_json, &summary)
    {
        eprintln!("[bulkhead] warning: failed writing summary.json: {err}");
    }
    let _ = update_latest_symlink(&state_dir, &run_id);
    notices.emit_summary(&summary, &layout.run_dir);

    exit_code
}

/// Resolves and compiles the active `bulkhead.toml` per RFC-006 §7.1 precedence.
fn load_resolved_policy(explicit: Option<&Path>) -> Result<(Vec<u8>, CompiledPolicy), String> {
    if let Some(path) = explicit {
        return load_policy_file(path);
    }
    if let Some(env_path) = std::env::var_os("BULKHEAD_POLICY")
        && !env_path.is_empty()
    {
        return load_policy_file(Path::new(&env_path));
    }
    let local = Path::new("bulkhead.toml");
    if local.exists() {
        return load_policy_file(local);
    }
    if let Some(xdg_default) = default_xdg_policy_path()
        && xdg_default.exists()
    {
        return load_policy_file(&xdg_default);
    }
    let bytes = DEFAULT_SHADOW_POLICY_TOML.as_bytes().to_vec();
    let compiled = CompiledPolicy::from_toml_bytes(&bytes)
        .map_err(|err| format!("built-in fallback policy failed validation: {err}"))?;
    Ok((bytes, compiled))
}

fn load_policy_file(path: &Path) -> Result<(Vec<u8>, CompiledPolicy), String> {
    let bytes = std::fs::read(path)
        .map_err(|err| format!("failed to read policy '{}': {err}", path.display()))?;
    let compiled = CompiledPolicy::from_toml_bytes(&bytes)
        .map_err(|err| format!("invalid policy '{}': {err}", path.display()))?;
    Ok((bytes, compiled))
}

fn default_xdg_policy_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("bulkhead").join("default.toml"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("bulkhead")
                .join("default.toml")
        })
}

fn parse_session_tags(raw: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut tags = BTreeMap::new();
    for entry in raw {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(format!(
                "invalid --session-tag '{entry}': expected key=value"
            ));
        };
        if k.is_empty() {
            return Err(format!(
                "invalid --session-tag '{entry}': tag key cannot be empty"
            ));
        }
        tags.insert(k.to_owned(), v.to_owned());
    }
    Ok(tags)
}

fn expand_paths(raw: &[String]) -> Result<Vec<PathBuf>, String> {
    raw.iter().map(|s| expand_home_path(s)).collect()
}

fn build_runtime(name: &str, microsandbox_image: Option<&str>) -> Result<Arc<dyn Runtime>, String> {
    match name {
        "nono" => Ok(Arc::new(NonoRuntime::with_config(NonoRuntimeConfig {
            headless_stdio: HeadlessStdio::Inherit,
            ..NonoRuntimeConfig::default()
        }))),
        "microsandbox" => {
            let image = microsandbox_image
                .map(str::to_owned)
                .or_else(|| {
                    std::env::var("BULKHEAD_MICROSANDBOX_IMAGE")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| {
                    "runtime 'microsandbox' requires --microsandbox-image <image> or $BULKHEAD_MICROSANDBOX_IMAGE".to_owned()
                })?;
            let mut cfg = MicrosandboxRuntimeConfig::new(image);
            cfg.headless_stdio = HeadlessStdio::Inherit;
            Ok(Arc::new(MicrosandboxRuntime::new(cfg)))
        }
        other => Err(format!(
            "unsupported sandbox runtime '{other}' (supported: nono, microsandbox)"
        )),
    }
}

fn infer_harness(program: &str) -> Option<String> {
    Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds the scrubbed non-secret `env` map and placeholder-only `secret_env`
/// map passed into [`RuntimeSpec`]. Real credentials never enter either map.
fn build_sandbox_env(
    cfg: &bulkhead_policy::PolicyConfig,
    proxy: &ReverseProxy,
) -> (BTreeMap<String, String>, BTreeMap<String, SecretValue>) {
    let mut env = BTreeMap::new();
    let mut secret_env = BTreeMap::new();

    // Collect credential source env var names so they can never slip through.
    let cred_env_vars: Vec<&str> = cfg
        .credentials
        .values()
        .filter_map(|c| c.env_var_name.as_deref())
        .collect();

    // 1. Copy only policy-allowlisted non-secret host environment variables.
    for key in &cfg.sandbox.env_pass {
        if is_denied_env_key(key)
            || is_runtime_managed_env_key(key)
            || cred_env_vars.contains(&key.as_str())
        {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            env.insert(key.clone(), val);
        }
    }

    // 2. Expose Pattern A reverse-proxy listener and per-prefix base URLs.
    let addr = proxy.local_addr();
    env.insert("BULKHEAD_PROXY_ADDR".to_owned(), addr.to_string());
    env.insert("BULKHEAD_PROXY_URL".to_owned(), format!("http://{addr}"));

    for route in &cfg.routes {
        if let RouteTarget::PatternA {
            local_prefix,
            origin_host,
            ..
        } = &route.target
            && let Some(base_url) = proxy.base_url(local_prefix)
        {
            let slug = prefix_to_env_slug(local_prefix);
            if !slug.is_empty() {
                env.entry(format!("BULKHEAD_{slug}_BASE_URL"))
                    .or_insert_with(|| base_url.clone());
            }
            if local_prefix == "/anthropic" || origin_host == "api.anthropic.com" {
                env.entry("ANTHROPIC_BASE_URL".to_owned())
                    .or_insert_with(|| base_url.clone());
            } else if local_prefix == "/openai" || origin_host == "api.openai.com" {
                env.entry("OPENAI_BASE_URL".to_owned())
                    .or_insert_with(|| base_url.clone());
            } else if local_prefix == "/gemini"
                || origin_host == "generativelanguage.googleapis.com"
            {
                env.entry("GEMINI_BASE_URL".to_owned())
                    .or_insert_with(|| base_url.clone());
            } else if local_prefix == "/github" || origin_host == "api.github.com" {
                env.entry("GITHUB_API_URL".to_owned())
                    .or_insert_with(|| base_url.clone());
            }
        }
    }

    // 3. Inject ONLY session placeholders (never real secrets) into `secret_env`.
    for (slot, cred) in &cfg.credentials {
        let Some(placeholder) = proxy.lease().placeholder(slot) else {
            continue;
        };
        let target_var = match &cred.env_var_name {
            Some(var) if !is_denied_env_key(var) && !is_runtime_managed_env_key(var) => var.clone(),
            _ => format!(
                "BULKHEAD_CRED_{}",
                slot.as_str().to_ascii_uppercase().replace('-', "_")
            ),
        };
        // Ensure `env` and `secret_env` remain strictly disjoint.
        env.remove(&target_var);
        secret_env.insert(target_var, placeholder);
    }

    (env, secret_env)
}

fn prefix_to_env_slug(local_prefix: &str) -> String {
    local_prefix
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}
