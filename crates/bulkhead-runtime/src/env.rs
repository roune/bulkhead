//! Environment validation and pre-spawn scrubbing for sandboxed child processes.
//!
//! Implements the environment hygiene invariants from RFC-001 §5, RFC-002 §5,
//! RFC-006 §2, and `bulkhead-core`'s [`bulkhead_core::RuntimeSpec`] contract:
//!
//! - Rejects overlapping keys between `env` and `secret_env` (fail-closed).
//! - Rejects dynamic-linker and runtime-injection variables (`LD_*`, `DYLD_*`,
//!   `BASH_ENV`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, etc.).
//! - Rejects host `HOME`/`TMPDIR`/`TEMP`/`TMP` overrides so sandbox-local
//!   directories are always enforced.
//! - Rejects empty keys, keys containing `=` or NUL, and values containing NUL.
//! - Builds a minimal scrubbed environment wrapped in [`Zeroizing`] values so
//!   session placeholders and loopback proxy auth credentials are zeroized
//!   after being handed to `Command::envs`.

use std::collections::BTreeMap;
use std::path::Path;

use bulkhead_core::{RuntimeError, SecretValue, Zeroizing};

/// Exact environment variable names denied in caller-supplied `env` and
/// `secret_env` because they can hijack dynamic loading, shell startup,
/// interpreter execution, or host resolver behavior (RFC-006).
const DENIED_EXACT_ENV_KEYS: &[&str] = &[
    "BASH_ENV",
    "CDPATH",
    "ENV",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "GLOBIGNORE",
    "HOSTALIASES",
    "IFS",
    "LOCALDOMAIN",
    "LOCPATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PS4",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RES_OPTIONS",
    "RUBYLIB",
    "RUBYOPT",
    "SHELLOPTS",
    "ZDOTDIR",
];

/// Environment variable prefixes denied because they control dynamic linking
/// or shell function injection.
const DENIED_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_"];

/// Environment variable names managed exclusively by the runtime to enforce
/// sandbox-local temporary and home directories (RFC-002 `OQ-03`).
const RUNTIME_MANAGED_ENV_KEYS: &[&str] = &["HOME", "TMPDIR", "TEMP", "TMP"];

/// Returns `true` if `key` matches the dynamic-linker or runtime-injection
/// denylist (checked ASCII case-insensitively to defend against unusual casing).
#[must_use]
pub fn is_denied_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if DENIED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return true;
    }
    DENIED_EXACT_ENV_KEYS.contains(&upper.as_str())
}

/// Returns `true` if `key` is reserved for runtime-managed sandbox-local paths.
#[must_use]
pub fn is_runtime_managed_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    RUNTIME_MANAGED_ENV_KEYS.contains(&upper.as_str())
}

/// Validates a single environment variable key/value pair without leaking the
/// value in error messages (safe for both `env` and `secret_env`).
fn validate_env_entry(key: &str, value: &str, map_label: &str) -> Result<(), RuntimeError> {
    if key.is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "{map_label} contains an empty environment variable name"
        )));
    }
    if key.contains('\0') || key.contains('=') {
        return Err(RuntimeError::InvalidSpec(format!(
            "{map_label} contains invalid environment variable name containing '=' or NUL"
        )));
    }
    if value.contains('\0') {
        return Err(RuntimeError::InvalidSpec(format!(
            "{map_label} entry '{key}' contains a NUL byte"
        )));
    }
    if is_denied_env_key(key) {
        return Err(RuntimeError::InvalidSpec(format!(
            "{map_label} forbids runtime/linker injection variable '{key}'"
        )));
    }
    if is_runtime_managed_env_key(key) {
        return Err(RuntimeError::InvalidSpec(format!(
            "{map_label} cannot set runtime-managed sandbox variable '{key}'"
        )));
    }
    Ok(())
}

/// Validates that `env` and `secret_env` are disjoint and free of forbidden or
/// malformed keys/values.
pub fn validate_env_maps(
    env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, SecretValue>,
) -> Result<(), RuntimeError> {
    for (k, v) in env {
        validate_env_entry(k, v, "env")?;
        if secret_env.contains_key(k) {
            return Err(RuntimeError::InvalidSpec(format!(
                "environment variable '{k}' appears in both env and secret_env"
            )));
        }
    }
    for (k, v) in secret_env {
        validate_env_entry(k, v.expose(), "secret_env")?;
    }
    Ok(())
}

/// Returns the baseline safe `PATH` value for the target operating system.
///
/// On macOS, prepends `/Library/Developer/CommandLineTools/usr/bin` when
/// present so `git` avoids the `/usr/bin/git` `xcrun` shim (RFC-002 §5.5).
#[must_use]
pub fn default_sandbox_path() -> String {
    #[cfg(target_os = "macos")]
    {
        let mut entries: Vec<&str> = Vec::new();
        let clt_bin = "/Library/Developer/CommandLineTools/usr/bin";
        if Path::new(clt_bin).is_dir() {
            entries.push(clt_bin);
        }
        if Path::new("/opt/homebrew/bin").is_dir() {
            entries.push("/opt/homebrew/bin");
        }
        if Path::new("/usr/local/bin").is_dir() {
            entries.push("/usr/local/bin");
        }
        entries.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"]);
        entries.join(":")
    }

    #[cfg(not(target_os = "macos"))]
    {
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_owned()
    }
}

/// Constructs the scrubbed environment vector to pass to `Command::env_clear().envs(...)`.
///
/// Values are wrapped in [`Zeroizing`] so session placeholders and loopback
/// `Proxy-Authorization` URIs from `secret_env` are scrubbed from memory once
/// passed to `Command`.
pub fn build_scrubbed_env(
    env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, SecretValue>,
    sandbox_home: &Path,
    sandbox_tmp: &Path,
) -> Result<Vec<(String, Zeroizing<String>)>, RuntimeError> {
    validate_env_maps(env, secret_env)?;

    let home_str = path_to_utf8(sandbox_home, "sandbox_home")?;
    let tmp_str = path_to_utf8(sandbox_tmp, "sandbox_tmp")?;

    let mut out: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    // Runtime-managed sandbox-local HOME, TMPDIR, and XDG directories.
    out.insert("HOME".to_owned(), Zeroizing::new(home_str.clone()));
    out.insert("TMPDIR".to_owned(), Zeroizing::new(tmp_str.clone()));
    out.insert("TEMP".to_owned(), Zeroizing::new(tmp_str.clone()));
    out.insert("TMP".to_owned(), Zeroizing::new(tmp_str));
    out.insert(
        "XDG_CONFIG_HOME".to_owned(),
        Zeroizing::new(format!("{home_str}/.config")),
    );
    out.insert(
        "XDG_CACHE_HOME".to_owned(),
        Zeroizing::new(format!("{home_str}/.cache")),
    );
    out.insert(
        "XDG_DATA_HOME".to_owned(),
        Zeroizing::new(format!("{home_str}/.local/share")),
    );
    out.insert(
        "XDG_STATE_HOME".to_owned(),
        Zeroizing::new(format!("{home_str}/.local/state")),
    );

    // Baseline PATH (caller may override via `env`).
    out.insert("PATH".to_owned(), Zeroizing::new(default_sandbox_path()));

    // On macOS, set DEVELOPER_DIR when CLT is installed so `/usr/bin/git`
    // avoids failing on `/var/select/developer_dir` (RFC-002 §5.5).
    #[cfg(target_os = "macos")]
    {
        let clt_dir = "/Library/Developer/CommandLineTools";
        if Path::new(clt_dir).is_dir() {
            out.insert(
                "DEVELOPER_DIR".to_owned(),
                Zeroizing::new(clt_dir.to_owned()),
            );
        }
    }

    // Apply caller allowlisted non-secret env vars.
    for (k, v) in env {
        out.insert(k.clone(), Zeroizing::new(v.clone()));
    }

    // Apply caller secret_env (session placeholders & loopback proxy auth).
    for (k, v) in secret_env {
        out.insert(k.clone(), Zeroizing::new(v.expose().to_owned()));
    }

    Ok(out.into_iter().collect())
}

fn path_to_utf8(path: &Path, label: &str) -> Result<String, RuntimeError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| RuntimeError::InvalidSpec(format!("{label} path is not valid UTF-8")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overlapping_env_and_secret_env() {
        let env = BTreeMap::from([("HTTPS_PROXY".to_owned(), "http://127.0.0.1:8080".to_owned())]);
        let secret_env = BTreeMap::from([(
            "HTTPS_PROXY".to_owned(),
            SecretValue::new("http://bulkhead:tok@127.0.0.1:8080"),
        )]);

        let err = validate_env_maps(&env, &secret_env).unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidSpec(_)));
        assert!(err.to_string().contains("HTTPS_PROXY"));
        assert!(!err.to_string().contains("tok"));
    }

    #[test]
    fn rejects_dynamic_linker_and_runtime_injection_vars() {
        for forbidden in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "ld_audit",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FRAMEWORK_PATH",
            "BASH_ENV",
            "ENV",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "RUBYOPT",
            "PERL5OPT",
            "HOSTALIASES",
        ] {
            let env = BTreeMap::from([(forbidden.to_owned(), "1".to_owned())]);
            let err = validate_env_maps(&env, &BTreeMap::new()).unwrap_err();
            assert!(
                matches!(err, RuntimeError::InvalidSpec(_)),
                "expected InvalidSpec for {forbidden}"
            );

            let secret_env = BTreeMap::from([(forbidden.to_owned(), SecretValue::new("val"))]);
            let err = validate_env_maps(&BTreeMap::new(), &secret_env).unwrap_err();
            assert!(
                matches!(err, RuntimeError::InvalidSpec(_)),
                "expected InvalidSpec in secret_env for {forbidden}"
            );
        }
    }

    #[test]
    fn rejects_runtime_managed_home_and_tmpdir() {
        for key in ["HOME", "TMPDIR", "TEMP", "TMP", "tmpdir"] {
            let env = BTreeMap::from([(key.to_owned(), "/tmp".to_owned())]);
            let err = validate_env_maps(&env, &BTreeMap::new()).unwrap_err();
            assert!(matches!(err, RuntimeError::InvalidSpec(_)));
        }
    }

    #[test]
    fn rejects_malformed_keys_and_nul_bytes() {
        let empty = BTreeMap::from([(String::new(), "x".to_owned())]);
        assert!(matches!(
            validate_env_maps(&empty, &BTreeMap::new()),
            Err(RuntimeError::InvalidSpec(_))
        ));

        let eq = BTreeMap::from([("FOO=BAR".to_owned(), "x".to_owned())]);
        assert!(matches!(
            validate_env_maps(&eq, &BTreeMap::new()),
            Err(RuntimeError::InvalidSpec(_))
        ));

        let nul_val = BTreeMap::from([("TERM".to_owned(), "xterm\0evil".to_owned())]);
        assert!(matches!(
            validate_env_maps(&nul_val, &BTreeMap::new()),
            Err(RuntimeError::InvalidSpec(_))
        ));

        let nul_secret = BTreeMap::from([(
            "API_KEY".to_owned(),
            SecretValue::new("bk_ph_v1_\0secret_payload"),
        )]);
        let err = validate_env_maps(&BTreeMap::new(), &nul_secret).unwrap_err();
        assert!(!err.to_string().contains("secret_payload"));
    }

    #[test]
    fn builds_scrubbed_env_with_sandbox_home_tmp_and_secrets() {
        let env = BTreeMap::from([
            ("TERM".to_owned(), "xterm-256color".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ]);
        let secret_env = BTreeMap::from([(
            "ANTHROPIC_API_KEY".to_owned(),
            SecretValue::new("bk_ph_v1_cafebabe_0123456789abcdef"),
        )]);

        let pairs = build_scrubbed_env(
            &env,
            &secret_env,
            Path::new("/sandbox/run1/home"),
            Path::new("/sandbox/run1/tmp"),
        )
        .unwrap();

        let map: BTreeMap<String, String> =
            pairs.into_iter().map(|(k, v)| (k, (*v).clone())).collect();

        assert_eq!(
            map.get("HOME").map(String::as_str),
            Some("/sandbox/run1/home")
        );
        assert_eq!(
            map.get("TMPDIR").map(String::as_str),
            Some("/sandbox/run1/tmp")
        );
        assert_eq!(
            map.get("XDG_CACHE_HOME").map(String::as_str),
            Some("/sandbox/run1/home/.cache")
        );
        assert_eq!(map.get("TERM").map(String::as_str), Some("xterm-256color"));
        assert_eq!(
            map.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("bk_ph_v1_cafebabe_0123456789abcdef")
        );
        assert!(map.contains_key("PATH"));
    }
}
