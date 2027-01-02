//! Out-of-band host state layout, atomic file persistence, and run lookup
//! utilities (RFC-006 §8.1).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bulkhead_core::{RunId, SessionId, SessionSummary};
use thiserror::Error;

/// Default relative state directory under `$HOME` when `$XDG_STATE_HOME` is unset.
pub const DEFAULT_STATE_DIR_TEMPLATE: &str = "~/.local/state/bulkhead";

/// Errors raised while managing host state directories and persisted run files.
#[derive(Debug, Error)]
pub enum StateError {
    /// Failed to resolve home/state path.
    #[error("failed to resolve path: {0}")]
    PathResolution(String),

    /// Filesystem I/O failure.
    #[error("state I/O error: {0}")]
    Io(String),

    /// Target run or file could not be found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Serialization or JSON decoding error.
    #[error("serialization error: {0}")]
    Serde(String),
}

/// Paths inside a single `runs/<run_id>/` directory.
#[derive(Debug, Clone)]
pub struct RunLayout {
    /// Root host state directory (e.g., `~/.local/state/bulkhead`).
    pub state_dir: PathBuf,
    /// `<state_dir>/runs/<run_id>` directory (`0700`).
    pub run_dir: PathBuf,
    /// `<run_dir>/policy.snapshot.toml` (`0600`).
    pub policy_snapshot: PathBuf,
    /// `<run_dir>/audit.jsonl` (`0600`).
    pub audit_log: PathBuf,
    /// `<run_dir>/summary.json` (`0600`).
    pub summary_json: PathBuf,
}

/// Generates a random 4-byte [`SessionId`] using `aws-lc-rs`'s CSPRNG.
pub fn generate_session_id() -> Result<SessionId, StateError> {
    let mut bytes = [0u8; 4];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| StateError::Io("CSPRNG unavailable".to_owned()))?;
    Ok(SessionId::from_bytes(bytes))
}

/// Formats a UTC epoch timestamp in seconds as `YYYYMMDDTHHMMSSZ` (RFC-006 §8.1).
///
/// Uses Howard Hinnant's civil-from-days algorithm to avoid pulling external
/// date/time crates.
#[must_use]
pub fn format_utc_compact_from_secs(unix_secs: u64) -> String {
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Generates a fresh [`RunId`] (`<YYYYMMDDTHHMMSSZ>-<8-hex>`) for `session_id`.
pub fn generate_run_id(session_id: &SessionId) -> Result<RunId, StateError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ts = format_utc_compact_from_secs(secs);
    RunId::new(&ts, session_id).map_err(|err| StateError::Io(err.to_string()))
}

/// Expands a leading `~/` against `$HOME`.
pub fn expand_home_path(raw: &str) -> Result<PathBuf, String> {
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| format!("HOME is not set; cannot expand '{raw}'"))?;
        let mut out = PathBuf::from(home);
        if let Some(rest) = raw.strip_prefix("~/") {
            out.push(rest);
        }
        Ok(out)
    } else {
        Ok(PathBuf::from(raw))
    }
}

/// Resolves the host state directory from an explicit CLI override, a policy's
/// `audit.state_dir`, or the XDG / `$HOME` default.
pub fn resolve_state_dir(
    cli_override: Option<&Path>,
    policy_state_dir: Option<&str>,
) -> Result<PathBuf, StateError> {
    if let Some(path) = cli_override {
        return Ok(path.to_path_buf());
    }
    if let Some(configured) = policy_state_dir {
        if configured == DEFAULT_STATE_DIR_TEMPLATE
            && let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("bulkhead"));
        }
        return expand_home_path(configured).map_err(StateError::PathResolution);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("bulkhead"));
    }
    expand_home_path(DEFAULT_STATE_DIR_TEMPLATE).map_err(StateError::PathResolution)
}

/// Creates `<state_dir>/runs/<run_id>/` with mode `0700` (non-recursive on the
/// leaf directory so a pre-existing symlink or directory fails closed).
pub fn create_run_layout(state_dir: &Path, run_id: &RunId) -> Result<RunLayout, StateError> {
    ensure_dir_0700(state_dir)?;
    let runs_dir = state_dir.join("runs");
    ensure_dir_0700(&runs_dir)?;

    let run_dir = runs_dir.join(run_id.as_str());
    create_exclusive_dir_0700(&run_dir)?;

    Ok(RunLayout {
        state_dir: state_dir.to_path_buf(),
        policy_snapshot: run_dir.join("policy.snapshot.toml"),
        audit_log: run_dir.join("audit.jsonl"),
        summary_json: run_dir.join("summary.json"),
        run_dir,
    })
}

/// Writes `policy.snapshot.toml` with `.create_new(true)` and mode `0600`.
pub fn write_policy_snapshot(path: &Path, toml_bytes: &[u8]) -> Result<(), StateError> {
    let mut file = open_create_new_0600(path)?;
    file.write_all(toml_bytes)
        .map_err(|err| StateError::Io(format!("failed writing policy snapshot: {err}")))?;
    file.sync_data()
        .map_err(|err| StateError::Io(format!("failed syncing policy snapshot: {err}")))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

/// Atomically persists `summary.json` via `summary.json.tmp` + `sync_data()` +
/// `rename()` + parent directory `sync_all()` (RFC-006 §8.1).
pub fn write_summary_atomic(path: &Path, summary: &SessionSummary) -> Result<(), StateError> {
    let json = serde_json::to_vec_pretty(summary)
        .map_err(|err| StateError::Serde(format!("failed to serialize summary.json: {err}")))?;
    let tmp_path = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp_path);
    {
        let mut file = open_create_new_0600(&tmp_path)?;
        file.write_all(&json)
            .and_then(|()| file.write_all(b"\n"))
            .map_err(|err| StateError::Io(format!("failed writing summary.json.tmp: {err}")))?;
        file.sync_data()
            .map_err(|err| StateError::Io(format!("failed syncing summary.json.tmp: {err}")))?;
    }
    fs::rename(&tmp_path, path)
        .map_err(|err| StateError::Io(format!("failed renaming summary.json: {err}")))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

/// Atomically updates `<state_dir>/runs/latest` -> `<run_id>`.
pub fn update_latest_symlink(state_dir: &Path, run_id: &RunId) -> Result<(), StateError> {
    let runs_dir = state_dir.join("runs");
    let latest = runs_dir.join("latest");
    let tmp = runs_dir.join(format!(
        ".latest.tmp.{}.{}",
        std::process::id(),
        run_id.session_id()
    ));
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(run_id.as_str(), &tmp)
            .map_err(|err| StateError::Io(format!("failed creating latest symlink: {err}")))?;
    }
    fs::rename(&tmp, &latest)
        .map_err(|err| StateError::Io(format!("failed updating latest symlink: {err}")))?;
    sync_dir(&runs_dir)?;
    Ok(())
}

/// Resolves a CLI target (`latest`, `<run_id>`, run directory, or `.jsonl`
/// file) into the path to `audit.jsonl` and its optional sibling `summary.json`.
pub fn resolve_audit_target(
    target: &str,
    state_dir: &Path,
) -> Result<(PathBuf, Option<PathBuf>), StateError> {
    let candidate = Path::new(target);
    if candidate.is_file() {
        let sibling_summary = candidate
            .parent()
            .map(|p| p.join("summary.json"))
            .filter(|p| p.is_file());
        return Ok((candidate.to_path_buf(), sibling_summary));
    }
    if candidate.is_dir() {
        let audit = candidate.join("audit.jsonl");
        if audit.is_file() {
            let summary = candidate.join("summary.json");
            return Ok((audit, summary.is_file().then_some(summary)));
        }
    }
    let run_dir = resolve_run_dir(target, state_dir)?;
    let audit = run_dir.join("audit.jsonl");
    if !audit.is_file() {
        return Err(StateError::NotFound(format!(
            "audit log not found at '{}'",
            audit.display()
        )));
    }
    let summary = run_dir.join("summary.json");
    Ok((audit, summary.is_file().then_some(summary)))
}

/// Resolves a run target (`latest`, `<run_id>`, or existing run directory) to
/// its run directory path.
pub fn resolve_run_dir(target: &str, state_dir: &Path) -> Result<PathBuf, StateError> {
    let as_path = Path::new(target);
    if as_path.is_dir()
        && (as_path.join("summary.json").is_file() || as_path.join("audit.jsonl").is_file())
    {
        return Ok(as_path.to_path_buf());
    }
    let runs_dir = state_dir.join("runs");
    if target == "latest" {
        let latest = runs_dir.join("latest");
        let resolved = fs::canonicalize(&latest).map_err(|_| {
            StateError::NotFound(format!(
                "no latest run found under '{}'",
                runs_dir.display()
            ))
        })?;
        if resolved.is_dir() {
            return Ok(resolved);
        }
        return Err(StateError::NotFound(format!(
            "latest run target '{}' is not a directory",
            resolved.display()
        )));
    }
    let direct = runs_dir.join(target);
    if direct.is_dir() {
        return Ok(direct);
    }
    Err(StateError::NotFound(format!(
        "run '{target}' not found under '{}'",
        runs_dir.display()
    )))
}

/// Lists all concrete run directories under `<state_dir>/runs/` (skipping the
/// `latest` symlink and hidden temp entries), sorted deterministically by name.
pub fn list_run_dirs(state_dir: &Path) -> Result<Vec<PathBuf>, StateError> {
    let runs_dir = state_dir.join("runs");
    if !runs_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(&runs_dir).map_err(|err| {
        StateError::Io(format!(
            "failed to read runs directory '{}': {err}",
            runs_dir.display()
        ))
    })?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| StateError::Io(err.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "latest" || name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn ensure_dir_0700(dir: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StateError::Io(format!(
                    "'{}' must be a real directory (not a symlink)",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|err| {
                StateError::Io(format!(
                    "failed to create directory '{}': {err}",
                    dir.display()
                ))
            })
        }
        Err(err) => Err(StateError::Io(format!(
            "failed to stat '{}': {err}",
            dir.display()
        ))),
    }
}

fn create_exclusive_dir_0700(dir: &Path) -> Result<(), StateError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        StateError::Io(format!(
            "failed to create exclusive run directory '{}': {err}",
            dir.display()
        ))
    })
}

fn open_create_new_0600(path: &Path) -> Result<File, StateError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|err| StateError::Io(format!("failed creating file '{}': {err}", path.display())))
}

fn sync_dir(dir: &Path) -> Result<(), StateError> {
    let file = File::open(dir).map_err(|err| {
        StateError::Io(format!(
            "failed opening directory '{}' for sync: {err}",
            dir.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        StateError::Io(format!(
            "failed syncing directory '{}': {err}",
            dir.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_compact_timestamp_matches_known_dates() {
        assert_eq!(format_utc_compact_from_secs(0), "19700101T000000Z");
        // 2026-12-27T03:03:45Z
        assert_eq!(
            format_utc_compact_from_secs(1_798_340_625),
            "20261227T030345Z"
        );
        // Leap day 2024-02-29T23:59:59Z
        assert_eq!(
            format_utc_compact_from_secs(1_709_251_199),
            "20240229T235959Z"
        );
    }
}
