//! Low-level audit persistence backend and hardened exclusive-create file
//! implementation (RFC-004 §6.1–6.2, RFC-006 §8.1).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bulkhead_core::AuditError;

/// Low-level persistence backend driven by [`crate::JsonlAuditSink`]'s
/// serialized writer thread.
///
/// Production sinks use [`FileAuditBackend`]; custom implementations enable
/// deterministic fault injection (`EIO`/`ENOSPC`, write stalls) and
/// durability-barrier accounting in tests.
pub trait AuditWriterBackend: Send + 'static {
    /// Writes all bytes of a single framed JSONL audit record (including
    /// trailing `\n`).
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Flushes userspace buffers into the OS page cache
    /// (`Durability::PageCache`).
    fn flush(&mut self) -> io::Result<()>;

    /// Executes an explicit disk durability barrier (`File::sync_data()`:
    /// `fdatasync()` on Linux, `fcntl(F_FULLFSYNC)` on macOS) for
    /// `Durability::DiskBarrier` records and graceful shutdown.
    fn sync_data(&mut self) -> io::Result<()>;
}

/// Append-only local filesystem backend opened with `.create_new(true)`
/// (`O_CREAT | O_EXCL | O_APPEND`, mode `0600` on Unix) followed by a one-time
/// parent-directory `sync_all()` barrier.
#[derive(Debug)]
pub struct FileAuditBackend {
    path: PathBuf,
    file: File,
}

impl FileAuditBackend {
    /// Exclusively creates a new append-only audit log file at `path` and syncs
    /// the parent directory entry to disk.
    ///
    /// Fails closed with [`AuditError::IoFailed`] if `path` already exists
    /// (including as a regular file, directory, or pre-created valid or
    /// dangling symlink), if permissions cannot be applied, or if the parent
    /// directory cannot be synced.
    pub fn create_new(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        let mut opts = OpenOptions::new();
        opts.write(true).append(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let file = opts.open(&path).map_err(|err| {
            AuditError::IoFailed(format!(
                "failed to exclusively create audit log '{}': {err}",
                path.display()
            ))
        })?;

        if let Err(err) = sync_parent_dir(&path) {
            // Best-effort cleanup of the empty file we just created so a failed
            // open does not leave an orphan 0-byte file blocking retry.
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(AuditError::IoFailed(format!(
                "failed to sync parent directory for audit log '{}': {err}",
                path.display()
            )));
        }

        Ok(Self { path, file })
    }

    /// Returns the path of the underlying audit log file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditWriterBackend for FileAuditBackend {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    fn sync_data(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let dir = File::open(parent)?;
    dir.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}
