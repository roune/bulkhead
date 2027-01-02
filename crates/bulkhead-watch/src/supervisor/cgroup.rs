//! Linux cgroup v2 enrolment and `cgroup.kill` teardown
//! (`docs/ARCHITECTURE.md` §6.3).

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bulkhead_core::RuntimeError;

/// A dedicated, caller-created cgroup v2 directory for one supervised session.
///
/// Unlike a process group, membership survives `setsid()` and `setpgid()`, and
/// `cgroup.kill` is atomic with respect to concurrent forks. The sandbox must
/// deny writes to cgroupfs, or a process running as the cgroup's owner could
/// move itself to a sibling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupV2 {
    dir: PathBuf,
}

impl CgroupV2 {
    /// Validates an existing, empty cgroup v2 directory.
    ///
    /// Fails closed if the host is not Linux, if the kernel lacks `cgroup.kill`
    /// (added in 5.14; the root cgroup never has it), or if the cgroup already
    /// has members, since teardown would kill them too.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        if !cfg!(target_os = "linux") {
            return Err(RuntimeError::Unsupported(
                "cgroup v2 supervision requires Linux".to_owned(),
            ));
        }
        Self::open_dir(dir.as_ref())
    }

    /// Platform-independent part of [`CgroupV2::open`].
    fn open_dir(dir: &Path) -> Result<Self, RuntimeError> {
        let dir = dir.canonicalize().map_err(|err| {
            RuntimeError::InvalidSpec(format!("cgroup '{}' not usable: {err}", dir.display()))
        })?;
        for required in ["cgroup.procs", "cgroup.events", "cgroup.kill"] {
            if !dir.join(required).is_file() {
                return Err(RuntimeError::Unsupported(format!(
                    "cgroup '{}' has no {required}",
                    dir.display()
                )));
            }
        }
        let cgroup = Self { dir };
        cgroup.require_empty()?;
        Ok(cgroup)
    }

    /// Returns the canonical cgroup directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Fails unless neither this cgroup nor any descendant has live members.
    pub(crate) fn require_empty(&self) -> Result<(), RuntimeError> {
        match self.is_populated() {
            Ok(false) => Ok(()),
            Ok(true) => Err(RuntimeError::InvalidSpec(format!(
                "cgroup '{}' already has members",
                self.dir.display()
            ))),
            Err(err) => Err(RuntimeError::InvalidSpec(format!(
                "cannot read cgroup '{}': {err}",
                self.dir.display()
            ))),
        }
    }

    /// Kills every process in this cgroup and its descendants.
    pub(crate) fn kill(&self) -> io::Result<()> {
        // No `create`: a missing file must be an error, not a new regular file.
        OpenOptions::new()
            .write(true)
            .open(self.dir.join("cgroup.kill"))?
            .write_all(b"1")
    }

    /// Whether this cgroup or any descendant has live members.
    pub(crate) fn is_populated(&self) -> io::Result<bool> {
        let events = std::fs::read_to_string(self.dir.join("cgroup.events"))?;
        events
            .lines()
            .find_map(|line| line.strip_prefix("populated "))
            .map(|value| value.trim() != "0")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no 'populated' key"))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::CgroupV2;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    /// Regular directory laid out like a cgroup, so the file protocol can be
    /// checked on any host.
    pub(crate) struct FakeCgroup(pub(crate) PathBuf);

    impl FakeCgroup {
        pub(crate) fn new(events: &str) -> Self {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("bulkhead-fake-cgroup-{}-{seq}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cgroup.procs"), "").unwrap();
            std::fs::write(dir.join("cgroup.kill"), "").unwrap();
            std::fs::write(dir.join("cgroup.events"), events).unwrap();
            Self(dir)
        }

        pub(crate) fn open(&self) -> CgroupV2 {
            CgroupV2::open_dir(&self.0).unwrap()
        }

        pub(crate) fn read(&self, file: &str) -> String {
            std::fs::read_to_string(self.0.join(file)).unwrap()
        }
    }

    impl Drop for FakeCgroup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeCgroup;
    use super::*;

    #[test]
    fn kill_writes_one_to_cgroup_kill() {
        let fake = FakeCgroup::new("populated 0\nfrozen 0\n");
        fake.open().kill().unwrap();
        assert_eq!(fake.read("cgroup.kill"), "1");
    }

    #[test]
    fn rejects_populated_cgroup() {
        let fake = FakeCgroup::new("populated 1\nfrozen 0\n");
        assert!(matches!(
            CgroupV2::open_dir(&fake.0),
            Err(RuntimeError::InvalidSpec(_))
        ));
    }

    #[test]
    fn rejects_unreadable_populated_state() {
        let fake = FakeCgroup::new("frozen 0\n");
        assert!(matches!(
            CgroupV2::open_dir(&fake.0),
            Err(RuntimeError::InvalidSpec(_))
        ));
    }

    #[test]
    fn rejects_kernel_without_cgroup_kill_and_never_creates_it() {
        let fake = FakeCgroup::new("populated 0\n");
        let cgroup = fake.open();
        std::fs::remove_file(fake.0.join("cgroup.kill")).unwrap();
        assert!(matches!(
            CgroupV2::open_dir(&fake.0),
            Err(RuntimeError::Unsupported(_))
        ));
        assert!(cgroup.kill().is_err());
        assert!(!fake.0.join("cgroup.kill").exists());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn open_is_unsupported_off_linux() {
        let fake = FakeCgroup::new("populated 0\n");
        assert!(matches!(
            CgroupV2::open(&fake.0),
            Err(RuntimeError::Unsupported(_))
        ));
    }
}
