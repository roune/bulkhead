//! Process-group child with race-free signalling and reaping
//! (`docs/ARCHITECTURE.md` §6.3).
//!
//! # PID reuse
//!
//! A PID (and the process-group ID equal to it) stays reserved until the
//! process is reaped. One reaper thread therefore owns reaping, and waits with
//! `WNOWAIT` so it can sweep the group while the exited leader still pins the
//! ID. Other threads only signal under the state lock and only while the leader
//! is unreaped.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use bulkhead_core::{BoxFuture, RuntimeError, SandboxExit, SandboxHandle};
use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, test_kill_process_group,
    waitid,
};
use tokio::sync::watch;

use crate::supervisor::cgroup::CgroupV2;

/// Pause between polls while a killed tree finishes exiting.
const POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Bound on waiting for a killed tree to disappear before reporting survivors.
const TREE_EXIT_DEADLINE: Duration = Duration::from_millis(500);

/// Length of each burst of kill rounds once survivors have been reported.
const LATE_SWEEP: Duration = Duration::from_millis(100);

/// Longest pause between those bursts.
const LATE_SWEEP_MAX_PAUSE: Duration = Duration::from_secs(1);

/// Joins the cgroup before `exec`, so the program cannot fork outside it.
/// Doing this from the parent would leave a window after `spawn`, and doing it
/// in `pre_exec` needs `unsafe`. `126` maps to `RuntimeError`.
const CGROUP_EXEC_SHIM: &str = r#"echo 0 > "$1/cgroup.procs" || exit 126; shift; exec "$@""#;

/// Failure to start the sandboxed program.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct LaunchError {
    /// Underlying failure.
    pub error: RuntimeError,
    /// POSIX `126` (not executable) or `127` (not found), when known.
    pub exit_code: Option<i32>,
}

impl From<RuntimeError> for LaunchError {
    fn from(error: RuntimeError) -> Self {
        Self {
            error,
            exit_code: None,
        }
    }
}

/// Command to run as the leader of its own process group.
///
/// Starts with an empty environment and a null stdin. Stdout and stderr are
/// inherited unless redirected, and the child stays in the caller's terminal
/// session, so blocking access to `/dev/tty` is up to the sandbox.
#[derive(Debug)]
pub struct ChildCommand {
    command: Command,
    cgroup: Option<CgroupV2>,
}

impl ChildCommand {
    /// Creates a command supervised through its process group alone.
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self::build(Command::new(program), None)
    }

    /// Creates a command that also joins `cgroup` before running `program`.
    ///
    /// A `/bin/sh` shim does the joining, and may add variables of its own to
    /// the environment, such as `PWD`.
    #[must_use]
    pub fn in_cgroup(program: impl AsRef<OsStr>, cgroup: CgroupV2) -> Self {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", CGROUP_EXEC_SHIM, "sh"])
            .arg(cgroup.path())
            .arg(program);
        Self::build(command, Some(cgroup))
    }

    fn build(mut command: Command, cgroup: Option<CgroupV2>) -> Self {
        command.env_clear().stdin(Stdio::null());
        Self { command, cgroup }
    }

    /// Returns the underlying command for adding arguments, environment,
    /// working directory, and stdio. The process group is set at spawn.
    ///
    /// Do not use [`Stdio::piped`]: [`SupervisedChild`] does not expose the
    /// pipes, so a child that fills one blocks until it is killed. Pass a file
    /// or the write end of a pipe you read yourself.
    pub fn command_mut(&mut self) -> &mut Command {
        &mut self.command
    }

    /// Spawns the command and its reaper thread.
    pub fn spawn(self) -> Result<SupervisedChild, LaunchError> {
        self.spawn_with(TREE_EXIT_DEADLINE)
    }

    fn spawn_with(mut self, exit_deadline: Duration) -> Result<SupervisedChild, LaunchError> {
        if let Some(cgroup) = &self.cgroup {
            cgroup.require_empty()?;
        }

        // Start the reaper first: if that fails there is no child to clean up.
        let (child_tx, child_rx) = mpsc::channel::<(Child, Arc<Shared>)>();
        let (exit_tx, exit_rx) = watch::channel(None);
        thread::Builder::new()
            .name("bulkhead-reaper".to_owned())
            .spawn(move || {
                let Ok((child, shared)) = child_rx.recv() else {
                    return;
                };
                // Only the first outcome counts, so that `wait` is repeatable.
                let publish = |exit| {
                    exit_tx.send_if_modified(|slot| {
                        let first = slot.is_none();
                        if first {
                            *slot = Some(exit);
                        }
                        first
                    });
                };
                let exit = shared.reap(child, exit_deadline, |err| publish(Err(err)));
                publish(exit);
            })
            .map_err(|err| {
                RuntimeError::LaunchFailed(format!("cannot start reaper thread: {err}"))
            })?;

        let child = self
            .command
            .process_group(0)
            .spawn()
            .map_err(|err| launch_error(&self.command, &err))?;
        let shared = Arc::new(Shared {
            pid: Pid::from_child(&child),
            cgroup: self.cgroup,
            leader_exited: Mutex::new(false),
        });
        let handle = SupervisedChild {
            shared: Arc::clone(&shared),
            exit_rx,
        };
        child_tx.send((child, shared)).map_err(|_| {
            // `handle` drops here and kills the group.
            RuntimeError::LaunchFailed("reaper thread exited early".to_owned())
        })?;
        Ok(handle)
    }
}

fn launch_error(command: &Command, err: &io::Error) -> LaunchError {
    // A missing working directory also reports `NotFound`.
    let cwd_ok = command.get_current_dir().is_none_or(Path::is_dir);
    LaunchError {
        error: RuntimeError::LaunchFailed(format!("cannot spawn sandboxed program: {err}")),
        exit_code: match err.kind() {
            io::ErrorKind::NotFound if cwd_ok => Some(127),
            io::ErrorKind::PermissionDenied if cwd_ok => Some(126),
            _ => None,
        },
    }
}

struct Shared {
    pid: Pid,
    cgroup: Option<CgroupV2>,
    /// Set by the reaper before it reaps. While `false`, `pid` cannot have been
    /// recycled; once `true`, only the reaper thread may signal.
    leader_exited: Mutex<bool>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.leader_exited
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends `SIGKILL` to the whole tree unless the reaper has taken over.
    fn kill(&self) -> Result<(), RuntimeError> {
        let leader_exited = self.lock();
        if *leader_exited {
            return Ok(());
        }
        let cgroup = self.cgroup.as_ref().map_or(Ok(()), CgroupV2::kill);
        let group = ignore_gone(kill_process_group(self.pid, Signal::KILL));
        // The leader can move itself into a child's group, so target it too.
        let leader = ignore_gone(kill_process(self.pid, Signal::KILL));
        drop(leader_exited);

        // macOS answers `EPERM` for a group whose members are all exiting or
        // zombies. Members that really cannot be signalled outlive the leader,
        // and the reaper reports them as survivors.
        let group_ok = matches!(group, Ok(()) | Err(Errno::PERM));
        if cgroup.is_ok() && group_ok && leader.is_ok() {
            return Ok(());
        }
        Err(RuntimeError::TerminationFailed(format!(
            "SIGKILL for pid {}: cgroup={cgroup:?} group={group:?} leader={leader:?}",
            self.pid
        )))
    }

    /// Waits for the leader, kills what it left behind, then reaps it.
    ///
    /// Returns only once no live member of the tree remains, or reports the
    /// survivors as an error. If killing them takes longer than
    /// `exit_deadline`, it calls `on_overrun` and carries on.
    fn reap(
        &self,
        mut child: Child,
        exit_deadline: Duration,
        on_overrun: impl FnOnce(RuntimeError),
    ) -> Result<SandboxExit, RuntimeError> {
        loop {
            match waitid(
                WaitId::Pid(self.pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            ) {
                Ok(_) => break,
                Err(Errno::INTR) => {}
                Err(err) => {
                    // `ECHILD`: something else in this process reaped the child,
                    // so the PID may already belong to a stranger.
                    if err != Errno::CHILD {
                        let _ = self.kill();
                    }
                    *self.lock() = true;
                    if let Some(cgroup) = &self.cgroup {
                        let _ = cgroup.kill();
                    }
                    return Err(RuntimeError::WaitFailed(format!(
                        "waitid on pid {}: {err}",
                        self.pid
                    )));
                }
            }
        }
        *self.lock() = true;

        self.sweep(exit_deadline, on_overrun);
        let status = child
            .wait()
            .map_err(|err| RuntimeError::WaitFailed(format!("reaping pid {}: {err}", self.pid)))?;

        let deadline = Instant::now() + exit_deadline;
        while self.has_live_members() {
            if Instant::now() >= deadline {
                return Err(self.survivors());
            }
            thread::sleep(POLL_INTERVAL);
        }
        Ok(SandboxExit {
            exit_code: status.code(),
            signal: status.signal(),
        })
    }

    /// Kills remaining members while the unreaped leader still pins the group
    /// ID. Errors show up as survivors in [`Shared::has_live_members`].
    ///
    /// Giving up would mean reaping the leader, after which nothing may signal
    /// the group again. So once `exit_deadline` has passed, this reports the
    /// survivors through `on_overrun` but keeps killing until none are left.
    fn sweep(&self, exit_deadline: Duration, on_overrun: impl FnOnce(RuntimeError)) {
        if let Some(cgroup) = &self.cgroup {
            let _ = cgroup.kill();
        }
        // On Linux one call suffices: `fork` restarts when a signal is pending,
        // so no child can slip past, and the zombie leader makes every call
        // succeed. macOS gives no such guarantee but skips zombies, so repeat
        // until nothing is left to signal.
        repeat_until_done(
            || kill_process_group(self.pid, Signal::KILL).is_err() || cfg!(target_os = "linux"),
            exit_deadline,
            || on_overrun(self.survivors()),
        );
    }

    fn survivors(&self) -> RuntimeError {
        RuntimeError::TerminationFailed(format!(
            "members of process group {} survived SIGKILL",
            self.pid
        ))
    }

    /// Checks for survivors after the leader was reaped. Uses only signal `0`,
    /// which is harmless even if the ID has been recycled.
    fn has_live_members(&self) -> bool {
        let in_cgroup = self
            .cgroup
            .as_ref()
            .is_some_and(|cgroup| cgroup.is_populated().unwrap_or(true));
        in_cgroup || group_has_live_members(self.pid)
    }
}

/// Calls `kill_round` until it returns `true`. Calls `on_overrun` once if that
/// takes longer than `limit`, and then carries on.
fn repeat_until_done(
    mut kill_round: impl FnMut() -> bool,
    limit: Duration,
    on_overrun: impl FnOnce(),
) {
    // Does not sleep between rounds: a fork bomb would regrow in the meantime.
    let mut done_within = |limit| {
        let deadline = Instant::now() + limit;
        while !kill_round() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::yield_now();
        }
        true
    };
    if done_within(limit) {
        return;
    }
    on_overrun();
    // Pausing between bursts keeps a process that is stuck in the kernel from
    // costing a whole core for as long as it exists.
    let mut pause = POLL_INTERVAL;
    while !done_within(LATE_SWEEP) {
        thread::sleep(pause);
        pause = (pause * 2).min(LATE_SWEEP_MAX_PAUSE);
    }
}

/// Checks a group led by another adapter's root process. Sends no signal.
pub(crate) fn pid_group_has_live_members(pid: u32) -> bool {
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .is_some_and(group_has_live_members)
}

fn group_has_live_members(pgid: Pid) -> bool {
    let exists = || test_kill_process_group(pgid) != Err(Errno::SRCH);
    if !exists() {
        return false;
    }
    // Orphans stay in the group as zombies until init reaps them, and a minimal
    // container's init may never do so.
    #[cfg(target_os = "linux")]
    {
        // Seeing no member proves nothing: `hidepid` conceals other users'.
        proc_group_has_live_members(pgid).unwrap_or_else(exists)
    }
    // macOS cannot tell those zombies from members owned by another user: both
    // give `EPERM`. Report survivors rather than claim an unproven kill.
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Scans `/proc` for members of the group: `None` if it shows none at all.
#[cfg(target_os = "linux")]
fn proc_group_has_live_members(pgid: Pid) -> Option<bool> {
    let pgid = pgid.as_raw_nonzero().get().to_string();
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            name.as_encoded_bytes().iter().all(u8::is_ascii_digit)
        })
        .filter_map(|entry| std::fs::read(entry.path().join("stat")).ok())
        .filter_map(|stat| stat_is_live_member(&String::from_utf8_lossy(&stat), &pgid))
        .max()
}

/// Parses `/proc/<pid>/stat`: `pid (comm) state ppid pgrp ... num_threads ...`.
/// `None` if the process is not in the group.
#[cfg(any(target_os = "linux", test))]
fn stat_is_live_member(stat: &str, pgid: &str) -> Option<bool> {
    // `comm` is chosen by the process and may itself contain `) `.
    let (_, fields) = stat.rsplit_once(") ")?;
    let fields: Vec<&str> = fields.split(' ').collect();
    if fields.get(2) != Some(&pgid) {
        return None;
    }
    Some(match fields[0] {
        "X" => false,
        // A process whose main thread has exited shows `Z` while its other
        // threads keep running.
        "Z" => fields
            .get(17)
            .is_none_or(|threads| *threads != "1" && *threads != "0"),
        _ => true,
    })
}

fn ignore_gone(result: Result<(), Errno>) -> Result<(), Errno> {
    match result {
        Err(Errno::SRCH) => Ok(()),
        other => other,
    }
}

/// Running process tree started by [`ChildCommand::spawn`].
///
/// [`SandboxHandle::wait`] resolves only after the leader is reaped and no live
/// member of its group (or cgroup) remains. Members left behind by a leader
/// that exits by itself are killed. Dropping the handle kills the tree.
///
/// If members are still alive about half a second after the leader's exit, `wait`
/// returns an error. On macOS, killing them then goes on in the background for
/// as long as this process lives.
///
/// Without a cgroup, a descendant that leaves the group with `setsid()` or
/// `setpgid()` is not tracked (`OQ-01`).
pub struct SupervisedChild {
    shared: Arc<Shared>,
    exit_rx: watch::Receiver<Option<Result<SandboxExit, RuntimeError>>>,
}

impl fmt::Debug for SupervisedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedChild")
            .field("pid", &self.shared.pid)
            .field("cgroup", &self.shared.cgroup)
            .finish_non_exhaustive()
    }
}

impl SandboxHandle for SupervisedChild {
    fn pid(&self) -> Option<u32> {
        u32::try_from(self.shared.pid.as_raw_nonzero().get()).ok()
    }

    fn kill(&self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async move { self.shared.kill() })
    }

    fn wait(&self) -> BoxFuture<'_, Result<SandboxExit, RuntimeError>> {
        let mut exit_rx = self.exit_rx.clone();
        Box::pin(async move {
            match exit_rx.wait_for(Option::is_some).await {
                Ok(exit) => exit.clone().unwrap_or_else(|| Err(reaper_lost())),
                Err(_) => Err(reaper_lost()),
            }
        })
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        let _ = self.shared.kill();
    }
}

fn reaper_lost() -> RuntimeError {
    RuntimeError::WaitFailed("reaper thread ended without a status".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::cgroup::testing::FakeCgroup;

    #[tokio::test]
    async fn cgroup_child_enrols_itself_then_runs_the_program() {
        let fake = FakeCgroup::new("populated 0\n");
        let out = fake.0.join("out");
        let mut child = ChildCommand::in_cgroup("/bin/sh", fake.open());
        // `$1` in the script proves the shim forwards arguments unchanged.
        child
            .command_mut()
            .args(["-c", r#"cat "$1/cgroup.procs" > "$2"; exit 9"#, "sh"])
            .arg(&fake.0)
            .arg(&out)
            .env("PATH", "/usr/bin:/bin");
        let exit = child.spawn().unwrap().wait().await.unwrap();
        assert_eq!(exit.exit_code, Some(9));
        // Already enrolled when the program started.
        assert_eq!(std::fs::read_to_string(out).unwrap(), "0\n");
        // The exit sweep goes through `cgroup.kill` as well.
        assert_eq!(fake.read("cgroup.kill"), "1");
    }

    #[tokio::test]
    async fn failed_enrolment_does_not_run_the_program() {
        let fake = FakeCgroup::new("populated 0\n");
        let cgroup = fake.open();
        std::fs::remove_file(fake.0.join("cgroup.procs")).unwrap();
        std::fs::create_dir(fake.0.join("cgroup.procs")).unwrap();
        let mut child = ChildCommand::in_cgroup("/usr/bin/touch", cgroup);
        child
            .command_mut()
            .arg(fake.0.join("ran"))
            .stderr(Stdio::null());
        let exit = child.spawn().unwrap().wait().await.unwrap();
        assert_ne!(exit.exit_code, Some(0));
        assert!(!fake.0.join("ran").exists());
    }

    #[tokio::test]
    async fn members_left_in_the_cgroup_are_reported_as_survivors() {
        let fake = FakeCgroup::new("populated 0\n");
        let mut child = ChildCommand::in_cgroup("/bin/sleep", fake.open());
        child.command_mut().arg("300");
        let handle = child.spawn().unwrap();
        std::fs::write(fake.0.join("cgroup.events"), "populated 1\n").unwrap();
        handle.kill().await.unwrap();
        assert!(matches!(
            handle.wait().await,
            Err(RuntimeError::TerminationFailed(_))
        ));
    }

    #[test]
    fn stat_distinguishes_dead_processes_from_exited_main_threads() {
        let stat = |comm: &str, state: &str, pgid: u32, threads: u32| {
            format!("7 ({comm}) {state} 1 {pgid} 42 0 -1 4 0 0 0 0 0 0 0 0 20 0 {threads} 0 99")
        };
        for (line, live) in [
            (stat("sleep", "S", 42, 1), Some(true)),
            (stat("sleep", "Z", 42, 1), Some(false)),
            (stat("sleep", "X", 42, 0), Some(false)),
            (stat("worker", "Z", 42, 2), Some(true)),
            (stat("a) Z 1 9", "R", 42, 1), Some(true)),
            (stat("sleep", "S", 43, 1), None),
        ] {
            assert_eq!(stat_is_live_member(&line, "42"), live, "{line}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_stat_has_the_expected_layout() {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let fields: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        // Threads come and go while tests run, so only check plausibility.
        assert!(status.contains("Threads:"));
        assert!(fields[17].parse::<u32>().unwrap() >= 2);
        assert_eq!(stat_is_live_member(&stat, fields[2]), Some(true));
        // No such group: pid_max is at most 2^22.
        let absent = Pid::from_raw(i32::MAX).unwrap();
        assert_eq!(proc_group_has_live_members(absent), None);
    }

    #[tokio::test]
    async fn kill_after_exit_is_a_no_op_and_wait_is_repeatable() {
        let child = ChildCommand::new("/usr/bin/true").spawn().unwrap();
        let first = child.wait().await.unwrap();
        child.kill().await.unwrap();
        assert_eq!(child.wait().await.unwrap(), first);
        assert_eq!(first.exit_code, Some(0));
        assert!(*child.shared.lock());
    }

    /// macOS refuses to signal a group that is already on its way out. That is
    /// not a failed kill.
    #[tokio::test]
    async fn repeated_kills_succeed_while_the_tree_is_exiting() {
        for _ in 0..50 {
            let mut command = ChildCommand::new("/bin/sleep");
            command.command_mut().arg("300");
            let child = command.spawn().unwrap();
            while child.exit_rx.borrow().is_none() {
                child.kill().await.unwrap();
            }
            assert_eq!(child.wait().await.unwrap().signal, Some(9));
        }
    }

    fn count_lines(program: &str, args: &[&str], keep: impl Fn(&str) -> bool) -> usize {
        let out = Command::new(program).args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines().filter(|line| keep(line.trim())).count()
    }

    fn live_members(pgid: u32) -> usize {
        count_lines("ps", &["-A", "-o", "pgid=,stat="], |line| {
            line.split_once(char::is_whitespace)
                .is_some_and(|(group, stat)| {
                    group.parse() == Ok(pgid) && !stat.trim_start().starts_with(['Z', 'X'])
                })
        })
    }

    #[test]
    fn kill_rounds_go_on_after_the_overrun_is_reported() {
        let rounds = std::cell::Cell::new(0);
        let mut reported_after = Vec::new();
        repeat_until_done(
            || {
                rounds.set(rounds.get() + 1);
                rounds.get() == 50
            },
            Duration::ZERO,
            || reported_after.push(rounds.get()),
        );
        assert_eq!(reported_after, [1]);
        assert_eq!(rounds.get(), 50);
    }

    /// Whether a pause lets a fork bomb survive is a matter of luck, so look for
    /// the pause itself. The shortest gap does not depend on the machine's load.
    #[test]
    fn kill_rounds_follow_each_other_without_a_pause() {
        let mut rounds = Vec::new();
        repeat_until_done(
            || {
                rounds.push(Instant::now());
                rounds.len() == 200
            },
            Duration::from_secs(60),
            || panic!("overrun"),
        );
        let shortest = rounds.windows(2).map(|pair| pair[1] - pair[0]).min();
        assert!(shortest.unwrap() < POLL_INTERVAL / 4, "{shortest:?}");
    }

    /// Every process in the tree keeps forking, so whatever escapes one round of
    /// kills multiplies. If only the leader dies, the reaper faces the bomb at
    /// full strength. With a deadline of zero it then has to report survivors on
    /// macOS, and go on to kill them.
    #[tokio::test]
    async fn a_fork_bomb_is_wiped_out() {
        // The bomb holds itself to about 100 processes above the current count,
        // and expires. The kernel does not apply that limit to root.
        const BOMB: &str = r#"
            ulimit -u "$1" || exit 99
            exec perl -e '
                $SIG{CHLD} = $SIG{HUP} = "IGNORE";
                my $end = time + 10;
                fork while time < $end;
            '
        "#;
        let uid = rustix::process::geteuid();
        if uid.is_root() {
            eprintln!("skipped: cannot limit a fork bomb run by root");
            return;
        }
        let uid = uid.as_raw().to_string();
        // Linux counts threads towards the limit.
        let threads: &[&str] = if cfg!(target_os = "linux") {
            &["-L"]
        } else {
            &[]
        };
        for (deadline, whole_group) in [
            (TREE_EXIT_DEADLINE, true),
            (TREE_EXIT_DEADLINE, false),
            (Duration::ZERO, false),
        ] {
            let current = count_lines(
                "ps",
                &[threads, &["-U", &uid, "-o", "pid="]].concat(),
                |_| true,
            );
            let mut command = ChildCommand::new("/bin/bash");
            command
                .command_mut()
                .args(["-c", BOMB, "bash", &(current + 100).to_string()])
                .env("PATH", "/usr/bin:/bin");
            let bomb = command.spawn_with(deadline).unwrap();
            let pgid = bomb.pid().unwrap();
            let started = Instant::now();
            while live_members(pgid) < 40 {
                assert!(started.elapsed() < Duration::from_secs(3), "no fork bomb");
            }

            if whole_group {
                bomb.kill().await.unwrap();
            } else {
                kill_process(bomb.shared.pid, Signal::KILL).unwrap();
            }
            let exit = bomb.wait().await;
            if let Err(err) = &exit {
                assert!(matches!(err, RuntimeError::TerminationFailed(_)), "{err}");
                // Well before the bomb would expire by itself.
                let reported = Instant::now();
                while live_members(pgid) > 0 {
                    assert!(
                        reported.elapsed() < Duration::from_secs(5),
                        "the bomb outlived the kill"
                    );
                }
            }
            assert_eq!(live_members(pgid), 0, "{exit:?}");
            assert!(exit.is_err() || cfg!(target_os = "linux") || !deadline.is_zero());
            assert_eq!(bomb.wait().await, exit);
        }
    }

    /// Once the leader is reaped its ID can belong to a stranger.
    #[tokio::test]
    async fn kill_after_exit_spares_a_process_that_got_the_same_id() {
        let mut command = ChildCommand::new("/bin/sleep");
        command.command_mut().arg("300");
        let stranger = command.spawn().unwrap();
        let exited = Shared {
            pid: stranger.shared.pid,
            cgroup: None,
            leader_exited: Mutex::new(true),
        };
        exited.kill().unwrap();
        let wait = tokio::time::timeout(Duration::from_millis(200), stranger.wait());
        assert!(wait.await.is_err(), "stranger was killed");
    }
}
