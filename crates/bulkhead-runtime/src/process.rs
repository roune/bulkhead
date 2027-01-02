//! Root process of a sandbox, with race-free signalling and reaping of its
//! process group (`docs/ARCHITECTURE.md` §6.3).
//!
//! A PID, and the process-group ID equal to it, stays reserved until the
//! process is reaped. One reaper thread therefore owns reaping. It waits with
//! `WNOWAIT`, so it can kill what the root left behind while the exited root
//! still reserves the ID. Other threads signal only under the state lock and
//! only before the reaper takes over.
//!
//! On macOS one signal to the group can miss members, so the reaper repeats it.
//! If members can still be signalled at the deadline, the reaper reports that,
//! but keeps killing and does not reap the root until none are left. On Linux
//! one signal reaches every member, and the reaper sends no more. Any that have
//! not exited by the deadline are reported after the root was reaped.
//!
//! This uses [`std::process::Child`] because `tokio::process::Child` reaps as
//! soon as it observes the exit.

use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use bulkhead_core::{RuntimeError, SandboxExit};
use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, test_kill_process_group,
    waitid,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// Pause between polls while killed processes finish exiting.
const POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Bound on the group disappearing after the root has exited.
const GROUP_EXIT_DEADLINE: Duration = Duration::from_secs(1);

/// Length of one unpaused burst of kills after the deadline.
const SWEEP_BURST: Duration = Duration::from_millis(100);

/// Longest pause between those bursts, so that a process stuck in the kernel
/// does not keep a core busy for good.
const MAX_SWEEP_PAUSE: Duration = Duration::from_secs(1);

/// Running root process. Dropping it kills the process group.
///
/// The root must lead its own process group, either from the start or by
/// calling `setsid()` before it forks. Descendants that move to another group
/// or session are not tracked (`OQ-01`).
#[derive(Debug)]
pub(crate) struct RootProcess {
    shared: Arc<Shared>,
    exit_rx: watch::Receiver<Option<Result<SandboxExit, RuntimeError>>>,
}

impl RootProcess {
    /// Spawns `command` and the thread that reaps it. Must be called within a
    /// Tokio runtime that has I/O enabled.
    pub(crate) fn spawn(command: &mut Command) -> Result<Self, RuntimeError> {
        Self::spawn_with_deadline(command, GROUP_EXIT_DEADLINE)
    }

    fn spawn_with_deadline(
        command: &mut Command,
        group_exit_deadline: Duration,
    ) -> Result<Self, RuntimeError> {
        // If this process inherited an ignored SIGCHLD, the kernel would reap
        // the root by itself and release its ID. Installing Tokio's handler,
        // which stays in place, prevents that.
        let _ = signal(SignalKind::child()).map_err(|err| {
            RuntimeError::LaunchFailed(format!("cannot install SIGCHLD handler: {err}"))
        })?;

        // Start the thread first: if that fails there is no child to clean up.
        let (child_tx, child_rx) = mpsc::channel::<(Child, Arc<Shared>)>();
        let (exit_tx, exit_rx) = watch::channel(None);
        thread::Builder::new()
            .name("bulkhead-reaper".to_owned())
            .spawn(move || {
                if let Ok((child, shared)) = child_rx.recv() {
                    shared.reap(child, group_exit_deadline, |exit| {
                        exit_tx.send_replace(Some(exit));
                    });
                }
            })
            .map_err(|err| {
                RuntimeError::LaunchFailed(format!("cannot start reaper thread: {err}"))
            })?;

        let child = command.spawn().map_err(|err| {
            RuntimeError::LaunchFailed(format!(
                "failed to spawn re-exec launcher '{}': {err}",
                command.get_program().to_string_lossy()
            ))
        })?;
        let shared = Arc::new(Shared {
            pid: Pid::from_child(&child),
            root_exited: Mutex::new(false),
        });
        let root = Self {
            shared: Arc::clone(&shared),
            exit_rx,
        };
        child_tx.send((child, shared)).map_err(|_| {
            // `root` drops here and kills the group.
            RuntimeError::LaunchFailed("reaper thread exited early".to_owned())
        })?;
        Ok(root)
    }

    pub(crate) fn pid(&self) -> u32 {
        self.shared.pid.as_raw_nonzero().get().unsigned_abs()
    }

    /// Runs `lookup` with the root's PID while that PID is guaranteed to belong
    /// to the root, or fails without running it if the root has exited.
    ///
    /// The reaper cannot free the PID until `lookup` returns, so keep it short.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn with_reserved_pid<T>(
        &self,
        lookup: impl FnOnce(u32) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let root_exited = self.shared.lock();
        if *root_exited {
            return Err(RuntimeError::LaunchFailed(format!(
                "sandbox root {} has already exited",
                self.shared.pid
            )));
        }
        lookup(self.pid())
    }

    /// Sends `SIGKILL` to the process group and the root. Does nothing once the
    /// root has exited, because the reaper then takes care of the group.
    pub(crate) fn kill(&self) -> Result<(), RuntimeError> {
        self.shared.kill()
    }

    /// Waits until the root is reaped and no live member of its process group
    /// remains. Fails if any member outlives the deadline. On macOS the reaper
    /// then goes on killing them, but the result stays. Repeatable and
    /// cancel-safe.
    pub(crate) async fn wait(&self) -> Result<SandboxExit, RuntimeError> {
        let mut exit_rx = self.exit_rx.clone();
        let exit = match exit_rx.wait_for(Option::is_some).await {
            Ok(exit) => exit.clone(),
            Err(_) => None,
        };
        exit.unwrap_or_else(|| {
            Err(RuntimeError::WaitFailed(
                "sandbox reaper thread ended without reporting a status".to_owned(),
            ))
        })
    }
}

#[cfg(test)]
impl RootProcess {
    /// A root that was reaped with `exit`, and whose ID now belongs to `pid`.
    pub(crate) fn reaped(pid: u32, exit: Result<SandboxExit, RuntimeError>) -> Self {
        Self {
            shared: Arc::new(Shared {
                pid: Pid::from_raw(pid.cast_signed()).unwrap(),
                root_exited: Mutex::new(true),
            }),
            exit_rx: watch::channel(Some(exit)).1,
        }
    }
}

impl Drop for RootProcess {
    fn drop(&mut self) {
        let _ = self.kill();
    }
}

#[derive(Debug)]
struct Shared {
    pid: Pid,
    /// Set by the reaper before it reaps. While `false`, `pid` cannot have been
    /// recycled; once `true`, only the reaper thread may signal.
    root_exited: Mutex<bool>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.root_exited
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn kill(&self) -> Result<(), RuntimeError> {
        let root_exited = self.lock();
        if *root_exited {
            return Ok(());
        }
        let group = kill_process_group(self.pid, Signal::KILL);
        // An interactive root leads no group until it has called `setsid()`.
        let root = kill_process(self.pid, Signal::KILL);

        // macOS answers `EPERM` for a group whose members are all exiting or
        // zombies. The root is normally a member, so if it can be signalled
        // that is the reason. Either way the reaper reports any survivors.
        let group_ok = matches!(group, Ok(()) | Err(Errno::SRCH | Errno::PERM));
        let root_ok = matches!(root, Ok(()) | Err(Errno::SRCH));
        if group_ok && root_ok {
            return Ok(());
        }
        Err(RuntimeError::TerminationFailed(format!(
            "SIGKILL failed for pid {} (group={group:?}, root={root:?})",
            self.pid
        )))
    }

    /// Waits for the root to exit, kills what it left behind, then reaps it.
    /// Calls `publish` exactly once, possibly before reaping.
    fn reap(
        &self,
        mut child: Child,
        group_exit_deadline: Duration,
        publish: impl FnOnce(Result<SandboxExit, RuntimeError>),
    ) {
        if let Err(err) = self.wait_for_exit() {
            return publish(Err(err));
        }
        *self.lock() = true;

        let deadline = Instant::now() + group_exit_deadline;
        let mut publish = Some(publish);
        // On Linux one round suffices: `fork` restarts when a signal is pending,
        // so no child can slip past, and the zombie root makes every call
        // succeed. macOS gives no such guarantee but skips zombies, so repeat
        // until nothing is left to signal.
        repeat_until_done(
            || kill_process_group(self.pid, Signal::KILL).is_err() || cfg!(target_os = "linux"),
            deadline,
            || {
                if let Some(publish) = publish.take() {
                    publish(Err(self.survivors()));
                }
            },
        );
        match publish {
            Some(publish) => publish(self.reap_swept(&mut child, deadline)),
            None => {
                let _ = child.wait();
            }
        }
    }

    /// Waits for the root to exit without reaping it.
    fn wait_for_exit(&self) -> Result<(), RuntimeError> {
        loop {
            match waitid(
                WaitId::Pid(self.pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            ) {
                Ok(_) => return Ok(()),
                Err(Errno::INTR) => {}
                Err(err) => {
                    // `ECHILD`: something else in this process reaped the root,
                    // so the ID may already belong to a stranger.
                    if err != Errno::CHILD {
                        let _ = self.kill();
                    }
                    *self.lock() = true;
                    return Err(RuntimeError::WaitFailed(format!(
                        "waiting for sandbox pid {} failed: {err}",
                        self.pid
                    )));
                }
            }
        }
    }

    /// Reaps the root, then waits until the killed members are gone too.
    fn reap_swept(
        &self,
        child: &mut Child,
        deadline: Instant,
    ) -> Result<SandboxExit, RuntimeError> {
        let status = child.wait().map_err(|err| {
            RuntimeError::WaitFailed(format!("reaping sandbox pid {} failed: {err}", self.pid))
        })?;
        while group_has_live_members(self.pid) {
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

    fn survivors(&self) -> RuntimeError {
        RuntimeError::TerminationFailed(format!(
            "members of sandbox process group {} survived SIGKILL",
            self.pid
        ))
    }
}

/// Calls `kill_round` until it returns `true`. If that has not happened by
/// `deadline`, calls `on_overrun` once, right away, and then carries on: giving
/// up would mean reaping the root, after which nothing may signal the group.
fn repeat_until_done(
    mut kill_round: impl FnMut() -> bool,
    deadline: Instant,
    on_overrun: impl FnOnce(),
) {
    // Does not pause between rounds: children of a fork bomb that missed one
    // signal would use the time to fork again.
    let mut done_by = |deadline| {
        while !kill_round() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::yield_now();
        }
        true
    };
    if done_by(deadline) {
        return;
    }
    on_overrun();
    let mut pause = POLL_INTERVAL;
    while !done_by(Instant::now() + SWEEP_BURST) {
        thread::sleep(pause);
        pause = (pause * 2).min(MAX_SWEEP_PAUSE);
    }
}

/// Checks for survivors after the root was reaped. Sends only signal `0`,
/// which is harmless even if the ID has been recycled.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    fn sleeper() -> Command {
        let mut command = Command::new("/bin/sleep");
        command.arg("300").stdin(Stdio::null()).process_group(0);
        command
    }

    fn is_running(pid: Pid) -> bool {
        rustix::process::test_kill_process(pid).is_ok()
    }

    /// Once the root is reaped its ID can belong to a stranger.
    #[tokio::test]
    async fn kill_after_exit_spares_a_process_that_got_the_same_id() {
        let stranger = RootProcess::spawn(&mut sleeper()).unwrap();
        let exited = Shared {
            pid: stranger.shared.pid,
            root_exited: Mutex::new(true),
        };
        exited.kill().unwrap();
        let wait = tokio::time::timeout(Duration::from_millis(200), stranger.wait());
        assert!(wait.await.is_err(), "stranger was killed");
    }

    #[tokio::test]
    async fn pid_lookup_runs_only_while_the_root_is_unreaped() {
        let root = RootProcess::spawn(&mut sleeper()).unwrap();
        assert_eq!(root.with_reserved_pid(Ok).unwrap(), root.pid());

        // A reap that becomes due during the lookup has to wait for it.
        root.with_reserved_pid(|pid| {
            kill_process(root.shared.pid, Signal::KILL).unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(is_running(root.shared.pid), "pid {pid} was freed");
            Ok(())
        })
        .unwrap();

        root.wait().await.unwrap();
        let refused = root.with_reserved_pid(|_| -> Result<(), _> { panic!("lookup ran") });
        assert!(matches!(refused, Err(RuntimeError::LaunchFailed(_))));
    }

    #[tokio::test]
    async fn kill_reaches_a_root_that_leads_no_group_yet() {
        let mut command = Command::new("/bin/sleep");
        command.arg("300").stdin(Stdio::null());
        let root = RootProcess::spawn(&mut command).unwrap();
        root.kill().unwrap();
        let exit = root.wait().await.unwrap();
        assert_eq!(exit.signal, Some(Signal::KILL.as_raw()));
    }

    #[tokio::test]
    async fn background_members_are_gone_when_the_root_exits_by_itself() {
        let mut command = Command::new("/bin/sh");
        command
            // Outlives the checks below, but not for long if one fails.
            .args(["-c", "trap '' HUP; sleep 10 & sleep 10 & exit 7"])
            .stdin(Stdio::null())
            .process_group(0);
        let root = RootProcess::spawn(&mut command).unwrap();
        let exit = root.wait().await.unwrap();
        assert_eq!(exit.exit_code, Some(7));
        assert!(!group_has_live_members(root.shared.pid));
        root.kill().unwrap();
        assert_eq!(root.wait().await.unwrap(), exit);
    }

    /// Lines that `ps` prints when asked only for `column` and that equal `value`.
    fn count_processes(args: &[&str], column: &str, value: u32) -> usize {
        let output = Command::new("ps")
            .args(args)
            .args(["-o", &format!("{column}=")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.trim().parse() == Ok(value))
            .count()
    }

    /// Fork bomb that keeps its process group full, so members that miss a
    /// signal have forked again by the time of the next one.
    ///
    /// It can raise the user's process count by about 100 at most, and does not
    /// start if that limit cannot be set. Every process exits after 10 seconds.
    fn fork_bomb() -> Command {
        // The limit counts threads on Linux. `dash` has no `ulimit -u`.
        let all = if cfg!(target_os = "linux") {
            "-eL"
        } else {
            "-A"
        };
        let user = rustix::process::getuid().as_raw();
        let limit = count_processes(&[all], "ruid", user) + 100;
        let mut command = Command::new("bash");
        command
            .args(["-c", r#"ulimit -u "$1" && exec perl -e "$2""#, "bash"])
            .arg(limit.to_string())
            .arg("$SIG{CHLD} = 'IGNORE'; my $end = time + 10; while (time < $end) { fork }")
            .stdin(Stdio::null())
            .process_group(0);
        command
    }

    /// A member stuck in the kernel can keep the rounds going for good, so the
    /// overrun must be reported before they end.
    #[test]
    fn kill_rounds_go_on_after_the_overrun_is_reported() {
        let rounds = std::cell::Cell::new(0);
        let mut reported_after = Vec::new();
        repeat_until_done(
            || {
                rounds.set(rounds.get() + 1);
                rounds.get() == 50
            },
            Instant::now(),
            || reported_after.push(rounds.get()),
        );
        assert_eq!(reported_after, [1]);
        assert_eq!(rounds.get(), 50);
    }

    /// Whether a pause lets a fork bomb survive is a matter of luck, so check
    /// for the pause itself. The shortest gap does not depend on machine load.
    #[test]
    fn kill_rounds_follow_each_other_without_a_pause() {
        let mut rounds = Vec::new();
        repeat_until_done(
            || {
                rounds.push(Instant::now());
                rounds.len() == 200
            },
            Instant::now() + Duration::from_secs(60),
            || panic!("overrun"),
        );
        let shortest = rounds.windows(2).map(|pair| pair[1] - pair[0]).min();
        assert!(shortest.unwrap() < POLL_INTERVAL / 4, "{shortest:?}");
    }

    #[tokio::test]
    async fn fork_bomb_is_gone_after_a_kill_whatever_the_deadline() {
        if rustix::process::getuid().is_root() {
            eprintln!("skipped: root is exempt from the process limit");
            return;
        }
        for deadline in [GROUP_EXIT_DEADLINE, Duration::ZERO].repeat(5) {
            let root = RootProcess::spawn_with_deadline(&mut fork_bomb(), deadline).unwrap();
            let pid = root.shared.pid;
            let started = Instant::now();
            while count_processes(&["-A"], "pgid", root.pid()) < 30 {
                assert!(started.elapsed() < Duration::from_secs(4), "no fork bomb");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            if deadline.is_zero() {
                // Leaves the whole group to the reaper, which then gets a single
                // attempt before its deadline.
                kill_process(pid, Signal::KILL).unwrap();
            } else {
                root.kill().unwrap();
            }
            let exit = root.wait().await;
            if deadline.is_zero() && cfg!(target_os = "macos") {
                assert!(
                    matches!(exit, Err(RuntimeError::TerminationFailed(_))),
                    "{exit:?}"
                );
            }
            if exit.is_err() {
                // The reaper keeps going. It has to win before the bomb expires.
                let end = Instant::now() + Duration::from_secs(4);
                while group_has_live_members(pid) && Instant::now() < end {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            assert!(
                !group_has_live_members(pid),
                "deadline {deadline:?}: group {pid} has members after {exit:?}"
            );
            // A late reap must not replace the published result.
            assert_eq!(root.wait().await, exit);
        }
    }

    /// Covers the moment when the root is exiting but cannot be waited for yet.
    #[tokio::test]
    async fn repeated_kills_succeed_while_the_root_is_exiting() {
        for _ in 0..50 {
            let root = RootProcess::spawn(&mut sleeper()).unwrap();
            while !*root.shared.lock() {
                root.kill().unwrap();
            }
            root.wait().await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_the_root_kills_and_reaps_it() {
        let root = RootProcess::spawn(&mut sleeper()).unwrap();
        let pid = root.shared.pid;
        drop(root);
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_running(pid) {
            assert!(Instant::now() < deadline, "pid {pid} still exists");
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// A zombie whose parent left the group and never reaps it. macOS cannot
    /// tell it from a live member, so this is the one survivor a test can make
    /// without privileges.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn members_past_the_deadline_are_an_error() {
        let mut command = Command::new("/usr/bin/perl");
        command
            .arg("-e")
            .arg(
                "$| = 1; pipe(R, W); if (!fork) { if (!fork) { close W; <R>; exit } \
                 setpgrp(0, 0); print W qq(\\n); close W; sleep 4; exit } \
                 close W; <R>; select(undef, undef, undef, 0.3)",
            )
            .stdin(Stdio::null())
            .process_group(0);
        let root = RootProcess::spawn(&mut command).unwrap();
        let first = root.wait().await;
        assert!(
            matches!(first, Err(RuntimeError::TerminationFailed(_))),
            "{first:?}"
        );
        assert_eq!(root.wait().await, first);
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
        // Test threads come and go, so only check plausibility.
        assert!(fields[17].parse::<u32>().unwrap() >= 2);
        assert_eq!(stat_is_live_member(&stat, fields[2]), Some(true));
        // No such group: pid_max is at most 2^22.
        let absent = Pid::from_raw(i32::MAX).unwrap();
        assert_eq!(proc_group_has_live_members(absent), None);
    }
}
