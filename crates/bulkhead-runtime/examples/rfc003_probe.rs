//! Measurements behind RFC-003: startup, proxy round trip, resident memory,
//! `kill()` latency, and what survives teardown, for each `Runtime` adapter.
//!
//! ```text
//! cargo build --release -p bulkhead-runtime --example rfc003_probe \
//!     --target aarch64-unknown-linux-musl
//! RFC003_GUEST_PROBE=<that binary> \
//!     cargo run --release -p bulkhead-runtime --example rfc003_probe
//! ```
//!
//! `BULKHEAD_TEST_MSB_{EXE,STATE_DIR,IMAGE}` select the `msb` installation, as
//! in the conformance suite. Without `RFC003_GUEST_PROBE` only the `nono`
//! adapter and the unsandboxed baseline are measured. Takes about a minute.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use bulkhead_core::{RunId, Runtime, RuntimeSpec, SessionId};
use bulkhead_runtime::{
    HeadlessStdio, MicrosandboxRuntime, MicrosandboxRuntimeConfig, NonoRuntime, NonoRuntimeConfig,
    try_run_reexec_entrypoint,
};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tempfile::TempDir;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const PROXY_ENV: &str = "RFC003_PROXY";
const RUNS: usize = 20;
const SUPERVISOR_RUNS: usize = 10;
const ROUND_TRIPS: usize = 200;
const TOUCH_MIB: usize = 512;
/// Bounds every probe process, so nothing outlives the measurement by much.
const LIFETIME: Duration = Duration::from_secs(20);

fn main() -> ExitCode {
    match try_run_reexec_entrypoint() {
        Ok(None) => {}
        Ok(Some(never)) => match never {},
        Err(err) => {
            eprintln!("internal sandbox launcher failed: {err}");
            return ExitCode::from(126);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] => block_on(measure_all()),
        ["--supervise", adapter, dir] => block_on(supervise(adapter, Path::new(dir))),
        ["--hello"] => hello(),
        ["--round-trips", out] => round_trips(Path::new(out)),
        ["--touch", mib, dir] => touch(mib, Path::new(dir)),
        ["--tree", dir] => tree(dir),
        ["--beat", dir, kind] => beat(Path::new(dir), kind),
        other => Err(format!("unknown arguments {other:?}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("rfc003_probe: {err}");
            ExitCode::FAILURE
        }
    }
}

fn block_on(work: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(work)
}

// --- Modes that run inside the sandbox -------------------------------------

fn connect_proxy() -> Result<TcpStream> {
    let stream = TcpStream::connect(std::env::var(PROXY_ENV)?)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Reaches the proxy once; the host timestamps the accepted connection.
fn hello() -> Result<()> {
    connect_proxy()?.write_all(b"!")?;
    Ok(())
}

/// Times connect + 1-byte request + 1-byte reply on fresh connections.
fn round_trips(out: &Path) -> Result<()> {
    let mut lines = String::new();
    for _ in 0..ROUND_TRIPS {
        let t0 = Instant::now();
        let mut stream = connect_proxy()?;
        stream.write_all(b"!")?;
        stream.read_exact(&mut [0u8; 1])?;
        lines.push_str(&format!("{}\n", t0.elapsed().as_secs_f64() * 1e3));
    }
    Ok(fs::write(out, lines)?)
}

/// Dirties `mib` MiB, reports readiness, and holds the memory.
fn touch(mib: &str, dir: &Path) -> Result<()> {
    let mut memory = vec![0u8; mib.parse::<usize>()? << 20];
    for (idx, page) in memory.chunks_mut(4096).enumerate() {
        // Distinct contents, so the host compressor cannot collapse the pages.
        for (word, chunk) in page.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mixed = ((idx as u64) << 9 | word as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            *chunk = (mixed ^ mixed >> 29).to_le_bytes();
        }
    }
    fs::write(dir.join("ready"), "")?;
    std::thread::sleep(LIFETIME);
    std::hint::black_box(&memory);
    Ok(())
}

/// Starts a same-group descendant and a `setsid()` descendant.
fn tree(dir: &str) -> Result<()> {
    let exe = std::env::current_exe()?;
    for kind in ["grouped", "detached"] {
        Command::new(&exe).args(["--beat", dir, kind]).spawn()?;
    }
    std::thread::sleep(LIFETIME);
    Ok(())
}

fn beat(dir: &Path, kind: &str) -> Result<()> {
    if kind == "detached" {
        nix::unistd::setsid()?;
    }
    fs::write(
        dir.join(format!("{kind}.pid")),
        std::process::id().to_string(),
    )?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{kind}.beat")))?;
    let end = Instant::now() + LIFETIME;
    while Instant::now() < end {
        file.write_all(b".")?;
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

// --- Host side -------------------------------------------------------------

struct Adapter {
    runtime: Box<dyn Runtime>,
    probe: PathBuf,
    grant: Option<PathBuf>,
}

fn adapter(name: &str) -> Result<Adapter> {
    if name == "nono" {
        let exe = std::env::current_exe()?;
        return Ok(Adapter {
            runtime: Box::new(NonoRuntime::with_config(NonoRuntimeConfig {
                launcher_exe: Some(exe.clone()),
                headless_stdio: HeadlessStdio::Null,
                ..NonoRuntimeConfig::default()
            })),
            probe: exe,
            grant: None,
        });
    }
    let var = |key: &str| std::env::var_os(key).map(PathBuf::from);
    let probe = var("RFC003_GUEST_PROBE")
        .ok_or("RFC003_GUEST_PROBE is unset")?
        .canonicalize()?;
    let image = std::env::var("BULKHEAD_TEST_MSB_IMAGE");
    Ok(Adapter {
        runtime: Box::new(MicrosandboxRuntime::new(MicrosandboxRuntimeConfig {
            msb_exe: var("BULKHEAD_TEST_MSB_EXE"),
            state_dir: var("BULKHEAD_TEST_MSB_STATE_DIR"),
            headless_stdio: HeadlessStdio::Null,
            ..MicrosandboxRuntimeConfig::new(image.as_deref().unwrap_or("alpine:3.23"))
        })),
        grant: Some(probe.clone()),
        probe,
    })
}

struct Run {
    _root: TempDir,
    workspace: PathBuf,
    audit: PathBuf,
}

impl Run {
    fn new() -> Result<Self> {
        let root = TempDir::new()?;
        let base = root.path().canonicalize()?;
        let (workspace, audit) = (base.join("workspace"), base.join("audit"));
        fs::create_dir(&workspace)?;
        fs::create_dir(&audit)?;
        Ok(Self {
            _root: root,
            workspace,
            audit,
        })
    }

    fn dir(&self) -> &str {
        self.workspace.to_str().unwrap_or_default()
    }
}

fn spec(
    adapter: &Adapter,
    workspace: &Path,
    audit: &Path,
    args: &[&str],
    port: u16,
) -> Result<RuntimeSpec> {
    let session_id = SessionId::parse("cafebabe")?;
    Ok(RuntimeSpec {
        run_id: RunId::new("20261230T070000Z", &session_id)?,
        session_id,
        program: adapter.probe.to_string_lossy().into_owned(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        workspace_dir: workspace.to_owned(),
        extra_reads: adapter.grant.iter().cloned().collect(),
        extra_writes: Vec::new(),
        audit_state_dir: audit.to_owned(),
        env: BTreeMap::from([(PROXY_ENV.to_owned(), format!("127.0.0.1:{port}"))]),
        secret_env: BTreeMap::new(),
        proxy_port: port,
        interactive: false,
        activity_observer: None,
    })
}

/// Echoes one byte per connection and reports when each was accepted.
fn serve() -> Result<(u16, std::sync::mpsc::Receiver<Instant>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = tx.send(Instant::now());
            let mut byte = [0u8; 1];
            if stream.read_exact(&mut byte).is_ok() {
                let _ = stream.write_all(&byte);
            }
        }
    });
    Ok((port, rx))
}

async fn measure_all() -> Result<()> {
    let (port, accepted) = serve()?;
    println!("| adapter | metric | n | min | p50 | p95 | max |");
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |");

    let (mut first, mut total) = (Vec::new(), Vec::new());
    let exe = std::env::current_exe()?;
    for _ in 0..RUNS {
        let t0 = Instant::now();
        let status = Command::new(&exe)
            .arg("--hello")
            .env(PROXY_ENV, format!("127.0.0.1:{port}"))
            .status()?;
        total.push(ms(t0.elapsed()));
        if !status.success() {
            return Err("baseline probe failed".into());
        }
        first.push(ms(accepted.recv_timeout(LIFETIME)? - t0));
    }
    row("none", "start to first proxy connection (ms)", first);
    row("none", "start to exit observed (ms)", total);

    let mut names = vec!["nono"];
    if std::env::var_os("RFC003_GUEST_PROBE").is_some() {
        names.push("microsandbox");
    }
    for name in names {
        measure(name, port, &accepted).await?;
    }
    Ok(())
}

async fn measure(
    name: &str,
    port: u16,
    accepted: &std::sync::mpsc::Receiver<Instant>,
) -> Result<()> {
    let adapter = adapter(name)?;

    let (mut first, mut total) = (Vec::new(), Vec::new());
    for _ in 0..RUNS {
        let run = Run::new()?;
        let spec = spec(&adapter, &run.workspace, &run.audit, &["--hello"], port)?;
        let t0 = Instant::now();
        let exit = adapter.runtime.spawn(spec).await?.wait().await?;
        total.push(ms(t0.elapsed()));
        if exit.exit_code != Some(0) {
            return Err(format!("{name}: --hello exited with {exit:?}").into());
        }
        first.push(ms(accepted.recv_timeout(LIFETIME)? - t0));
    }
    row(name, "start to first proxy connection (ms)", first);
    row(name, "start to exit observed (ms)", total);

    let run = Run::new()?;
    let out = run.workspace.join("round-trips");
    let args = ["--round-trips", out.to_str().unwrap_or_default()];
    let handle = adapter
        .runtime
        .spawn(spec(&adapter, &run.workspace, &run.audit, &args, port)?)
        .await?;
    handle.wait().await?;
    let samples = fs::read_to_string(&out)?;
    let samples = samples
        .lines()
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    row(name, "proxy connect + 1-byte round trip (ms)", samples);
    while accepted.try_recv().is_ok() {}

    for mib in [0, TOUCH_MIB] {
        let run = Run::new()?;
        let mib_arg = mib.to_string();
        let spec = spec(
            &adapter,
            &run.workspace,
            &run.audit,
            &["--touch", &mib_arg, run.dir()],
            port,
        )?;
        let handle = adapter.runtime.spawn(spec).await?;
        wait_until(|| run.workspace.join("ready").exists()).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rss = group_rss_mib(handle.pid().ok_or("no PID")?)?;
        handle.kill().await?;
        handle.wait().await?;
        row(
            name,
            &format!("host RSS, program holding {mib} MiB (MiB)"),
            vec![rss],
        );
    }

    let (mut latency, mut survivors) = (Vec::new(), [0usize; 2]);
    for _ in 0..RUNS {
        let run = Run::new()?;
        let spec = spec(
            &adapter,
            &run.workspace,
            &run.audit,
            &["--tree", run.dir()],
            port,
        )?;
        let handle = adapter.runtime.spawn(spec).await?;
        wait_until(|| beating(&run.workspace)).await?;
        let t0 = Instant::now();
        handle.kill().await?;
        latency.push(ms(t0.elapsed()));
        count_survivors(&run.workspace, name, &mut survivors).await?;
        handle.wait().await?;
    }
    row(name, "kill() to return (ms)", latency);
    println!(
        "| {name} | survivors of kill(): same group, setsid() | {RUNS} | {} | {} | | |",
        survivors[0], survivors[1]
    );

    let mut survivors = [0usize; 2];
    for _ in 0..SUPERVISOR_RUNS {
        let run = Run::new()?;
        let mut supervisor = Command::new(std::env::current_exe()?)
            .args(["--supervise", name, run.dir()])
            .stdin(Stdio::null())
            .spawn()?;
        let ready = wait_until(|| beating(&run.workspace)).await;
        supervisor.kill()?;
        supervisor.wait()?;
        ready?;
        count_survivors(&run.workspace, name, &mut survivors).await?;
    }
    println!(
        "| {name} | survivors of supervisor SIGKILL: same group, setsid() | {SUPERVISOR_RUNS} | {} | {} | | |",
        survivors[0], survivors[1]
    );
    Ok(())
}

/// Stands in for a Bulkhead process that is killed while a sandbox runs.
async fn supervise(name: &str, workspace: &Path) -> Result<()> {
    let adapter = adapter(name)?;
    let audit = workspace.with_file_name("audit");
    let dir = workspace.to_str().unwrap_or_default();
    let spec = spec(&adapter, workspace, &audit, &["--tree", dir], 18080)?;
    adapter.runtime.spawn(spec).await?.wait().await?;
    Ok(())
}

fn beat_len(dir: &Path, kind: &str) -> u64 {
    fs::metadata(dir.join(format!("{kind}.beat"))).map_or(0, |meta| meta.len())
}

fn beating(dir: &Path) -> bool {
    beat_len(dir, "grouped") > 2 && beat_len(dir, "detached") > 2
}

/// Counts descendants whose heartbeat still advances, then ends them.
async fn count_survivors(dir: &Path, name: &str, survivors: &mut [usize; 2]) -> Result<()> {
    let sample = || ["grouped", "detached"].map(|kind| beat_len(dir, kind));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = sample();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after = sample();
    for (idx, kind) in ["grouped", "detached"].into_iter().enumerate() {
        if before[idx] == after[idx] {
            continue;
        }
        survivors[idx] += 1;
        // Guest PIDs mean nothing on the host.
        if name == "nono" {
            let pid = fs::read_to_string(dir.join(format!("{kind}.pid")))?;
            kill(Pid::from_raw(pid.parse()?), Signal::SIGKILL)?;
        }
    }
    Ok(())
}

async fn wait_until(ready: impl Fn() -> bool) -> Result<()> {
    let deadline = Instant::now() + LIFETIME;
    while !ready() {
        if Instant::now() > deadline {
            return Err("sandboxed probe did not become ready".into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

/// Sums the resident set of every process in group `pgid`.
fn group_rss_mib(pgid: u32) -> Result<f64> {
    let listing = Command::new("ps").args(["-axo", "pgid=,rss="]).output()?;
    let kib: u64 = String::from_utf8(listing.stdout)?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(str::parse::<u64>);
            (fields.next()?.ok()? == u64::from(pgid)).then_some(fields.next()?.ok()?)
        })
        .sum();
    Ok(kib as f64 / 1024.0)
}

fn ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1e3
}

fn row(adapter: &str, metric: &str, mut samples: Vec<f64>) {
    samples.sort_by(f64::total_cmp);
    // Nearest-rank percentile.
    let at = |q: f64| samples[((samples.len() as f64 * q).ceil() as usize).max(1) - 1];
    println!(
        "| {adapter} | {metric} | {} | {:.2} | {:.2} | {:.2} | {:.2} |",
        samples.len(),
        at(0.0),
        at(0.5),
        at(0.95),
        at(1.0)
    );
}
