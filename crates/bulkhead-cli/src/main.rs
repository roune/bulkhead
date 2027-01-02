//! Single-threaded entrypoint for the `bulkhead` binary (RFC-001 §5).
//!
//! `bulkhead_runtime::try_run_reexec_entrypoint()` **must** execute while the
//! process is guaranteed single-threaded, before any Tokio runtime or
//! background thread pool is constructed.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    // 1. Critical async-signal-safety boundary (RFC-001 §5):
    //    Check for the internal single-threaded sandbox re-exec sub-mode
    //    BEFORE creating any Tokio runtime or threads.
    match bulkhead_runtime::try_run_reexec_entrypoint() {
        Ok(None) => {}
        Ok(Some(infallible)) => match infallible {},
        Err(err) => {
            eprintln!("bulkhead sandbox launcher failed: {err}");
            return ExitCode::from(126);
        }
    }

    // 2. Normal CLI invocation: parse arguments before starting Tokio so
    //    `--help`, `--version`, and syntax errors return immediately without
    //    runtime overhead (RFC-006 §8.2: exit 2 on CLI syntax error).
    let cli = match bulkhead_cli::cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return ExitCode::from(u8::try_from(code).unwrap_or(2));
        }
    };

    // 3. Build the Tokio runtime strictly for normal CLI commands.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[bulkhead] failed to initialize async runtime: {err}");
            return ExitCode::from(125);
        }
    };

    let code = runtime.block_on(bulkhead_cli::execute(cli));
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(125))
}
