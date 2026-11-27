#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod bench;
mod inspect;
mod run;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "sandbox-cli",
    version,
    about = "CLI runner, policy validator, inspector, and benchmark harness for the WASI Sandbox Micro-Runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Execute a local `.wasm` component or named preset under a capability policy.
    Run(run::RunArgs),
    /// Validate a JSON or TOML `PolicySpec` file.
    ValidatePolicy {
        /// Path to `.json` or `.toml` policy file.
        file: PathBuf,
    },
    /// Inspect a WebAssembly Component binary (WASI standard, world, imports, exports, SHA-256).
    Inspect(inspect::InspectArgs),
    /// Run reproducible cold-start latency, execution overhead, and concurrency density benchmarks.
    Bench(bench::BenchArgs),
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Run(args) => run::execute_run(args).await,
        Commands::ValidatePolicy { file } => run::execute_validate_policy(&file),
        Commands::Inspect(args) => inspect::execute_inspect(&args),
        Commands::Bench(args) => bench::execute_bench(&args).await,
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
