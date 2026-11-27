use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Args;
use sandbox_core::{
    ExecutionStatus, MAX_UPLOAD_WASM_BYTES, RunRequest, RuntimeConfig, SandboxRuntime, TrapKind,
};
use sandbox_policy::PolicySpec;
use sandbox_vfs::DiffEntry;
use serde::Deserialize;

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to a local `.wasm` component file.
    #[arg(value_name = "COMPONENT_WASM", required_unless_present = "preset")]
    pub component: Option<PathBuf>,

    /// Built-in preset ID from `guests/manifest.json`.
    #[arg(long, conflicts_with = "component")]
    pub preset: Option<String>,

    /// Directory containing `manifest.json` and `dist/*.wasm`.
    #[arg(long, default_value = "guests")]
    pub guests_dir: PathBuf,

    /// Optional `.json` or `.toml` `PolicySpec` file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Enable deterministic replay mode with the specified `u64` seed.
    #[arg(long)]
    pub replay_seed: Option<u64>,

    /// Write structured hostcall audit trace events to a JSON file.
    #[arg(long)]
    pub trace_json: Option<PathBuf>,

    /// Print the post-run `CoW` VFS diff summary to stdout.
    #[arg(long)]
    pub diff: bool,

    /// Emit full `ExecutionReport` as JSON.
    #[arg(long)]
    pub json: bool,

    /// Arguments forwarded to the guest component (`-- arg1 arg2`).
    #[arg(last = true)]
    pub guest_args: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ManifestFile {
    presets: Vec<ManifestPreset>,
}

#[derive(Debug, Deserialize)]
struct ManifestPreset {
    id: String,
    file: String,
    default_policy: PolicySpec,
}

pub fn load_preset_bytes_and_policy(
    guests_dir: &Path,
    preset_id: &str,
) -> Result<(Vec<u8>, PolicySpec)> {
    let manifest_path = guests_dir.join("manifest.json");
    let raw = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let manifest: ManifestFile = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

    let entry = manifest
        .presets
        .into_iter()
        .find(|p| p.id == preset_id)
        .with_context(|| {
            format!(
                "unknown preset `{preset_id}` in {}",
                manifest_path.display()
            )
        })?;

    let wasm_path = guests_dir.join(&entry.file);
    let bytes = std::fs::read(&wasm_path)
        .with_context(|| format!("failed to read {}", wasm_path.display()))?;
    Ok((bytes, entry.default_policy))
}

pub fn parse_policy_file(path: &Path) -> Result<PolicySpec> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read policy {}", path.display()))?;
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));

    let policy = if is_toml {
        PolicySpec::from_toml(&raw).context("invalid TOML PolicySpec")?
    } else {
        PolicySpec::from_json(&raw).context("invalid JSON PolicySpec")?
    };
    policy.validate().context("PolicySpec validation failed")?;
    Ok(policy)
}

pub fn execute_validate_policy(path: &Path) -> Result<ExitCode> {
    let policy = parse_policy_file(path)?;
    println!(
        "valid policy (fuel_limit={}, wall_timeout_ms={}, max_mem={}B, vfs={:?}, http={})",
        policy.cpu.fuel_limit,
        policy.cpu.wall_timeout_ms,
        policy.memory.max_linear_memory_bytes,
        policy.vfs.mode,
        policy.http.enabled
    );
    Ok(ExitCode::SUCCESS)
}

pub async fn execute_run(args: RunArgs) -> Result<ExitCode> {
    let (wasm_bytes, default_policy) = if let Some(preset_id) = &args.preset {
        load_preset_bytes_and_policy(&args.guests_dir, preset_id)?
    } else if let Some(path) = &args.component {
        let bytes =
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        (bytes, PolicySpec::default())
    } else {
        bail!("either `<COMPONENT_WASM>` or `--preset <NAME>` must be provided");
    };

    let mut policy = match &args.policy {
        Some(path) => parse_policy_file(path)?,
        None => default_policy,
    };

    if let Some(seed) = args.replay_seed {
        policy.replay.deterministic = true;
        policy.replay.seed = seed;
    }
    policy.validate().context("PolicySpec validation failed")?;

    let runtime = SandboxRuntime::new(RuntimeConfig::default())?;
    let mut req = RunRequest::new(wasm_bytes, policy);
    req.args = args.guest_args;
    req.max_wasm_bytes = MAX_UPLOAD_WASM_BYTES.max(req.wasm_bytes.len());

    let report = runtime.run(req).await?;

    if let Some(trace_path) = &args.trace_json {
        let trace_json = serde_json::to_string_pretty(&report.trace_events)?;
        std::fs::write(trace_path, trace_json)
            .with_context(|| format!("failed to write {}", trace_path.display()))?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if !report.stdout.is_empty() {
            print!("{}", report.stdout);
        }
        if !report.stderr.is_empty() {
            eprint!("{}", report.stderr);
        }
        if args.diff {
            print_vfs_diff(&report.vfs_diff);
        }
    }

    Ok(status_to_exit_code(&report.status))
}

fn print_vfs_diff(diff: &sandbox_vfs::VfsDiff) {
    println!(
        "\n--- VFS Diff (+{} created, ~{} modified, -{} deleted, net {} B) ---",
        diff.created_count, diff.modified_count, diff.deleted_count, diff.net_byte_delta
    );
    for entry in &diff.entries {
        match entry {
            DiffEntry::Created {
                path, size_bytes, ..
            } => println!("  + {path} ({size_bytes} B)"),
            DiffEntry::Modified {
                path, byte_delta, ..
            } => println!("  ~ {path} ({byte_delta:+} B)"),
            DiffEntry::Deleted {
                path,
                old_size_bytes,
                ..
            } => println!("  - {path} (-{old_size_bytes} B)"),
        }
    }
}

fn status_to_exit_code(status: &ExecutionStatus) -> ExitCode {
    match status {
        ExecutionStatus::Exited(0) => ExitCode::SUCCESS,
        ExecutionStatus::Exited(code) => {
            let clamped = u8::try_from((*code).clamp(1, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        ExecutionStatus::Trapped(trap) => {
            let msg = match trap {
                TrapKind::OutOfFuel => "out of fuel",
                TrapKind::Timeout => "wall-clock timeout",
                TrapKind::MemoryLimitExceeded => "linear memory limit exceeded",
                TrapKind::Unreachable => "wasm unreachable trap",
                TrapKind::StackOverflow => "wasm stack overflow",
                TrapKind::Cancelled => "cancelled",
                TrapKind::Other(detail) => detail.as_str(),
            };
            eprintln!("sandbox trapped: {msg}");
            ExitCode::from(124)
        }
    }
}
