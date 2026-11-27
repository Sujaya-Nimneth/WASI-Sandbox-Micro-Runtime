use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Args;
use sandbox_core::{MAX_UPLOAD_WASM_BYTES, validate_wasm_bytes};

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to a `.wasm` WebAssembly Component binary.
    pub component: PathBuf,

    /// Output inspection metadata as JSON.
    #[arg(long)]
    pub json: bool,

    /// Allow inspecting binaries larger than the default 5 MiB upload ceiling.
    #[arg(long)]
    pub allow_oversized: bool,
}

pub fn execute_inspect(args: &InspectArgs) -> Result<ExitCode> {
    let bytes = std::fs::read(&args.component)
        .with_context(|| format!("failed to read {}", args.component.display()))?;
    let max_bytes = if args.allow_oversized {
        usize::MAX
    } else {
        MAX_UPLOAD_WASM_BYTES
    };

    let (inspect, _) = validate_wasm_bytes(&bytes, max_bytes)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&inspect)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!("File:           {}", args.component.display());
    println!("SHA-256:        {}", inspect.sha256);
    println!("Size:           {} bytes", inspect.size_bytes);
    println!("WASI Standard:  {:?}", inspect.wasi_standard);
    println!("World:          {:?}", inspect.world);
    println!("Functions:      {}", inspect.function_count);
    println!("Imports ({}):", inspect.imports.len());
    for imp in &inspect.imports {
        println!("  - {imp}");
    }
    println!("Exports ({}):", inspect.exports.len());
    for exp in &inspect.exports {
        println!("  - {exp}");
    }
    Ok(ExitCode::SUCCESS)
}
