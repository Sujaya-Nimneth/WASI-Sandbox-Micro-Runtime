use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use sandbox_core::MAX_UPLOAD_WASM_BYTES;

/// CLI and environment configuration for the `sandbox-server` HTTP/SSE/WS control plane.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "sandbox-server",
    version,
    about = "WASI Sandbox Micro-Runtime Control Plane"
)]
pub struct ServerConfig {
    /// Socket address to bind the HTTP/WebSocket server.
    #[arg(long, env = "SANDBOX_BIND", default_value = "0.0.0.0:8080")]
    pub bind: SocketAddr,

    /// Directory containing `manifest.json` and pre-compiled `dist/*.wasm` presets.
    #[arg(long, env = "SANDBOX_GUESTS_DIR", default_value = "guests")]
    pub guests_dir: PathBuf,

    /// Directory containing built static frontend assets (`web/dist`).
    #[arg(long, env = "SANDBOX_STATIC_DIR", default_value = "web/dist")]
    pub static_dir: PathBuf,

    /// Maximum concurrent sandbox executions across the worker pool.
    #[arg(long, env = "SANDBOX_MAX_CONCURRENCY", default_value_t = 64)]
    pub max_concurrency: usize,

    /// Maximum raw `.wasm` component upload size in bytes (default 5 MiB).
    #[arg(long, env = "SANDBOX_MAX_UPLOAD_BYTES", default_value_t = MAX_UPLOAD_WASM_BYTES)]
    pub max_upload_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            guests_dir: PathBuf::from("guests"),
            static_dir: PathBuf::from("web/dist"),
            max_concurrency: 64,
            max_upload_bytes: MAX_UPLOAD_WASM_BYTES,
        }
    }
}
