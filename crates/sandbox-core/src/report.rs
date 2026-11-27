use jiff::Timestamp;
use sandbox_vfs::VfsDiff;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Detected WASI Component Model version for a guest binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasiStandard {
    /// WASI 0.2 (`wasm32-wasip2` / `wasi:*@0.2.*`).
    Preview2,
    /// WASI 0.3 (`wasm32-wasip3` / `wasi:*@0.3.*` native async).
    Preview3,
}

/// Detected exported guest entry world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestWorld {
    /// `wasi:cli/command` (`wasi:cli/run`).
    CliCommand,
    /// `wasi:http/service` or `wasi:http/proxy` (`wasi:http/handler`).
    HttpService,
    /// Component with custom/minimal exports.
    Unknown,
}

/// Normalized trap classification reported when guest execution terminates abnormally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum TrapKind {
    /// Guest exhausted its deterministic fuel budget (`cpu.fuel_limit`).
    OutOfFuel,
    /// Guest exceeded `cpu.wall_timeout_ms` via epoch interruption.
    Timeout,
    /// Guest attempted to grow linear memory or tables beyond `ResourceLimiter` caps.
    MemoryLimitExceeded,
    /// Guest executed an `unreachable` instruction or panicked.
    Unreachable,
    /// Guest exhausted the Wasm call stack.
    StackOverflow,
    /// Execution was cancelled externally (e.g., SSE/WS client disconnect).
    Cancelled,
    /// Other Wasmtime trap message.
    Other(String),
}

/// Terminal execution status of a sandbox invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// Guest exited via `wasi:cli/exit` or normal return with exit code.
    Exited(i32),
    /// Guest trapped or was preempted by the runtime.
    Trapped(TrapKind),
}

/// Subsystem category for structured hostcall audit tracing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceCategory {
    /// Instantiation, entry, and teardown lifecycle events.
    Lifecycle,
    /// Virtual filesystem hostcalls (`wasi:filesystem`).
    Filesystem,
    /// Policy-gated HTTP egress (`wasi:http`).
    Http,
    /// Virtual/deterministic clock reads (`wasi:clocks`).
    Clock,
    /// Random/PRNG reads (`wasi:random`).
    Random,
    /// `ResourceLimiter` memory/table growth decisions.
    Resource,
    /// Bounded stdio captures.
    Stdio,
    /// Preemption, cancellation, and trap diagnostics.
    Trap,
}

/// Host policy verdict for a traced operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Operation permitted by policy.
    Allowed,
    /// Operation blocked by policy or quota.
    Denied,
}

/// Structured JSON hostcall audit event captured during sandbox execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvent {
    /// Monotonic per-run event sequence number.
    pub seq: u64,
    /// Microseconds elapsed since run start.
    pub offset_us: u64,
    /// Host wall-clock timestamp of event emission.
    pub timestamp: Timestamp,
    /// Hostcall category.
    pub category: TraceCategory,
    /// Operation name (e.g. `open_at`, `send_request`, `memory_grow`).
    pub op: String,
    /// Target path, URL, or resource descriptor.
    pub target: String,
    /// Policy verdict (`allowed` or `denied`).
    pub decision: Decision,
    /// Policy rule responsible for the decision.
    pub matched_rule: Option<String>,
    /// Structured JSON metadata (byte counts, HTTP status, error detail).
    pub detail: serde_json::Value,
}

/// Live streaming message emitted during SSE / WebSocket execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum StreamChunk {
    /// Chunk of guest `stdout` UTF-8 text.
    Stdout(String),
    /// Chunk of guest `stderr` UTF-8 text.
    Stderr(String),
    /// Single structured hostcall audit trace event.
    Trace(TraceEvent),
    /// Periodic live telemetry snapshot.
    Metrics {
        /// Fuel consumed so far.
        fuel_used: u64,
        /// Peak linear memory in KiB.
        peak_mem_kb: u64,
        /// Elapsed execution time in milliseconds.
        elapsed_ms: u64,
    },
    /// Post-run Copy-on-Write VFS diff.
    VfsDiff(VfsDiff),
}

/// Complete telemetry, output, trace, and VFS diff report returned after a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    /// Unique `UUIDv7` identifier for this invocation.
    pub run_id: Uuid,
    /// Exit code or trap classification.
    pub status: ExecutionStatus,
    /// Detected WASI standard (`preview2` or `preview3`).
    pub wasi_standard: WasiStandard,
    /// Cold-start latency from store/instance setup to guest entry in microseconds.
    pub cold_start_us: u64,
    /// Total guest execution duration in milliseconds.
    pub exec_ms: u64,
    /// Deterministic instruction fuel consumed.
    pub fuel_used: u64,
    /// Configured fuel budget.
    pub fuel_limit: u64,
    /// High-water mark of linear memory allocation in KiB.
    pub peak_mem_kb: u64,
    /// Captured guest `stdout` text (UTF-8 lossy).
    pub stdout: String,
    /// Captured guest `stderr` text (UTF-8 lossy).
    pub stderr: String,
    /// True if `stdout` was truncated at `trace.max_stdout_bytes`.
    pub stdout_truncated: bool,
    /// True if `stderr` was truncated at `trace.max_stderr_bytes`.
    pub stderr_truncated: bool,
    /// Retained structured hostcall trace events.
    pub trace_events: Vec<TraceEvent>,
    /// Number of trace events dropped after hitting `trace.max_events`.
    pub dropped_trace_events: u64,
    /// Copy-on-Write VFS diff computed on teardown.
    pub vfs_diff: VfsDiff,
}
