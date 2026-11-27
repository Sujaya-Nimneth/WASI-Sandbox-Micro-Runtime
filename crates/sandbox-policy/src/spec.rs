use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Absolute hard maximum wall-clock timeout accepted by the runtime (60 s).
pub const HARD_MAX_WALL_TIMEOUT_MS: u64 = 60_000;
/// Absolute hard maximum linear memory accepted by the runtime (256 MiB).
pub const HARD_MAX_LINEAR_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Absolute hard maximum table elements accepted by the runtime.
pub const HARD_MAX_TABLE_ELEMENTS: u32 = 100_000;
/// Absolute hard maximum VFS quota accepted by the runtime (64 MiB).
pub const HARD_MAX_VFS_QUOTA_BYTES: usize = 64 * 1024 * 1024;

/// Declarative zero-trust capability policy validated prior to Wasm instantiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySpec {
    /// Deterministic fuel and wall-clock epoch preemption settings.
    pub cpu: CpuPolicy,
    /// Linear memory, table, instance, and fiber ceilings.
    pub memory: MemoryPolicy,
    /// Ephemeral in-memory virtual filesystem policy.
    pub vfs: VfsPolicy,
    /// Policy-gated HTTP egress and SSRF protection settings.
    pub http: HttpEgressPolicy,
    /// Deterministic clock and seeded PRNG replay settings.
    pub replay: ReplayPolicy,
    /// Explicit environment variable allowlist (never inherits host env).
    pub env: EnvPolicy,
    /// Hostcall tracer and stdio output capture ceilings.
    pub trace: TracePolicy,
}

/// CPU instruction fuel and wall-clock epoch interruption limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CpuPolicy {
    /// Deterministic Wasmtime fuel budget per invocation.
    pub fuel_limit: u64,
    /// Hard wall-clock timeout in milliseconds enforced via epoch interruption.
    pub wall_timeout_ms: u64,
    /// Interval in milliseconds between host epoch ticks.
    pub epoch_tick_ms: u64,
}

impl Default for CpuPolicy {
    fn default() -> Self {
        Self {
            fuel_limit: 50_000_000,
            wall_timeout_ms: 2_000,
            epoch_tick_ms: 10,
        }
    }
}

/// Memory, table, and concurrency ceilings enforced via `ResourceLimiter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryPolicy {
    /// Maximum linear memory growth allowed for the guest store (bytes).
    pub max_linear_memory_bytes: usize,
    /// Maximum table elements allowed across all tables in the store.
    pub max_table_elements: u32,
    /// Maximum core module instances allowed inside a component store.
    pub max_instances: usize,
    /// Maximum concurrent async tasks / fibers allowed inside the sandbox.
    pub max_active_fibers: usize,
}

impl Default for MemoryPolicy {
    fn default() -> Self {
        Self {
            max_linear_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
            max_instances: 10,
            max_active_fibers: 16,
        }
    }
}

/// Virtual filesystem access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum VfsMode {
    /// Zero filesystem access (strict default-deny).
    #[default]
    Disabled,
    /// Read-only access to the shared base layer; writes fail with `ReadOnly`.
    ReadOnly,
    /// Ephemeral per-run Copy-on-Write overlay tracking diffs on teardown.
    CopyOnWrite,
}

/// Virtual filesystem configuration and quota ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct VfsPolicy {
    /// Filesystem mode (`disabled`, `read_only`, or `copy_on_write`).
    pub mode: VfsMode,
    /// Maximum `CoW` overlay bytes writable during a single invocation.
    pub quota_bytes: usize,
    /// Maximum inodes permitted in the `CoW` overlay.
    pub max_inodes: usize,
    /// Maximum simultaneously open file descriptors.
    pub max_open_fds: usize,
    /// Maximum virtual path length in bytes.
    pub max_path_len: usize,
    /// Maximum symlink dereference depth before returning `SymlinkLoop`.
    pub max_symlink_hops: usize,
    /// Optional named base fixture set mounted read-only under `/`.
    pub base_fixture: Option<String>,
    /// Optional virtual path glob patterns denied even when VFS is enabled.
    pub denied_globs: Vec<String>,
}

impl Default for VfsPolicy {
    fn default() -> Self {
        Self {
            mode: VfsMode::Disabled,
            quota_bytes: 1024 * 1024,
            max_inodes: 256,
            max_open_fds: 32,
            max_path_len: 1024,
            max_symlink_hops: 8,
            base_fixture: None,
            denied_globs: Vec::new(),
        }
    }
}

/// Allowed HTTP URI scheme for guest `wasi:http` egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum HttpScheme {
    /// Plaintext HTTP (disabled by default; enable only for explicit local/test policies).
    Http,
    /// TLS-encrypted HTTPS.
    Https,
}

/// Policy-enforced `wasi:http` egress and SSRF protection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HttpEgressPolicy {
    /// Master switch for outbound `wasi:http` requests (default `false`).
    pub enabled: bool,
    /// Exact domains (`api.github.com`) or strict left-label wildcards (`*.example.com`).
    pub allowed_domains: Vec<String>,
    /// Permitted URI schemes (defaults to `[HttpScheme::Https]`).
    pub allowed_schemes: Vec<HttpScheme>,
    /// Permitted destination TCP ports (defaults to `[443]`).
    pub allowed_ports: Vec<u16>,
    /// Blocks loopback, RFC 1918, link-local/IMDS, and IPv4-mapped IPv6 targets.
    pub block_private_ips: bool,
    /// Maximum outbound HTTP requests allowed per sandbox invocation.
    pub max_requests: u32,
    /// Token-bucket egress rate limit (requests per second).
    pub requests_per_second: u32,
    /// Maximum outgoing request body size in bytes.
    pub max_request_bytes: usize,
    /// Maximum incoming response body size in bytes.
    pub max_response_bytes: usize,
    /// TCP/TLS connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// End-to-end request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Maximum HTTP `3xx` redirect hops followed (each re-validated for SSRF).
    pub max_redirects: u8,
    /// Buffers outgoing request bodies up to `max_request_bytes` prior to dispatch.
    pub buffer_outgoing_body: bool,
}

impl Default for HttpEgressPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_domains: Vec::new(),
            allowed_schemes: vec![HttpScheme::Https],
            allowed_ports: vec![443],
            block_private_ips: true,
            max_requests: 10,
            requests_per_second: 5,
            max_request_bytes: 256 * 1024,
            max_response_bytes: 1024 * 1024,
            connect_timeout_ms: 3_000,
            request_timeout_ms: 10_000,
            max_redirects: 3,
            buffer_outgoing_body: true,
        }
    }
}

/// Deterministic clock and seeded PRNG replay settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReplayPolicy {
    /// When `true`, virtualizes clocks and seeds PRNGs for bit-for-bit reproducibility.
    pub deterministic: bool,
    /// 64-bit seed used by `ChaCha20Rng` when `deterministic == true`.
    pub seed: u64,
    /// Starting virtual wall-clock Unix epoch in nanoseconds.
    pub virtual_epoch_ns: u64,
    /// Nanoseconds advanced on each virtual clock read.
    pub clock_step_ns_per_call: u64,
}

impl Default for ReplayPolicy {
    fn default() -> Self {
        Self {
            deterministic: false,
            seed: 0,
            virtual_epoch_ns: 1_700_000_000_000_000_000,
            clock_step_ns_per_call: 1_000,
        }
    }
}

/// Explicit environment variable allowlist (never inherits host process env).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EnvPolicy {
    /// Key-value environment variables exposed to the guest.
    pub allowlist: BTreeMap<String, String>,
}

/// Hostcall audit tracer and stdio capture caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TracePolicy {
    /// Maximum trace events retained in memory per invocation.
    pub max_events: usize,
    /// Maximum guest `stdout` bytes captured per invocation.
    pub max_stdout_bytes: usize,
    /// Maximum guest `stderr` bytes captured per invocation.
    pub max_stderr_bytes: usize,
}

impl Default for TracePolicy {
    fn default() -> Self {
        Self {
            max_events: 5_000,
            max_stdout_bytes: 512 * 1024,
            max_stderr_bytes: 512 * 1024,
        }
    }
}

/// Public server-side hard ceilings enforced over untrusted caller policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServerPolicyLimits {
    /// Maximum fuel budget allowed from public API callers.
    pub max_fuel_limit: u64,
    /// Maximum wall-clock timeout in milliseconds allowed from public API callers.
    pub max_wall_timeout_ms: u64,
    /// Maximum linear memory in bytes allowed from public API callers.
    pub max_linear_memory_bytes: usize,
    /// Maximum `CoW` VFS quota in bytes allowed from public API callers.
    pub max_vfs_quota_bytes: usize,
    /// Forces `block_private_ips == true` on all public API runs.
    pub require_private_ip_blocking: bool,
    /// Maximum outbound HTTP requests per public API run.
    pub max_http_requests: u32,
}

impl Default for ServerPolicyLimits {
    fn default() -> Self {
        Self {
            max_fuel_limit: 200_000_000,
            max_wall_timeout_ms: 15_000,
            max_linear_memory_bytes: 64 * 1024 * 1024,
            max_vfs_quota_bytes: 4 * 1024 * 1024,
            require_private_ip_blocking: true,
            max_http_requests: 20,
        }
    }
}
