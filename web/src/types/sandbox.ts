export type VfsMode = 'disabled' | 'read_only' | 'copy_on_write';
export type HttpScheme = 'http' | 'https';

export interface CpuPolicy {
  fuel_limit: number;
  wall_timeout_ms: number;
  epoch_tick_ms: number;
}

export interface MemoryPolicy {
  max_linear_memory_bytes: number;
  max_table_elements: number;
  max_instances: number;
  max_active_fibers: number;
}

export interface VfsPolicy {
  mode: VfsMode;
  quota_bytes: number;
  max_inodes: number;
  max_open_fds: number;
  max_path_len: number;
  max_symlink_hops: number;
  base_fixture: string | null;
  denied_globs: string[];
}

export interface HttpEgressPolicy {
  enabled: boolean;
  allowed_domains: string[];
  allowed_schemes: HttpScheme[];
  allowed_ports: number[];
  block_private_ips: boolean;
  max_requests: number;
  requests_per_second: number;
  max_request_bytes: number;
  max_response_bytes: number;
  connect_timeout_ms: number;
  request_timeout_ms: number;
  max_redirects: number;
  buffer_outgoing_body: boolean;
}

export interface ReplayPolicy {
  deterministic: boolean;
  seed: number;
  virtual_epoch_ns: number;
  clock_step_ns_per_call: number;
}

export interface EnvPolicy {
  allowlist: Record<string, string>;
}

export interface TracePolicy {
  max_events: number;
  max_stdout_bytes: number;
  max_stderr_bytes: number;
}

export interface PolicySpec {
  cpu: CpuPolicy;
  memory: MemoryPolicy;
  vfs: VfsPolicy;
  http: HttpEgressPolicy;
  replay: ReplayPolicy;
  env: EnvPolicy;
  trace: TracePolicy;
}

export type WasiStandard = 'preview2' | 'preview3';

export type TrapKind =
  | { kind: 'out_of_fuel' }
  | { kind: 'timeout' }
  | { kind: 'memory_limit_exceeded' }
  | { kind: 'unreachable' }
  | { kind: 'stack_overflow' }
  | { kind: 'cancelled' }
  | { kind: 'other'; detail: string };

export type ExecutionStatus =
  | { type: 'exited'; value: number }
  | { type: 'trapped'; value: TrapKind };

export type TraceCategory =
  | 'lifecycle'
  | 'filesystem'
  | 'http'
  | 'clock'
  | 'random'
  | 'resource'
  | 'stdio'
  | 'trap';

export type Decision = 'allowed' | 'denied';

export interface TraceEvent {
  seq: number;
  offset_us: number;
  timestamp: string;
  category: TraceCategory;
  op: string;
  target: string;
  decision: Decision;
  matched_rule: string | null;
  detail: unknown;
}

export type DiffEntry =
  | {
      change: 'created';
      path: string;
      size_bytes: number;
      sha256: string;
      preview: string | null;
    }
  | {
      change: 'modified';
      path: string;
      old_size_bytes: number;
      new_size_bytes: number;
      byte_delta: number;
      old_sha256: string;
      new_sha256: string;
      preview: string | null;
    }
  | {
      change: 'deleted';
      path: string;
      old_size_bytes: number;
      old_sha256: string;
    };

export interface VfsDiff {
  created_count: number;
  modified_count: number;
  deleted_count: number;
  net_byte_delta: number;
  entries: DiffEntry[];
}

export interface ExecutionReport {
  run_id: string;
  status: ExecutionStatus;
  wasi_standard: WasiStandard;
  cold_start_us: number;
  exec_ms: number;
  fuel_used: number;
  fuel_limit: number;
  peak_mem_kb: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  trace_events: TraceEvent[];
  dropped_trace_events: number;
  vfs_diff: VfsDiff;
}

export type StreamChunk =
  | { event: 'stdout'; data: string }
  | { event: 'stderr'; data: string }
  | { event: 'trace'; data: TraceEvent }
  | {
      event: 'metrics';
      data: { fuel_used: number; peak_mem_kb: number; elapsed_ms: number };
    }
  | { event: 'vfs_diff'; data: VfsDiff };

export interface PresetMetadata {
  id: string;
  name: string;
  category: 'workload' | 'redteam' | string;
  wasi_version: string;
  sha256: string;
  size_bytes: number;
  description: string;
  default_policy: PolicySpec;
}

export interface HealthResponse {
  status: string;
  wasmtime_version: string;
  available_slots: number;
  max_concurrency: number;
  cached_components: number;
  presets_loaded: number;
  timestamp: string;
}

export interface ReplayVerificationResult {
  matches: boolean;
  first: ExecutionReport;
  second: ExecutionReport;
  mismatchReason?: string;
}

export const SERVER_LIMITS = {
  MAX_UPLOAD_BYTES: 5 * 1024 * 1024,
  MAX_FUEL_LIMIT: 200_000_000,
  MAX_WALL_TIMEOUT_MS: 15_000,
  MAX_LINEAR_MEMORY_MB: 64,
  MAX_VFS_QUOTA_KB: 4096,
} as const;

export function createDefaultPolicy(): PolicySpec {
  return {
    cpu: {
      fuel_limit: 50_000_000,
      wall_timeout_ms: 2_000,
      epoch_tick_ms: 10,
    },
    memory: {
      max_linear_memory_bytes: 16 * 1024 * 1024,
      max_table_elements: 10_000,
      max_instances: 10,
      max_active_fibers: 16,
    },
    vfs: {
      mode: 'disabled',
      quota_bytes: 1024 * 1024,
      max_inodes: 256,
      max_open_fds: 32,
      max_path_len: 1024,
      max_symlink_hops: 8,
      base_fixture: null,
      denied_globs: [],
    },
    http: {
      enabled: false,
      allowed_domains: [],
      allowed_schemes: ['https'],
      allowed_ports: [443],
      block_private_ips: true,
      max_requests: 10,
      requests_per_second: 5,
      max_request_bytes: 256 * 1024,
      max_response_bytes: 1024 * 1024,
      connect_timeout_ms: 3_000,
      request_timeout_ms: 10_000,
      max_redirects: 3,
      buffer_outgoing_body: true,
    },
    replay: {
      deterministic: false,
      seed: 42,
      virtual_epoch_ns: 1_700_000_000_000_000_000,
      clock_step_ns_per_call: 1_000,
    },
    env: {
      allowlist: {},
    },
    trace: {
      max_events: 5_000,
      max_stdout_bytes: 512 * 1024,
      max_stderr_bytes: 512 * 1024,
    },
  };
}
