use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sandbox_policy::MemoryPolicy;
use serde_json::json;
use wasmtime::{ResourceLimiter, Result as WasmResult};

use crate::report::{Decision, TraceCategory};
use crate::tracer::HostcallTracer;

/// Enforces linear memory, table size, and instance count ceilings per sandbox store.
#[derive(Debug)]
pub struct SandboxResourceLimiter {
    policy: MemoryPolicy,
    peak_memory_bytes: AtomicU64,
    memory_limit_denied: AtomicBool,
    table_limit_denied: AtomicBool,
    tracer: Option<Arc<HostcallTracer>>,
}

impl SandboxResourceLimiter {
    /// Creates a new limiter from [`MemoryPolicy`].
    #[must_use]
    pub const fn new(policy: MemoryPolicy, tracer: Option<Arc<HostcallTracer>>) -> Self {
        Self {
            policy,
            peak_memory_bytes: AtomicU64::new(0),
            memory_limit_denied: AtomicBool::new(false),
            table_limit_denied: AtomicBool::new(false),
            tracer,
        }
    }

    /// Returns peak linear memory observed across the lifetime of this store in KiB.
    #[must_use]
    pub fn peak_mem_kb(&self) -> u64 {
        self.peak_memory_bytes
            .load(Ordering::Relaxed)
            .div_ceil(1024)
    }

    /// Returns `true` if linear memory growth was ever denied by this limiter.
    #[must_use]
    pub fn memory_limit_hit(&self) -> bool {
        self.memory_limit_denied.load(Ordering::Relaxed)
    }

    /// Returns `true` if table growth was ever denied by this limiter.
    #[must_use]
    pub fn table_limit_hit(&self) -> bool {
        self.table_limit_denied.load(Ordering::Relaxed)
    }
}

impl ResourceLimiter for SandboxResourceLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> WasmResult<bool> {
        let allowed_by_wasm = maximum.is_none_or(|m| desired <= m);
        let allowed_by_policy = desired <= self.policy.max_linear_memory_bytes;

        if allowed_by_wasm && allowed_by_policy {
            let desired_u64 = desired as u64;
            self.peak_memory_bytes
                .fetch_max(desired_u64, Ordering::Relaxed);
            Ok(true)
        } else {
            self.peak_memory_bytes
                .fetch_max(current as u64, Ordering::Relaxed);
            if !allowed_by_policy {
                self.memory_limit_denied.store(true, Ordering::Relaxed);
                if let Some(tracer) = &self.tracer {
                    tracer.record(
                        TraceCategory::Resource,
                        "memory_grow",
                        "linear_memory",
                        Decision::Denied,
                        Some("memory.max_linear_memory_bytes".into()),
                        json!({
                            "current_bytes": current,
                            "desired_bytes": desired,
                            "limit_bytes": self.policy.max_linear_memory_bytes,
                        }),
                    );
                }
            }
            Ok(false)
        }
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> WasmResult<bool> {
        let allowed_by_wasm = maximum.is_none_or(|m| desired <= m);
        let allowed_by_policy = desired <= self.policy.max_table_elements as usize;
        if allowed_by_wasm && allowed_by_policy {
            Ok(true)
        } else {
            if !allowed_by_policy {
                self.table_limit_denied.store(true, Ordering::Relaxed);
                if let Some(tracer) = &self.tracer {
                    tracer.record(
                        TraceCategory::Resource,
                        "table_grow",
                        "wasm_table",
                        Decision::Denied,
                        Some("memory.max_table_elements".into()),
                        json!({
                            "desired_elements": desired,
                            "limit_elements": self.policy.max_table_elements,
                        }),
                    );
                }
            }
            Ok(false)
        }
    }

    fn instances(&self) -> usize {
        self.policy.max_instances
    }

    fn tables(&self) -> usize {
        self.policy.max_instances.saturating_mul(4)
    }

    fn memories(&self) -> usize {
        self.policy.max_instances.saturating_mul(2)
    }
}
