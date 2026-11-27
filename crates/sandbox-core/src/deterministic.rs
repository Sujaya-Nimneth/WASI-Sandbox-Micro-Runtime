use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rand::{Rng as _, SeedableRng, TryRng};
use rand_chacha::ChaCha20Rng;
use sandbox_policy::ReplayPolicy;
use serde_json::json;
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};

use crate::report::{Decision, TraceCategory};
use crate::tracer::HostcallTracer;

/// Zero-trust / deterministic virtual wall clock (`wasi:clocks/wall-clock`).
///
/// Never leaks host wall-clock time unless explicitly opted into; in deterministic replay mode,
/// starts at `policy.virtual_epoch_ns` and advances by `clock_step_ns_per_call` per read.
#[derive(Debug)]
pub struct SandboxWallClock {
    policy: ReplayPolicy,
    ticks: AtomicU64,
    tracer: Arc<HostcallTracer>,
}

impl SandboxWallClock {
    /// Creates a virtual wall clock governed by `policy` and wired to `tracer`.
    #[must_use]
    pub const fn new(policy: ReplayPolicy, tracer: Arc<HostcallTracer>) -> Self {
        Self {
            policy,
            ticks: AtomicU64::new(0),
            tracer,
        }
    }
}

impl HostWallClock for SandboxWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_nanos(self.policy.clock_step_ns_per_call.max(1))
    }

    fn now(&self) -> Duration {
        let step_idx = self.ticks.fetch_add(1, Ordering::Relaxed);
        let ns = if self.policy.deterministic {
            self.policy
                .virtual_epoch_ns
                .saturating_add(step_idx.saturating_mul(self.policy.clock_step_ns_per_call))
        } else {
            // Default-deny posture: hide real host wall-clock time; expose synthetic epoch 0.
            0
        };
        self.tracer.record(
            TraceCategory::Clock,
            "wall_clock.now",
            "wasi:clocks/wall-clock",
            if self.policy.deterministic {
                Decision::Allowed
            } else {
                Decision::Denied
            },
            Some(if self.policy.deterministic {
                "replay.deterministic=true".into()
            } else {
                "zero_trust.host_wall_clock_hidden".into()
            }),
            json!({ "returned_ns": ns }),
        );
        Duration::from_nanos(ns)
    }
}

/// Virtual monotonic clock (`wasi:clocks/monotonic-clock`).
#[derive(Debug)]
pub struct SandboxMonotonicClock {
    policy: ReplayPolicy,
    start: Instant,
    ticks: AtomicU64,
    tracer: Arc<HostcallTracer>,
}

impl SandboxMonotonicClock {
    /// Creates a monotonic clock governed by `policy`.
    #[must_use]
    pub fn new(policy: ReplayPolicy, tracer: Arc<HostcallTracer>) -> Self {
        Self {
            policy,
            start: Instant::now(),
            ticks: AtomicU64::new(0),
            tracer,
        }
    }
}

impl HostMonotonicClock for SandboxMonotonicClock {
    fn resolution(&self) -> u64 {
        if self.policy.deterministic {
            self.policy.clock_step_ns_per_call.max(1)
        } else {
            1_000
        }
    }

    fn now(&self) -> u64 {
        let step_idx = self.ticks.fetch_add(1, Ordering::Relaxed);
        let ns = if self.policy.deterministic {
            step_idx.saturating_mul(self.policy.clock_step_ns_per_call)
        } else {
            u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
        };
        if step_idx < 32 || step_idx.is_multiple_of(128) {
            self.tracer.record(
                TraceCategory::Clock,
                "monotonic_clock.now",
                "wasi:clocks/monotonic-clock",
                Decision::Allowed,
                Some(if self.policy.deterministic {
                    "replay.deterministic=true".into()
                } else {
                    "clocks.relative_monotonic".into()
                }),
                json!({ "returned_ns": ns }),
            );
        }
        ns
    }
}

/// Seeded or OS-backed `ChaCha20Rng` wrapper tracing guest `wasi:random` calls.
#[derive(Debug)]
pub struct SandboxRng {
    inner: ChaCha20Rng,
    deterministic: bool,
    tracer: Arc<HostcallTracer>,
    kind: &'static str,
}

impl SandboxRng {
    /// Constructs a `SandboxRng` seeded deterministically from `seed` when `deterministic == true`.
    #[must_use]
    pub fn new(
        policy: &ReplayPolicy,
        salt: u64,
        kind: &'static str,
        tracer: Arc<HostcallTracer>,
    ) -> Self {
        let inner = if policy.deterministic {
            ChaCha20Rng::seed_from_u64(policy.seed ^ salt)
        } else {
            ChaCha20Rng::from_rng(&mut rand::rng())
        };
        Self {
            inner,
            deterministic: policy.deterministic,
            tracer,
            kind,
        }
    }
}

impl TryRng for SandboxRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let val = self.inner.next_u32();
        self.tracer.record(
            TraceCategory::Random,
            "next_u32",
            self.kind,
            Decision::Allowed,
            Some(if self.deterministic {
                "replay.deterministic=true".into()
            } else {
                "random.os_seeded_chacha20".into()
            }),
            json!({ "bytes": 4 }),
        );
        Ok(val)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let val = self.inner.next_u64();
        self.tracer.record(
            TraceCategory::Random,
            "next_u64",
            self.kind,
            Decision::Allowed,
            Some(if self.deterministic {
                "replay.deterministic=true".into()
            } else {
                "random.os_seeded_chacha20".into()
            }),
            json!({ "bytes": 8 }),
        );
        Ok(val)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        use rand::Rng as _;
        self.inner.fill_bytes(dest);
        self.tracer.record(
            TraceCategory::Random,
            "fill_bytes",
            self.kind,
            Decision::Allowed,
            Some(if self.deterministic {
                "replay.deterministic=true".into()
            } else {
                "random.os_seeded_chacha20".into()
            }),
            json!({ "bytes": dest.len() }),
        );
        Ok(())
    }
}
