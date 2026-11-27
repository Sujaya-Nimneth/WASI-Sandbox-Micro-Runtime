use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sandbox_policy::PolicySpec;
use sandbox_vfs::{BaseLayer, VfsInstance};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Store, Trap};
use wasmtime_wasi::{I32Exit, WasiCtx};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::cache::CachedComponent;
use crate::compat::{SandboxStoreState, p2, p3};
use crate::deterministic::{SandboxMonotonicClock, SandboxRng, SandboxWallClock};
use crate::engine::SandboxRuntime;
use crate::error::SandboxError;
use crate::http_proxy::{DnsResolver, SandboxHttpHooks};
use crate::limiter::SandboxResourceLimiter;
use crate::report::{
    Decision, ExecutionReport, ExecutionStatus, StreamChunk, TraceCategory, TrapKind, WasiStandard,
};
use crate::stdio::{BoundedCapturePipe, StdioKind};
use crate::tracer::HostcallTracer;
use crate::validator::{ComponentInspect, MAX_UPLOAD_WASM_BYTES, validate_wasm_bytes};

/// Request payload specifying WebAssembly bytes, policy, arguments, and cancellation controls.
#[derive(Clone)]
pub struct RunRequest {
    /// Raw WebAssembly component binary bytes.
    pub wasm_bytes: Vec<u8>,
    /// Pre-validated zero-trust capability policy.
    pub policy: PolicySpec,
    /// Explicit CLI arguments passed to `wasi:cli/environment.get-arguments`.
    pub args: Vec<String>,
    /// Optional maximum binary size override (defaults to [`MAX_UPLOAD_WASM_BYTES`]).
    pub max_wasm_bytes: usize,
    /// Optional cancellation token triggered on client disconnect or user abort.
    pub cancel_token: CancellationToken,
    /// Optional base layer override (defaults to fixture named in `policy.vfs.base_fixture`).
    pub base_layer: Option<Arc<BaseLayer>>,
    /// Optional custom DNS resolver (used in tests for deterministic SSRF/DNS-rebinding simulation).
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
}

impl RunRequest {
    /// Constructs a run request with default 5 MiB binary ceiling and no arguments.
    #[must_use]
    pub fn new(wasm_bytes: Vec<u8>, policy: PolicySpec) -> Self {
        Self {
            wasm_bytes,
            policy,
            args: Vec::new(),
            max_wasm_bytes: MAX_UPLOAD_WASM_BYTES,
            cancel_token: CancellationToken::new(),
            base_layer: None,
            dns_resolver: None,
        }
    }
}

impl SandboxRuntime {
    /// Inspects and pre-validates a WebAssembly component without executing it.
    pub fn inspect_component(
        &self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<ComponentInspect, SandboxError> {
        let (inspect, _) = validate_wasm_bytes(bytes, max_bytes)?;
        Ok(inspect)
    }

    /// Executes a WebAssembly component synchronously-awaited and returns a full [`ExecutionReport`].
    pub async fn run(&self, req: RunRequest) -> Result<ExecutionReport, SandboxError> {
        self.run_with_stream(req, None).await
    }

    /// Executes a WebAssembly component while streaming live output/trace chunks to `stream_tx`.
    pub async fn run_with_stream(
        &self,
        req: RunRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamChunk>>,
    ) -> Result<ExecutionReport, SandboxError> {
        req.policy.validate()?;

        let permit = tokio::time::timeout(
            Duration::from_millis(500),
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| {
            SandboxError::PoolSaturated("timed out waiting for sandbox concurrency slot".into())
        })?
        .map_err(|_| SandboxError::Internal("runtime semaphore closed".into()))?;

        let cached = self.load_or_compile(&req.wasm_bytes, req.max_wasm_bytes)?;
        let run_id = Uuid::now_v7();
        let wasi_standard = cached.inspect.wasi_standard;
        let fuel_limit = req.policy.cpu.fuel_limit;

        let tracer = Arc::new(HostcallTracer::new(
            req.policy.trace.max_events,
            stream_tx.clone(),
        ));
        tracer.record(
            TraceCategory::Lifecycle,
            "run.start",
            &cached.inspect.sha256,
            Decision::Allowed,
            None,
            json!({
                "wasi_standard": format!("{wasi_standard:?}"),
                "deterministic": req.policy.replay.deterministic,
                "vfs_mode": format!("{:?}", req.policy.vfs.mode),
                "http_enabled": req.policy.http.enabled,
            }),
        );

        let base_layer = self.resolve_base_layer(&req);
        let vfs = Arc::new(Mutex::new(VfsInstance::new(
            base_layer,
            req.policy.vfs.clone(),
        )?));

        let stdout_pipe = BoundedCapturePipe::new(
            StdioKind::Stdout,
            req.policy.trace.max_stdout_bytes,
            stream_tx.clone(),
        );
        let stderr_pipe = BoundedCapturePipe::new(
            StdioKind::Stderr,
            req.policy.trace.max_stderr_bytes,
            stream_tx.clone(),
        );

        let cold_start_begin = Instant::now();
        let mut store = self.build_store(
            &req,
            Arc::clone(&vfs),
            Arc::clone(&tracer),
            stdout_pipe.clone(),
            stderr_pipe.clone(),
        )?;
        let linker = self.build_linker(wasi_standard)?;

        let pre_start = Instant::now();
        let timeout_dur = Duration::from_millis(req.policy.cpu.wall_timeout_ms);
        let (status, cold_start_us) = execute_component(
            &mut store,
            &cached.component,
            &linker,
            wasi_standard,
            cold_start_begin,
            timeout_dur,
            req.cancel_token,
        )
        .await?;

        let exec_ms = u64::try_from(pre_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let fuel_used = fuel_limit.saturating_sub(store.get_fuel().unwrap_or(0));
        let peak_mem_kb = store.data().limiter.peak_mem_kb();
        record_terminal_trace(&tracer, &status, fuel_used, exec_ms);

        drop(store);
        drop(permit);

        let vfs_diff = vfs.lock().compute_diff();
        if let Some(tx) = &stream_tx {
            let _ = tx.send(StreamChunk::VfsDiff(vfs_diff.clone()));
        }

        let (stdout, stdout_truncated) = stdout_pipe.snapshot();
        let (stderr, stderr_truncated) = stderr_pipe.snapshot();
        let (trace_events, dropped_trace_events) = tracer.snapshot();

        Ok(ExecutionReport {
            run_id,
            status,
            wasi_standard,
            cold_start_us,
            exec_ms,
            fuel_used,
            fuel_limit,
            peak_mem_kb,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            trace_events,
            dropped_trace_events,
            vfs_diff,
        })
    }

    fn resolve_base_layer(&self, req: &RunRequest) -> Arc<BaseLayer> {
        req.base_layer.clone().unwrap_or_else(|| {
            if req.policy.vfs.base_fixture.is_some() {
                BaseLayer::from_fixture_name(req.policy.vfs.base_fixture.as_deref())
            } else {
                Arc::clone(&self.default_base_layer)
            }
        })
    }

    fn build_store(
        &self,
        req: &RunRequest,
        vfs: Arc<Mutex<VfsInstance>>,
        tracer: Arc<HostcallTracer>,
        stdout_pipe: BoundedCapturePipe,
        stderr_pipe: BoundedCapturePipe,
    ) -> Result<Store<SandboxStoreState>, SandboxError> {
        let mut builder = WasiCtx::builder();
        builder.stdout(stdout_pipe);
        builder.stderr(stderr_pipe);
        if !req.args.is_empty() {
            builder.args(&req.args);
        }
        for (k, v) in &req.policy.env.allowlist {
            builder.env(k, v);
        }

        builder.wall_clock(SandboxWallClock::new(
            req.policy.replay.clone(),
            Arc::clone(&tracer),
        ));
        builder.monotonic_clock(SandboxMonotonicClock::new(
            req.policy.replay.clone(),
            Arc::clone(&tracer),
        ));
        builder.secure_random(SandboxRng::new(
            &req.policy.replay,
            0x5A17_0001,
            "wasi:random/random",
            Arc::clone(&tracer),
        ));
        builder.insecure_random(SandboxRng::new(
            &req.policy.replay,
            0x5A17_0002,
            "wasi:random/insecure",
            Arc::clone(&tracer),
        ));
        if req.policy.replay.deterministic {
            let seed128 = u128::from(req.policy.replay.seed)
                | (u128::from(req.policy.replay.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)) << 64);
            builder.insecure_random_seed(seed128);
        }

        let http_hooks = SandboxHttpHooks::new(
            req.policy.http.clone(),
            Arc::clone(&tracer),
            req.dns_resolver.clone(),
        );

        let state = SandboxStoreState {
            ctx: builder.build(),
            table: ResourceTable::new(),
            limiter: SandboxResourceLimiter::new(
                req.policy.memory.clone(),
                Some(Arc::clone(&tracer)),
            ),
            vfs,
            vfs_policy: req.policy.vfs.clone(),
            tracer,
            http_ctx: WasiHttpCtx::new(),
            http_hooks,
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store
            .set_fuel(req.policy.cpu.fuel_limit)
            .map_err(|err| SandboxError::Internal(format!("failed to set fuel: {err}")))?;
        store.set_epoch_deadline(1);
        store.epoch_deadline_async_yield_and_update(1);
        Ok(store)
    }

    fn build_linker(
        &self,
        wasi_standard: WasiStandard,
    ) -> Result<Linker<SandboxStoreState>, SandboxError> {
        let mut linker = Linker::new(&self.engine);
        match wasi_standard {
            WasiStandard::Preview2 => p2::add_p2_to_linker(&mut linker),
            WasiStandard::Preview3 => p3::add_p3_to_linker(&mut linker),
        }
        .map_err(|err| SandboxError::InstantiationFailed(err.to_string()))?;
        Ok(linker)
    }

    fn load_or_compile(
        &self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<CachedComponent, SandboxError> {
        let (inspect, digest) = validate_wasm_bytes(bytes, max_bytes)?;
        if let Some(hit) = self.cache.get(&digest) {
            return Ok(hit);
        }
        let component = Component::from_binary(&self.engine, bytes)
            .map_err(|err| SandboxError::CompilationFailed(err.to_string()))?;
        let entry = CachedComponent { component, inspect };
        self.cache.insert(digest, entry.clone());
        Ok(entry)
    }
}

async fn execute_component(
    store: &mut Store<SandboxStoreState>,
    component: &Component,
    linker: &Linker<SandboxStoreState>,
    wasi_standard: WasiStandard,
    cold_start_begin: Instant,
    timeout_dur: Duration,
    cancel: CancellationToken,
) -> Result<(ExecutionStatus, u64), SandboxError> {
    match wasi_standard {
        WasiStandard::Preview2 => {
            let command = wasmtime_wasi::p2::bindings::Command::instantiate_async(
                &mut *store,
                component,
                linker,
            )
            .await
            .map_err(|err| SandboxError::InstantiationFailed(err.to_string()))?;
            let cold_us = u64::try_from(cold_start_begin.elapsed().as_micros()).unwrap_or(u64::MAX);

            let outcome = drive_with_preemption(
                command.wasi_cli_run().call_run(&mut *store),
                timeout_dur,
                cancel,
            )
            .await;
            Ok((classify_outcome(outcome, &store.data().limiter), cold_us))
        }
        WasiStandard::Preview3 => {
            let command = wasmtime_wasi::p3::bindings::Command::instantiate_async(
                &mut *store,
                component,
                linker,
            )
            .await
            .map_err(|err| SandboxError::InstantiationFailed(err.to_string()))?;
            let cold_us = u64::try_from(cold_start_begin.elapsed().as_micros()).unwrap_or(u64::MAX);

            let outcome = drive_with_preemption(
                async {
                    store
                        .run_concurrent(async move |accessor| {
                            command.wasi_cli_run().call_run(accessor).await
                        })
                        .await
                        .and_then(|inner| inner)
                },
                timeout_dur,
                cancel,
            )
            .await;
            Ok((classify_outcome(outcome, &store.data().limiter), cold_us))
        }
    }
}

enum PreemptOutcome {
    Finished(wasmtime::Result<Result<(), ()>>),
    TimedOut,
    Cancelled,
}

async fn drive_with_preemption<F>(
    fut: F,
    timeout: Duration,
    cancel: CancellationToken,
) -> PreemptOutcome
where
    F: std::future::Future<Output = wasmtime::Result<Result<(), ()>>>,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => PreemptOutcome::Cancelled,
        () = tokio::time::sleep(timeout) => PreemptOutcome::TimedOut,
        res = fut => PreemptOutcome::Finished(res),
    }
}

fn record_terminal_trace(
    tracer: &HostcallTracer,
    status: &ExecutionStatus,
    fuel_used: u64,
    exec_ms: u64,
) {
    match status {
        ExecutionStatus::Exited(code) => {
            tracer.record(
                TraceCategory::Lifecycle,
                "run.exit",
                "wasi:cli/run",
                Decision::Allowed,
                None,
                json!({ "exit_code": code, "fuel_used": fuel_used, "exec_ms": exec_ms }),
            );
        }
        ExecutionStatus::Trapped(kind) => {
            tracer.record(
                TraceCategory::Trap,
                "run.trap",
                "wasi:cli/run",
                Decision::Denied,
                Some("runtime.preemption".into()),
                json!({ "trap": kind, "fuel_used": fuel_used, "exec_ms": exec_ms }),
            );
        }
    }
}

fn classify_outcome(outcome: PreemptOutcome, limiter: &SandboxResourceLimiter) -> ExecutionStatus {
    match outcome {
        PreemptOutcome::Cancelled => ExecutionStatus::Trapped(TrapKind::Cancelled),
        PreemptOutcome::TimedOut => ExecutionStatus::Trapped(TrapKind::Timeout),
        PreemptOutcome::Finished(Ok(Ok(()))) => ExecutionStatus::Exited(0),
        PreemptOutcome::Finished(Ok(Err(()))) => ExecutionStatus::Exited(1),
        PreemptOutcome::Finished(Err(err)) => {
            if let Some(exit) = err.downcast_ref::<I32Exit>() {
                return ExecutionStatus::Exited(exit.0);
            }
            if limiter.memory_limit_hit() || limiter.table_limit_hit() {
                return ExecutionStatus::Trapped(TrapKind::MemoryLimitExceeded);
            }
            if let Some(trap) = err.downcast_ref::<Trap>() {
                let kind = match trap {
                    Trap::OutOfFuel => TrapKind::OutOfFuel,
                    Trap::Interrupt => TrapKind::Timeout,
                    Trap::StackOverflow => TrapKind::StackOverflow,
                    Trap::UnreachableCodeReached => TrapKind::Unreachable,
                    _ => TrapKind::Other(err.to_string()),
                };
                return ExecutionStatus::Trapped(kind);
            }
            ExecutionStatus::Trapped(TrapKind::Other(err.to_string()))
        }
    }
}
