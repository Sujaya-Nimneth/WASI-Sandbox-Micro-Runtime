#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Embeddable Wasmtime sandbox micro-runtime with pooling, preemption, VFS bridge, HTTP proxy, and tracing.

pub mod cache;
pub mod compat;
pub mod engine;
pub mod error;
pub mod limiter;
pub mod report;
pub mod runner;
pub mod stdio;
pub mod validator;

pub use engine::{RuntimeConfig, SandboxRuntime};
pub use error::SandboxError;
pub use report::{
    Decision, ExecutionReport, ExecutionStatus, GuestWorld, StreamChunk, TraceCategory, TraceEvent,
    TrapKind, WasiStandard,
};
pub use runner::RunRequest;
pub use validator::{ComponentInspect, MAX_UPLOAD_WASM_BYTES, validate_wasm_bytes};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::OnceLock;

    use sandbox_policy::PolicySpec;

    use super::*;

    fn runtime() -> SandboxRuntime {
        SandboxRuntime::new(RuntimeConfig {
            pool_slots: 32,
            max_concurrency: 16,
            ..RuntimeConfig::default()
        })
        .unwrap()
    }

    fn minimal_p2_wat_component(core_body_wat: &str) -> Vec<u8> {
        let src = format!(
            r#"
            (component
                (core module $m
                    {core_body_wat}
                )
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $cli (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $cli))
            )
            "#
        );
        wat::parse_str(&src).unwrap()
    }

    fn minimal_p3_wat_component(core_body_wat: &str) -> Vec<u8> {
        let src = format!(
            r#"
            (component
                (core module $m
                    {core_body_wat}
                )
                (core instance $i (instantiate $m))
                (func $run async (result (result)) (canon lift (core func $i "run")))
                (instance $cli (export "run" (func $run)))
                (export "wasi:cli/run@0.3.0" (instance $cli))
            )
            "#
        );
        wat::parse_str(&src).unwrap()
    }

    /// Compiles a minimal real Rust `wasm32-wasip2` component once for std env/isolation verification.
    fn compiled_env_probe_p2() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            let dir = std::env::temp_dir().join("wasi_sandbox_m3_probe");
            std::fs::create_dir_all(&dir).unwrap();
            let rs_path: PathBuf = dir.join("probe.rs");
            let wasm_path: PathBuf = dir.join("probe.wasm");
            std::fs::write(
                &rs_path,
                r#"
                fn main() {
                    let vars: Vec<(String, String)> = std::env::vars().collect();
                    println!("ENV_COUNT={}", vars.len());
                }
                "#,
            )
            .unwrap();
            let status = Command::new("rustc")
                .args([
                    "--target",
                    "wasm32-wasip2",
                    "-O",
                    "-o",
                    wasm_path.to_str().unwrap(),
                    rs_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "rustc wasm32-wasip2 probe failed");
            std::fs::read(&wasm_path).unwrap()
        })
    }

    #[tokio::test]
    async fn at_3_1_pooling_warm_cold_start_sub_millisecond() {
        let rt = runtime();
        let bytes = minimal_p2_wat_component(r#"(func (export "run") (result i32) (i32.const 0))"#);
        let policy = PolicySpec::default();

        // Warm compile cache + pooling allocator slot
        let warmup = rt
            .run(RunRequest::new(bytes.clone(), policy.clone()))
            .await
            .unwrap();
        assert_eq!(warmup.status, ExecutionStatus::Exited(0));

        let mut samples = Vec::with_capacity(50);
        for _ in 0..50 {
            let rep = rt
                .run(RunRequest::new(bytes.clone(), policy.clone()))
                .await
                .unwrap();
            assert_eq!(rep.status, ExecutionStatus::Exited(0));
            samples.push(rep.cold_start_us);
        }
        samples.sort_unstable();
        let median = samples[samples.len() / 2];
        assert!(
            median < 1_000,
            "expected warm-pool median cold_start_us < 1000 us, got {median} us"
        );
    }

    #[tokio::test]
    async fn at_3_2_fuel_exhaustion_preempts_infinite_loop() {
        let rt = runtime();
        let bytes = minimal_p2_wat_component(
            r#"(func (export "run") (result i32) (loop $l (br $l)) (i32.const 0))"#,
        );
        let mut policy = PolicySpec::default();
        policy.cpu.fuel_limit = 50_000;
        policy.cpu.wall_timeout_ms = 5_000;

        let report = rt.run(RunRequest::new(bytes, policy)).await.unwrap();
        assert_eq!(report.status, ExecutionStatus::Trapped(TrapKind::OutOfFuel));
        assert_eq!(report.fuel_used, 50_000);
        assert!(report.exec_ms < 500);
    }

    #[tokio::test]
    async fn at_3_3_epoch_interruption_enforces_wall_timeout() {
        let rt = runtime();
        let bytes = minimal_p2_wat_component(
            r#"(func (export "run") (result i32) (loop $l (br $l)) (i32.const 0))"#,
        );
        let mut policy = PolicySpec::default();
        policy.cpu.fuel_limit = u64::MAX / 4;
        policy.cpu.wall_timeout_ms = 100;

        let report = rt.run(RunRequest::new(bytes, policy)).await.unwrap();
        assert_eq!(report.status, ExecutionStatus::Trapped(TrapKind::Timeout));
        assert!(report.exec_ms >= 90 && report.exec_ms < 1_000);
    }

    #[tokio::test]
    async fn at_3_4_resource_limiter_caps_linear_memory() {
        let rt = runtime();
        let bytes = minimal_p2_wat_component(
            r#"
            (memory 1)
            (func (export "run") (result i32)
                (drop (memory.grow (i32.const 100)))
                (if (i32.eq (memory.size) (i32.const 1))
                    (then (unreachable))
                )
                (i32.const 0)
            )
            "#,
        );
        let mut policy = PolicySpec::default();
        policy.memory.max_linear_memory_bytes = 2 * 1024 * 1024; // 2 MiB (32 pages), growth by 100 fails

        let report = rt.run(RunRequest::new(bytes, policy)).await.unwrap();
        assert_eq!(
            report.status,
            ExecutionStatus::Trapped(TrapKind::MemoryLimitExceeded)
        );
        assert!(report.peak_mem_kb <= 2048);
    }

    #[tokio::test]
    async fn at_3_5_zero_trust_env_and_disallowed_interface_rejection() {
        let rt = runtime();

        // 1. Real Rust wasm32-wasip2 component sees 0 env vars unless allowlisted
        let probe_bytes = compiled_env_probe_p2().to_vec();
        let report = rt
            .run(RunRequest::new(probe_bytes, PolicySpec::default()))
            .await
            .unwrap();
        assert_eq!(report.status, ExecutionStatus::Exited(0));
        assert_eq!(report.stdout.trim(), "ENV_COUNT=0");

        // 2. Component importing disallowed `wasi:sockets/instance-network` function fails instantiation cleanly
        let sockets_wat = r#"
        (component
            (import "wasi:sockets/instance-network@0.2.0" (instance
                (export "instance-network" (func))
            ))
            (core module $m (func (export "run") (result i32) (i32.const 0)))
            (core instance $i (instantiate $m))
            (func $run (result (result)) (canon lift (core func $i "run")))
            (instance $cli (export "run" (func $run)))
            (export "wasi:cli/run@0.2.0" (instance $cli))
        )
        "#;
        let bad_bytes = wat::parse_str(sockets_wat).unwrap();
        let err = rt
            .run(RunRequest::new(bad_bytes, PolicySpec::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SandboxError::InstantiationFailed(_)),
            "expected InstantiationFailed for disallowed interface, got {err:?}"
        );
    }

    #[tokio::test]
    async fn at_3_6_dual_wasi_p2_and_p3_execution() {
        let rt = runtime();
        let p2_bytes =
            minimal_p2_wat_component(r#"(func (export "run") (result i32) (i32.const 0))"#);
        let p3_bytes =
            minimal_p3_wat_component(r#"(func (export "run") (result i32) (i32.const 0))"#);

        let r2 = rt
            .run(RunRequest::new(p2_bytes, PolicySpec::default()))
            .await
            .unwrap();
        assert_eq!(r2.wasi_standard, WasiStandard::Preview2);
        assert_eq!(r2.status, ExecutionStatus::Exited(0));

        let r3 = rt
            .run(RunRequest::new(p3_bytes, PolicySpec::default()))
            .await
            .unwrap();
        assert_eq!(r3.wasi_standard, WasiStandard::Preview3);
        assert_eq!(r3.status, ExecutionStatus::Exited(0));
    }
}
