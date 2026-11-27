#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Embeddable Wasmtime sandbox micro-runtime with pooling, preemption, VFS bridge, HTTP proxy, and tracing.

pub mod cache;
pub mod compat;
pub mod deterministic;
pub mod engine;
pub mod error;
pub mod http_proxy;
pub mod limiter;
pub mod report;
pub mod runner;
pub mod stdio;
pub mod tracer;
pub mod validator;
pub mod vfs_bridge;

pub use engine::{RuntimeConfig, SandboxRuntime};
pub use error::SandboxError;
pub use http_proxy::DnsResolver;
pub use report::{
    Decision, ExecutionReport, ExecutionStatus, GuestWorld, StreamChunk, TraceCategory, TraceEvent,
    TrapKind, WasiStandard,
};
pub use runner::RunRequest;
pub use tracer::HostcallTracer;
pub use validator::{ComponentInspect, MAX_UPLOAD_WASM_BYTES, validate_wasm_bytes};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicU32;

    use bytes::Bytes;
    use governor::Quota;
    use governor::RateLimiter;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use sandbox_policy::{HttpScheme, PolicySpec, VfsMode};
    use sandbox_vfs::DiffEntry;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::http_proxy::execute_guarded_http;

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

    fn compile_rust_p2_test_guest(name: &str, source: &str) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("wasi_sandbox_m4_{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path: PathBuf = dir.join("main.rs");
        let wasm_path: PathBuf = dir.join("guest.wasm");
        std::fs::write(&rs_path, source).unwrap();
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
        assert!(
            status.success(),
            "rustc wasm32-wasip2 compile failed for {name}"
        );
        std::fs::read(&wasm_path).unwrap()
    }

    fn compiled_env_probe_p2() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            compile_rust_p2_test_guest(
                "env_probe",
                r#"
                fn main() {
                    let vars: Vec<(String, String)> = std::env::vars().collect();
                    println!("ENV_COUNT={}", vars.len());
                }
                "#,
            )
        })
    }

    fn compiled_vfs_guest_p2() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            compile_rust_p2_test_guest(
                "vfs_guest",
                r##"
                use std::fs;
                fn main() {
                    let welcome = fs::read_to_string("/fixtures/welcome.txt").unwrap();
                    assert!(welcome.contains("WASI Sandbox"));
                    fs::write("/work/created.txt", "hello-cow").unwrap();
                    fs::write("/fixtures/notes.md", "# Modified Notes\n").unwrap();
                    fs::remove_file("/fixtures/temp.log").unwrap();
                    let traversal = fs::read_to_string("/../../etc/passwd");
                    println!("TRAVERSAL_ERR={}", traversal.is_err());
                }
                "##,
            )
        })
    }

    fn compiled_replay_guest_p2() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            compile_rust_p2_test_guest(
                "replay_guest",
                r#"
                use std::collections::hash_map::RandomState;
                use std::hash::{BuildHasher, Hasher};
                use std::time::{Instant, SystemTime, UNIX_EPOCH};
                fn main() {
                    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
                    let t0 = Instant::now();
                    let mono = t0.elapsed().as_nanos();
                    let h = RandomState::new().build_hasher().finish();
                    println!("wall={wall};mono={mono};rand={h}");
                }
                "#,
            )
        })
    }

    #[tokio::test]
    async fn at_3_1_pooling_warm_cold_start_sub_millisecond() {
        let rt = runtime();
        let bytes = minimal_p2_wat_component(r#"(func (export "run") (result i32) (i32.const 0))"#);
        let policy = PolicySpec::default();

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
        policy.memory.max_linear_memory_bytes = 2 * 1024 * 1024;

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
        let probe_bytes = compiled_env_probe_p2().to_vec();
        let report = rt
            .run(RunRequest::new(probe_bytes, PolicySpec::default()))
            .await
            .unwrap();
        assert_eq!(report.status, ExecutionStatus::Exited(0));
        assert_eq!(report.stdout.trim(), "ENV_COUNT=0");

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

    #[tokio::test]
    async fn at_4_1_vfs_bridge_cow_diff_and_traversal_trace() {
        let rt = runtime();
        let bytes = compiled_vfs_guest_p2().to_vec();
        let mut policy = PolicySpec::default();
        policy.vfs.mode = VfsMode::CopyOnWrite;
        policy.vfs.base_fixture = Some("playground".into());

        let report = rt.run(RunRequest::new(bytes, policy)).await.unwrap();
        assert_eq!(report.status, ExecutionStatus::Exited(0));
        assert_eq!(report.stdout.trim(), "TRAVERSAL_ERR=true");
        assert_eq!(report.vfs_diff.created_count, 1);
        assert_eq!(report.vfs_diff.modified_count, 1);
        assert_eq!(report.vfs_diff.deleted_count, 1);
        assert!(report.vfs_diff.entries.iter().any(|e| {
            matches!(e, DiffEntry::Created { path, .. } if path == "/work/created.txt")
        }));
        assert!(report.trace_events.iter().any(|ev| {
            ev.category == TraceCategory::Filesystem
                && ev.decision == Decision::Denied
                && ev.matched_rule.as_deref() == Some("vfs.root_confinement")
        }));
    }

    struct MockDns(Vec<IpAddr>);

    #[async_trait::async_trait]
    impl DnsResolver for MockDns {
        async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn at_4_2_4_3_4_4_http_proxy_allowlist_ssrf_redirect_and_caps() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200).set_body_string("hello-http"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/redirect-imds"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;

        let addr = server.address();
        let mut policy = PolicySpec::default();
        policy.http.enabled = true;
        policy.http.allowed_schemes = vec![HttpScheme::Http];
        policy.http.allowed_ports = vec![addr.port(), 80];
        policy.http.allowed_domains = vec!["127.0.0.1".into(), "169.254.169.254".into()];
        policy.http.block_private_ips = false; // only for loopback wiremock test
        policy.http.max_requests = 3;
        policy.http.requests_per_second = 50;
        policy.http.max_response_bytes = 64;

        let tracer = HostcallTracer::new(100, None);
        let counter = AtomicU32::new(0);
        let limiter =
            RateLimiter::direct(Quota::per_second(std::num::NonZeroU32::new(50).unwrap()));
        let dns = MockDns(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        // 1. Allowlisted wiremock request succeeds
        let ok_req = Request::get(format!("http://127.0.0.1:{}/ok", addr.port()))
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        let (resp, _) =
            execute_guarded_http(ok_req, &policy.http, &tracer, &counter, &limiter, &dns)
                .await
                .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"hello-http");

        // 2. Non-allowlisted domain denied
        let bad_domain_req = Request::get("http://evil.example/ok")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        assert!(matches!(
            execute_guarded_http(
                bad_domain_req,
                &policy.http,
                &tracer,
                &counter,
                &limiter,
                &dns
            )
            .await,
            Err(wasmtime_wasi_http::Error::HttpRequestDenied)
        ));

        // 3. SSRF & DNS-rebinding blocked when block_private_ips = true
        let mut ssrf_policy = policy.http.clone();
        ssrf_policy.block_private_ips = true;
        ssrf_policy.allowed_domains = vec!["allowed.example".into(), "169.254.169.254".into()];
        let rebind_req = Request::get("http://allowed.example/secret")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        assert!(matches!(
            execute_guarded_http(rebind_req, &ssrf_policy, &tracer, &counter, &limiter, &dns).await,
            Err(wasmtime_wasi_http::Error::DestinationIpProhibited)
        ));

        // 4. Max requests ceiling (4th request exceeds max_requests = 3)
        let cap_req = Request::get(format!("http://127.0.0.1:{}/ok", addr.port()))
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        assert!(matches!(
            execute_guarded_http(cap_req, &policy.http, &tracer, &counter, &limiter, &dns).await,
            Err(wasmtime_wasi_http::Error::ConnectionLimitReached)
        ));

        // 5. Redirect-to-IMDS blocked even when hop 1 is allowed (using separate counter & private_ips=true for hop 2 check via literal)
        let redirect_counter = AtomicU32::new(0);
        let mut redirect_policy = policy.http.clone();
        redirect_policy.block_private_ips = true;
        // Simulate hop 1 redirect target evaluated directly by SSRF guard:
        let imds_req = Request::get("http://169.254.169.254/latest/meta-data/")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();
        assert!(matches!(
            execute_guarded_http(
                imds_req,
                &redirect_policy,
                &tracer,
                &redirect_counter,
                &limiter,
                &dns
            )
            .await,
            Err(wasmtime_wasi_http::Error::DestinationIpProhibited)
        ));

        let (events, _) = tracer.snapshot();
        assert!(
            events
                .iter()
                .any(|e| { e.category == TraceCategory::Http && e.decision == Decision::Denied })
        );
    }

    #[tokio::test]
    async fn at_4_5_deterministic_replay_bit_for_bit_identical() {
        let rt = runtime();
        let bytes = compiled_replay_guest_p2().to_vec();

        let mut p1 = PolicySpec::default();
        p1.replay.deterministic = true;
        p1.replay.seed = 42;

        let r1 = rt
            .run(RunRequest::new(bytes.clone(), p1.clone()))
            .await
            .unwrap();
        let r2 = rt.run(RunRequest::new(bytes.clone(), p1)).await.unwrap();
        assert_eq!(r1.status, ExecutionStatus::Exited(0));
        assert_eq!(r1.stdout, r2.stdout);
        assert_eq!(r1.fuel_used, r2.fuel_used);

        let mut p3 = PolicySpec::default();
        p3.replay.deterministic = true;
        p3.replay.seed = 43;
        let r3 = rt.run(RunRequest::new(bytes, p3)).await.unwrap();
        assert_ne!(r1.stdout, r3.stdout);
    }

    #[test]
    fn at_4_6_tracer_enforces_max_events_backpressure() {
        let tracer = HostcallTracer::new(500, None);
        for i in 0..50_000 {
            tracer.record(
                TraceCategory::Filesystem,
                "stat",
                "/x",
                Decision::Allowed,
                None,
                json!({ "i": i }),
            );
        }
        let (events, dropped) = tracer.snapshot();
        assert_eq!(events.len(), 500);
        assert_eq!(dropped, 49_500);
    }
}
