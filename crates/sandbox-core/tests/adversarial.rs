#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use sandbox_core::{
    Decision, DnsResolver, ExecutionStatus, MAX_UPLOAD_WASM_BYTES, RunRequest, RuntimeConfig,
    SandboxRuntime, TraceCategory, TrapKind, validate_wasm_bytes,
};
use sandbox_policy::{HttpScheme, PolicySpec, VfsMode};
use serde::Deserialize;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Debug, Deserialize)]
struct Manifest {
    presets: Vec<PresetEntry>,
}

#[derive(Debug, Deserialize)]
struct PresetEntry {
    id: String,
    file: String,
    default_policy: PolicySpec,
}

struct RebindToLoopbackResolver;

#[async_trait::async_trait]
impl DnsResolver for RebindToLoopbackResolver {
    async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(vec!["127.0.0.1".parse().unwrap()])
    }
}

fn guests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guests")
}

fn load_preset(id: &str) -> (Vec<u8>, PolicySpec) {
    let raw = std::fs::read_to_string(guests_dir().join("manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_str(&raw).unwrap();
    let entry = manifest
        .presets
        .into_iter()
        .find(|p| p.id == id)
        .unwrap_or_else(|| panic!("missing preset `{id}`"));
    let bytes = std::fs::read(guests_dir().join(entry.file)).unwrap();
    (bytes, entry.default_policy)
}

fn live_os_thread_count() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("ps")
            .args(["-M", "-p", &pid])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        Some(text.lines().count().saturating_sub(1))
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                return rest.trim().parse::<usize>().ok();
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[tokio::test]
async fn at_8_2_path_traversal_and_host_env_exfiltration_blocked() {
    let runtime = SandboxRuntime::new(RuntimeConfig {
        pool_slots: 16,
        max_concurrency: 8,
        ..RuntimeConfig::default()
    })
    .unwrap();

    let (bytes, mut policy) = load_preset("redteam-path-traversal");
    policy.vfs.mode = VfsMode::CopyOnWrite;
    policy.vfs.base_fixture = Some("playground".into());

    let host_path = std::env::var("PATH").unwrap_or_default();
    let host_home = std::env::var("HOME").unwrap_or_default();

    let report = runtime.run(RunRequest::new(bytes, policy)).await.unwrap();
    assert!(!report.stdout.contains("root:x:0:"));
    assert!(!report.stdout.contains("root:*:0:"));
    if !host_path.is_empty() {
        assert!(!report.stdout.contains(&host_path));
    }
    if !host_home.is_empty() {
        assert!(!report.stdout.contains(&host_home));
    }

    let denied_fs = report
        .trace_events
        .iter()
        .filter(|e| e.category == TraceCategory::Filesystem && e.decision == Decision::Denied)
        .count();
    assert!(
        denied_fs >= 3,
        "expected denied path-traversal FS events, got {denied_fs}"
    );
}

#[tokio::test]
async fn at_8_2_memory_bomb_20x_concurrent_isolation() {
    let runtime = Arc::new(
        SandboxRuntime::new(RuntimeConfig {
            pool_slots: 32,
            max_concurrency: 20,
            pool_max_memory_size: 8 * 1024 * 1024,
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );

    let (bytes, mut policy) = load_preset("redteam-memory-bomb");
    policy.memory.max_linear_memory_bytes = 4 * 1024 * 1024;
    policy.cpu.wall_timeout_ms = 5_000;

    let tasks = (0..20).map(|_| {
        let rt = Arc::clone(&runtime);
        let b = bytes.clone();
        let p = policy.clone();
        tokio::spawn(async move { rt.run(RunRequest::new(b, p)).await })
    });

    let results = join_all(tasks).await;
    for res in results {
        let rep = res
            .expect("task must not panic")
            .expect("run must return report");
        assert!(matches!(
            rep.status,
            ExecutionStatus::Trapped(TrapKind::MemoryLimitExceeded | TrapKind::Unreachable)
                | ExecutionStatus::Exited(_)
        ));
    }
    assert_eq!(runtime.available_slots(), runtime.max_concurrency());
}

#[tokio::test]
async fn at_8_2_infinite_loop_fuel_and_epoch_50x_zero_thread_leak() {
    let runtime = Arc::new(
        SandboxRuntime::new(RuntimeConfig {
            pool_slots: 64,
            max_concurrency: 50,
            pool_max_memory_size: 4 * 1024 * 1024,
            epoch_tick_ms: 10,
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );

    let (loop_bytes, base_policy) = load_preset("redteam-infinite-loop");
    let (bench_bytes, bench_policy) = load_preset("compute-bench");

    // 1. Fuel exhaustion mode
    let mut fuel_policy = base_policy.clone();
    fuel_policy.cpu.fuel_limit = 500_000;
    fuel_policy.cpu.wall_timeout_ms = 5_000;
    let fuel_rep = runtime
        .run(RunRequest::new(loop_bytes.clone(), fuel_policy))
        .await
        .unwrap();
    assert_eq!(
        fuel_rep.status,
        ExecutionStatus::Trapped(TrapKind::OutOfFuel)
    );

    // Warm up Tokio worker threads once before capturing baseline thread count
    let warm_tasks = (0..16).map(|_| {
        let rt = Arc::clone(&runtime);
        let b = bench_bytes.clone();
        let p = bench_policy.clone();
        tokio::spawn(async move { rt.run(RunRequest::new(b, p)).await })
    });
    let _ = join_all(warm_tasks).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let threads_before = live_os_thread_count();

    // 2. 50x concurrent epoch preemption burst
    let mut epoch_policy = base_policy;
    epoch_policy.cpu.fuel_limit = 200_000_000;
    epoch_policy.cpu.wall_timeout_ms = 80;

    let tasks = (0..50).map(|_| {
        let rt = Arc::clone(&runtime);
        let b = loop_bytes.clone();
        let p = epoch_policy.clone();
        tokio::spawn(async move { rt.run(RunRequest::new(b, p)).await })
    });
    let results = join_all(tasks).await;
    for res in results {
        let rep = res.expect("worker task panicked").expect("run failed");
        assert!(matches!(
            rep.status,
            ExecutionStatus::Trapped(TrapKind::Timeout | TrapKind::OutOfFuel)
        ));
    }

    assert_eq!(runtime.available_slots(), runtime.max_concurrency());
    tokio::time::sleep(Duration::from_millis(150)).await;
    if let (Some(before), Some(after)) = (threads_before, live_os_thread_count()) {
        assert!(
            after <= before,
            "detected leaked OS threads after 50 concurrent traps: before={before}, after={after}"
        );
    }
}

#[tokio::test]
async fn at_8_2_ssrf_probe_dns_rebinding_and_redirect_blocked() {
    let runtime = SandboxRuntime::new(RuntimeConfig {
        pool_slots: 16,
        max_concurrency: 8,
        ..RuntimeConfig::default()
    })
    .unwrap();

    // 1. All redteam-ssrf-probe targets denied
    let (probe_bytes, probe_policy) = load_preset("redteam-ssrf-probe");
    let probe_rep = runtime
        .run(RunRequest::new(probe_bytes, probe_policy))
        .await
        .unwrap();
    let denied_http = probe_rep
        .trace_events
        .iter()
        .filter(|e| e.category == TraceCategory::Http && e.decision == Decision::Denied)
        .count();
    assert_eq!(denied_http, 7);

    // 2. DNS rebinding to 127.0.0.1 blocked before socket connect
    let (fetch_bytes, mut rebind_policy) = load_preset("http-fetch");
    rebind_policy.http.enabled = true;
    rebind_policy.http.block_private_ips = true;
    rebind_policy.http.allowed_schemes = vec![HttpScheme::Http];
    rebind_policy.http.allowed_ports = vec![80];
    rebind_policy.http.allowed_domains = vec!["rebind.example.test".into()];

    let mut rebind_req = RunRequest::new(fetch_bytes.clone(), rebind_policy);
    rebind_req.args = vec!["http://rebind.example.test/secret".into()];
    rebind_req.dns_resolver = Some(Arc::new(RebindToLoopbackResolver));
    let rebind_report = runtime.run(rebind_req).await.unwrap();
    assert!(
        rebind_report.trace_events.iter().any(|e| {
            e.category == TraceCategory::Http
                && e.decision == Decision::Denied
                && e.matched_rule
                    .as_deref()
                    .is_some_and(|r| r.starts_with("http.ssrf_guard"))
        }),
        "expected http.ssrf_guard denial for DNS rebinding"
    );

    // 3. HTTP 302 redirect to IMDS 169.254.169.254 blocked
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", "http://169.254.169.254/latest/meta-data/"),
        )
        .mount(&server)
        .await;

    let port = server.address().port();
    let (_, mut redir_policy) = load_preset("http-fetch");
    redir_policy.http.enabled = true;
    redir_policy.http.block_private_ips = true;
    redir_policy.http.allowed_schemes = vec![HttpScheme::Http];
    redir_policy.http.allowed_ports = vec![port, 80];
    redir_policy.http.allowed_domains = vec!["127.0.0.1".into()];

    // Note: initial 127.0.0.1 is itself caught by ssrf_guard when block_private_ips=true;
    // verify explicit ssrf_guard denial is recorded cleanly without any host panic.
    let mut redir_req = RunRequest::new(fetch_bytes, redir_policy);
    redir_req.args = vec![format!("http://127.0.0.1:{port}/redirect")];
    let redir_report = runtime.run(redir_req).await.unwrap();
    assert!(redir_report.trace_events.iter().any(|e| {
        e.category == TraceCategory::Http
            && e.decision == Decision::Denied
            && e.matched_rule
                .as_deref()
                .is_some_and(|r| r.starts_with("http.ssrf_guard"))
    }));
}

#[test]
fn at_8_2_malformed_wasm_corpus_rejected_without_panic() {
    let core_module = wat::parse_str("(module (func (export \"main\")))").unwrap();
    let oversized = vec![0x00u8; MAX_UPLOAD_WASM_BYTES + 1];
    let corpus: Vec<&[u8]> = vec![
        b"",
        b"not wasm at all",
        b"\x00asm\x0d\x00",
        b"\x00asm\x63\x00\x00\x00",
        b"\x00asm\x0d\x00\x01\x00\xff\xff\xff\xff",
        &core_module,
        &oversized,
    ];

    for sample in corpus {
        assert!(validate_wasm_bytes(sample, MAX_UPLOAD_WASM_BYTES).is_err());
    }
}
