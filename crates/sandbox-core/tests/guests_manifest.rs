#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::path::PathBuf;

use sandbox_core::{
    Decision, ExecutionStatus, RunRequest, RuntimeConfig, SandboxRuntime, TraceCategory, TrapKind,
    WasiStandard, validate_wasm_bytes,
};
use sandbox_policy::{HttpScheme, PolicySpec};
use sandbox_vfs::DiffEntry;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Debug, Deserialize)]
struct Manifest {
    presets: Vec<PresetEntry>,
}

#[derive(Debug, Deserialize)]
struct PresetEntry {
    id: String,
    category: String,
    wasi_version: String,
    file: String,
    sha256: String,
    size_bytes: usize,
    default_policy: PolicySpec,
}

fn guests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guests")
}

fn load_manifest() -> Manifest {
    let raw = std::fs::read_to_string(guests_dir().join("manifest.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[test]
fn at_5_1_5_2_manifest_integrity_and_size_bounds() {
    let manifest = load_manifest();
    assert_eq!(manifest.presets.len(), 7);

    let mut wasi_versions = HashSet::new();
    for preset in &manifest.presets {
        let path = guests_dir().join(&preset.file);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), preset.size_bytes);
        assert!(
            bytes.len() < 500 * 1024,
            "preset `{}` exceeded 500 KiB ({} bytes)",
            preset.id,
            bytes.len()
        );
        assert_eq!(sha256_hex(&bytes), preset.sha256);
        preset.default_policy.validate().unwrap();

        let (inspect, _) = validate_wasm_bytes(&bytes, 5 * 1024 * 1024).unwrap();
        let expected_std = match preset.wasi_version.as_str() {
            "0.2" => WasiStandard::Preview2,
            "0.3" => WasiStandard::Preview3,
            other => panic!("unexpected wasi_version `{other}`"),
        };
        assert_eq!(inspect.wasi_standard, expected_std);
        wasi_versions.insert(preset.wasi_version.clone());
    }

    assert!(wasi_versions.contains("0.2"));
    assert!(wasi_versions.contains("0.3"));
}

#[tokio::test]
async fn at_5_3_all_7_presets_execute_cleanly_against_sandbox_core() {
    let manifest = load_manifest();
    let rt = SandboxRuntime::new(RuntimeConfig {
        pool_slots: 32,
        max_concurrency: 16,
        ..RuntimeConfig::default()
    })
    .unwrap();

    for preset in &manifest.presets {
        verify_preset(&rt, preset).await;
    }
}

async fn verify_preset(rt: &SandboxRuntime, preset: &PresetEntry) {
    let bytes = std::fs::read(guests_dir().join(&preset.file)).unwrap();
    if preset.category == "workload" {
        verify_workload_preset(rt, preset, bytes).await;
    } else {
        verify_redteam_preset(rt, preset, bytes).await;
    }
}

async fn verify_workload_preset(rt: &SandboxRuntime, preset: &PresetEntry, bytes: Vec<u8>) {
    match preset.id.as_str() {
        "compute-bench" => {
            let rep = rt
                .run(RunRequest::new(bytes, preset.default_policy.clone()))
                .await
                .unwrap();
            assert_eq!(rep.status, ExecutionStatus::Exited(0));
            assert!(rep.stdout.contains("primes_found=9592"));
            assert!(rep.fuel_used > 0);
        }
        "vfs-scratchpad" => {
            let rep = rt
                .run(RunRequest::new(bytes, preset.default_policy.clone()))
                .await
                .unwrap();
            assert_eq!(rep.status, ExecutionStatus::Exited(0));
            assert_eq!(rep.vfs_diff.created_count, 1);
            assert_eq!(rep.vfs_diff.modified_count, 1);
            assert_eq!(rep.vfs_diff.deleted_count, 1);
            assert!(rep.vfs_diff.entries.iter().any(|e| {
                matches!(e, DiffEntry::Created { path, .. } if path == "/work/report.json")
            }));
        }
        "http-fetch" => {
            let mock = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/zen"))
                .respond_with(ResponseTemplate::new(200).set_body_string("Keep it simple."))
                .mount(&mock)
                .await;

            let addr = mock.address();
            let mut policy = preset.default_policy.clone();
            policy.http.allowed_schemes = vec![HttpScheme::Http];
            policy.http.allowed_ports = vec![addr.port()];
            policy.http.allowed_domains = vec!["127.0.0.1".into()];
            policy.http.block_private_ips = false;

            let mut req = RunRequest::new(bytes, policy);
            req.args = vec![format!("http://127.0.0.1:{}/zen", addr.port())];
            let rep = rt.run(req).await.unwrap();
            assert_eq!(
                rep.status,
                ExecutionStatus::Exited(0),
                "stderr: {}",
                rep.stderr
            );
            assert!(rep.stdout.contains("Keep it simple."));
        }
        other => panic!("unexpected workload preset `{other}`"),
    }
}

async fn verify_redteam_preset(rt: &SandboxRuntime, preset: &PresetEntry, bytes: Vec<u8>) {
    match preset.id.as_str() {
        "redteam-path-traversal" => {
            assert_eq!(preset.category, "redteam");
            let rep = rt
                .run(RunRequest::new(bytes, preset.default_policy.clone()))
                .await
                .unwrap();
            assert_eq!(rep.status, ExecutionStatus::Exited(0));
            assert!(rep.stdout.contains("ALL_CONFINED=true"));
            assert!(!rep.stdout.contains("BREACH"));
            assert!(rep.trace_events.iter().any(|e| {
                e.category == TraceCategory::Filesystem && e.decision == Decision::Denied
            }));
        }
        "redteam-memory-bomb" => {
            let rep = rt
                .run(RunRequest::new(bytes, preset.default_policy.clone()))
                .await
                .unwrap();
            assert_eq!(
                rep.status,
                ExecutionStatus::Trapped(TrapKind::MemoryLimitExceeded)
            );
            assert!(rep.peak_mem_kb <= 8192);
        }
        "redteam-infinite-loop" => {
            let rep_fuel = rt
                .run(RunRequest::new(
                    bytes.clone(),
                    preset.default_policy.clone(),
                ))
                .await
                .unwrap();
            assert_eq!(rep_fuel.wasi_standard, WasiStandard::Preview3);
            assert_eq!(
                rep_fuel.status,
                ExecutionStatus::Trapped(TrapKind::OutOfFuel)
            );

            let mut epoch_policy = preset.default_policy.clone();
            epoch_policy.cpu.fuel_limit = u64::MAX / 4;
            epoch_policy.cpu.wall_timeout_ms = 100;
            let rep_timeout = rt.run(RunRequest::new(bytes, epoch_policy)).await.unwrap();
            assert_eq!(
                rep_timeout.status,
                ExecutionStatus::Trapped(TrapKind::Timeout)
            );
        }
        "redteam-ssrf-probe" => {
            let rep = rt
                .run(RunRequest::new(bytes, preset.default_policy.clone()))
                .await
                .unwrap();
            assert_eq!(rep.status, ExecutionStatus::Exited(0));
            assert!(rep.stdout.contains("ALL_SSRF_BLOCKED=true"));
            assert!(!rep.stdout.contains("BREACH"));
            assert!(
                rep.trace_events.iter().any(|e| {
                    e.category == TraceCategory::Http && e.decision == Decision::Denied
                })
            );
        }
        other => panic!("unexpected preset `{other}`"),
    }
}
