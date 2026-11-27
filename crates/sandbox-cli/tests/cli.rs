#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn at_8_1_cli_inspect_validate_policy_run_and_bench() {
    let root = repo_root();
    let guests = root.join("guests");
    let compute_wasm = guests.join("dist/compute-bench.wasm");

    // 1. inspect exits 0 and prints WASI metadata
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .args(["inspect", compute_wasm.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("WASI Standard:  Preview2"))
        .stdout(predicate::str::contains("SHA-256:"));

    // 2. validate-policy accepts valid TOML and rejects unknown/invalid fields
    let dir = tempdir().unwrap();
    let valid_toml = dir.path().join("valid.toml");
    std::fs::write(
        &valid_toml,
        r"
[cpu]
fuel_limit = 5000000
wall_timeout_ms = 1000
",
    )
    .unwrap();
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .args(["validate-policy", valid_toml.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("valid policy"));

    let invalid_json = dir.path().join("invalid.json");
    std::fs::write(&invalid_json, r#"{"unknown_field": true}"#).unwrap();
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .args(["validate-policy", invalid_json.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("error:"));

    // 3. run --preset vfs-scratchpad --diff writes trace JSON and exits 0
    let trace_out = dir.path().join("trace.json");
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .current_dir(&root)
        .args([
            "run",
            "--preset",
            "vfs-scratchpad",
            "--diff",
            "--trace-json",
            trace_out.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "VFS Diff (+1 created, ~1 modified, -1 deleted",
        ));
    assert!(trace_out.exists());

    // 4. run --preset redteam-infinite-loop returns non-zero trap exit code
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .current_dir(&root)
        .args(["run", "--preset", "redteam-infinite-loop"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("sandbox trapped:"));

    // 5. bench --suite cold-start produces Markdown table cleanly
    Command::cargo_bin("sandbox-cli")
        .unwrap()
        .current_dir(&root)
        .args([
            "bench",
            "--suite",
            "cold-start",
            "--iterations",
            "30",
            "--format",
            "markdown",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Pooled Cold-Start Latency"))
        .stdout(predicate::str::contains("p50 Cold Start"));
}
