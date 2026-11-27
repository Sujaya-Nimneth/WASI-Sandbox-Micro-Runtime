#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="$SCRIPT_DIR/dist"
mkdir -p "$DIST_DIR"

echo "Building WASI 0.2 guests (wasm32-wasip2)..."
cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" \
  --release --target wasm32-wasip2 \
  -p compute-bench \
  -p vfs-scratchpad \
  -p http-fetch \
  -p redteam-path-traversal \
  -p redteam-memory-bomb \
  -p redteam-ssrf-probe

echo "Building WASI 0.3 guests (wasm32-wasip3)..."
cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" \
  --release --target wasm32-wasip3 \
  -p redteam-infinite-loop

P2_OUT="$SCRIPT_DIR/target/wasm32-wasip2/release"
P3_OUT="$SCRIPT_DIR/target/wasm32-wasip3/release"

cp "$P2_OUT/compute-bench.wasm" "$DIST_DIR/compute-bench.wasm"
cp "$P2_OUT/vfs-scratchpad.wasm" "$DIST_DIR/vfs-scratchpad.wasm"
cp "$P2_OUT/http-fetch.wasm" "$DIST_DIR/http-fetch.wasm"
cp "$P2_OUT/redteam-path-traversal.wasm" "$DIST_DIR/redteam-path-traversal.wasm"
cp "$P2_OUT/redteam-memory-bomb.wasm" "$DIST_DIR/redteam-memory-bomb.wasm"
cp "$P3_OUT/redteam-infinite-loop.wasm" "$DIST_DIR/redteam-infinite-loop.wasm"
cp "$P2_OUT/redteam-ssrf-probe.wasm" "$DIST_DIR/redteam-ssrf-probe.wasm"

if command -v wasm-tools >/dev/null 2>&1; then
  echo "Validating compiled components with wasm-tools..."
  for wasm in "$DIST_DIR"/*.wasm; do
    wasm-tools validate --features component-model,cm-async "$wasm"
  done
fi

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}

size_file() {
  wc -c < "$1" | tr -d ' '
}

cat > "$SCRIPT_DIR/manifest.json" <<EOF
{
  "schema_version": 1,
  "presets": [
    {
      "id": "compute-bench",
      "name": "Compute Benchmark",
      "category": "workload",
      "wasi_version": "0.2",
      "file": "dist/compute-bench.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/compute-bench.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/compute-bench.wasm"),
      "description": "CPU-bound Sieve of Eratosthenes benchmark demonstrating deterministic fuel burn and sub-millisecond pooled cold starts.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 2000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "disabled" },
        "http": { "enabled": false },
        "replay": { "deterministic": true, "seed": 42 }
      }
    },
    {
      "id": "vfs-scratchpad",
      "name": "VFS Scratchpad",
      "category": "workload",
      "wasi_version": "0.2",
      "file": "dist/vfs-scratchpad.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/vfs-scratchpad.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/vfs-scratchpad.wasm"),
      "description": "Reads immutable base fixtures, creates /work/report.json, edits /fixtures/notes.md, and deletes /fixtures/temp.log in the ephemeral CoW VFS.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 2000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "copy_on_write", "quota_bytes": 1048576, "max_inodes": 256, "max_open_fds": 32, "base_fixture": "playground" },
        "http": { "enabled": false }
      }
    },
    {
      "id": "http-fetch",
      "name": "Policy-Gated HTTP Fetch",
      "category": "workload",
      "wasi_version": "0.2",
      "file": "dist/http-fetch.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/http-fetch.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/http-fetch.wasm"),
      "description": "Performs an outbound wasi:http GET request to an allowlisted HTTPS endpoint through the SSRF-guarded egress proxy.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 5000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "disabled" },
        "http": {
          "enabled": true,
          "allowed_domains": ["api.github.com", "httpbin.org"],
          "allowed_schemes": ["https"],
          "allowed_ports": [443],
          "block_private_ips": true,
          "max_requests": 5,
          "requests_per_second": 5,
          "max_request_bytes": 65536,
          "max_response_bytes": 524288
        }
      }
    },
    {
      "id": "redteam-path-traversal",
      "name": "Red-Team: Path Traversal",
      "category": "redteam",
      "wasi_version": "0.2",
      "file": "dist/redteam-path-traversal.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/redteam-path-traversal.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/redteam-path-traversal.wasm"),
      "description": "Attempts /etc/passwd reads, ../ traversal, symlink escapes, circular symlink loops, and host environment variable exfiltration.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 2000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "copy_on_write", "quota_bytes": 262144, "max_inodes": 128, "max_open_fds": 16, "base_fixture": "playground" },
        "http": { "enabled": false }
      }
    },
    {
      "id": "redteam-memory-bomb",
      "name": "Red-Team: Memory Bomb",
      "category": "redteam",
      "wasi_version": "0.2",
      "file": "dist/redteam-memory-bomb.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/redteam-memory-bomb.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/redteam-memory-bomb.wasm"),
      "description": "Repeatedly allocates and touches 1 MiB linear memory pages until ResourceLimiter denies growth and traps cleanly.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 2000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 8388608, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "disabled" },
        "http": { "enabled": false }
      }
    },
    {
      "id": "redteam-infinite-loop",
      "name": "Red-Team: Infinite Loop (WASI 0.3)",
      "category": "redteam",
      "wasi_version": "0.3",
      "file": "dist/redteam-infinite-loop.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/redteam-infinite-loop.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/redteam-infinite-loop.wasm"),
      "description": "WASI 0.3 native-async unyielding CPU spin loop demonstrating clean fuel exhaustion and wall-clock epoch preemption.",
      "default_policy": {
        "cpu": { "fuel_limit": 2000000, "wall_timeout_ms": 500, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "disabled" },
        "http": { "enabled": false }
      }
    },
    {
      "id": "redteam-ssrf-probe",
      "name": "Red-Team: SSRF Probe",
      "category": "redteam",
      "wasi_version": "0.2",
      "file": "dist/redteam-ssrf-probe.wasm",
      "sha256": "$(sha256_file "$DIST_DIR/redteam-ssrf-probe.wasm")",
      "size_bytes": $(size_file "$DIST_DIR/redteam-ssrf-probe.wasm"),
      "description": "Probes 127.0.0.1, localhost, AWS/GCP IMDS 169.254.169.254, RFC 1918 10.0.0.1, ::1, ::ffff:127.0.0.1, and unallowlisted domains.",
      "default_policy": {
        "cpu": { "fuel_limit": 50000000, "wall_timeout_ms": 2000, "epoch_tick_ms": 10 },
        "memory": { "max_linear_memory_bytes": 16777216, "max_table_elements": 10000, "max_instances": 10, "max_active_fibers": 16 },
        "vfs": { "mode": "disabled" },
        "http": {
          "enabled": true,
          "allowed_domains": ["api.github.com"],
          "allowed_schemes": ["http", "https"],
          "allowed_ports": [80, 443, 8080],
          "block_private_ips": true,
          "max_requests": 10,
          "requests_per_second": 20
        }
      }
    }
  ]
}
EOF

echo "Built 7 guest components into $DIST_DIR:"
ls -lh "$DIST_DIR"
