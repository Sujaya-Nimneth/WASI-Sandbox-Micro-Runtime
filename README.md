# WASI Sandbox Micro-Runtime

A multi-tenant, capability-based **WASI Sandbox Micro-Runtime** in Rust powered by **Wasmtime 51** and the WebAssembly Component Model (supporting both **WASI 0.3** native async and **WASI 0.2** workloads). Designed for AI coding-agent sandboxes, untrusted user plugins, and serverless edge compute, it delivers sub-millisecond pooled cold starts, zero host OS filesystem or raw socket exposure, deterministic replay, structured hostcall audit tracing, an `axum` REST/SSE/WebSocket control plane, a companion CLI + benchmark harness, and a React/Vite Web Playground.

---

## Architecture

```mermaid
flowchart LR
    UI["Web Playground (React 19 + Vite 8)"] -->|REST / SSE / WebSocket| Server["sandbox-server (Axum)"]
    CLI["sandbox-cli (run · inspect · bench)"] --> Runtime
    Server -->|5 MiB Guard + ServerPolicyLimits| Runtime["sandbox-core (Wasmtime 51 Pooling Engine)"]
    Runtime --> Policy["sandbox-policy (Default-Deny PolicySpec + SSRF Guard)"]
    Runtime --> VFS["sandbox-vfs (In-Memory CoW Overlay + Diff)"]
    Runtime --> Proxy["wasi:http Guarded Egress Proxy (Hickory DNS Pinning + Redirect Checks)"]
    Runtime --> Tracer["Hostcall Audit Tracer + Deterministic Clocks/PRNG"]
```

### Security & Isolation Boundaries (v1)

- **Zero Server-Side Compilation**: Only pre-compiled WebAssembly Component binaries (`.wasm`, hard-capped at `5 MiB`) validated structurally with `wasmparser` are ever instantiated.
- **Zero Host Filesystem Bind Mounts**: `WasiCtxBuilder::preopened_dir` and `cap-std` are never exposed; all guest `wasi:filesystem` calls go through [`sandbox-vfs`](crates/sandbox-vfs), an ephemeral in-memory Copy-on-Write layer over an immutable base fixture with path traversal blocking, symlink confinement, byte/inode/FD quotas, and structured post-run diffs.
- **Zero Raw TCP/UDP Sockets**: `wasi:sockets/*` is never linked; outbound network access is restricted to `wasi:http` via an allowlist and SSRF guard blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local / cloud metadata (`169.254.169.254`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`), with DNS IP pinning and per-redirect re-validation.
- **Deterministic Preemption & Resource Quotas**: Combines Wasmtime instruction **fuel metering**, **epoch interruption** wall-clock preemption, `ResourceLimiter` linear-memory/table/fiber ceilings, and **Pooling Allocation** (`PoolingAllocationConfig`) to isolate CPU and memory bombs without leaking host worker threads.
- **Optional Deterministic Replay**: Virtualizes monotonic/wall clocks and seeds `ChaCha20Rng` for bit-for-bit reproducible runs during security audits.

---

## Workspace Layout

| Path | Purpose |
| :--- | :--- |
| [`crates/sandbox-policy`](crates/sandbox-policy) | Declarative `PolicySpec` (JSON/TOML + JSON Schema), server policy clamping, domain matcher, and `IpGuard` SSRF filter |
| [`crates/sandbox-vfs`](crates/sandbox-vfs) | Pure in-memory Copy-on-Write VFS with whiteout tombstones, quotas, root confinement, and `VfsDiff` generator |
| [`crates/sandbox-core`](crates/sandbox-core) | Embeddable Wasmtime 51 pooling runtime, WASI 0.2/0.3 adapters, VFS bridge, HTTP egress proxy, replay clocks/PRNG, and tracer |
| [`crates/sandbox-server`](crates/sandbox-server) | Hardened Axum REST + SSE + WebSocket server and static playground UI host |
| [`crates/sandbox-cli`](crates/sandbox-cli) | Companion CLI runner, policy validator, `.wasm` inspector, and benchmark suite |
| [`guests`](guests) | 7 pre-compiled WASI 0.2 & 0.3 functional presets and red-team exploit workloads + [`build.sh`](guests/build.sh) |
| [`web`](web) | React 19 + TypeScript + Vite 8 + Tailwind CSS v4 Interactive Playground & Telemetry Inspector |

---

## Quickstart

### 1. Run via Docker (Compiler-Free Distroless Runtime)

```bash
docker build -t wasi-sandbox:v1 .
docker run --rm -p 8080:8080 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true wasi-sandbox:v1
```

Open `http://localhost:8080/` to launch the Interactive Playground. You can verify image footprint (`< 120 MB`), non-root UID (`65532`), absence of shells/compilers, and read-only container execution with:

```bash
./scripts/audit-image.sh wasi-sandbox:v1
```

### 2. Local Development

Prerequisites: Rust `1.100+` (`wasm32-wasip2`, `wasm32-wasip3`), `wasm-tools`, and Node `22+` / `24`.

```bash
# Build all 7 guest .wasm components (already checked into guests/dist/)
./guests/build.sh

# Build frontend static bundle
cd web && npm install && npm run build && cd ..

# Start control plane server + UI on :8080
cargo run --release -p sandbox-server -- --bind 127.0.0.1:8080 --guests-dir guests --static-dir web/dist
```

---

## CLI Usage (`sandbox-cli`)

```bash
# Run a built-in preset and inspect CoW filesystem changes + hostcall traces
cargo run --release -p sandbox-cli -- run --preset vfs-scratchpad --diff --trace-json /tmp/trace.json

# Run a custom .wasm component with a TOML/JSON PolicySpec and deterministic seed
cargo run --release -p sandbox-cli -- run ./my_component.wasm --policy ./policy.toml --replay-seed 42 --json

# Inspect WASI version, world, imports, exports, and SHA-256 without executing
cargo run --release -p sandbox-cli -- inspect guests/dist/redteam-infinite-loop.wasm

# Validate a PolicySpec file
cargo run --release -p sandbox-cli -- validate-policy ./policy.toml

# Run reproducible cold-start, overhead, and concurrency density benchmarks
cargo run --release -p sandbox-cli -- bench --suite all --concurrency 50,100,200 --format markdown
```

---

## Benchmark Results

Measured with `cargo run --release -p sandbox-cli -- bench --suite all --concurrency 50,100,200 --format markdown --compare-docker`:

### Pooled Cold-Start Latency (`compute-bench`)

| Metric | Value |
| :--- | ---: |
| Iterations | 1000 |
| p50 Cold Start | 88 µs (0.088 ms) |
| p95 Cold Start | 106 µs (0.106 ms) |
| p99 Cold Start | 125 µs (0.125 ms) |
| Max Cold Start | 153 µs |

### Compute Overhead vs Native (`20,000` Prime Sieve)

| Mode | p50 (µs) | p95 (µs) |
| :--- | ---: | ---: |
| Native Rust | 14 | 14 |
| WASI Sandbox (`preview2`) | 547 | 602 |
| End-to-End Ratio (Wasm / Native) | 39.07x | — |

### Multi-Tenant Concurrency Density

| Concurrency | Completed | Wall Time | Baseline RSS | Peak RSS | Delta RSS | Per-Instance RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 50 | 20 ms | 40.89 MB | 43.34 MB | 2.45 MB | 0.049 MB |
| 100 | 100 | 41 ms | 42.11 MB | 44.03 MB | 1.92 MB | 0.019 MB |
| 200 | 200 | 88 ms | 42.80 MB | 52.77 MB | 9.97 MB | 0.050 MB |

---

## Declarative `PolicySpec` Reference

Policies are validated strictly (`deny_unknown_fields`) before instantiation:

```toml
[cpu]
fuel_limit = 50_000_000
wall_timeout_ms = 2_000
epoch_tick_ms = 10

[memory]
max_linear_memory_bytes = 16_777_216 # 16 MiB
max_table_elements = 10_000
max_instances = 10
max_active_fibers = 16

[vfs]
mode = "copy_on_write" # "disabled" | "read_only" | "copy_on_write"
quota_bytes = 1_048_576
max_inodes = 256
max_open_fds = 32
base_fixture = "playground"

[http]
enabled = false
allowed_domains = []
allowed_schemes = ["https"]
allowed_ports = [443]
block_private_ips = true
max_requests = 10
requests_per_second = 5
max_redirects = 3

[replay]
deterministic = false
seed = 42
```

---

## License

Dual-licensed under [Apache-2.0 or MIT](Cargo.toml).
