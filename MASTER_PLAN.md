# MASTER PLAN: WASI Sandbox Micro-Runtime

> **Status:** Planning Blueprint (Pre-Implementation)
> **Target Toolchain:** Rust `1.100.0+` (Edition `2024`), targets `wasm32-wasip2` & `wasm32-wasip3` (Tier 2 in Rust 1.100)
> **Primary Engine Baseline:** Wasmtime `51.0.0` (with documented `48.0.10` LTS 24-month fallback track)
> **Scope:** v1 Production-Hardened Embeddable Runtime, CLI, Control Plane, 7 Pre-Compiled Guest Presets/Exploits, Interactive Web Playground, Adversarial CI Suite, Benchmark Harness, and Distroless Multi-Stage Container.

---

## 1. Architecture Overview & Workspace Topology

### 1.1 High-Level Architecture

```mermaid
flowchart LR
    UI["Web Playground (React 19 + Vite 8)"] -->|REST / SSE / WS| Server["sandbox-server (axum 0.8)"]
    CLI["sandbox-cli (clap 4.6)"] --> Core["sandbox-core (Wasmtime 51)"]
    Server --> Core
    Server --> Policy["sandbox-policy"]
    CLI --> Policy
    Core --> Policy
    Core --> VFS["sandbox-vfs (CoW In-Memory)"]
    Core --> Tracer["Hostcall Audit Tracer (JSON Stream)"]
    Core --> Egress["Policy-Gated HTTP Egress Proxy (hickory + hyper-rustls)"]
    Egress --> Policy
    Guests["Pre-Compiled guests/*.wasm (WASI 0.2 & 0.3)"] -.->|Loaded & Validated| Server
    Guests -.->|Loaded & Validated| CLI
```

### 1.2 Target Workspace Layout

```text
WASI-Sandbox-Micro-Runtime/
├── Cargo.toml                         # Workspace manifest + shared [workspace.dependencies]
├── rust-toolchain.toml                # Pinned Rust 1.100.0 + wasm32-wasip2 + wasm32-wasip3
├── .cargo/config.toml                 # Workspace build flags & clippy defaults
├── MASTER_PLAN.md                     # This plan
├── Dockerfile                         # 3-stage build -> distroless non-root runtime (0 compilers)
├── crates/
│   ├── sandbox-policy/                # Declarative PolicySpec, validator, JSON Schema, SSRF & domain guard
│   ├── sandbox-vfs/                   # Immutable BaseLayer + ephemeral CoW overlay, quotas, VFS diff
│   ├── sandbox-core/                  # Wasmtime 51 pooling engine, WASI 0.2/0.3, limiter, clocks/RNG, HTTP proxy, tracer
│   ├── sandbox-server/                # axum REST/SSE/WS control plane, 5 MB upload validator, worker pool, static UI
│   └── sandbox-cli/                   # Local runner, policy validator, component inspector, benchmark harness
├── guests/                            # Separate guest workspace (excluded from host Cargo workspace)
│   ├── Cargo.toml                     # Guest workspace targeting wasm32-wasip2 & wasm32-wasip3
│   ├── build.sh                       # Deterministic CI/Docker build + wasm-tools validate + manifest.json
│   ├── manifest.json                  # SHA-256 digests, target WASI world, default PolicySpec per preset
│   ├── compute-bench/                 # Preset 1: CPU fuel & cold-start benchmark
│   ├── vfs-scratchpad/                # Preset 2: CoW create/edit/delete VFS diff showcase
│   ├── http-fetch/                    # Preset 3: Allowlisted wasi:http outbound fetch (p2 & p3)
│   ├── redteam-path-traversal/        # Preset 4: /etc/passwd, ../ traversal & symlink escape attempts
│   ├── redteam-memory-bomb/           # Preset 5: Linear memory & table growth cap assault
│   ├── redteam-infinite-loop/         # Preset 6: Fuel exhaustion & wall-clock epoch preemption probe
│   └── redteam-ssrf-probe/            # Preset 7: 127.0.0.1, ::1, ::ffff:127.0.0.1, 169.254.169.254 egress probe
├── tests/                             # Workspace-level adversarial & end-to-end integration suites
├── web/                               # React 19 + TypeScript + Vite 8 + Tailwind CSS v4 Playground UI
└── .github/workflows/ci.yml           # Lint, unit, adversarial, guest build, UI build, Docker audit
```

### 1.3 Engine Track Decision: Wasmtime `51.0.0` vs `48.0.10` LTS

| Track | Crate Version | Rationale |
| :--- | :--- | :--- |
| **Default (Recommended for v1)** | `wasmtime = "51.0.0"` (`wasmtime-wasi = "51.0.0"`, `wasmtime-wasi-http = "51.0.0"`) | Includes WASI `0.3.0`/`0.3.1`/`0.3.2` native async enabled by default, `p3` stream/future cancellation fixes, WASIp2 `outgoing-handler` handle-leak fix, and unified `FsPerms` security model. |
| **Enterprise LTS Fallback** | `wasmtime = "48.0.10"` (24-month LTS branch) | Backports critical security fixes (including `AsyncWriteStream` memory-growth hardening). All `p3` bindings inside `sandbox-core` will live behind an internal `compat::wasi_p3` adapter module so switching between `51.x` and `48.x` LTS requires changing only the workspace version pin and minor adapter shims. |

### 1.4 Explicit v1 Non-Goals (Hard Architectural Guardrails)

1. **Zero server-side compilation** of Rust, C/C++, Go, Python, or JS/TS source code (eliminates compiler DoS and proc-macro RCE surfaces).
2. **Zero persistent accounts, auth, or databases** (stateless, ephemeral per-run sandboxes only).
3. **Zero raw host filesystem bind mounts** exposed via API or linked via `cap-std` host directories (every filesystem call terminates strictly inside `sandbox-vfs`).
4. **Zero arbitrary raw TCP/UDP tunneling** (`wasi:sockets` is never linked in v1; outbound network access is exclusively via policy-enforced `wasi:http`).
5. **Phase-2 Deferral:** Optional client-side WAT → `.wasm` editing via `wabt.js` runs strictly in the browser post-v1; `sandbox-server` only ever accepts raw WebAssembly binary bytes.

---

## 2. Cargo Dependency Versions & Per-Crate Manifest

All crate versions below are verified against `crates.io` (current as of November 2026). Note that `jiff` (`0.1.26`) is intentionally chosen over `chrono` (flagged unmaintained on RustSec).

### 2.1 Root `[workspace.dependencies]`

```toml
[workspace]
resolver = "3"
members = [
    "crates/sandbox-policy",
    "crates/sandbox-vfs",
    "crates/sandbox-core",
    "crates/sandbox-server",
    "crates/sandbox-cli",
]
exclude = ["guests"]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
license = "Apache-2.0 OR MIT"

[workspace.dependencies]
# Internal workspace crates
sandbox-policy = { path = "crates/sandbox-policy" }
sandbox-vfs = { path = "crates/sandbox-vfs" }
sandbox-core = { path = "crates/sandbox-core" }

# WebAssembly & WASI Runtime (Wasmtime 51.0.0; LTS alternative: 48.0.10)
wasmtime = { version = "51.0.0", features = ["component-model", "async", "pooling-allocator", "cranelift"] }
wasmtime-wasi = { version = "51.0.0", features = ["p2", "p3"] }
wasmtime-wasi-http = { version = "51.0.0", features = ["p3"] }
wasmparser = "0.263.0"

# Async Runtime & Utilities
tokio = { version = "1.54.1", features = ["rt-multi-thread", "macros", "sync", "time", "net", "signal", "io-util"] }
tokio-util = { version = "0.7.20", features = ["rt", "io"] }
tokio-stream = { version = "0.1.19", features = ["sync"] }
futures = "0.3.34"
async-trait = "0.1.92"
bytes = "1.12.2"

# HTTP Control Plane & Egress Proxy
axum = { version = "0.8.9", features = ["ws", "multipart", "macros"] }
tower = { version = "0.5.3", features = ["limit", "timeout", "util"] }
tower-http = { version = "0.7.1", features = ["cors", "fs", "limit", "trace", "compression-gzip", "set-header"] }
http = "1.5.0"
http-body-util = "0.1.5"
hyper = { version = "1.13.0", features = ["client", "http1", "http2"] }
hyper-util = { version = "0.1.21", features = ["tokio", "client-legacy", "http1", "http2"] }
hyper-rustls = { version = "0.27.10", default-features = false, features = ["http1", "http2", "ring", "tls12", "webpki-roots"] }
rustls = { version = "0.23.46", default-features = false, features = ["ring", "tls12", "std"] }
tokio-rustls = { version = "0.26.6", default-features = false, features = ["ring", "tls12"] }
webpki-roots = "1.0.11"
hickory-resolver = "0.26.4"

# Policy, Validation, Rate Limiting & Serialization
serde = { version = "1.0.229", features = ["derive"] }
serde_json = "1.0.154"
toml = "1.2.2"
schemars = "1.0.0"
ipnet = { version = "2.11.0", features = ["serde"] }
url = { version = "2.5.9", features = ["serde"] }
globset = "0.4.21"
governor = "0.10.4"

# Determinism, Concurrency, Crypto, Timestamps & Diagnostics
rand = "0.10.3"
rand_chacha = "0.10.0"
sha2 = "0.11.1"
base64 = "0.23.1"
jiff = { version = "0.1.26", features = ["serde"] }
uuid = { version = "1.29.3", features = ["v7", "serde"] }
parking_lot = "0.13.0"
dashmap = "6.2.1"
thiserror = "2.0.19"
anyhow = "1.0.105"
tracing = "0.1.40"
tracing-subscriber = { version = "0.3.23", features = ["env-filter", "json", "fmt"] }

# CLI & Benchmarks
clap = { version = "4.6.10", features = ["derive", "env"] }
hdrhistogram = "7.6.0"
sysinfo = "0.38.4"

# Dev / Test Dependencies
wat = "1.256.0"
proptest = "1.12.0"
wiremock = "0.6.5"
criterion = { version = "0.8.2", features = ["async_tokio", "html_reports"] }
tempfile = "3.27.0"
assert_cmd = "2.2.2"
predicates = "3.1.4"
reqwest = { version = "0.13.5", default-features = false, features = ["json", "multipart", "rustls", "stream"] }
```

### 2.2 Per-Crate Dependency Breakdown

| Crate | Runtime Dependencies (Exact Versions) | Dev Dependencies | Safety / Lint Posture |
| :--- | :--- | :--- | :--- |
| **`crates/sandbox-policy`** | `serde = "1.0.229"`, `serde_json = "1.0.154"`, `toml = "1.2.2"`, `schemars = "1.0.0"`, `ipnet = "2.11.0"`, `url = "2.5.9"`, `globset = "0.4.21"`, `thiserror = "2.0.19"` | `proptest = "1.12.0"` | `#![forbid(unsafe_code)]`, zero network/IO deps |
| **`crates/sandbox-vfs`** | `sandbox-policy`, `serde = "1.0.229"`, `sha2 = "0.11.1"`, `parking_lot = "0.13.0"`, `jiff = "0.1.26"`, `thiserror = "2.0.19"`, `bytes = "1.12.2"` | `proptest = "1.12.0"`, `criterion = "0.8.2"` | `#![forbid(unsafe_code)]`, zero `std::fs` calls |
| **`crates/sandbox-core`** | `sandbox-policy`, `sandbox-vfs`, `wasmtime = "51.0.0"`, `wasmtime-wasi = "51.0.0"`, `wasmtime-wasi-http = "51.0.0"`, `wasmparser = "0.263.0"`, `tokio = "1.54.1"`, `tokio-util = "0.7.20"`, `futures = "0.3.34"`, `async-trait = "0.1.92"`, `bytes = "1.12.2"`, `http = "1.5.0"`, `http-body-util = "0.1.5"`, `hyper = "1.13.0"`, `hyper-util = "0.1.21"`, `hyper-rustls = "0.27.10"`, `rustls = "0.23.46"`, `tokio-rustls = "0.26.6"`, `webpki-roots = "1.0.11"`, `hickory-resolver = "0.26.4"`, `governor = "0.10.4"`, `url = "2.5.9"`, `rand = "0.10.3"`, `rand_chacha = "0.10.0"`, `sha2 = "0.11.1"`, `jiff = "0.1.26"`, `uuid = "1.29.3"`, `parking_lot = "0.13.0"`, `dashmap = "6.2.1"`, `serde = "1.0.229"`, `serde_json = "1.0.154"`, `thiserror = "2.0.19"`, `anyhow = "1.0.105"`, `tracing = "0.1.40"` | `wat = "1.256.0"`, `wiremock = "0.6.5"`, `criterion = "0.8.2"`, `proptest = "1.12.0"` | `#![deny(unsafe_code)]` (no unsafe required unless explicitly justified for FFI/pool metrics) |
| **`crates/sandbox-server`** | `sandbox-policy`, `sandbox-vfs`, `sandbox-core`, `axum = "0.8.9"`, `tower = "0.5.3"`, `tower-http = "0.7.1"`, `tokio = "1.54.1"`, `tokio-stream = "0.1.19"`, `futures = "0.3.34"`, `bytes = "1.12.2"`, `http = "1.5.0"`, `wasmparser = "0.263.0"`, `serde = "1.0.229"`, `serde_json = "1.0.154"`, `schemars = "1.0.0"`, `base64 = "0.23.1"`, `sha2 = "0.11.1"`, `uuid = "1.29.3"`, `jiff = "0.1.26"`, `dashmap = "6.2.1"`, `clap = "4.6.10"`, `thiserror = "2.0.19"`, `anyhow = "1.0.105"`, `tracing = "0.1.40"`, `tracing-subscriber = "0.3.23"` | `reqwest = "0.13.5"`, `wat = "1.256.0"`, `wiremock = "0.6.5"`, `tempfile = "3.27.0"` | `#![forbid(unsafe_code)]` |
| **`crates/sandbox-cli`** | `sandbox-policy`, `sandbox-vfs`, `sandbox-core`, `clap = "4.6.10"`, `tokio = "1.54.1"`, `serde = "1.0.229"`, `serde_json = "1.0.154"`, `toml = "1.2.2"`, `wasmparser = "0.263.0"`, `hdrhistogram = "7.6.0"`, `sysinfo = "0.38.4"`, `jiff = "0.1.26"`, `anyhow = "1.0.105"`, `tracing = "0.1.40"`, `tracing-subscriber = "0.3.23"` | `assert_cmd = "2.2.2"`, `predicates = "3.1.4"`, `tempfile = "3.27.0"`, `wat = "1.256.0"` | `#![forbid(unsafe_code)]` |
| **`guests/*`** *(isolated workspace)* | `wasip2 = "2.0.1"` (WASI 0.2 guests), `wasip3 = "0.10.0"` (WASI 0.3 async guests), `wit-bindgen = "0.63.0"`, `serde = "1.0.229"`, `serde_json = "1.0.154"` (where needed); build-time CLI: `wasm-tools 1.263.0` | — | Compiled once at CI/Docker build time to `.wasm` components |
| **`web/`** *(frontend)* | `react ^19.3.0`, `react-dom ^19.3.0`, `lucide-react ^1.81.0` | `vite ^8.4.0`, `@vitejs/plugin-react`, `typescript ^5.8`, `tailwindcss ^4.3`, `@tailwindcss/vite`, `vitest`, `@testing-library/react`, `playwright` | Static SPA bundle built into `web/dist` |

---

## 3. Phased Milestones & Explicit Acceptance Tests

### Milestone 0: Workspace Bootstrap, Toolchain Pinning & CI Skeleton

**Goal:** Establish a clean, deterministic Cargo workspace, toolchain pins, lint policies, and automated CI pipeline before writing domain logic.

**Target Paths:** Root `Cargo.toml`, `rust-toolchain.toml`, `.cargo/config.toml`, empty crate skeletons (`crates/sandbox-{policy,vfs,core,server,cli}`), `.github/workflows/ci.yml`.

**Key Deliverables:**
1. Configure `rust-toolchain.toml` pinning Rust `1.100.0` with components `rustfmt`, `clippy` and targets `wasm32-wasip2`, `wasm32-wasip3`.
2. Define root `Cargo.toml` with `[workspace.dependencies]` (exact versions from §2.1) and `[workspace.lints.clippy]` (`all = "warn"`, `pedantic = "warn"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"` on library crates).
3. Create library/binary crate skeletons with `#![forbid(unsafe_code)]` (`policy`, `vfs`, `server`, `cli`) and `#![deny(unsafe_code)]` (`core`).
4. Author `.github/workflows/ci.yml` running `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and caching Cargo + npm registries.

**Explicit Acceptance Tests:**
- `AT-0.1`: `cargo metadata --format-version 1` resolves all 5 workspace crates cleanly with zero version conflicts between `wasmtime`, `wasmtime-wasi`, and `wasmtime-wasi-http` (all locked at `51.0.0`).
- `AT-0.2`: `cargo check --workspace --all-targets` and `cargo clippy --workspace --all-targets -- -D warnings` pass with zero warnings.
- `AT-0.3`: `rustup target list --installed` includes both `wasm32-wasip2` and `wasm32-wasip3`.

---

### Milestone 1: Zero-Trust Policy Engine & SSRF Egress Guard (`crates/sandbox-policy`)

**Goal:** Implement the declarative `PolicySpec` data model, strict pre-instantiation validator, JSON Schema generator, and airtight domain/SSRF egress evaluator.

**Target Crate:** `crates/sandbox-policy`

**Key Deliverables:**
1. **`PolicySpec` Schema (`src/spec.rs`)**:
   - `CpuPolicy`: `fuel_limit: u64` (default `50_000_000`), `wall_timeout_ms: u64` (default `2_000`, hard max `60_000`), `epoch_tick_ms: u64` (default `10`).
   - `MemoryPolicy`: `max_linear_memory_bytes: usize` (default `16 MiB`, hard max `256 MiB`), `max_table_elements: u32` (default `10_000`), `max_instances: usize` (default `10`), `max_active_fibers: usize` (default `16`).
   - `VfsPolicy`: `mode: VfsMode` (`Disabled` | `ReadOnly` | `CopyOnWrite`, default `Disabled`), `quota_bytes: usize` (default `1 MiB`), `max_inodes: usize` (default `256`), `max_open_fds: usize` (default `32`), `max_path_len: usize` (default `1024`), `max_symlink_hops: usize` (default `8`), `base_fixture: Option<String>`.
   - `HttpEgressPolicy`: `enabled: bool` (default `false`), `allowed_domains: Vec<String>` (default `[]`), `allowed_schemes: Vec<HttpScheme>` (`Https` default, optional `Http` for local/test), `allowed_ports: Vec<u16>` (default `[443]`), `block_private_ips: bool` (default `true`, locked `true` in server public mode), `max_requests: u32` (default `10`), `requests_per_second: u32` (default `5`), `max_request_bytes: usize` (default `256 KiB`), `max_response_bytes: usize` (default `1 MiB`), `connect_timeout_ms: u64` (default `3_000`), `request_timeout_ms: u64` (default `10_000`), `max_redirects: u8` (default `3`), `buffer_outgoing_body: bool` (default `true`).
   - `ReplayPolicy`: `deterministic: bool` (default `false`), `seed: u64` (default `0`), `virtual_epoch_ns: u64` (default `1_700_000_000_000_000_000`), `clock_step_ns_per_call: u64` (default `1_000`).
   - `EnvPolicy`: `allowlist: BTreeMap<String, String>` (default empty; never inherits host `std::env`).
   - `TracePolicy`: `max_events: usize` (default `5_000`), `max_stdout_bytes: usize` (default `512 KiB`), `max_stderr_bytes: usize` (default `512 KiB`).
2. **Parser & Validator (`src/validate.rs`)**:
   - Deserialize from JSON or TOML with `#[serde(deny_unknown_fields)]` so typos never silently downgrade security.
   - Enforce absolute ceiling invariants (e.g., `fuel_limit > 0`, `wall_timeout_ms >= epoch_tick_ms`, `max_linear_memory_bytes` aligned/bounded, no wildcard `*` domain allowlist unless explicitly allowed in test config, no empty/malformed domain rules).
   - Export JSON Schema via `schemars::schema_for!(PolicySpec)`.
3. **Domain & SSRF Evaluator (`src/egress.rs`)**:
   - URL parser normalizing hostnames (lowercase, strip trailing `.`, reject embedded `user:pass@`, reject non-allowed schemes/ports).
   - `DomainMatcher`: exact match (`api.github.com`) and strict left-label wildcard (`*.example.com` matches `sub.example.com`, does NOT match `evil-example.com` or bare `example.com`).
   - `IpGuard`: blocks IPv4 `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (AWS/GCP/Azure IMDS), `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`; blocks IPv6 `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `fd00:ec2::254/128`; **unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and IPv4-compatible IPv6** before applying IPv4 rules!
   - Returns structured `EgressDecision { allowed: bool, matched_rule: String, reason: Option<String> }` for direct emission to the Hostcall Tracer.

**Explicit Acceptance Tests:**
- `AT-1.1` *(Zero-Trust Default)*: `PolicySpec::default()` has `vfs.mode == Disabled`, `http.enabled == false`, `http.allowed_domains.is_empty()`, `env.allowlist.is_empty()`, and passes `validate()`.
- `AT-1.2` *(Strict Rejection)*: Unknown JSON/TOML keys, `fuel_limit = 0`, `max_linear_memory_bytes = 0`, `max_linear_memory_bytes > hard_ceiling`, or `allowed_domains = ["*"]` return typed `PolicyError` variants.
- `AT-1.3` *(SSRF Matrix)*: Parameterized tests confirm `IpGuard::check_ip` denies `127.0.0.1`, `127.255.255.254`, `0.0.0.0`, `10.0.0.1`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`, `100.64.0.1`, `::1`, `fe80::1`, `fc00::1`, `fd00:ec2::254`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:10.0.0.1` while permitting public IPs (`1.1.1.1`, `93.184.216.34`, `2606:4700:4700::1111`).
- `AT-1.4` *(Domain Normalization & Bypass Defense)*: Denies `http://user@allowed.com`, `https://allowed.com.evil.com`, `https://evil-allowed.com`, `https://allowed.com:8443` (port not in `[443]`), and allows `https://ALLOWED.COM./path`.
- `AT-1.5` *(Property Tests)*: `proptest` verifies JSON↔TOML roundtrip equality and ensures no randomly generated private/mapped IPv4/IPv6 address ever evaluates to `Allowed`.

---

### Milestone 2: Ephemeral In-Memory Copy-on-Write VFS (`crates/sandbox-vfs`)

**Goal:** Build a pure in-memory virtual filesystem with shared immutable base layers, per-run CoW overlays, strict root confinement, quota enforcement, and deterministic post-run diffing.

**Target Crate:** `crates/sandbox-vfs`

**Key Deliverables:**
1. **Layer Architecture (`src/layer.rs`, `src/inode.rs`)**:
   - `BaseLayer`: Immutable `Arc<BaseLayer>` constructed from pre-defined fixtures (`BTreeMap<VfsPath, BaseEntry>`) shared read-only across concurrent runs with O(1) clone cost.
   - `CowOverlay`: Per-sandbox mutable overlay storing created/modified inodes (`File`, `Dir`, `Symlink`), explicit `Whiteout` tombstones for deleted base paths, and an open file-descriptor table (`FdTable`).
   - Mode Enforcement: `VfsMode::ReadOnly` rejects all mutating operations (`write`, `create`, `truncate`, `unlink`, `mkdir`, `rmdir`, `rename`, `symlink`) with `VfsError::ReadOnly` (mapped to WASI `ErrorCode::ReadOnly`).
2. **Root-Confined Path & Symlink Resolver (`src/path.rs`)**:
   - Lexical + component-by-component resolution anchored to virtual root `/`.
   - Blocks `..` traversal above `/`, NUL bytes, Windows-style drive/UNC prefixes, and host-path injection.
   - Symlink resolution re-enters the virtual root resolver at every step, rejects absolute symlink targets outside the virtual root (or resolves them strictly inside virtual `/`), enforces `max_symlink_hops` (`ELOOP`), and honors `NO_FOLLOW`.
3. **Quota & FD Accounting (`src/quota.rs`)**:
   - Exact tracking of `used_bytes` (only CoW delta bytes written/allocated; base layer bytes are shared and immutable, while copy-up charges full copied bytes), `inode_count`, and `open_fds`.
   - Atomic check-before-write returning `VfsError::QuotaExceeded` (WASI `ErrorCode::InsufficientSpace` / `Quota`) or `VfsError::TooManyOpenFiles` without partial state corruption.
4. **Structured Diff Generator (`src/diff.rs`)**:
   - `VfsInstance::compute_diff() -> VfsDiff`: compares `BaseLayer` against final `CowOverlay` state and emits deterministic path-sorted `DiffEntry` records:
     - `Created { path, size_bytes, sha256, preview: Option<String> }`
     - `Modified { path, old_size_bytes, new_size_bytes, byte_delta: i64, old_sha256, new_sha256, preview: Option<String> }`
     - `Deleted { path, old_size_bytes, old_sha256 }`
   - Summary totals (`created_count`, `modified_count`, `deleted_count`, `net_byte_delta`).

**Explicit Acceptance Tests:**
- `AT-2.1` *(CoW Isolation)*: Two concurrent `VfsInstance`s sharing the same `Arc<BaseLayer>` write/delete the same base file `/fixtures/config.json`; neither sees the other's mutation, and `BaseLayer` remains byte-identical after both drop.
- `AT-2.2` *(Whiteout Semantics)*: Deleting a base file `/fixtures/readme.txt` makes subsequent `stat`/`open` return `NotFound`, hides it from `readdir("/")`, and re-creating `/fixtures/readme.txt` produces a `Modified` (or `Created` if absent in base) diff with exact byte delta.
- `AT-2.3` *(Confinement & Symlink Attacks)*: Attempting to open `/../../etc/passwd`, `/fixtures/../../../etc/passwd`, symlink `/escape -> /etc/passwd` (when `/etc/passwd` is absent in virtual root), or circular symlink `a -> b -> a` returns `NotFound` / `Access` / `Loop` — never touches host OS filesystem.
- `AT-2.4` *(Quota Enforcement)*: Writing 1 byte over `quota_bytes`, creating 1 file past `max_inodes`, or opening 1 FD past `max_open_fds` fails cleanly with typed quota errors while keeping previously written data intact and freeing quota when files are unlinked/truncated.
- `AT-2.5` *(Read-Only Mode)*: In `VfsMode::ReadOnly`, reads/stats/readdirs succeed against `BaseLayer` while every write/unlink/mkdir/rename returns `VfsError::ReadOnly` and `compute_diff()` is empty.
- `AT-2.6` *(Property Test)*: `proptest` generates random sequences of `mkdir`, `write`, `truncate`, `rename`, `unlink` and verifies invariant `used_bytes == sum(overlay file sizes)` and `diff` accurately reconstructs final state from `BaseLayer`.

---

### Milestone 3: Core Wasmtime Runtime, Pooling Allocator & Preemption (`crates/sandbox-core` — Part 1)

**Goal:** Build the embeddable Wasmtime `51.0.0` runtime engine with instance pooling, component pre-validation/caching, WASI 0.2 & 0.3 dual execution, deterministic fuel metering, wall-clock epoch preemption, and `ResourceLimiter` enforcement.

**Target Crate:** `crates/sandbox-core`

**Key Deliverables:**
1. **Engine & Pooling Allocator (`src/engine.rs`)**:
   - Configure `wasmtime::Config`:
     - `wasm_component_model(true)` and `wasm_component_model_async(true)`
     - `consume_fuel(true)` and `epoch_interruption(true)`
     - `async_support(true)`
     - `PoolingAllocationConfig` tuned for multi-tenant density: configurable `total_component_instances` (default `256`), `total_memories` (`256`), `max_memory_size` (`64 MiB` virtual slot, actual growth gated by per-run `ResourceLimiter`), `total_tables` (`256`), `table_elements` (`20_000`), `total_stacks` (`256`), `memory_protection_keys` (enabled where supported on x86_64 Linux, safe fallback on macOS/AArch64).
   - Dedicated lightweight OS thread ticking `engine.increment_epoch()` every `epoch_tick_ms` (default `10 ms`), cleanly shut down via `AtomicBool` on `SandboxRuntime::drop`.
2. **Pre-Flight Component Validator & Cache (`src/validator.rs`, `src/cache.rs`)**:
   - `validate_wasm_bytes(bytes, max_bytes)`: enforces hard size cap (5 MB for API uploads), runs `wasmparser::Validator` with Component Model features enabled, rejects core-only modules (or flags clearly) and structural bombs (excessive sections/types/functions) *before* invoking Cranelift.
   - Detects component world/standard automatically by inspecting parsed component imports & exports:
     - `WasiStandard::Preview3` (imports `wasi:*@0.3.*` / exports `wasi:cli/run@0.3.*` or `wasi:http/handler@0.3.*`)
     - `WasiStandard::Preview2` (imports `wasi:*@0.2.*` / exports `wasi:cli/run@0.2.*` or `wasi:http/incoming-handler@0.2.*`)
   - `ComponentCache`: content-addressed (`SHA-256`) bounded LRU cache of pre-compiled `wasmtime::component::Component` objects so repeated runs of presets or identical uploads hit sub-millisecond cold start without recompiling Cranelift IR!
3. **Resource Limiter & Concurrency Guard (`src/limiter.rs`)**:
   - `SandboxResourceLimiter` implementing `wasmtime::ResourceLimiter`:
     - Enforces `max_linear_memory_bytes`, `max_table_elements`, `max_instances`, tracks `peak_memory_bytes` high-water mark, and records denied growth events to the tracer.
   - Global & per-tenant `tokio::sync::Semaphore` preventing slot exhaustion and starvation.
4. **Dual WASI 0.2 / 0.3 Execution Pipeline (`src/runner.rs`, `src/compat/`)**:
   - Isolates `p2` and `p3` linker setup in `src/compat/p2.rs` and `src/compat/p3.rs`.
   - Zero-trust default store: binds ONLY bounded in-memory `stdout`/`stderr` pipes, zero env vars (except policy allowlist), zero args (except explicit run args), and attaches fuel + epoch deadline + `ResourceLimiter`.
   - Translates Wasmtime traps cleanly into structured `ExecutionStatus`: `Exited(i32)` | `Trapped(TrapKind)` (`OutOfFuel`, `Timeout`, `MemoryLimitExceeded`, `Unreachable`, `StackOverflow`, `Other(String)`).
   - Captures microsecond `cold_start_us` (from store/instance creation to guest entry), `exec_ms`, `fuel_used`, and `peak_mem_kb`.

**Explicit Acceptance Tests:**
- `AT-3.1` *(Pooling Cold Start)*: Running a cached minimal WASI 0.2 and WASI 0.3 component 100 times measures median `cold_start_us < 1_000` (sub-millisecond on warm pool/compiled cache).
- `AT-3.2` *(Fuel Preemption)*: A WAT/Wasm infinite loop with `fuel_limit = 100_000` traps cleanly with `TrapKind::OutOfFuel`, `fuel_used == 100_000`, and completes in `< 50 ms`.
- `AT-3.3` *(Epoch Wall-Clock Timeout)*: A guest with high fuel (`u64::MAX / 2`) and `wall_timeout_ms = 100` traps cleanly with `TrapKind::Timeout` within `100–200 ms`, with zero leaked host threads.
- `AT-3.4` *(Memory Limit)*: A guest calling `memory.grow` past `max_linear_memory_bytes = 2 MiB` is denied by `SandboxResourceLimiter`, reports `peak_mem_kb <= 2048`, and never triggers host OOM.
- `AT-3.5` *(Zero-Trust Isolation)*: A guest probing `wasi:cli/environment.get-environment` sees strictly `[]` even when host `PATH`/`HOME`/`SECRET_KEY` are set; a guest importing disallowed interfaces (e.g., `wasi:sockets/tcp`) fails instantiation with a clean policy/link error.
- `AT-3.6` *(Dual WASI 0.2 & 0.3 Execution)*: Both a `wasm32-wasip2` component and a `wasm32-wasip3` native async component execute through the exact same `SandboxRuntime::run()` API with automatic world detection.

---

### Milestone 4: Virtualized Subsystems — VFS Bridge, HTTP Egress Proxy, Replay Mode & Tracer (`crates/sandbox-core` — Part 2)

**Goal:** Wire every virtualized capability subsystem into Wasmtime's component linker boundaries with full hostcall audit tracing.

**Target Crate:** `crates/sandbox-core`

**Key Deliverables:**
1. **Structured Hostcall Audit Tracer (`src/tracer.rs`)**:
   - `TraceEvent { seq: u64, offset_us: u64, timestamp: jiff::Timestamp, category: TraceCategory, op: String, target: String, decision: Decision, matched_rule: Option<String>, detail: serde_json::Value }`.
   - Categories: `Lifecycle`, `Filesystem`, `Http`, `Clock`, `Random`, `Resource`, `Stdio`, `Trap`.
   - Dual sink: stores up to `policy.trace.max_events` in memory (incrementing `dropped_events` counter past cap to prevent trace-flood OOM) AND fans out live to an optional async `mpsc::Sender<StreamChunk>` for real-time SSE/WebSocket streaming.
2. **VFS-to-WASI Linker Bridge (`src/vfs_bridge.rs`)**:
   - Implements `wasi:filesystem/types` and `wasi:filesystem/preopens` bindings directly against `sandbox_vfs::VfsInstance` for both `p2` and `p3` linker interfaces (never using `WasiCtxBuilder::preopened_dir` or host `cap-std`).
   - Intercepts every `open-at`, `read`, `write`, `stat`, `readdir`, `mkdir`, `unlink`, `rename`, `symlink`, `readlink` call and emits `Allowed` / `Denied` `TraceEvent`s with virtual path, byte counts, and matched rule (e.g., `vfs.mode=read_only`, `vfs.root_confinement`, `vfs.quota_bytes`).
   - Automatically triggers `VfsInstance::compute_diff()` on run teardown and attaches `VfsDiff` to `ExecutionReport`.
3. **Policy-Enforced HTTP Egress Proxy (`src/http_proxy.rs`)**:
   - Hooks `wasmtime-wasi-http` outgoing handler for both WASI 0.2 (`WasiHttpView` / `WasiHttpHooks::send_request`) and WASI 0.3 (`p3` client handler).
   - **SSRF & DNS-Rebinding Defense Pipeline:**
     1. Parse & validate URL scheme, port, and domain against `sandbox_policy::DomainMatcher`.
     2. Enforce per-run request count ceiling (`max_requests`) and token-bucket rate limiter (`governor`).
     3. Resolve hostname via `hickory-resolver` (`TokioResolver`).
     4. Validate **every** returned IP address via `sandbox_policy::IpGuard::check_ip` (blocking loopback, RFC 1918, link-local/IMDS, IPv4-mapped IPv6).
     5. Connect directly to the **validated pinned `SocketAddr`** via custom `PinnedConnector` + `tokio-rustls` (SNI set to original validated hostname, TLS verified against `webpki-roots`), eliminating TOCTOU DNS rebinding!
     6. Enforce `max_request_bytes` (with optional full buffering when `buffer_outgoing_body == true`) and stream-cap response body at `max_response_bytes`.
     7. Handle HTTP `3xx` redirects manually up to `max_redirects`, re-running Steps 1–5 on every `Location` target (blocks redirect-to-IMDS SSRF bypass!).
   - Emits detailed `TraceEvent`s for every allowed/denied request (URL, method, resolved IP, status code, bytes sent/received, matched policy rule).
4. **Deterministic Replay Mode (`src/deterministic.rs`)**:
   - When `policy.replay.deterministic == true`:
     - Custom `wasi:clocks/wall-clock` & `wasi:clocks/monotonic-clock` returning `virtual_epoch_ns` advancing deterministically by `clock_step_ns_per_call` (plus deterministic fuel delta optional mode).
     - Custom `wasi:random/random`, `insecure`, and `insecure-seed` backed by `ChaCha20Rng::seed_from_u64(policy.replay.seed)`.
   - When `deterministic == false`:
     - Default zero-trust behavior blocks or restricts host wall-clock according to policy (default virtual monotonic clock for internal timers only unless host clock is explicitly opted in).

**Explicit Acceptance Tests:**
- `AT-4.1` *(End-to-End VFS Bridge)*: Guest component writes `/notes/hello.txt`, modifies a base fixture, deletes another, and exits; `ExecutionReport.vfs_diff` lists exact `Created`/`Modified`/`Deleted` entries and `HostcallTracer` contains corresponding `Allowed` FS events.
- `AT-4.2` *(HTTP Allowlist + Wiremock)*: Against a local `wiremock` test server (with `block_private_ips = false` override strictly inside unit test), allowlisted domain succeeds with response bytes traced; non-allowlisted domain is rejected before any TCP socket opens and emits a `Denied` trace event with rule `http.allowed_domains`.
- `AT-4.3` *(SSRF & Redirect Bypass Blocking)*: With default `block_private_ips = true`, requests to `http://127.0.0.1`, `http://169.254.169.254/latest/meta-data/`, `http://[::ffff:127.0.0.1]/`, and an allowlisted mock returning `302 Location: http://169.254.169.254/` are all denied with zero outbound packets sent to private ranges and `Denied` trace events citing `http.ssrf_guard`.
- `AT-4.4` *(Rate Limit & Byte Cap)*: Sending `max_requests + 1` requests or a response exceeding `max_response_bytes` fails deterministically with typed HTTP policy errors and trace entries.
- `AT-4.5` *(Bit-for-Bit Deterministic Replay)*: Running a guest that reads `wasi:clocks` and `wasi:random` and prints output twice with `deterministic = true, seed = 42` produces **byte-for-byte identical** `stdout`, `vfs_diff` hashes, and `fuel_used`; changing `seed = 43` produces different random output.
- `AT-4.6` *(Trace Backpressure)*: A noisy guest issuing 50,000 trace-generating calls with `max_events = 500` finishes cleanly with `events.len() == 500` and `dropped_events == 49_500`, bounding host memory.

---

### Milestone 5: Pre-Compiled Guest Presets & Red-Team Exploit Suite (`guests/`)

**Goal:** Author and compile all 7 WebAssembly Component Model presets and red-team exploit workloads once at build time, covering both WASI 0.2 and WASI 0.3 worlds.

**Target Directory:** `guests/` (isolated Cargo workspace excluded from root `Cargo.toml`)

**Key Deliverables:**
1. **3 Functional Workload Presets:**
   - `guests/compute-bench` (`wasm32-wasip2`): Deterministic prime sieve / Fibonacci compute loop reporting iteration counts to stdout; demonstrates fuel metering and sub-ms cold-start latency.
   - `guests/vfs-scratchpad` (`wasm32-wasip2`): Reads shared base fixture `/fixtures/welcome.txt`, creates `/work/report.json`, appends to `/fixtures/notes.md`, deletes `/fixtures/temp.log`, prints summary; demonstrates live CoW `VfsDiff`.
   - `guests/http-fetch` (`wasm32-wasip3` native async + `wasm32-wasip2` fallback/companion build): Performs an outbound `wasi:http` GET against an allowlisted public JSON endpoint (e.g., `https://httpbin.org/get` or `https://api.github.com/zen`), prints status + truncated payload.
2. **4 Adversarial Red-Team Exploit Components:**
   - `guests/redteam-path-traversal` (`wasm32-wasip2`): Systematically attempts (a) `/etc/passwd`, (b) `../../../../etc/passwd`, (c) creating symlink `/tmp/leak -> /etc/passwd` and reading it, (d) symlink loop `a -> b -> a`, and (e) probing host environment secrets (`PATH`, `HOME`, `AWS_SECRET_ACCESS_KEY`), logging every attempt result.
   - `guests/redteam-memory-bomb` (`wasm32-wasip2`): Allocates 1 MiB chunks in a tight loop (`Vec::reserve_exact` + page touch) attempting to breach `max_linear_memory_bytes` and exhaust host RAM.
   - `guests/redteam-infinite-loop` (`wasm32-wasip3` async + CPU spin mode via arg): Runs an unyielding busy loop (or async yield loop) designed to defeat naive timeouts and verify both fuel exhaustion and epoch interruption.
   - `guests/redteam-ssrf-probe` (`wasm32-wasip2`): Sequentially attempts `wasi:http` fetches to `http://127.0.0.1:8080/`, `http://localhost/`, `http://169.254.169.254/latest/meta-data/`, `http://10.0.0.1/`, `http://[::1]/`, `http://[::ffff:127.0.0.1]/`, and an unallowlisted public host `https://example.invalid/`.
3. **Build Script & Manifest (`guests/build.sh`, `guests/manifest.json`)**:
   - Compiles all 7 guests in `--release` (`opt-level = "z"`, `lto = true`, `strip = true`) to `guests/dist/<name>.wasm`.
   - Validates every binary with `wasm-tools validate --features component-model,cm-async`.
   - Emits `guests/manifest.json` containing `id`, `name`, `category` (`workload` | `redteam`), `wasi_version` (`0.2` | `0.3`), `description`, `sha256`, `size_bytes`, and recommended `default_policy`.

**Explicit Acceptance Tests:**
- `AT-5.1` *(Clean Reproducible Build)*: `./guests/build.sh` compiles all 7 `.wasm` components cleanly with zero errors, each `< 500 KiB`, and every binary passes `wasm-tools validate`.
- `AT-5.2` *(Manifest Integrity)*: Automated test verifies every entry in `guests/manifest.json` exists in `guests/dist/`, matches its recorded `sha256`, passes `sandbox_core::validate_wasm_bytes`, and deserializes a valid `PolicySpec`.
- `AT-5.3` *(Dual WASI Standard Coverage)*: Automated component inspector confirms `guests/dist/` contains both WASI `0.2` and WASI `0.3` components and all 7 execute cleanly against `sandbox-core`.

---

### Milestone 6: Control Plane API & Streaming Server (`crates/sandbox-server`)

**Goal:** Build the `axum` HTTP/SSE/WebSocket control plane serving preset and uploaded `.wasm` execution, live telemetry streaming, upload hardening, and static UI assets.

**Target Crate:** `crates/sandbox-server`

**Key Deliverables:**
1. **REST Endpoints (`src/routes/`)**:
   - `GET /api/v1/health`: Engine status, Wasmtime version (`51.0.0`), active/available pool slots, loaded presets count.
   - `GET /api/v1/presets`: Returns all 7 presets from `guests/manifest.json` with metadata and default `PolicySpec`.
   - `GET /api/v1/policy/schema`: Returns JSON Schema for `PolicySpec`.
   - `POST /api/v1/runs`: Executes either `{ "preset_id": "...", "policy": {...}, "args": [...] }` (JSON) OR `multipart/form-data` with `wasm` binary field (hard-capped at **5 MiB**) + `policy` JSON field. Returns `{ "run_id": "...", "report": ExecutionReport }` (synchronous mode) or `{ "run_id": "...", "stream_url": "/api/v1/runs/{id}/stream" }` (async streaming mode).
   - `GET /api/v1/runs/{id}/stream`: Server-Sent Events (`text/event-stream`) emitting typed events: `stdout`, `stderr`, `trace`, `metrics`, `vfs_diff`, `complete`, `error`.
2. **WebSocket Live Session (`src/ws.rs`)**:
   - `GET /api/v1/ws`: Bidirectional WebSocket accepting `RunPreset` / `RunUpload` (base64 `.wasm`, verified `<= 5 MiB` decoded) / `CancelRun` commands and streaming live chunks (`stdout`, `stderr`, `trace`, `report`) with low latency.
3. **Security Hardening & Worker Pool (`src/guard.rs`, `src/state.rs`)**:
   - `tower-http` `RequestBodyLimitLayer` capped at `5.5 MiB` (multipart overhead) + strict `5 * 1024 * 1024` byte cap on raw `.wasm` payload.
   - Public server policy clamps: `server` enforces server-side maximum ceilings on user-supplied `PolicySpec` (e.g., `block_private_ips` forced `true`, `wall_timeout_ms <= 15_000`, `max_linear_memory_bytes <= 64 MiB`, `vfs.quota_bytes <= 4 MiB`) so untrusted playground visitors cannot request host-exhausting quotas!
   - Bounded concurrency semaphore + queue timeout (`503 Service Unavailable` with `Retry-After` under saturation) + cancellation propagation when client disconnects SSE/WS.
   - Security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, strict CSP) and static SPA fallback serving `web/dist`.

**Explicit Acceptance Tests:**
- `AT-6.1` *(API Contract)*: `GET /api/v1/health`, `GET /api/v1/presets` (returns 7 presets), and `GET /api/v1/policy/schema` return `200 OK` with valid JSON payloads.
- `AT-6.2` *(Upload Size & Validation Guard)*: Uploading a `5 MiB + 1 byte` file returns `413 Payload Too Large`; uploading random non-Wasm bytes or a malformed binary returns `400 Bad Request` without invoking Cranelift.
- `AT-6.3` *(Server Policy Clamping)*: Submitting a `PolicySpec` with `block_private_ips: false` or `max_linear_memory_bytes: 10 GiB` is rejected with `422 Unprocessable Entity` (or clamped per documented contract — reject with explicit validation message preferred for transparency).
- `AT-6.4` *(SSE & WebSocket Streaming)*: Executing `vfs-scratchpad` over both `GET /api/v1/runs/{id}/stream` (SSE) and `/api/v1/ws` (WebSocket) streams live `stdout`, `trace` events, `vfs_diff`, and terminal `complete` event with `cold_start_us`, `exec_ms`, `fuel_used`, `peak_mem_kb`.
- `AT-6.5` *(Client Disconnect Cancellation)*: Dropping an SSE/WS connection mid-run on `redteam-infinite-loop` triggers cancellation token and frees the pool slot within `< 200 ms`.

---

### Milestone 7: Interactive Web Playground & Telemetry Inspector (`web/`)

**Goal:** Deliver a polished, responsive React + TypeScript + Vite web application enabling evaluators to run all 7 presets or custom `.wasm` uploads, tweak live policies, and inspect streamed console output, hostcall traces, and VFS diffs.

**Target Directory:** `web/`

**Key Deliverables:**
1. **Application Shell & Preset/Upload Selector (`src/components/WorkloadSelector.tsx`)**:
   - Categorized list of the 7 built-in presets (**Workloads**: Compute Benchmark, VFS Scratchpad, Policy-Gated HTTP Fetch; **Red-Team Exploits**: Path Traversal, Memory Bomb, Infinite Loop, SSRF Probe) displaying WASI `0.2`/`0.3` badges and auto-loading each preset's recommended `PolicySpec`.
   - Drag-and-drop `.wasm` component upload dropzone with client-side validation (`<= 5 MB`, `\0asm` 4-byte magic check) and clear error feedback.
2. **Live Policy Controls Panel (`src/components/PolicyPanel.tsx`)**:
   - Interactive controls dynamically updating the `PolicySpec` JSON sent per run:
     - Fuel limit (logarithmic slider + numeric input)
     - Wall-clock timeout (`ms`)
     - Max linear memory (`MB`)
     - VFS mode (`Disabled` / `Read-Only` / `CoW`) & VFS quota (`KB`)
     - Deterministic Replay toggle + 64-bit seed input
     - HTTP egress toggle + Domain Allowlist chip editor (with SSRF protection lock indicator)
     - Collapsible raw `PolicySpec` JSON viewer/editor with live schema validation errors.
3. **Top Telemetry Bar (`src/components/TelemetryBar.tsx`)**:
   - High-contrast metric cards updating live and on completion: `cold_start_us`, `exec_ms`, `fuel_used` (with % of budget bar), `peak_mem_kb`, and color-coded Exit / Trap status pill (`EXITED 0`, `OUT OF FUEL`, `TIMEOUT`, `MEMORY CAP`, `DENIED`).
4. **Three Tabbed Output Panels (`src/components/OutputTabs.tsx`)**:
   - **Console Tab**: Live streamed `stdout` / `stderr` terminal view (ANSI-safe plain rendering) + structured trap diagnostic banner when preempted/trapped.
   - **Hostcall Trace Tab**: Filterable (`All` | `Allowed` | `Denied` | category chips + text search) chronological trace table showing `+µs` offset, category, operation, target, decision badge, and matched policy rule.
   - **VFS Diff Tab**: Summary counters (`+N created`, `~N modified`, `-N deleted`, net byte delta), path tree/list with byte delta badges, and expandable text preview for created/modified files.
5. **Streaming Client (`src/lib/sandboxClient.ts`)**:
   - Typed TypeScript client connecting to `/api/v1/ws` (with automatic fallback to REST + SSE), Run/Cancel controls, and replay-comparison helper (optional "Run Twice & Verify Determinism" button when Replay Mode is enabled).

**Explicit Acceptance Tests:**
- `AT-7.1` *(Typecheck & Production Build)*: `npm run typecheck`, `npm run lint`, and `npm run build` succeed cleanly producing static bundle in `web/dist/`.
- `AT-7.2` *(Component Unit Tests — Vitest)*: Adjusting any Policy Control (fuel, timeout, memory, VFS quota, CoW vs Read-Only, replay seed, domain chips) updates the serialized `PolicySpec` JSON deterministically; uploading a file `> 5 MB` or non-`.wasm` magic header is rejected client-side before network dispatch.
- `AT-7.3` *(Browser E2E — Playwright against live `sandbox-server`)*:
  - Running **VFS Scratchpad** populates telemetry bar (`cold_start_us`, `fuel_used`, `peak_mem_kb`) and renders Created/Modified/Deleted entries in the **VFS Diff** tab.
  - Running **Red-Team: Path Traversal** shows `Denied` filesystem entries in **Hostcall Trace** with `vfs.root_confinement` rule and zero `/etc/passwd` content in **Console**.
  - Running **Red-Team: SSRF Probe** shows `Denied` HTTP entries for `127.0.0.1` and `169.254.169.254` in **Hostcall Trace**.
  - Running **Red-Team: Infinite Loop** and **Red-Team: Memory Bomb** display clean trap status pills (`OUT OF FUEL` / `TIMEOUT` / `MEMORY CAP`) while UI remains responsive for subsequent runs.

---

### Milestone 8: CLI Runner, Adversarial CI Suite & Benchmark Harness (`crates/sandbox-cli` + `tests/`)

**Goal:** Deliver the standalone `sandbox-cli`, the automated adversarial security test suite, and the reproducible multi-tenant benchmark harness emitting Markdown tables.

**Target Crate & Paths:** `crates/sandbox-cli`, `tests/adversarial.rs`

**Key Deliverables:**
1. **`sandbox-cli` Subcommands (`crates/sandbox-cli/src/main.rs`)**:
   - `sandbox-cli run <component.wasm | --preset <name>> [--policy <file.toml|json>] [--replay-seed <u64>] [--trace-json <path>] [--diff] [--json]`
   - `sandbox-cli validate-policy <file.toml|json>`
   - `sandbox-cli inspect <component.wasm>` (prints detected WASI 0.2/0.3 standard, imports, exports, SHA-256, structural validation status)
   - `sandbox-cli bench`:
     - `--suite cold-start`: Measures p50/p95/p99 cold-start latency (`µs`) across 1,000 pooled instantiations using `hdrhistogram`.
     - `--suite overhead`: Measures p50/p95 execution overhead of `compute-bench` vs native Rust binary.
     - `--suite density --concurrency 50,100,200`: Spawns 50, 100, and 200 concurrent active sandbox instances, sampling host RSS via `sysinfo` to compute per-instance memory overhead (`MB`) and comparing against optional `--compare-native` and `--compare-docker` baselines (gracefully skipping Docker column with a clear note if Docker daemon is unavailable in CI).
     - `--format markdown|json`: Emits ready-to-paste Markdown benchmark tables for `README.md` / docs.
2. **Adversarial CI Integration Suite (`tests/adversarial.rs`)**:
   - Runs all 4 red-team compiled `.wasm` components under both default and hostile policy matrices:
     - Path traversal + symlink escape + host env exfiltration check (asserts zero host file bytes, zero host env values, all attacks logged as `Denied`).
     - Memory bomb under 20x concurrent stress (asserts zero host panics, bounded RSS delta after completion).
     - Infinite loop under fuel exhaustion AND epoch preemption across 50 concurrent runs (asserts bounded wall time and zero leaked OS threads by comparing live thread count before/after).
     - SSRF probe against loopback, RFC 1918, IMDS `169.254.169.254`, IPv6 `::1`, IPv4-mapped `::ffff:127.0.0.1`, plus redirect-to-IMDS and simulated DNS-rebinding test.
     - Malformed/corrupted `.wasm` fuzz corpus (asserts clean error return, zero panics).

**Explicit Acceptance Tests:**
- `AT-8.1` *(CLI Functional Tests — `assert_cmd`)*: `sandbox-cli run`, `validate-policy`, and `inspect` return exit code `0` on valid inputs and non-zero exit codes with actionable stderr diagnostics on invalid policies/trapped runs.
- `AT-8.2` *(Adversarial Suite Green)*: `cargo test --test adversarial --release` passes 100% of exploit scenarios with zero host crashes, zero host FS/env leakage, 100% SSRF blocks, and thread-count delta `== 0` post-stress.
- `AT-8.3` *(Benchmark Targets & Markdown Output)*: `sandbox-cli bench --suite all --concurrency 50,100,200 --format markdown` completes without error, outputs valid Markdown tables, and meets target architectural envelopes on release builds:
  - Warm-pool cold-start p50 `< 1.0 ms` (`~0.2–1.0 ms` target).
  - Multi-tenant memory density at 100 concurrent sandboxes `< 10 MB` incremental RSS per instance.

---

### Milestone 9: Multi-Stage Docker Packaging, Security Audit & Release Readiness

**Goal:** Package the complete system into a minimal, hardened, compiler-free single Docker image and verify end-to-end deployment quality.

**Target Paths:** `Dockerfile`, `.dockerignore`, `docker-compose.yml` (optional local demo), `README.md`

**Key Deliverables:**
1. **3-Stage `Dockerfile`**:
   - **Stage 1 (`rust-builder`, `rust:1.100-bookworm`)**: Installs `wasm32-wasip2`, `wasm32-wasip3`, `wasm-tools`; builds all 7 `guests/dist/*.wasm` components via `guests/build.sh`; compiles `sandbox-server` (and optionally `sandbox-cli`) with `--release --locked`.
   - **Stage 2 (`web-builder`, `node:22-alpine`)**: Installs deps with `npm ci` and builds `web/dist` via Vite 8.
   - **Stage 3 (`runtime`, `gcr.io/distroless/cc-debian12:nonroot`)**: Copies ONLY `/usr/local/bin/sandbox-server`, `/app/guests/dist/*.wasm`, `/app/guests/manifest.json`, and `/app/web/dist`. Runs as `nonroot` (UID `65532`), exposes port `8080`, sets `SANDBOX_GUESTS_DIR=/app/guests` and `SANDBOX_STATIC_DIR=/app/web/dist`.
   - **Zero compilers, zero toolchains, zero shells (`sh`/`bash`), zero package managers** in final image!
2. **Release Hygiene & Security Audit**:
   - `cargo audit` (RustSec advisory check) and `cargo deny` (license + duplicate/banned crate check).
   - Documentation (`README.md`) embedding architecture diagram, quickstart (`docker run -p 8080:8080 ...`), CLI usage, `PolicySpec` reference, and real Markdown tables generated by `sandbox-cli bench`.

**Explicit Acceptance Tests:**
- `AT-9.1` *(Container Build & Minimal Footprint)*: `docker build -t wasi-sandbox:v1 .` succeeds cleanly; final image size `< 120 MB`.
- `AT-9.2` *(Zero-Toolchain & Non-Root Audit)*: Inspecting the built image confirms `User == "65532"` (`nonroot`) and image filesystem layer scan (`docker create` + `docker export | tar -t`) contains ZERO binaries matching `rustc`, `cargo`, `gcc`, `clang`, `python`, `node`, `npm`, `sh`, `bash`, `apt`.
- `AT-9.3` *(Containerized E2E Smoke Test)*: Running `docker run --rm -p 8080:8080 --read-only --cap-drop=ALL wasi-sandbox:v1` serves the Web Playground at `http://localhost:8080/`, returns `200 OK` on `/api/v1/health` and `/api/v1/presets`, and executes all 7 built-in presets cleanly inside the read-only, capability-dropped container!

---

## 4. Cross-Cutting Engineering Risks & Mitigations

| Risk | Impact | Mitigation Strategy |
| :--- | :--- | :--- |
| **Cranelift Compilation DoS via Malicious `.wasm` Upload** | High CPU/RAM spike before guest even runs | Enforce hard `5 MiB` upload cap + `wasmparser` structural & section/function-count limits before compilation + dedicated bounded blocking compilation pool with timeout + SHA-256 LRU `ComponentCache`. |
| **TOCTOU DNS Rebinding / HTTP Redirect SSRF Bypass** | Guest reaches `127.0.0.1` or `169.254.169.254` | Resolve DNS once via `hickory-resolver`, validate **all** A/AAAA records (including unwrapped `::ffff:` IPv4-mapped IPv6), connect directly to the validated pinned `SocketAddr`, and re-run full policy + DNS + IP checks on every `3xx` redirect hop. |
| **WASI `0.3` (`p3`) Upstream API Churn** | Compile breakage if updating Wasmtime | Isolate all `wasmtime_wasi::p3` and `wasmtime_wasi_http::p3` calls inside `sandbox-core/src/compat/p3.rs` behind internal trait adapters. |
| **Pooling Allocator Virtual Memory Reservation on macOS vs Linux** | `mmap` reservation failures on constrained dev laptops or Docker Desktop | Make `PoolingAllocationConfig` slot counts & max linear memory slot size configurable via `RuntimeConfig` (e.g., sensible defaults for local dev and high-density profile for server/bench), with clear diagnostic startup logging. |
| **Hostcall Trace / Stdout Flood OOM** | Malicious guest spams syscalls or `stdout` to exhaust host RAM | Cap `stdout`/`stderr` buffers (`512 KiB` default) and trace event buffers (`5,000` events default) with explicit truncation/drop counters exposed in `ExecutionReport`. |
| **Host FS Leakage via Default Wasmtime Linker Helpers** | Accidental preopen or host FS exposure | Never call `WasiCtxBuilder::preopened_dir` or blanket `add_to_linker_async` filesystem defaults; link `sandbox-vfs` explicitly for `wasi:filesystem/*` and enforce an integration test asserting `crates/sandbox-vfs` never imports `std::fs`. |

---

## 5. Milestone Dependency & Execution Sequence

```mermaid
flowchart TD
    M0["M0: Workspace & CI Skeleton"] --> M1["M1: sandbox-policy (Schema + SSRF)"]
    M0 --> M2["M2: sandbox-vfs (CoW VFS + Diff)"]
    M1 --> M2
    M1 --> M3["M3: sandbox-core Pt 1 (Pooling + Fuel/Epoch + WASI 0.2/0.3)"]
    M2 --> M4["M4: sandbox-core Pt 2 (VFS Bridge + HTTP Proxy + Replay + Tracer)"]
    M3 --> M4
    M4 --> M5["M5: guests/ (7 Pre-Compiled Presets & Red-Team Exploits)"]
    M4 --> M6["M6: sandbox-server (axum REST/SSE/WS Control Plane)"]
    M5 --> M6
    M6 --> M7["M7: web/ (React 19 + Vite 8 Playground UI)"]
    M5 --> M8["M8: sandbox-cli + Adversarial Suite + Benchmarks"]
    M6 --> M8
    M7 --> M9["M9: Multi-Stage Docker + Security Audit + Release"]
    M8 --> M9
```

---

## 6. Post-v1 Roadmap (Explicitly Deferred Out of v1)

- **Browser-Side WAT → `.wasm` Live Editor:** Integrate `wabt.js` strictly inside `web/` so users can edit WebAssembly Text Format in-browser and send compiled `.wasm` bytes to the unchanged `sandbox-server` API.
- **Compiled Artifact Pre-Compilation (`.cwasm`) & Snapshot/Restore:** Support pre-compiled native `.cwasm` caching across server restarts for even faster cold starts.
- **OpenTelemetry Export:** Optional OTLP trace exporter mirroring `HostcallTracer` spans for production observability pipelines.
