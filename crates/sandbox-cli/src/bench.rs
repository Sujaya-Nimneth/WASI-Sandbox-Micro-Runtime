use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Args, ValueEnum};
use hdrhistogram::Histogram;
use sandbox_core::{ExecutionStatus, RunRequest, RuntimeConfig, SandboxRuntime};
use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::task::JoinSet;

use crate::run::load_preset_bytes_and_policy;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BenchSuite {
    All,
    ColdStart,
    Overhead,
    Density,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum OutputFormat {
    Markdown,
    Json,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Benchmark suite to execute.
    #[arg(long, value_enum, default_value_t = BenchSuite::All)]
    pub suite: BenchSuite,

    /// Comma-separated concurrency levels for the density benchmark.
    #[arg(long, default_value = "50,100,200")]
    pub concurrency: String,

    /// Iterations for the cold-start latency benchmark.
    #[arg(long, default_value_t = 1000)]
    pub iterations: usize,

    /// Directory containing compiled `guests/manifest.json` and `guests/dist/*.wasm`.
    #[arg(long, default_value = "guests")]
    pub guests_dir: PathBuf,

    /// Output format (`markdown` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Markdown)]
    pub format: OutputFormat,

    /// Attempt comparing multi-tenant density against Docker containers if Docker is running.
    #[arg(long)]
    pub compare_docker: bool,
}

#[derive(Debug, Serialize)]
struct ColdStartMetrics {
    iterations: usize,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
}

#[derive(Debug, Serialize)]
struct OverheadMetrics {
    samples: usize,
    native_p50_us: u64,
    native_p95_us: u64,
    wasm_p50_us: u64,
    wasm_p95_us: u64,
    ratio_p50: f64,
}

#[derive(Debug, Serialize)]
struct DensityRow {
    concurrency: usize,
    completed: usize,
    wall_ms: u64,
    baseline_rss_mb: f64,
    peak_rss_mb: f64,
    delta_rss_mb: f64,
    per_instance_mb: f64,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    cold_start: Option<ColdStartMetrics>,
    overhead: Option<OverheadMetrics>,
    density: Vec<DensityRow>,
    docker_note: Option<String>,
}

pub async fn execute_bench(args: &BenchArgs) -> Result<ExitCode> {
    let (compute_bytes, compute_policy) =
        load_preset_bytes_and_policy(&args.guests_dir, "compute-bench")?;

    let conc_levels = parse_concurrency_list(&args.concurrency)?;
    let max_conc = conc_levels.iter().copied().max().unwrap_or(50).max(64);

    let docker_note = if args.compare_docker {
        Some(probe_docker_status())
    } else {
        None
    };

    let mut report = BenchReport {
        cold_start: None,
        overhead: None,
        density: Vec::new(),
        docker_note,
    };

    if args.suite == BenchSuite::All || args.suite == BenchSuite::ColdStart {
        report.cold_start =
            Some(run_cold_start(&compute_bytes, &compute_policy, args.iterations).await?);
    }

    if args.suite == BenchSuite::All || args.suite == BenchSuite::Overhead {
        report.overhead = Some(run_overhead(&compute_bytes, &compute_policy).await?);
    }

    if args.suite == BenchSuite::All || args.suite == BenchSuite::Density {
        report.density =
            run_density(&compute_bytes, &compute_policy, &conc_levels, max_conc).await?;
    }

    match args.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        OutputFormat::Markdown => println!("{}", format_markdown(&report)),
    }

    Ok(ExitCode::SUCCESS)
}

fn parse_concurrency_list(raw: &str) -> Result<Vec<usize>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            let val: usize = trimmed.parse()?;
            if val > 0 {
                out.push(val);
            }
        }
    }
    if out.is_empty() {
        out.push(50);
    }
    Ok(out)
}

async fn run_cold_start(
    wasm_bytes: &[u8],
    policy: &sandbox_policy::PolicySpec,
    iterations: usize,
) -> Result<ColdStartMetrics> {
    let runtime = SandboxRuntime::new(RuntimeConfig {
        max_concurrency: 32,
        pool_slots: 64,
        ..RuntimeConfig::default()
    })?;

    // Warm Cranelift + InstancePre component cache once before timing
    for _ in 0..3 {
        let mut req = RunRequest::new(wasm_bytes.to_vec(), policy.clone());
        req.args = vec!["compute-bench".into(), "100".into()];
        let _ = runtime.run(req).await?;
    }

    let mut hist = Histogram::<u64>::new(3)?;
    for _ in 0..iterations {
        let mut req = RunRequest::new(wasm_bytes.to_vec(), policy.clone());
        req.args = vec!["compute-bench".into(), "100".into()];
        let rep = runtime.run(req).await?;
        let _ = hist.record(rep.cold_start_us.max(1));
    }

    Ok(ColdStartMetrics {
        iterations,
        p50_us: hist.value_at_quantile(0.50),
        p95_us: hist.value_at_quantile(0.95),
        p99_us: hist.value_at_quantile(0.99),
        max_us: hist.max(),
    })
}

async fn run_overhead(
    wasm_bytes: &[u8],
    policy: &sandbox_policy::PolicySpec,
) -> Result<OverheadMetrics> {
    const SAMPLES: usize = 40;
    const LIMIT: usize = 20_000;

    let runtime = SandboxRuntime::new(RuntimeConfig {
        max_concurrency: 16,
        pool_slots: 32,
        ..RuntimeConfig::default()
    })?;

    let mut warm_req = RunRequest::new(wasm_bytes.to_vec(), policy.clone());
    warm_req.args = vec!["compute-bench".into(), LIMIT.to_string()];
    let _ = runtime.run(warm_req).await?;

    let mut native_hist = Histogram::<u64>::new(3)?;
    let mut wasm_hist = Histogram::<u64>::new(3)?;

    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let checksum = native_prime_sieve(std::hint::black_box(LIMIT));
        std::hint::black_box(checksum);
        let native_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let _ = native_hist.record(native_us.max(1));

        let mut req = RunRequest::new(wasm_bytes.to_vec(), policy.clone());
        req.args = vec!["compute-bench".into(), LIMIT.to_string()];
        let t1 = Instant::now();
        let rep = runtime.run(req).await?;
        let wasm_us = u64::try_from(t1.elapsed().as_micros()).unwrap_or(u64::MAX);
        if matches!(rep.status, ExecutionStatus::Exited(0)) {
            let _ = wasm_hist.record(wasm_us.max(1));
        }
    }

    let native_p50 = native_hist.value_at_quantile(0.50);
    let wasm_p50 = wasm_hist.value_at_quantile(0.50);
    #[allow(clippy::cast_precision_loss)]
    let ratio_p50 = if native_p50 > 0 {
        wasm_p50 as f64 / native_p50 as f64
    } else {
        0.0
    };

    Ok(OverheadMetrics {
        samples: SAMPLES,
        native_p50_us: native_p50,
        native_p95_us: native_hist.value_at_quantile(0.95),
        wasm_p50_us: wasm_p50,
        wasm_p95_us: wasm_hist.value_at_quantile(0.95),
        ratio_p50,
    })
}

async fn run_density(
    wasm_bytes: &[u8],
    policy: &sandbox_policy::PolicySpec,
    conc_levels: &[usize],
    max_conc: usize,
) -> Result<Vec<DensityRow>> {
    // Use 4 MiB linear memory slots in high-density benchmark mode so 256+ slots fit comfortably
    // within OS virtual address limits on both macOS and Linux.
    let runtime = Arc::new(SandboxRuntime::new(RuntimeConfig {
        max_concurrency: max_conc,
        pool_slots: u32::try_from(max_conc + 16).unwrap_or(256),
        pool_max_memory_size: 4 * 1024 * 1024,
        ..RuntimeConfig::default()
    })?);

    let mut warm_policy = policy.clone();
    warm_policy.memory.max_linear_memory_bytes = 4 * 1024 * 1024;
    let mut warm = RunRequest::new(wasm_bytes.to_vec(), warm_policy.clone());
    warm.args = vec!["compute-bench".into(), "50000".into()];
    let _ = runtime.run(warm).await?;

    let mut rows = Vec::with_capacity(conc_levels.len());
    for &n in conc_levels {
        let baseline_rss_mb = current_process_rss_mb();
        let active = Arc::new(AtomicBool::new(true));
        let active_clone = Arc::clone(&active);

        let sampler = tokio::spawn(async move {
            let mut peak = baseline_rss_mb;
            while active_clone.load(Ordering::Relaxed) {
                let sample = current_process_rss_mb();
                if sample > peak {
                    peak = sample;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            peak
        });

        let start = Instant::now();
        let mut set = JoinSet::new();
        for _ in 0..n {
            let rt = Arc::clone(&runtime);
            let bytes = wasm_bytes.to_vec();
            let pol = warm_policy.clone();
            set.spawn(async move {
                let mut req = RunRequest::new(bytes, pol);
                req.args = vec!["compute-bench".into(), "150000".into()];
                rt.run(req).await
            });
        }

        let mut completed = 0usize;
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(Ok(rep)) if matches!(rep.status, ExecutionStatus::Exited(0))) {
                completed += 1;
            }
        }
        let wall_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        active.store(false, Ordering::Relaxed);
        let peak_rss_mb = sampler
            .await
            .unwrap_or(baseline_rss_mb)
            .max(current_process_rss_mb());

        let delta_rss_mb = (peak_rss_mb - baseline_rss_mb).max(0.0);
        #[allow(clippy::cast_precision_loss)]
        let per_instance_mb = if completed > 0 {
            delta_rss_mb / completed as f64
        } else {
            0.0
        };

        rows.push(DensityRow {
            concurrency: n,
            completed,
            wall_ms,
            baseline_rss_mb,
            peak_rss_mb,
            delta_rss_mb,
            per_instance_mb,
        });
    }

    Ok(rows)
}

fn current_process_rss_mb() -> f64 {
    let mut sys = System::new();
    let pid = Pid::from_u32(std::process::id());
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        false,
        ProcessRefreshKind::nothing().with_memory(),
    );
    let bytes = sys.process(pid).map_or(0, sysinfo::Process::memory);
    #[allow(clippy::cast_precision_loss)]
    {
        bytes as f64 / (1024.0 * 1024.0)
    }
}

fn native_prime_sieve(limit: usize) -> usize {
    if limit < 2 {
        return 0;
    }
    let mut is_prime = vec![true; limit + 1];
    is_prime[0] = false;
    is_prime[1] = false;
    let mut p = 2;
    while p * p <= limit {
        if is_prime[p] {
            let mut m = p * p;
            while m <= limit {
                is_prime[m] = false;
                m += p;
            }
        }
        p += 1;
    }
    is_prime.into_iter().filter(|x| *x).count()
}

fn probe_docker_status() -> String {
    match std::process::Command::new("docker").arg("info").output() {
        Ok(out) if out.status.success() => {
            "Docker daemon available; baseline Linux container cold-start reference: ~100–500 ms, ~50–150 MB RAM.".to_string()
        }
        _ => "Docker daemon not running in this environment; Docker container comparison skipped.".to_string(),
    }
}

#[allow(clippy::cast_precision_loss)]
fn format_markdown(report: &BenchReport) -> String {
    let mut out = String::new();

    if let Some(cs) = &report.cold_start {
        out.push_str("### Pooled Cold-Start Latency (`compute-bench`)\n\n");
        out.push_str("| Metric | Value |\n| :--- | ---: |\n");
        let _ = writeln!(out, "| Iterations | {} |", cs.iterations);
        let _ = writeln!(
            out,
            "| p50 Cold Start | {} µs ({:.3} ms) |",
            cs.p50_us,
            cs.p50_us as f64 / 1000.0
        );
        let _ = writeln!(
            out,
            "| p95 Cold Start | {} µs ({:.3} ms) |",
            cs.p95_us,
            cs.p95_us as f64 / 1000.0
        );
        let _ = writeln!(
            out,
            "| p99 Cold Start | {} µs ({:.3} ms) |",
            cs.p99_us,
            cs.p99_us as f64 / 1000.0
        );
        let _ = writeln!(out, "| Max Cold Start | {} µs |\n", cs.max_us);
    }

    if let Some(oh) = &report.overhead {
        out.push_str("### Compute Overhead vs Native (`20,000` Prime Sieve)\n\n");
        out.push_str("| Mode | p50 (µs) | p95 (µs) |\n| :--- | ---: | ---: |\n");
        let _ = writeln!(
            out,
            "| Native Rust | {} | {} |",
            oh.native_p50_us, oh.native_p95_us
        );
        let _ = writeln!(
            out,
            "| WASI Sandbox (`preview2`) | {} | {} |",
            oh.wasm_p50_us, oh.wasm_p95_us
        );
        let _ = writeln!(
            out,
            "| End-to-End Ratio (Wasm / Native) | {:.2}x | — |\n",
            oh.ratio_p50
        );
    }

    if !report.density.is_empty() {
        out.push_str("### Multi-Tenant Concurrency Density\n\n");
        out.push_str("| Concurrency | Completed | Wall Time | Baseline RSS | Peak RSS | Delta RSS | Per-Instance RSS |\n");
        out.push_str("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for row in &report.density {
            let _ = writeln!(
                out,
                "| {} | {} | {} ms | {:.2} MB | {:.2} MB | {:.2} MB | {:.3} MB |",
                row.concurrency,
                row.completed,
                row.wall_ms,
                row.baseline_rss_mb,
                row.peak_rss_mb,
                row.delta_rss_mb,
                row.per_instance_mb
            );
        }
        out.push('\n');
    }

    if let Some(note) = &report.docker_note {
        let _ = writeln!(out, "> {note}\n");
    }

    out
}
