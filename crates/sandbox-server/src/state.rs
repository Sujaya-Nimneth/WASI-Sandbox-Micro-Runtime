use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dashmap::DashMap;
use parking_lot::Mutex;
use sandbox_core::{ExecutionReport, SandboxRuntime, StreamChunk};
use sandbox_policy::ServerPolicyLimits;
use serde::Serialize;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::presets::PresetRegistry;

/// Typed SSE/WebSocket payload recorded in [`RunSession`] history and broadcast live.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum RunStreamEvent {
    /// Live `stdout` UTF-8 chunk.
    Stdout(String),
    /// Live `stderr` UTF-8 chunk.
    Stderr(String),
    /// Live hostcall audit trace event.
    Trace(sandbox_core::TraceEvent),
    /// Live telemetry snapshot.
    Metrics {
        fuel_used: u64,
        peak_mem_kb: u64,
        elapsed_ms: u64,
    },
    /// Post-run `CoW` VFS diff.
    VfsDiff(sandbox_vfs::VfsDiff),
    /// Terminal execution report.
    Complete(Box<ExecutionReport>),
    /// Terminal execution error.
    Error(String),
}

impl From<StreamChunk> for RunStreamEvent {
    fn from(chunk: StreamChunk) -> Self {
        match chunk {
            StreamChunk::Stdout(s) => Self::Stdout(s),
            StreamChunk::Stderr(s) => Self::Stderr(s),
            StreamChunk::Trace(t) => Self::Trace(t),
            StreamChunk::Metrics {
                fuel_used,
                peak_mem_kb,
                elapsed_ms,
            } => Self::Metrics {
                fuel_used,
                peak_mem_kb,
                elapsed_ms,
            },
            StreamChunk::VfsDiff(d) => Self::VfsDiff(d),
        }
    }
}

/// Active streaming execution session supporting late-attaching SSE consumers and cancellation.
pub struct RunSession {
    pub cancel: CancellationToken,
    tx: broadcast::Sender<RunStreamEvent>,
    history: Mutex<Vec<RunStreamEvent>>,
    finished: AtomicBool,
}

impl RunSession {
    /// Creates a new run session with an attached [`CancellationToken`].
    #[must_use]
    pub fn new(cancel: CancellationToken) -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            cancel,
            tx,
            history: Mutex::new(Vec::new()),
            finished: AtomicBool::new(false),
        }
    }

    /// Appends an event to history and broadcasts it to any connected SSE subscriber.
    pub fn emit(&self, ev: RunStreamEvent) {
        let is_terminal = matches!(ev, RunStreamEvent::Complete(_) | RunStreamEvent::Error(_));
        self.history.lock().push(ev.clone());
        let _ = self.tx.send(ev);
        if is_terminal {
            self.finished.store(true, Ordering::Release);
        }
    }

    /// Subscribes to live events while returning a snapshot of already-emitted events.
    #[must_use]
    pub fn subscribe(
        &self,
    ) -> (
        Vec<RunStreamEvent>,
        broadcast::Receiver<RunStreamEvent>,
        bool,
    ) {
        let hist = self.history.lock();
        let rx = self.tx.subscribe();
        let done = self.finished.load(Ordering::Acquire);
        (hist.clone(), rx, done)
    }
}

/// Shared application state injected into every `axum` handler.
#[derive(Clone)]
pub struct AppState {
    /// Embeddable Wasmtime pooling runtime.
    pub runtime: Arc<SandboxRuntime>,
    /// Pre-compiled guest preset registry.
    pub presets: Arc<PresetRegistry>,
    /// Server-enforced capability ceilings.
    pub limits: ServerPolicyLimits,
    /// Hard maximum `.wasm` binary upload size in bytes.
    pub max_upload_bytes: usize,
    /// Active/recent streaming run sessions indexed by `run_id`.
    pub runs: Arc<DashMap<Uuid, Arc<RunSession>>>,
    /// Static frontend directory (`web/dist`).
    pub static_dir: PathBuf,
}
