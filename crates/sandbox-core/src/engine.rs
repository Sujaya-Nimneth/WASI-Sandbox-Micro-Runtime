use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use sandbox_vfs::BaseLayer;
use tokio::sync::Semaphore;
use wasmtime::component::Linker;
use wasmtime::{Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig};

use crate::cache::ComponentCache;
use crate::compat::{SandboxStoreState, p2, p3};
use crate::error::SandboxError;

/// Configuration for the embeddable [`SandboxRuntime`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// Maximum concurrent sandbox executions permitted across the runtime.
    pub max_concurrency: usize,
    /// Pooling allocator virtual memory slot ceiling per instance (bytes).
    pub pool_max_memory_size: usize,
    /// Number of pooling allocator component/memory/table slots.
    pub pool_slots: u32,
    /// Maximum number of compiled components retained in the SHA-256 LRU cache.
    pub component_cache_capacity: usize,
    /// Interval in milliseconds for the background epoch interruption ticker.
    pub epoch_tick_ms: u64,
    /// Default base VFS fixture name when `policy.vfs.base_fixture` is `None`.
    pub default_vfs_fixture: Option<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 128,
            pool_max_memory_size: 64 * 1024 * 1024,
            pool_slots: 256,
            component_cache_capacity: 64,
            epoch_tick_ms: 10,
            default_vfs_fixture: Some("playground".to_string()),
        }
    }
}

/// Multi-tenant Wasmtime pooling micro-runtime with epoch preemption and component caching.
pub struct SandboxRuntime {
    pub(crate) engine: Engine,
    pub(crate) p2_linker: Linker<SandboxStoreState>,
    pub(crate) p3_linker: Linker<SandboxStoreState>,
    pub(crate) cache: ComponentCache,
    pub(crate) semaphore: Arc<Semaphore>,
    pub(crate) config: RuntimeConfig,
    pub(crate) default_base_layer: Arc<BaseLayer>,
    epoch_stop: Arc<AtomicBool>,
    epoch_thread: Option<JoinHandle<()>>,
}

impl SandboxRuntime {
    /// Initializes a new [`SandboxRuntime`] with pooling allocator and background epoch ticker.
    pub fn new(config: RuntimeConfig) -> Result<Self, SandboxError> {
        let mut wt_config = Config::new();
        wt_config.wasm_component_model(true);
        wt_config.wasm_component_model_async(true);
        wt_config.consume_fuel(true);
        wt_config.epoch_interruption(true);
        wt_config.memory_reservation(config.pool_max_memory_size as u64);

        let mut pooling = PoolingAllocationConfig::new();
        pooling.total_component_instances(config.pool_slots);
        pooling.total_core_instances(config.pool_slots.saturating_mul(4));
        pooling.max_core_instances_per_component(32);
        pooling.total_memories(config.pool_slots.saturating_mul(2));
        pooling.max_memories_per_component(4);
        pooling.max_memory_size(config.pool_max_memory_size);
        pooling.total_tables(config.pool_slots.saturating_mul(4));
        pooling.max_tables_per_component(8);
        pooling.table_elements(20_000);
        pooling.total_stacks(config.pool_slots.saturating_mul(2));
        pooling.max_unused_warm_slots(config.pool_slots.min(128));

        wt_config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling));

        let engine = Engine::new(&wt_config).map_err(|err| {
            SandboxError::Internal(format!("failed to create Wasmtime Engine: {err}"))
        })?;

        let epoch_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&epoch_stop);
        let tick_engine = engine.clone();
        let tick_duration = Duration::from_millis(config.epoch_tick_ms.max(1));

        let epoch_thread = thread::Builder::new()
            .name("sandbox-epoch-ticker".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    thread::sleep(tick_duration);
                    tick_engine.increment_epoch();
                }
            })
            .map_err(|err| {
                SandboxError::Internal(format!("failed to spawn epoch ticker thread: {err}"))
            })?;

        let default_base_layer =
            BaseLayer::from_fixture_name(config.default_vfs_fixture.as_deref());

        let mut p2_linker = Linker::new(&engine);
        p2::add_p2_to_linker(&mut p2_linker)
            .map_err(|err| SandboxError::Internal(format!("failed to build p2 linker: {err}")))?;
        let mut p3_linker = Linker::new(&engine);
        p3::add_p3_to_linker(&mut p3_linker)
            .map_err(|err| SandboxError::Internal(format!("failed to build p3 linker: {err}")))?;

        Ok(Self {
            engine,
            p2_linker,
            p3_linker,
            cache: ComponentCache::new(config.component_cache_capacity),
            semaphore: Arc::new(Semaphore::new(config.max_concurrency.max(1))),
            config,
            default_base_layer,
            epoch_stop,
            epoch_thread: Some(epoch_thread),
        })
    }

    /// Returns the number of currently available concurrency permits.
    #[must_use]
    pub fn available_slots(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Returns the configured maximum concurrency limit.
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.config.max_concurrency
    }

    /// Returns the number of compiled components currently in the cache.
    #[must_use]
    pub fn cached_components(&self) -> usize {
        self.cache.len()
    }

    /// Returns the shared immutable default base layer for VFS initialization.
    #[must_use]
    pub const fn default_base_layer(&self) -> &Arc<BaseLayer> {
        &self.default_base_layer
    }
}

impl Drop for SandboxRuntime {
    fn drop(&mut self) {
        self.epoch_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.epoch_thread.take() {
            let _ = handle.join();
        }
    }
}
