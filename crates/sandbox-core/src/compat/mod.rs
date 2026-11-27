pub mod p2;
pub mod p3;

use wasmtime::component::ResourceTable;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::limiter::SandboxResourceLimiter;

/// Per-invocation Wasmtime `Store` state holding isolated WASI context, resource table, and limiter.
pub struct SandboxStoreState {
    pub(crate) ctx: WasiCtx,
    pub(crate) table: ResourceTable,
    pub(crate) limiter: SandboxResourceLimiter,
}

impl WasiView for SandboxStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}
