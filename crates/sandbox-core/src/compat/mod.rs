pub mod p2;
pub mod p3;

use std::sync::Arc;

use parking_lot::Mutex;
use sandbox_policy::VfsPolicy;
use sandbox_vfs::VfsInstance;
use wasmtime::component::ResourceTable;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

use crate::http_proxy::SandboxHttpHooks;
use crate::limiter::SandboxResourceLimiter;
use crate::tracer::HostcallTracer;
use crate::vfs_bridge::SandboxVfsView;

/// Per-invocation Wasmtime `Store` state holding isolated WASI, VFS, HTTP, tracer, and limiter.
pub struct SandboxStoreState {
    pub(crate) ctx: WasiCtx,
    pub(crate) table: ResourceTable,
    pub(crate) limiter: SandboxResourceLimiter,
    pub(crate) vfs: Arc<Mutex<VfsInstance>>,
    pub(crate) vfs_policy: VfsPolicy,
    pub(crate) tracer: Arc<HostcallTracer>,
    pub(crate) http_ctx: WasiHttpCtx,
    pub(crate) http_hooks: SandboxHttpHooks,
}

impl SandboxStoreState {
    /// Returns a view into the pure in-memory VFS and tracer for `wasi:filesystem` hostcalls.
    pub fn vfs_view(&mut self) -> SandboxVfsView<'_> {
        SandboxVfsView {
            vfs: &self.vfs,
            policy: &self.vfs_policy,
            table: &mut self.table,
            tracer: &self.tracer,
        }
    }
}

impl WasiView for SandboxStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for SandboxStoreState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http_ctx,
            table: &mut self.table,
            hooks: &mut self.http_hooks,
        }
    }
}
