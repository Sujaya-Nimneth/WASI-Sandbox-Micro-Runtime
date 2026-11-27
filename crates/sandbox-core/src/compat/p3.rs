use wasmtime::component::{Component, Linker};
use wasmtime::{Result as WasmResult, Store};

use crate::compat::SandboxStoreState;

/// Populates a Wasmtime [`Linker`] with strict zero-trust WASI 0.3 (`p3`) interfaces.
///
/// Explicitly omits host filesystem (`cap-std` preopens) and raw `wasi:sockets/*` interfaces,
/// while enabling policy-enforced `wasi:http` (`p3`).
pub fn add_p3_to_linker(linker: &mut Linker<SandboxStoreState>) -> WasmResult<()> {
    wasmtime_wasi::p3::cli::add_to_linker(linker)?;
    wasmtime_wasi::p3::clocks::add_to_linker(linker)?;
    wasmtime_wasi::p3::random::add_to_linker(linker)?;
    wasmtime_wasi_http::p3::add_to_linker(linker)?;
    Ok(())
}

/// Instantiates and executes a WASI 0.3 native-async `wasi:cli/command` component.
pub async fn run_p3_command(
    store: &mut Store<SandboxStoreState>,
    component: &Component,
    linker: &Linker<SandboxStoreState>,
) -> WasmResult<Result<(), ()>> {
    let command =
        wasmtime_wasi::p3::bindings::Command::instantiate_async(&mut *store, component, linker)
            .await?;
    store
        .run_concurrent(async move |accessor| command.wasi_cli_run().call_run(accessor).await)
        .await?
}
