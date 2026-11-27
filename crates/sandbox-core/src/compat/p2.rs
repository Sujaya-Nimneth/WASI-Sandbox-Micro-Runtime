use wasmtime::component::{Component, Linker};
use wasmtime::{Result as WasmResult, Store};
use wasmtime_wasi::cli::{WasiCli, WasiCliView};
use wasmtime_wasi::p2::bindings;
use wasmtime_wasi::random::{WasiRandom, WasiRandomView};

use crate::compat::SandboxStoreState;
use crate::vfs_bridge;

/// Populates a Wasmtime [`Linker`] with strict zero-trust WASI 0.2 (`p2`) interfaces.
///
/// Uses pure in-memory [`vfs_bridge`] for `wasi:filesystem/*` and policy-gated
/// `wasmtime_wasi_http` for `wasi:http/*`, while omitting `wasi:sockets/*`.
pub fn add_p2_to_linker(linker: &mut Linker<SandboxStoreState>) -> WasmResult<()> {
    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(linker)?;

    bindings::cli::environment::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;
    bindings::cli::exit::add_to_linker::<SandboxStoreState, WasiCli>(linker, WasiCliView::cli)?;
    bindings::cli::terminal_input::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;
    bindings::cli::terminal_output::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;
    bindings::cli::terminal_stdin::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;
    bindings::cli::terminal_stdout::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;
    bindings::cli::terminal_stderr::add_to_linker::<SandboxStoreState, WasiCli>(
        linker,
        WasiCliView::cli,
    )?;

    bindings::random::insecure::add_to_linker::<SandboxStoreState, WasiRandom>(
        linker,
        WasiRandomView::random,
    )?;
    bindings::random::insecure_seed::add_to_linker::<SandboxStoreState, WasiRandom>(
        linker,
        WasiRandomView::random,
    )?;

    vfs_bridge::add_vfs_to_linker(linker)?;
    wasmtime_wasi_http::p2::add_only_http_to_linker_async(linker)?;

    Ok(())
}

/// Instantiates and executes a WASI 0.2 `wasi:cli/command` component.
pub async fn run_p2_command(
    store: &mut Store<SandboxStoreState>,
    component: &Component,
    linker: &Linker<SandboxStoreState>,
) -> WasmResult<Result<(), ()>> {
    let command = bindings::Command::instantiate_async(&mut *store, component, linker).await?;
    command.wasi_cli_run().call_run(store).await
}
