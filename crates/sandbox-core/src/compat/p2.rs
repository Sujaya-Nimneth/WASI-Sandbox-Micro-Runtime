use wasmtime::component::{Component, Linker};
use wasmtime::{Result as WasmResult, Store};
use wasmtime_wasi::cli::{WasiCli, WasiCliView};
use wasmtime_wasi::p2::bindings;
use wasmtime_wasi::random::{WasiRandom, WasiRandomView};

use crate::compat::SandboxStoreState;

/// Populates a Wasmtime [`Linker`] with strict zero-trust WASI 0.2 (`p2`) interfaces.
///
/// Explicitly omits host filesystem (`cap-std` preopens) and raw `wasi:sockets/*` interfaces.
pub fn add_p2_to_linker(linker: &mut Linker<SandboxStoreState>) -> WasmResult<()> {
    // Adds `wasi:io/{error,poll,streams}`, `wasi:clocks/{wall_clock,monotonic_clock}`,
    // `wasi:random/random`, and `wasi:cli/{stdin,stdout,stderr}` with zero FS or sockets.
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
