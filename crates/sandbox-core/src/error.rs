use sandbox_policy::PolicyError;
use sandbox_vfs::VfsError;
use thiserror::Error;

/// Errors emitted by [`crate::SandboxRuntime`] during validation, compilation, or setup.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// Policy failed pre-instantiation validation.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    /// Virtual filesystem initialization or setup error.
    #[error("VFS error: {0}")]
    Vfs(#[from] VfsError),

    /// WebAssembly binary exceeded size limits or failed structural validation.
    #[error("invalid WebAssembly component: {0}")]
    InvalidWasm(String),

    /// Component failed Cranelift compilation.
    #[error("component compilation failed: {0}")]
    CompilationFailed(String),

    /// Component failed linker instantiation (e.g., imports disallowed interface).
    #[error("component instantiation failed: {0}")]
    InstantiationFailed(String),

    /// Concurrency semaphore or pooling allocator slots are saturated.
    #[error("sandbox pool saturated: {0}")]
    PoolSaturated(String),

    /// Execution failed due to an internal host error.
    #[error("internal runtime error: {0}")]
    Internal(String),
}
