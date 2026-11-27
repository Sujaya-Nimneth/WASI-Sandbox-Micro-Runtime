#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Embeddable Wasmtime sandbox micro-runtime with pooling, preemption, VFS bridge, HTTP proxy, and tracing.
