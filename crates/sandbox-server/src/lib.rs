#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Axum HTTP/SSE/WebSocket control plane library for the WASI Sandbox Micro-Runtime.
