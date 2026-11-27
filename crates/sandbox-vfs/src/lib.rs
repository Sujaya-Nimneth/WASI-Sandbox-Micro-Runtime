#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Ephemeral in-memory Copy-on-Write virtual filesystem with strict root confinement and diffing.
