#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod ast;
pub mod attest;
pub mod builtins;
pub mod error;
pub mod executor;
pub mod expansion;
pub mod lexer;
pub mod parser;
pub mod policy;
pub mod sandbox;
pub mod shell;
#[cfg(feature = "ssh")]
pub mod ssh;
pub mod telemetry;
pub mod token;
