//! `warpgate-redact` publishes allow-list redacted copies of configuration
//! files and command snapshots into a directory that a read-only account
//! (for example an AI agent reaching the host through Warpgate with SFTP
//! only) can read. See `docs/redact.md`.
//!
//! The security decisions live in [`core`], which only uses `std` and is
//! verified with Kani (`security/kani/redact_*.rs`).
#![forbid(unsafe_code)]

pub mod command;
pub mod config;
pub mod core;
pub mod emit;
pub mod fsx;
pub mod parse;
pub mod pipeline;
pub mod probe;
pub mod publish;
pub mod token;
