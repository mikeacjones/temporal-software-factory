//! Pure, deterministic policy and configuration models for the Temporal Software Factory.
//!
//! This crate physically excludes `tokio`, `temporalio-*`, and host I/O crates,
//! and enforces `BTreeMap`/`BTreeSet`-only determinism bans via `clippy.toml`.

pub mod capacity;
pub mod config;
pub mod fault;
pub mod harness;
pub mod id;
pub mod implement;
pub mod inception;
pub mod macos;
pub mod mcp;
pub mod review;
pub mod rework;
pub mod rulesets;
pub mod triage;
pub mod webhook;
pub mod workitem;
