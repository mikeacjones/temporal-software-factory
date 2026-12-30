//! Pure, deterministic policy and configuration models for the Temporal Software Factory.
//!
//! This crate physically excludes `tokio`, `temporalio-*`, and host I/O crates,
//! and enforces `BTreeMap`/`BTreeSet`-only determinism bans via `clippy.toml`.

pub mod adversarial;
pub mod capacity;
pub mod ci_migration;
pub mod ci_workflow_policy;
pub mod climb;
pub mod config;
pub mod console_contracts;
pub mod console_contracts_v2;
pub mod contract;
pub mod decompose;
pub mod evidence;
pub mod execution_plan;
pub mod explore;
pub mod external_ci;
pub mod fault;
pub mod feature;
pub mod governance;
pub mod harness;
pub mod id;
pub mod identity;
pub mod implement;
pub mod inception;
pub mod macos;
pub mod mcp;
pub mod perf_guard;
pub mod prompts;
pub mod protection;
pub mod public_release;
pub mod readiness;
pub mod release_pipeline;
pub mod release_staging;
pub mod review;
pub mod rework;
pub mod self_healing;
pub mod skills;
pub mod toolchain;
pub mod triage;
pub mod trigger;
pub mod ui;
pub mod upstream_watch;
pub mod wayfinder;
pub mod webhook;
pub mod workitem;

/// Truncate `s` to at most `max_bytes` UTF-8 bytes without splitting multi-byte codepoints.
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
