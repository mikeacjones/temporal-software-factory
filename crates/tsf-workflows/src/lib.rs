//! Deterministic Temporal workflow definitions and typed activity contracts.
//!
//! Physically excludes `tokio`, `temporalio-sdk`, `temporalio-client`, and
//! `tsf-adapters` from normal dependencies (ADR-0010).

pub mod activities;
pub mod timing;
pub mod upgrade;

pub use timing::WorkflowTimingConfig;
pub use upgrade::UpgradeWorkflow;
