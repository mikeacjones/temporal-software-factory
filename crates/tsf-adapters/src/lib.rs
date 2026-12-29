//! Host-side service adapters for the Temporal Software Factory.
//!
//! Physically excludes `temporalio-sdk` and `temporalio-workflow` (ADR-0010).

pub mod app_store_connect;
pub mod archive_inspect;
pub mod backup;
pub mod ci_workflow_editor;
pub mod ci_workflow_parser;
pub mod codex_auth;
pub mod console_auth;
pub mod crypto;
pub mod forgejo_client;
pub mod forgejo_git_host;
pub mod forgejo_ticket_tracker;
pub mod forgejo_webhook;
pub mod gh_operator;
pub mod gh_rulesets;
pub mod git_host;
pub mod git_mirror;
pub mod git_publish;
pub mod github;
pub mod github_automerge;
pub mod github_git_host;
pub mod github_inception;
pub mod github_review;
pub mod github_rework;
pub mod github_rulesets;
pub mod github_subissues;
pub mod github_ticket_tracker;
pub mod github_webhook;
pub mod harness;
pub mod host_checks;
pub mod keychain;
pub mod launchd;
pub mod ledger;
pub mod ledger_evidence;
pub mod ledger_readiness;
pub mod ledger_sessions;
pub mod ledger_ui;
pub mod mcp_broker;
pub mod mcp_session;
pub mod onboarding_receipt;
pub mod pr_inspect;
pub mod process;
pub mod prune;
pub mod reaper;
pub mod runner;
pub mod runner_backend;
pub mod session_runtime;
pub mod signing;
pub mod skills_pack;
pub mod stage_home;
pub mod tart_linux_runner;
pub mod tart_runner;
pub mod telemetry;
pub mod ticket_tracker;
pub mod time;
pub mod toolchain_store;
pub mod upstream_watch;

// Re-export policy config error/types seam for downstream adapters.
pub use tsf_policy::config::ConfigError;
