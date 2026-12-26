//! Replay-safe timer scaling configuration for `WorkflowEnvironment::start_local`
//! integration tests (ADR-0010, compensating for lack of time-skipping test server).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tsf_policy::config::HOST_MAX_TIMEOUT_MINUTES;

/// Explicit timer durations passed in workflow inputs so tests can scale long
/// production deadlines (e.g., 8h stall timer, 24h quota timer) down to 50-200ms
/// without altering workflow command sequences during replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowTimingConfig {
    pub run_timeout_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub stall_deadline_secs: u64,
    pub max_quota_pause_secs: u64,
    pub drain_lease_ttl_secs: u64,
}

impl Default for WorkflowTimingConfig {
    fn default() -> Self {
        Self::production()
    }
}

impl WorkflowTimingConfig {
    /// Standard production timers matching ADR-0006, ADR-0008, and ADR-0009.
    pub const fn production() -> Self {
        Self {
            run_timeout_secs: (HOST_MAX_TIMEOUT_MINUTES as u64) * 60,
            heartbeat_timeout_secs: 60,
            stall_deadline_secs: 8 * 60 * 60,
            max_quota_pause_secs: 24 * 60 * 60,
            drain_lease_ttl_secs: 45 * 60,
        }
    }

    /// Scaled sub-second timers for deterministic `WorkflowEnvironment::start_local` tests.
    pub const fn fast_test() -> Self {
        Self {
            run_timeout_secs: 15,
            heartbeat_timeout_secs: 2,
            stall_deadline_secs: 1,
            max_quota_pause_secs: 1,
            drain_lease_ttl_secs: 5,
        }
    }

    pub const fn run_timeout(self) -> Duration {
        Duration::from_secs(self.run_timeout_secs)
    }

    pub const fn heartbeat_timeout(self) -> Duration {
        Duration::from_secs(self.heartbeat_timeout_secs)
    }

    /// Poll interval in milliseconds while awaiting pending external CI checks (`60s` in
    /// production, `100ms` in `fast_test` workflows).
    pub const fn external_ci_poll_ms(&self) -> u64 {
        if self.heartbeat_timeout_secs >= 30 {
            60_000
        } else {
            100
        }
    }

    /// Maximum cumulative wall-clock time in milliseconds to wait on pending/blocked external CI
    /// before halting cleanly (`2h` in production, `5s` in `fast_test` workflows).
    pub const fn external_ci_timeout_ms(&self) -> u64 {
        if self.stall_deadline_secs >= 60 {
            2 * 60 * 60 * 1_000
        } else {
            5_000
        }
    }
}
