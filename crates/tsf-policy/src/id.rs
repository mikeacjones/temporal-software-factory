//! Deterministic ULID-backed identifiers for Runs (ADR-0003, ADR-0010).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

/// Chronologically sortable ULID identifying a single Run (`run/<ulid>`).
///
/// Constructed deterministically from `(timestamp_ms, random_80)` inside policy
/// and workflow code so `ulid::Ulid::new` / `Ulid::generate` are never called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(Ulid);

impl RunId {
    /// Construct a deterministic `RunId` from an explicit millisecond timestamp
    /// and 80-bit entropy value (e.g., from workflow deterministic randomness).
    pub const fn from_parts(timestamp_ms: u64, random_80: u128) -> Self {
        Self(Ulid::from_parts(timestamp_ms, random_80))
    }

    /// Return the embedded Unix timestamp in milliseconds.
    pub const fn timestamp_ms(self) -> u64 {
        self.0.timestamp_ms()
    }

    /// Return the canonical Temporal Workflow ID `run/<ulid>` (lowercase).
    pub fn workflow_id(self) -> String {
        format!("run/{}", self.to_string().to_ascii_lowercase())
    }

    /// Return the canonical disposable Runner resource name `tsf-run-<ulid>` (lowercase).
    pub fn runner_name(self) -> String {
        format!("tsf-run-{}", self.to_string().to_ascii_lowercase())
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for RunId {
    type Err = ulid::DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(Ulid::from_str(s)?))
    }
}

#[cfg(test)]
mod tests {
    use super::RunId;

    #[test]
    fn run_id_round_trips_and_formats_deterministic_names() {
        let id = RunId::from_parts(1_765_280_000_000, 0x1234_5678_9abc_def0_1234);
        let parsed: RunId = id.to_string().parse().expect("valid ULID string");
        assert_eq!(parsed, id);
        assert_eq!(parsed.timestamp_ms(), 1_765_280_000_000);
        assert!(parsed.workflow_id().starts_with("run/"));
        assert!(parsed.runner_name().starts_with("tsf-run-"));
    }
}
