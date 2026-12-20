//! Provider-qualified typed identities and lossless legacy workflow ID mapping
//! (ADR-0020, Phase 4 Spec §2.1).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default built-in Git host identifier preserving Phase 1–3 GitHub identities.
pub const DEFAULT_GIT_HOST_ID: &str = "github";

/// Default built-in Ticket tracker identifier preserving Phase 1–3 GitHub identities.
pub const DEFAULT_TICKET_TRACKER_ID: &str = "github";

/// Maximum byte length allowed for provider slug identifiers (`GitHostId`, `TicketTrackerId`).
pub const MAX_PROVIDER_ID_LEN: usize = 64;

/// Validation and parsing errors for provider-qualified identities.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("invalid {kind} '{value}': {reason}")]
    InvalidProviderId {
        kind: &'static str,
        value: String,
        reason: &'static str,
    },

    #[error("invalid repository reference '{value}': {reason}")]
    InvalidRepositoryRef { value: String, reason: &'static str },

    #[error("invalid ticket reference '{value}': {reason}")]
    InvalidTicketRef { value: String, reason: &'static str },

    #[error("invalid pull request reference '{value}': {reason}")]
    InvalidPullRequestRef { value: String, reason: &'static str },

    #[error("invalid workitem workflow ID '{workflow_id}': {reason}")]
    InvalidWorkflowId {
        workflow_id: String,
        reason: &'static str,
    },
}

/// Validate a lowercase ASCII provider slug matching `[a-z0-9][a-z0-9_-]*` within
/// `1..=MAX_PROVIDER_ID_LEN` bytes.
pub fn validate_provider_slug(kind: &'static str, raw: &str) -> Result<(), IdentityError> {
    if raw.is_empty() {
        return Err(IdentityError::InvalidProviderId {
            kind,
            value: raw.to_string(),
            reason: "must not be empty",
        });
    }
    if raw.len() > MAX_PROVIDER_ID_LEN {
        return Err(IdentityError::InvalidProviderId {
            kind,
            value: raw.to_string(),
            reason: "exceeds maximum length of 64 bytes",
        });
    }
    let bytes = raw.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(IdentityError::InvalidProviderId {
            kind,
            value: raw.to_string(),
            reason: "must start with lowercase ASCII alphanumeric [a-z0-9]",
        });
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(IdentityError::InvalidProviderId {
            kind,
            value: raw.to_string(),
            reason: "must match [a-z0-9][a-z0-9_-]*",
        });
    }
    Ok(())
}

/// Host-configured Git host identifier (e.g. `"github"`, `"forgejo-local"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct GitHostId(pub String);

impl GitHostId {
    /// Construct and validate a [`GitHostId`].
    pub fn new(id: impl Into<String>) -> Result<Self, IdentityError> {
        let value = id.into();
        validate_provider_slug("git_host_id", &value)?;
        Ok(Self(value))
    }

    /// Return the default `"github"` Git host identifier.
    pub fn github() -> Self {
        Self(DEFAULT_GIT_HOST_ID.to_string())
    }

    /// Validate that this identifier conforms to `[a-z0-9][a-z0-9_-]*`.
    pub fn validate(&self) -> Result<(), IdentityError> {
        validate_provider_slug("git_host_id", &self.0)
    }

    /// Return the underlying slug string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return `true` if this refers to the default `"github"` provider.
    pub fn is_default_github(&self) -> bool {
        self.0 == DEFAULT_GIT_HOST_ID
    }
}

impl Default for GitHostId {
    fn default() -> Self {
        Self::github()
    }
}

impl fmt::Display for GitHostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for GitHostId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Host-configured Ticket tracker identifier (e.g. `"github"`, `"forgejo-local"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct TicketTrackerId(pub String);

impl TicketTrackerId {
    /// Construct and validate a [`TicketTrackerId`].
    pub fn new(id: impl Into<String>) -> Result<Self, IdentityError> {
        let value = id.into();
        validate_provider_slug("ticket_tracker_id", &value)?;
        Ok(Self(value))
    }

    /// Return the default `"github"` Ticket tracker identifier.
    pub fn github() -> Self {
        Self(DEFAULT_TICKET_TRACKER_ID.to_string())
    }

    /// Validate that this identifier conforms to `[a-z0-9][a-z0-9_-]*`.
    pub fn validate(&self) -> Result<(), IdentityError> {
        validate_provider_slug("ticket_tracker_id", &self.0)
    }

    /// Return the underlying slug string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return `true` if this refers to the default `"github"` provider.
    pub fn is_default_github(&self) -> bool {
        self.0 == DEFAULT_TICKET_TRACKER_ID
    }
}

impl Default for TicketTrackerId {
    fn default() -> Self {
        Self::github()
    }
}

impl fmt::Display for TicketTrackerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TicketTrackerId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Provider-qualified reference to a repository on a configured Git host (Spec §2.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct RepositoryRef {
    pub git_host: GitHostId,
    /// Provider-canonical repository key (e.g. `"mikeacjones/shelfarr"`).
    pub repository: String,
    /// Provider-generated canonical web URL for Operator console display (never synthesized by UI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

impl RepositoryRef {
    /// Construct a validated [`RepositoryRef`].
    pub fn new(
        git_host: GitHostId,
        repository: impl Into<String>,
        web_url: Option<String>,
    ) -> Result<Self, IdentityError> {
        let reference = Self {
            git_host,
            repository: repository.into(),
            web_url,
        };
        reference.validate()?;
        Ok(reference)
    }

    /// Validate provider slug and non-empty canonical repository key.
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.git_host.validate()?;
        let trimmed = self.repository.trim();
        if trimmed.is_empty() || trimmed != self.repository {
            return Err(IdentityError::InvalidRepositoryRef {
                value: self.repository.clone(),
                reason: "repository key must be non-empty without leading/trailing whitespace",
            });
        }
        Ok(())
    }

    /// Split a canonical `"<owner>/<repo>"` key when it has exactly two non-empty segments.
    pub fn owner_and_repo(&self) -> Option<(&str, &str)> {
        let (owner, repo) = self.repository.split_once('/')?;
        if owner.is_empty() || repo.is_empty() || repo.contains('/') {
            return None;
        }
        Some((owner, repo))
    }
}

/// Provider-qualified reference to a ticket on a configured Ticket tracker (Spec §2.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct TicketRef {
    pub tracker: TicketTrackerId,
    /// Opaque stable provider ticket identifier (e.g. `"42"` or `"ENG-104"`).
    pub ticket_id: String,
    /// Human-readable display label (e.g. `"#42"`).
    pub display_key: String,
    /// Provider-generated canonical web URL for Operator console display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

impl TicketRef {
    /// Validate tracker slug, non-empty `ticket_id`, and non-empty `display_key`.
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.tracker.validate()?;
        if self.ticket_id.trim().is_empty() {
            return Err(IdentityError::InvalidTicketRef {
                value: self.ticket_id.clone(),
                reason: "ticket_id must not be empty",
            });
        }
        if self.display_key.trim().is_empty() {
            return Err(IdentityError::InvalidTicketRef {
                value: self.display_key.clone(),
                reason: "display_key must not be empty",
            });
        }
        Ok(())
    }
}

/// Provider-qualified reference to a pull request on a configured Git host (Spec §2.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct PullRequestRef {
    pub repository: RepositoryRef,
    /// Opaque stable provider pull request identifier (e.g. `"17"`).
    pub pull_request_id: String,
    /// Human-readable display label (e.g. `"#17"` or `"!17"`).
    pub display_key: String,
    /// Provider-generated canonical web URL for Operator console display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

impl PullRequestRef {
    /// Validate repository ref, non-empty `pull_request_id`, and non-empty `display_key`.
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.repository.validate()?;
        if self.pull_request_id.trim().is_empty() {
            return Err(IdentityError::InvalidPullRequestRef {
                value: self.pull_request_id.clone(),
                reason: "pull_request_id must not be empty",
            });
        }
        if self.display_key.trim().is_empty() {
            return Err(IdentityError::InvalidPullRequestRef {
                value: self.display_key.clone(),
                reason: "display_key must not be empty",
            });
        }
        Ok(())
    }
}

/// Revision target evaluated by verification Brakes (Spec §2.2, §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTarget {
    PullRequestHead,
    ProposedMerge,
    BaseBranch,
}

/// Canonical provider-qualified Work item identity with lossless legacy workflow ID mapping
/// preserving Phase 1–3 `workitem/<owner>/<repo>/issue/<n>` and `workitem/<owner>/<repo>/pr/<n>`
/// Temporal workflow IDs (Spec §2.1, §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkItemIdentity {
    Ticket {
        repository: RepositoryRef,
        ticket: TicketRef,
    },
    PullRequest {
        pull_request: PullRequestRef,
    },
}

impl WorkItemIdentity {
    /// Construct a legacy-compatible GitHub issue Work item identity.
    pub fn legacy_github_issue(owner: &str, repo: &str, issue_number: u64) -> Result<Self, IdentityError> {
        let repository = RepositoryRef::new(GitHostId::github(), format!("{owner}/{repo}"), None)?;
        if repository.owner_and_repo().is_none() {
            return Err(IdentityError::InvalidRepositoryRef {
                value: repository.repository,
                reason: "legacy GitHub repository must be '<owner>/<repo>'",
            });
        }
        let ticket = TicketRef {
            tracker: TicketTrackerId::github(),
            ticket_id: issue_number.to_string(),
            display_key: format!("#{issue_number}"),
            web_url: None,
        };
        ticket.validate()?;
        Ok(Self::Ticket { repository, ticket })
    }

    /// Construct a legacy-compatible GitHub pull request Work item identity.
    pub fn legacy_github_pr(owner: &str, repo: &str, pr_number: u64) -> Result<Self, IdentityError> {
        let repository = RepositoryRef::new(GitHostId::github(), format!("{owner}/{repo}"), None)?;
        if repository.owner_and_repo().is_none() {
            return Err(IdentityError::InvalidRepositoryRef {
                value: repository.repository,
                reason: "legacy GitHub repository must be '<owner>/<repo>'",
            });
        }
        let pull_request = PullRequestRef {
            repository,
            pull_request_id: pr_number.to_string(),
            display_key: format!("#{pr_number}"),
            web_url: None,
        };
        pull_request.validate()?;
        Ok(Self::PullRequest { pull_request })
    }

    /// Validate all inner references.
    pub fn validate(&self) -> Result<(), IdentityError> {
        match self {
            Self::Ticket { repository, ticket } => {
                repository.validate()?;
                ticket.validate()?;
            }
            Self::PullRequest { pull_request } => {
                pull_request.validate()?;
            }
        }
        Ok(())
    }

    /// Return the primary [`RepositoryRef`] associated with this Work item.
    pub fn repository(&self) -> &RepositoryRef {
        match self {
            Self::Ticket { repository, .. } => repository,
            Self::PullRequest { pull_request } => &pull_request.repository,
        }
    }

    /// Format into a deterministic Temporal `WorkItemWorkflow` ID.
    ///
    /// - Default `"github"` providers with `"<owner>/<repo>"` and numeric IDs preserve the exact
    ///   legacy `workitem/<owner>/<repo>/issue/<n>` and `workitem/<owner>/<repo>/pr/<n>` format.
    /// - Non-default providers or non-legacy repository/ticket shapes emit a lossless
    ///   provider-qualified `workitem/v2/...` ID.
    pub fn to_workflow_id(&self) -> Result<String, IdentityError> {
        self.validate()?;
        match self {
            Self::Ticket { repository, ticket } => {
                if repository.git_host.is_default_github()
                    && ticket.tracker.is_default_github()
                    && let Some((owner, repo)) = repository.owner_and_repo()
                    && is_canonical_u64(&ticket.ticket_id)
                {
                    return Ok(format!("workitem/{owner}/{repo}/issue/{}", ticket.ticket_id));
                }
                Ok(format!(
                    "workitem/v2/ticket/{}/{}/{}/{}",
                    repository.git_host.as_str(),
                    ticket.tracker.as_str(),
                    encode_id_segment(&repository.repository),
                    encode_id_segment(&ticket.ticket_id),
                ))
            }
            Self::PullRequest { pull_request } => {
                if pull_request.repository.git_host.is_default_github()
                    && let Some((owner, repo)) = pull_request.repository.owner_and_repo()
                    && is_canonical_u64(&pull_request.pull_request_id)
                {
                    return Ok(format!(
                        "workitem/{owner}/{repo}/pr/{}",
                        pull_request.pull_request_id
                    ));
                }
                Ok(format!(
                    "workitem/v2/pr/{}/{}/{}",
                    pull_request.repository.git_host.as_str(),
                    encode_id_segment(&pull_request.repository.repository),
                    encode_id_segment(&pull_request.pull_request_id),
                ))
            }
        }
    }

    /// Parse either a legacy `workitem/<owner>/<repo>/{issue,pr}/<n>` workflow ID or a
    /// provider-qualified `workitem/v2/...` workflow ID back into [`WorkItemIdentity`].
    pub fn from_workflow_id(workflow_id: &str) -> Result<Self, IdentityError> {
        let rest = workflow_id.strip_prefix("workitem/").ok_or_else(|| {
            IdentityError::InvalidWorkflowId {
                workflow_id: workflow_id.to_string(),
                reason: "expected 'workitem/' prefix",
            }
        })?;

        // Match complete 5-segment legacy workflow IDs (`workitem/<owner>/<repo>/{issue,pr}/<u64>`)
        // BEFORE checking the `v2/` prefix so legitimate GitHub owners named `"v2"` round-trip
        // cleanly as legacy identities (v2 workflow IDs always have 6 or 7 total segments).
        let parts: Vec<&str> = rest.split('/').collect();
        match parts.as_slice() {
            [owner, repo, "issue", num_str]
                if !owner.is_empty() && !repo.is_empty() && is_canonical_u64(num_str) =>
            {
                let issue_number =
                    num_str
                        .parse::<u64>()
                        .map_err(|_| IdentityError::InvalidWorkflowId {
                            workflow_id: workflow_id.to_string(),
                            reason: "legacy issue number must be a canonical unsigned integer",
                        })?;
                return Self::legacy_github_issue(owner, repo, issue_number);
            }
            [owner, repo, "pr", num_str]
                if !owner.is_empty() && !repo.is_empty() && is_canonical_u64(num_str) =>
            {
                let pr_number =
                    num_str
                        .parse::<u64>()
                        .map_err(|_| IdentityError::InvalidWorkflowId {
                            workflow_id: workflow_id.to_string(),
                            reason: "legacy PR number must be a canonical unsigned integer",
                        })?;
                return Self::legacy_github_pr(owner, repo, pr_number);
            }
            _ => {}
        }

        if let Some(v2_rest) = rest.strip_prefix("v2/") {
            let v2_parts: Vec<&str> = v2_rest.split('/').collect();
            match v2_parts.as_slice() {
                ["ticket", git_host, tracker, enc_repo, enc_ticket_id] => {
                    let repository = RepositoryRef::new(
                        GitHostId::new(*git_host)?,
                        decode_id_segment(workflow_id, enc_repo)?,
                        None,
                    )?;
                    let ticket_id = decode_id_segment(workflow_id, enc_ticket_id)?;
                    let display_key = if is_canonical_u64(&ticket_id) {
                        format!("#{ticket_id}")
                    } else {
                        ticket_id.clone()
                    };
                    let ticket = TicketRef {
                        tracker: TicketTrackerId::new(*tracker)?,
                        ticket_id,
                        display_key,
                        web_url: None,
                    };
                    ticket.validate()?;
                    Ok(Self::Ticket { repository, ticket })
                }
                ["pr", git_host, enc_repo, enc_pr_id] => {
                    let repository = RepositoryRef::new(
                        GitHostId::new(*git_host)?,
                        decode_id_segment(workflow_id, enc_repo)?,
                        None,
                    )?;
                    let pull_request_id = decode_id_segment(workflow_id, enc_pr_id)?;
                    let display_key = if is_canonical_u64(&pull_request_id) {
                        format!("#{pull_request_id}")
                    } else {
                        pull_request_id.clone()
                    };
                    let pull_request = PullRequestRef {
                        repository,
                        pull_request_id,
                        display_key,
                        web_url: None,
                    };
                    pull_request.validate()?;
                    Ok(Self::PullRequest { pull_request })
                }
                _ => Err(IdentityError::InvalidWorkflowId {
                    workflow_id: workflow_id.to_string(),
                    reason: "malformed v2 provider-qualified workitem workflow ID",
                }),
            }
        } else {
            Err(IdentityError::InvalidWorkflowId {
                workflow_id: workflow_id.to_string(),
                reason: "expected 'workitem/<owner>/<repo>/{issue,pr}/<n>' or 'workitem/v2/...'",
            })
        }
    }
}

/// Format a provider-qualified [`WorkItemIdentity`] into a deterministic Temporal
/// `WorkItemWorkflow` ID, preserving legacy `workitem/<owner>/<repo>/{issue,pr}/<n>`
/// IDs for default `"github"` providers and emitting lossless `workitem/v2/...` IDs
/// for non-default providers (Spec §2.1).
pub fn format_workitem_workflow_id(identity: &WorkItemIdentity) -> Result<String, IdentityError> {
    identity.to_workflow_id()
}

fn is_canonical_u64(s: &str) -> bool {
    s.parse::<u64>().ok().is_some_and(|n| n.to_string() == s)
}

fn encode_id_segment(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &byte in raw.as_bytes() {
        if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        ) {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_id_segment(workflow_id: &str, encoded: &str) -> Result<String, IdentityError> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(IdentityError::InvalidWorkflowId {
                    workflow_id: workflow_id.to_string(),
                    reason: "truncated percent-escape in workflow ID segment",
                });
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(IdentityError::InvalidWorkflowId {
                    workflow_id: workflow_id.to_string(),
                    reason: "invalid hex escape in workflow ID segment",
                });
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| IdentityError::InvalidWorkflowId {
        workflow_id: workflow_id.to_string(),
        reason: "workflow ID segment is not valid UTF-8",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_slug_validation_accepts_valid_and_rejects_invalid() {
        assert!(GitHostId::new("github").is_ok());
        assert!(GitHostId::new("forgejo-local").is_ok());
        assert!(TicketTrackerId::new("jira_prod_01").is_ok());

        for bad in ["", "GitHub", "-leading", "_leading", "has/slash", "has space"] {
            assert!(GitHostId::new(bad).is_err(), "expected error for '{bad}'");
            assert!(
                TicketTrackerId::new(bad).is_err(),
                "expected error for '{bad}'"
            );
        }
        let too_long = "a".repeat(MAX_PROVIDER_ID_LEN + 1);
        assert!(GitHostId::new(too_long).is_err());
    }

    #[test]
    fn legacy_workflow_ids_round_trip_losslessly() {
        let issue_id = "workitem/mikeacjones/shelfarr/issue/42";
        let parsed = WorkItemIdentity::from_workflow_id(issue_id).expect("parse legacy issue");
        assert_eq!(parsed.to_workflow_id().unwrap(), issue_id);
        assert_eq!(
            parsed,
            WorkItemIdentity::legacy_github_issue("mikeacjones", "shelfarr", 42).unwrap()
        );

        let pr_id = "workitem/mikeacjones/shelfarr/pr/17";
        let parsed_pr = WorkItemIdentity::from_workflow_id(pr_id).expect("parse legacy pr");
        assert_eq!(parsed_pr.to_workflow_id().unwrap(), pr_id);
        assert_eq!(
            parsed_pr,
            WorkItemIdentity::legacy_github_pr("mikeacjones", "shelfarr", 17).unwrap()
        );
    }

    #[test]
    fn non_default_provider_workflow_ids_round_trip_losslessly() {
        let mixed = WorkItemIdentity::Ticket {
            repository: RepositoryRef::new(
                GitHostId::github(),
                "mikeacjones/shelfarr",
                Some("https://github.com/mikeacjones/shelfarr".into()),
            )
            .unwrap(),
            ticket: TicketRef {
                tracker: TicketTrackerId::new("forgejo-local").unwrap(),
                ticket_id: "PROJ/99%A".into(),
                display_key: "PROJ/99%A".into(),
                web_url: Some("https://forgejo.local/org/repo/issues/99".into()),
            },
        };
        let wf_id = mixed.to_workflow_id().unwrap();
        assert!(wf_id.starts_with("workitem/v2/ticket/github/forgejo-local/"));
        let decoded = WorkItemIdentity::from_workflow_id(&wf_id).unwrap();
        assert_eq!(decoded.repository().git_host, GitHostId::github());
        assert_eq!(decoded.repository().repository, "mikeacjones/shelfarr");
        match &decoded {
            WorkItemIdentity::Ticket { ticket, .. } => {
                assert_eq!(ticket.tracker, TicketTrackerId::new("forgejo-local").unwrap());
                assert_eq!(ticket.ticket_id, "PROJ/99%A");
            }
            _ => panic!("expected ticket variant"),
        }
        assert_eq!(decoded.to_workflow_id().unwrap(), wf_id);

        let forgejo_pr = WorkItemIdentity::PullRequest {
            pull_request: PullRequestRef {
                repository: RepositoryRef::new(
                    GitHostId::new("forgejo-local").unwrap(),
                    "team/sub/app",
                    None,
                )
                .unwrap(),
                pull_request_id: "7".into(),
                display_key: "!7".into(),
                web_url: None,
            },
        };
        let pr_wf_id = forgejo_pr.to_workflow_id().unwrap();
        assert!(pr_wf_id.starts_with("workitem/v2/pr/forgejo-local/"));
        let decoded_pr = WorkItemIdentity::from_workflow_id(&pr_wf_id).unwrap();
        assert_eq!(decoded_pr.to_workflow_id().unwrap(), pr_wf_id);
    }

    #[test]
    fn identity_serde_round_trip_and_verification_target() {
        let wi = WorkItemIdentity::PullRequest {
            pull_request: PullRequestRef {
                repository: RepositoryRef::new(
                    GitHostId::new("forgejo-local").unwrap(),
                    "mike/demo",
                    Some("https://forgejo.local/mike/demo".into()),
                )
                .unwrap(),
                pull_request_id: "12".into(),
                display_key: "#12".into(),
                web_url: Some("https://forgejo.local/mike/demo/pulls/12".into()),
            },
        };
        let json = serde_json::to_string(&wi).unwrap();
        let back: WorkItemIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, wi);

        for target in [
            VerificationTarget::PullRequestHead,
            VerificationTarget::ProposedMerge,
            VerificationTarget::BaseBranch,
        ] {
            let t_json = serde_json::to_string(&target).unwrap();
            let t_back: VerificationTarget = serde_json::from_str(&t_json).unwrap();
            assert_eq!(t_back, target);
        }
    }

    #[test]
    fn workflow_id_codec_handles_v2_owner_utf8_malformed_hex_leading_zeros_and_overflow() {
        // 1. Legitimate GitHub owner named "v2" round-trips cleanly as a legacy workflow ID.
        let v2_owner_issue = "workitem/v2/demo/issue/7";
        let parsed_v2_owner =
            WorkItemIdentity::from_workflow_id(v2_owner_issue).expect("parse owner named v2");
        assert_eq!(
            parsed_v2_owner,
            WorkItemIdentity::legacy_github_issue("v2", "demo", 7).unwrap()
        );
        assert_eq!(parsed_v2_owner.to_workflow_id().unwrap(), v2_owner_issue);

        let v2_owner_pr = "workitem/v2/demo/pr/7";
        let parsed_v2_pr =
            WorkItemIdentity::from_workflow_id(v2_owner_pr).expect("parse PR for owner named v2");
        assert_eq!(
            parsed_v2_pr,
            WorkItemIdentity::legacy_github_pr("v2", "demo", 7).unwrap()
        );
        assert_eq!(parsed_v2_pr.to_workflow_id().unwrap(), v2_owner_pr);

        // 2. Unicode ("café") percent-encodes raw UTF-8 bytes and round-trips losslessly.
        let unicode_ticket = WorkItemIdentity::Ticket {
            repository: RepositoryRef::new(
                GitHostId::new("forgejo-local").unwrap(),
                "org/café",
                None,
            )
            .unwrap(),
            ticket: TicketRef {
                tracker: TicketTrackerId::new("forgejo-local").unwrap(),
                ticket_id: "café".into(),
                display_key: "café".into(),
                web_url: None,
            },
        };
        let unicode_wf_id = unicode_ticket.to_workflow_id().unwrap();
        assert_eq!(
            unicode_wf_id,
            "workitem/v2/ticket/forgejo-local/forgejo-local/org%2Fcaf%C3%A9/caf%C3%A9"
        );
        let decoded_unicode = WorkItemIdentity::from_workflow_id(&unicode_wf_id).unwrap();
        assert_eq!(decoded_unicode, unicode_ticket);

        // 3. Malformed UTF-8 percent escape ("%€") MUST return Err and never panic.
        let malformed = "workitem/v2/ticket/github/forgejo-local/org%2Frepo/%€";
        let err = WorkItemIdentity::from_workflow_id(malformed).unwrap_err();
        assert!(matches!(err, IdentityError::InvalidWorkflowId { .. }));

        // 4. Default-provider ticket "007" uses lossless v2 format (never mutated to "7").
        let leading_zero = WorkItemIdentity::Ticket {
            repository: RepositoryRef::new(GitHostId::github(), "org/demo", None).unwrap(),
            ticket: TicketRef {
                tracker: TicketTrackerId::github(),
                ticket_id: "007".into(),
                display_key: "007".into(),
                web_url: None,
            },
        };
        let lz_wf_id = leading_zero.to_workflow_id().unwrap();
        assert!(
            lz_wf_id.starts_with("workitem/v2/ticket/github/github/"),
            "expected lossless v2 workflow ID for '007', got '{lz_wf_id}'"
        );
        let decoded_lz = WorkItemIdentity::from_workflow_id(&lz_wf_id).unwrap();
        assert_eq!(decoded_lz, leading_zero);
        assert!(WorkItemIdentity::from_workflow_id("workitem/org/demo/issue/007").is_err());

        // 5. Default-provider ticket > u64::MAX uses lossless v2 format and round-trips cleanly.
        let huge_id = "99999999999999999999999999999";
        let huge_ticket = WorkItemIdentity::Ticket {
            repository: RepositoryRef::new(GitHostId::github(), "org/demo", None).unwrap(),
            ticket: TicketRef {
                tracker: TicketTrackerId::github(),
                ticket_id: huge_id.into(),
                display_key: huge_id.into(),
                web_url: None,
            },
        };
        let huge_wf_id = huge_ticket.to_workflow_id().unwrap();
        assert!(
            huge_wf_id.starts_with("workitem/v2/ticket/github/github/"),
            "expected lossless v2 workflow ID for > u64::MAX, got '{huge_wf_id}'"
        );
        let decoded_huge = WorkItemIdentity::from_workflow_id(&huge_wf_id).unwrap();
        assert_eq!(decoded_huge, huge_ticket);
    }
}
