//! Schema-owned host SQLite WAL + FTS5 Run ledger (`runs-ledger.db`, Spec §1.6, ADR-0007).
//!
//! Uses `rusqlite` with `bundled` SQLite + `FTS5`, enforcing a hard `<= 64 KiB` per-Run
//! search index cap on `runs_fts` for sub-10ms `tsf ctl runs search` queries.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{GitHostId, RepositoryRef};
use tsf_policy::trigger::{
    BrakePublicationIntent, BrakePublicationPolicy, BrakePublicationRecord,
    BrakePublicationStatus, PublicationReceipt,
};

/// Maximum total UTF-8 byte budget per Run stored in `runs_fts` (`64 KiB`, Spec §1.6).
pub const MAX_RUN_FTS_BYTES: usize = 64 * 1024;

/// Current SQLite schema version recorded via `PRAGMA user_version`.
pub const LEDGER_SCHEMA_VERSION: i32 = 3;

/// Errors returned by [`RunsLedger`] operations.
#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("SQLite ledger error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("ledger filesystem error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unable to determine HOME directory for default runs-ledger.db path")]
    MissingHomeDir,

    #[error("unsupported events.block_schema '{0}': must be one of the 9 Spec §1.6 schemas")]
    UnsupportedBlockSchema(String),

    #[error("brake publication intent '{0}' not found in ledger")]
    BrakePublicationNotFound(String),

    #[error("brake publication intent '{external_id}' conflicts with existing persisted intent: {detail}")]
    BrakePublicationIntentConflict {
        external_id: String,
        detail: String,
    },
}

/// Input payload for [`RunsLedger::record_check_outcome_and_publication_intent`], persisting a
/// completed Brake/Check run, optional bounded FTS index, CI health sightings, optional base-check
/// cache entry, optional structured event, optional post-merge base-break timestamp, and optional
/// durable [`BrakePublicationIntent`] atomically inside one SQLite `IMMEDIATE` transaction.
#[derive(Debug, Clone)]
pub struct CheckOutcomePersistence<'a> {
    pub run_record: &'a RunRecord,
    pub fts: Option<&'a RunFtsEntry>,
    pub ci_health_rows: &'a [CiHealthRow],
    pub base_check_cache: Option<&'a BaseCheckCacheRow>,
    pub event: Option<&'a EventInsert>,
    pub post_merge_base_break_at_ms: Option<i64>,
    pub brake_intent: Option<&'a BrakePublicationIntent>,
    pub companion_brake_intents: &'a [BrakePublicationIntent],
    /// `true` for internal base-comparison Brakes (Gate 5 / climb baseline), distinguishing them
    /// from scheduled `PostMergeBaseCheck` runs that may also persist under `policy = 'ledger_only'`
    /// when `publish_base_checks = false` (Round 12 P1-2).
    pub is_base_comparison: bool,
}

/// Latest published `BaseBranch` `tsf/check` Brake publication together with its persisted
/// `.tsf.toml` SHA-256 and covered Check-group list (Round 14 P1-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBaseBrakeWithCoverage {
    pub record: BrakePublicationRecord,
    pub tsf_toml_sha256: Option<String>,
    pub covered_check_groups: Option<Vec<String>>,
}

/// One row of the `runs` table (Spec §1.6).
pub use tsf_policy::console_contracts_v2::{
    CiHealthRow, DiscoveryRow, EventRow, ProjectRollupRow, RunDetail, RunFtsEntry, RunRecord,
    RunSearchHit, UiInboxStateRow,
};

/// Filter parameters for [`RunsLedger::list_runs`] (`tsf ctl runs list`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunListFilter {
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub task: Option<String>,
    pub workitem_id: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub limit: Option<usize>,
}

/// Filter parameters for [`RunsLedger::search_runs`] (`tsf ctl runs search`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunSearchFilter {
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub limit: Option<usize>,
}

/// One row of `quota_snapshots` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaSnapshotRow {
    pub snapshot_id: String,
    pub captured_at_ms: i64,
    pub pool: String,
    pub remaining_fraction: f64,
    pub resets_at_ms: Option<i64>,
    pub source_run_ulid: Option<String>,
}

/// One row of `base_check_cache` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseCheckCacheRow {
    pub repo: String,
    pub base_sha: String,
    pub check_config_sha: String,
    pub passed: bool,
    pub failing_step: Option<String>,
    pub failure_sig_hash: Option<String>,
    pub run_ulid: String,
    pub recorded_at_ms: i64,
    /// SHA-256 fingerprint of host `[[runner_platforms]]` images/capabilities when this base check
    /// was recorded, so runner image rebuilds or platform edits invalidate stale cache entries.
    #[serde(default)]
    pub platform_fingerprint: Option<String>,
}

/// One row of `executed_test_count_cache` (`#84`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutedTestCountCacheRow {
    pub repo: String,
    pub sha: String,
    pub checks_hash: String,
    pub executed_tests: i64,
    pub run_ulid: String,
    pub recorded_at_ms: i64,
}

/// One row of `climb_score_cache` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbScoreCacheRow {
    pub repo: String,
    pub sha: String,
    pub climb_name: String,
    pub check_config_sha: String,
    pub median_score: f64,
    pub samples_json: String,
    pub unit: String,
    pub run_ulid: String,
    pub recorded_at_ms: i64,
}

/// Insert payload for the cursor-ordered `events` table (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventInsert {
    pub project_id: String,
    pub channel_path: String,
    pub thread_id: String,
    pub workitem_id: Option<String>,
    pub run_ulid: Option<String>,
    pub block_schema: String,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub payload_json: String,
    pub created_at_ms: i64,
}

/// One persisted row of the cursor-ordered `events` table (Spec §1.6).
/// One row of the `discoveries` Evidence blackboard table (Spec §1.6).
/// One row of `scout_cursors` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoutCursorRow {
    pub project_id: String,
    pub schedule_name: String,
    pub cursor_json: String,
    pub last_run_ulid: Option<String>,
    pub last_outcome: String,
    pub updated_at_ms: i64,
}

/// One row of `ticket_dedupe` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketDedupeRow {
    pub project_id: String,
    pub source_kind: String,
    pub dedupe_key: String,
    pub issue_number: i64,
    pub issue_state: String,
    pub evidence_sha256: String,
    pub last_supplemented_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// One row of `webhook_deliveries` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeliveryRow {
    pub delivery_guid: String,
    pub owner_app: String,
    pub event_type: String,
    pub repo: String,
    pub received_at_ms: i64,
    pub dispatched_workflow_id: Option<String>,
}

/// Lightweight ledger projection for tiered Run archive pruning (`PruneCachesAndArchives`, `#33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunArchivePruneCandidate {
    pub run_ulid: String,
    pub landed_at_ms: Option<i64>,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub archive_pruned_stage: i64,
}

/// One row of `upstream_watch_cursors` (Schema v2, Spec §2.2, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamWatchCursorRow {
    pub project_id: String,
    pub repo: String,
    pub schedule_name: String,
    pub source_fingerprint: String,
    pub baseline_release_id: Option<String>,
    pub last_seen_version: Option<String>,
    pub last_assessed_version: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub last_checked_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub consecutive_errors: i64,
    pub backoff_until_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// One persisted disposable VM ownership record in `runner_vm_ownership` (Spec §3.4 step 2, ADR-0021).
///
/// Written durably to `runs-ledger.db` BEFORE booting a disposable Tart VM clone and cleared
/// ONLY after confirmed `tart stop` + `tart delete` teardown, allowing `OrphanReaper` to recover
/// leaked VMs across worker crashes and restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerVmOwnershipRow {
    pub vm_name: String,
    pub run_ulid: String,
    pub platform_id: String,
    pub adapter_kind: String,
    pub owner_workflow_id: Option<String>,
    pub workitem_id: Option<String>,
    pub created_at_ms: i64,
}

/// One row of `upstream_watch_assessments` (Schema v2, Spec §2.2, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamWatchAssessmentRow {
    pub assessment_id: String,
    pub project_id: String,
    pub repo: String,
    pub schedule_name: String,
    pub source_fingerprint: String,
    pub release_identity: String,
    pub observed_version: String,
    pub covered_releases_json: String,
    pub evidence_sha256: String,
    pub evidence_path: Option<String>,
    pub base_sha: Option<String>,
    pub status: String,
    pub run_ulid: Option<String>,
    pub verdict_json: Option<String>,
    pub issue_number: Option<i64>,
    pub attempts: i64,
    pub updated_at_ms: i64,
}

/// One row of `upstream_provider_rate_limits` (Schema v2, Spec §2.2, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProviderRateLimitRow {
    pub provider: String,
    pub auth_scope: String,
    pub blocked_until_ms: i64,
    pub last_status: Option<i64>,
    pub reason: Option<String>,
    pub updated_at_ms: i64,
}

/// One row of `scheduled_run_reservations` (Schema v2, Spec §2.2, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRunReservationRow {
    pub run_id: String,
    pub project_id: String,
    pub schedule_name: String,
    pub day_utc: String,
    pub created_at_ms: i64,
}

/// One row of `release_staging_builds` (Schema v2, Spec §4.5, ADR-0015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingBuildRow {
    pub project_id: String,
    pub asc_app_id: String,
    pub marketing_version: String,
    pub build_number: i64,
    pub source_sha: String,
    pub candidate_id: String,
    pub asc_build_id: Option<String>,
    pub state: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// One row of `release_staging_records` (Schema v2, Spec §4.5, ADR-0015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingRecordRow {
    pub candidate_id: String,
    pub project_id: String,
    pub version: String,
    pub generation: i64,
    pub source_sha: String,
    pub private_pr_number: Option<i64>,
    pub private_pr_head_sha: Option<String>,
    pub public_pr_number: Option<i64>,
    pub public_head_sha: Option<String>,
    pub public_tree_sha: Option<String>,
    pub build_number: Option<i64>,
    pub asc_build_id: Option<String>,
    pub state: String,
    pub updated_at_ms: i64,
}

/// Schema-owned SQLite WAL + FTS5 handle for `runs-ledger.db`.
pub struct RunsLedger {
    pub(crate) conn: Connection,
    pub(crate) ui_notify: std::sync::Arc<tokio::sync::Notify>,
    pub(crate) ui_in_proc_gen: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub(crate) session_notify: std::sync::Arc<tokio::sync::Notify>,
    /// Private `0700` ephemeral WAL-recovery directory used by [`RunsLedger::open_read_only`]
    /// when a live database has a non-empty `-wal` sidecar without `-shm` (P2 #4). Declared AFTER
    /// `conn` so SQLite closes the connection before `TempDir` removes the snapshot directory.
    pub(crate) _temp_snapshot_dir: Option<tempfile::TempDir>,
}

/// Construct a SQLite read-only immutable URI (`file:<encoded>?mode=ro&immutable=1`) for opening
/// a closed WAL database without creating `-wal` or `-shm` sidecar files on disk (P2 #6).
fn sqlite_read_only_immutable_uri(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            other => encoded.push(other),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}

impl RunsLedger {
    /// Return the default host ledger path `~/Library/Application Support/tsf/runs-ledger.db`.
    pub fn default_host_path() -> Result<PathBuf, LedgerError> {
        let home = std::env::var_os("HOME").ok_or(LedgerError::MissingHomeDir)?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("tsf")
            .join("runs-ledger.db"))
    }

    /// Open (or create) a file-backed `runs-ledger.db`, enable WAL mode and durability pragmas,
    /// and apply schema migrations idempotently.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    /// Open an existing file-backed `runs-ledger.db` strictly read-only
    /// (`SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`) with zero file creation and zero
    /// schema migration writes (P2 #1, P2 #4, P2 #5, P2 #6).
    ///
    /// - When NEITHER `<db>-wal` NOR `<db>-shm` exists: opens via SQLite URI
    ///   `file:<encoded>?mode=ro&immutable=1` (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI`) so
    ///   SQLite creates ZERO `-wal`/`-shm` sidecar files on `--dry-run`.
    /// - When EITHER `<db>-wal` OR `<db>-shm` exists (regardless of whether `-wal` is 0 bytes or
    ///   non-empty): copies `<db>` (and `<db>-wal` if present) into a private `0700`
    ///   `tempfile::TempDir` held on `RunsLedger`, recovers any WAL frames inside the private
    ///   `TempDir`, and locks the connection read-only with `PRAGMA query_only = ON`. That
    ///   guarantees ZERO `-wal`/`-shm` files are ever created or recreated in `state_dir` even
    ///   if the last writer closes between `open_read_only()` and the first query, while every
    ///   row committed before `open_read_only()` (checkpointed or in `-wal`) is faithfully visible.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open_read_only_with_snapshot_hook(path.as_ref(), |_| {})
    }

    fn open_read_only_with_snapshot_hook(
        path: &Path,
        mut on_after_db_copy: impl FnMut(usize),
    ) -> Result<Self, LedgerError> {
        #[derive(Debug, Clone, PartialEq, Eq)]
        struct FileStatFingerprint {
            len: u64,
            modified: Option<std::time::SystemTime>,
            #[cfg(unix)]
            dev: u64,
            #[cfg(unix)]
            ino: u64,
            #[cfg(unix)]
            mtime: i64,
            #[cfg(unix)]
            mtime_nsec: i64,
            #[cfg(unix)]
            ctime: i64,
            #[cfg(unix)]
            ctime_nsec: i64,
        }

        fn stat_fingerprint(p: &Path) -> Result<FileStatFingerprint, std::io::Error> {
            let meta = std::fs::metadata(p)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                Ok(FileStatFingerprint {
                    len: meta.len(),
                    modified: meta.modified().ok(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    mtime: meta.mtime(),
                    mtime_nsec: meta.mtime_nsec(),
                    ctime: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec(),
                })
            }
            #[cfg(not(unix))]
            {
                Ok(FileStatFingerprint {
                    len: meta.len(),
                    modified: meta.modified().ok(),
                })
            }
        }

        fn stat_fingerprint_optional(
            p: &Path,
        ) -> Result<Option<FileStatFingerprint>, std::io::Error> {
            match stat_fingerprint(p) {
                Ok(fp) => Ok(Some(fp)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        const MAX_SNAPSHOT_RETRIES: usize = 5;

        let mut wal_os = path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let mut shm_os = path.as_os_str().to_os_string();
        shm_os.push("-shm");
        let wal_path = Path::new(&wal_os);
        let shm_path = Path::new(&shm_os);
        let wal_exists = std::fs::symlink_metadata(wal_path).is_ok();
        let shm_exists = std::fs::symlink_metadata(shm_path).is_ok();

        let (conn, temp_snapshot_dir) = if wal_exists || shm_exists {
            let tmp = tempfile::TempDir::new()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("runs-ledger.db");
            let tmp_db = tmp.path().join(file_name);
            let tmp_wal = tmp.path().join(format!("{file_name}-wal"));

            let mut consistent = false;
            for attempt in 0..=MAX_SNAPSHOT_RETRIES {
                let db_before = stat_fingerprint(path)?;
                let wal_before = stat_fingerprint_optional(wal_path)?;

                // Remove any stale `-wal` from a previous retry before copying the new pair.
                if let Err(e) = std::fs::remove_file(&tmp_wal)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }

                std::fs::copy(path, &tmp_db)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(&tmp_db, std::fs::Permissions::from_mode(0o600))?;
                }

                on_after_db_copy(attempt);

                let copied_wal = match std::fs::copy(wal_path, &tmp_wal) {
                    Ok(_) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt as _;
                            std::fs::set_permissions(
                                &tmp_wal,
                                std::fs::Permissions::from_mode(0o600),
                            )?;
                        }
                        true
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(e.into()),
                };

                let db_after = stat_fingerprint(path)?;
                let wal_after = stat_fingerprint_optional(wal_path)?;

                let wal_shrank_or_changed = wal_before != wal_after;
                let wal_presence_mismatch = wal_before.is_some() != copied_wal;
                if db_before == db_after && !wal_shrank_or_changed && !wal_presence_mismatch {
                    consistent = true;
                    break;
                }

                if attempt < MAX_SNAPSHOT_RETRIES {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            if !consistent {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    format!(
                        "concurrent SQLite WAL/checkpoint mutation prevented a consistent read-only snapshot of '{}' after {} retries",
                        path.display(),
                        MAX_SNAPSHOT_RETRIES
                    ),
                )
                .into());
            }
            // Open the private ephemeral copy read-write solely so SQLite can recover `-wal` into
            // a temp `-shm` inside `tmp`, force WAL recovery via a read query, then lock the
            // connection strictly read-only with `PRAGMA query_only = ON`.
            let conn =
                Connection::open_with_flags(&tmp_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
            let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
            (conn, Some(tmp))
        } else {
            let conn = if let Some(uri) = sqlite_read_only_immutable_uri(path) {
                Connection::open_with_flags(
                    uri,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_URI,
                )?
            } else {
                Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?
            };
            (conn, None)
        };
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(Self {
            conn,
            ui_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            ui_in_proc_gen: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            session_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            _temp_snapshot_dir: temp_snapshot_dir,
        })
    }

    /// Open an isolated in-memory `RunsLedger` with identical schema migrations (for tests).
    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn)
    }

    fn initialize(conn: Connection) -> Result<Self, LedgerError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let ledger = Self {
            conn,
            ui_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            ui_in_proc_gen: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            session_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            _temp_snapshot_dir: None,
        };
        ledger.migrate()?;
        Ok(ledger)
    }

    fn migrate(&self) -> Result<(), LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute_batch(SCHEMA_V1_SQL)?;
        self.conn.execute_batch(SCHEMA_V2_SQL)?;
        self.conn.execute_batch(SCHEMA_V3_SQL)?;
        self.conn.execute_batch(SCHEMA_BRAKE_PUBLICATIONS_SQL)?;
        self.conn.execute_batch(SCHEMA_FORGEJO_ISSUE_LABELS_SQL)?;
        self.conn.execute_batch(SCHEMA_RUNNER_VM_OWNERSHIP_SQL)?;
        self.conn.execute_batch(SCHEMA_PROJECT_QUARANTINES_SQL)?;
        self.conn.execute_batch(SCHEMA_LIBRARY_RELEASES_SQL)?;
        migrate_brake_publications_status_constraint_if_needed(&self.conn)?;
        migrate_base_check_cache_table_if_needed(&self.conn)?;
        crate::ledger_sessions::migrate_checkpoint_and_blocker_schemas_if_present(&self.conn)?;
        self.conn
            .execute_batch(&format!("PRAGMA user_version = {LEDGER_SCHEMA_VERSION};"))?;
        tx.commit()?;
        Ok(())
    }

    /// Return the shared dataless wakeup handle notified AFTER every interactive session event commit.
    pub fn session_event_notifier(&self) -> std::sync::Arc<tokio::sync::Notify> {
        std::sync::Arc::clone(&self.session_notify)
    }

    /// Wake all interactive session SSE/long-poll subscribers after a durable SQLite commit.
    pub(crate) fn notify_session_change(&self) {
        self.session_notify.notify_waiters();
        self.bump_ui_change();
    }

    /// Query the current SQLite `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<i32, LedgerError> {
        let version: i32 = self
            .conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        Ok(version)
    }

    /// Query the active SQLite `journal_mode` pragma (e.g., `"wal"`).
    pub fn journal_mode(&self) -> Result<String, LedgerError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    /// List all user table names present in the database (including virtual FTS5 tables).
    pub fn list_tables(&self) -> Result<Vec<String>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut tables = Vec::new();
        for name in rows {
            tables.push(name?);
        }
        Ok(tables)
    }

    /// Persist durable ownership of a disposable Tart VM clone BEFORE boot (Spec §3.4 step 2).
    pub fn register_runner_vm_ownership(
        &self,
        row: &RunnerVmOwnershipRow,
    ) -> Result<(), LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute(
            "INSERT INTO runner_vm_ownership (
                vm_name, run_ulid, platform_id, adapter_kind,
                owner_workflow_id, workitem_id, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(vm_name) DO UPDATE SET
                run_ulid = excluded.run_ulid,
                platform_id = excluded.platform_id,
                adapter_kind = excluded.adapter_kind,
                owner_workflow_id = excluded.owner_workflow_id,
                workitem_id = excluded.workitem_id,
                created_at_ms = excluded.created_at_ms",
            params![
                row.vm_name,
                row.run_ulid,
                row.platform_id,
                row.adapter_kind,
                row.owner_workflow_id,
                row.workitem_id,
                row.created_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Clear durable VM ownership AFTER confirmed `tart stop` + `tart delete` teardown.
    pub fn clear_runner_vm_ownership(&self, vm_name: &str) -> Result<bool, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let affected = self.conn.execute(
            "DELETE FROM runner_vm_ownership WHERE vm_name = ?1",
            params![vm_name],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Look up one persisted VM ownership record by `vm_name`.
    pub fn get_runner_vm_ownership(
        &self,
        vm_name: &str,
    ) -> Result<Option<RunnerVmOwnershipRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT vm_name, run_ulid, platform_id, adapter_kind,
                        owner_workflow_id, workitem_id, created_at_ms
                 FROM runner_vm_ownership
                 WHERE vm_name = ?1",
                params![vm_name],
                |row| {
                    Ok(RunnerVmOwnershipRow {
                        vm_name: row.get(0)?,
                        run_ulid: row.get(1)?,
                        platform_id: row.get(2)?,
                        adapter_kind: row.get(3)?,
                        owner_workflow_id: row.get(4)?,
                        workitem_id: row.get(5)?,
                        created_at_ms: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// List all persisted disposable VM ownership records ordered oldest-first for `OrphanReaper`.
    pub fn list_runner_vm_ownership(&self) -> Result<Vec<RunnerVmOwnershipRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT vm_name, run_ulid, platform_id, adapter_kind,
                    owner_workflow_id, workitem_id, created_at_ms
             FROM runner_vm_ownership
             ORDER BY created_at_ms ASC, vm_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RunnerVmOwnershipRow {
                vm_name: row.get(0)?,
                run_ulid: row.get(1)?,
                platform_id: row.get(2)?,
                adapter_kind: row.get(3)?,
                owner_workflow_id: row.get(4)?,
                workitem_id: row.get(5)?,
                created_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Insert or update a Run record and (optionally) its `<= 64 KiB` FTS5 search index row.
    ///
    /// On conflict for an existing `run_ulid`, downstream enrichment upserts preserve non-null
    /// execution telemetry (`harness`, `model`, `effort`, `base_sha`, `head_sha`, `duration_ms`,
    /// `turns`, token counts, `landed_at_ms`, `finished_at_ms`) and monotonic `archive_pruned_stage`
    /// while updating authoritative workflow/triage fields (`epoch_id`, `failure_bucket`,
    /// `fault_code`, `failure_sig_hash`).
    pub fn upsert_run(
        &self,
        record: &RunRecord,
        fts: Option<&RunFtsEntry>,
    ) -> Result<(), LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        upsert_run_conn(&self.conn, record, fts)?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(())
    }

    /// Atomically persist a completed Brake/Check outcome (`runs`, optional `runs_fts`,
    /// `ci_health` sightings, optional `base_check_cache`, optional `project_rollups` post-merge
    /// break timestamp, optional `brake_publications` intent, and optional `events` row) inside a
    /// single SQLite `IMMEDIATE` transaction (ADR-0020, Spec §2.6).
    ///
    /// - A failure at any step rolls back the entire transaction so a completed Brake can never
    ///   be recorded without its durable publication intent (or vice versa).
    /// - Redelivery with the same `run_record.run_ulid` and `intent.external_id` is strictly
    ///   idempotent: existing `ci_health` rows for `run_ulid`, existing `events` rows for
    ///   `(run_ulid, block_schema)`, and existing `brake_publications` state/receipts are never
    ///   duplicated or reset.
    /// - `BrakePublicationPolicy::LedgerOnly` intents are persisted with
    ///   [`BrakePublicationStatus::NotRequired`] and never appear in
    ///   [`Self::list_pending_brake_publications`].
    pub fn record_check_outcome_and_publication_intent(
        &self,
        payload: &CheckOutcomePersistence<'_>,
    ) -> Result<Option<BrakePublicationRecord>, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let record = payload.run_record;

        // 1. Upsert `runs` + optional `runs_fts`.
        upsert_run_conn(&self.conn, record, payload.fts)?;

        // 2. Insert `ci_health` rows idempotently (skip if sightings already exist for `run_ulid`).
        if !payload.ci_health_rows.is_empty() {
            let already_has_ci_health: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM ci_health WHERE run_ulid = ?1 LIMIT 1",
                    params![record.run_ulid],
                    |row| row.get(0),
                )
                .optional()?;
            if already_has_ci_health.is_none() {
                for row in payload.ci_health_rows {
                    self.conn.execute(
                        "INSERT INTO ci_health (
                            project_id, repo, step_name, event_kind, duration_ms,
                            failure_sig_hash, fault_code, run_ulid, recorded_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            row.project_id,
                            row.repo,
                            row.step_name,
                            row.event_kind,
                            row.duration_ms,
                            row.failure_sig_hash,
                            row.fault_code,
                            row.run_ulid,
                            row.recorded_at_ms,
                        ],
                    )?;
                }
            }
        }

        // 3. Upsert optional `base_check_cache`.
        if let Some(cache) = payload.base_check_cache {
            self.conn.execute(
                "INSERT OR REPLACE INTO base_check_cache
                 (repo, base_sha, check_config_sha, passed, failing_step, failure_sig_hash, run_ulid, recorded_at_ms, platform_fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    cache.repo,
                    cache.base_sha,
                    cache.check_config_sha,
                    i64::from(cache.passed),
                    cache.failing_step,
                    cache.failure_sig_hash,
                    cache.run_ulid,
                    cache.recorded_at_ms,
                    cache.platform_fingerprint,
                ],
            )?;
        }

        // 4. Upsert optional `project_rollups` post-merge base-break timestamp.
        if let Some(occurred_at_ms) = payload.post_merge_base_break_at_ms {
            self.conn.execute(
                "INSERT INTO project_rollups (
                    project_id, merged_delivery_prs, retro_watermark_pr_count,
                    last_post_merge_break_at_ms, last_human_revert_at_ms, rolling_outcomes_json
                 ) VALUES (?1, 0, 0, ?2, NULL, '[]')
                 ON CONFLICT(project_id) DO UPDATE SET
                    last_post_merge_break_at_ms = MAX(
                        COALESCE(project_rollups.last_post_merge_break_at_ms, 0),
                        excluded.last_post_merge_break_at_ms
                    )",
                params![record.project_id, occurred_at_ms],
            )?;
        }

        // 5. Upsert optional primary + companion `brake_publications` intents idempotently on `external_id`.
        let pub_record = if let Some(intent) = payload.brake_intent {
            upsert_brake_publication_intent_conn(&self.conn, intent)?;
            if payload.is_base_comparison {
                self.conn.execute(
                    "UPDATE brake_publications SET is_base_comparison = 1 WHERE external_id = ?1",
                    params![intent.external_id],
                )?;
            }
            Some(
                self.get_brake_publication_inner(&intent.external_id)?
                    .ok_or_else(|| {
                        LedgerError::BrakePublicationNotFound(intent.external_id.clone())
                    })?,
            )
        } else {
            None
        };
        for comp_intent in payload.companion_brake_intents {
            upsert_brake_publication_intent_conn(&self.conn, comp_intent)?;
        }

        // 6. Append optional structured event idempotently on `(run_ulid, block_schema)`.
        if let Some(event) = payload.event {
            if !tsf_policy::ui::UiBlockSchema::parse(&event.block_schema).is_known() {
                return Err(LedgerError::UnsupportedBlockSchema(
                    event.block_schema.clone(),
                ));
            }
            let dedupe_run_ulid = event
                .run_ulid
                .as_deref()
                .unwrap_or(record.run_ulid.as_str());
            let already_has_event: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM events WHERE run_ulid = ?1 AND block_schema = ?2 LIMIT 1",
                    params![dedupe_run_ulid, event.block_schema],
                    |row| row.get(0),
                )
                .optional()?;
            if already_has_event.is_none() {
                self.conn.execute(
                    "INSERT INTO events (
                        project_id, channel_path, thread_id, workitem_id, run_ulid,
                        block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        event.project_id,
                        event.channel_path,
                        event.thread_id,
                        event.workitem_id,
                        event.run_ulid,
                        event.block_schema,
                        i64::from(event.actionable),
                        event.prompt_rev,
                        event.issue_body_sha256,
                        event.payload_json,
                        event.created_at_ms,
                    ],
                )?;
            }
        }

        tx.commit()?;
        self.bump_ui_change();
        Ok(pub_record)
    }

    /// Atomically persist a durable Brake publication intent BEFORE any external Git host
    /// publication call (ADR-0020, Spec §2.6).
    ///
    /// Idempotent on `external_id`: if a row with the same `external_id` already exists, its
    /// publication state, attempt count, and receipt are preserved untouched so retries never
    /// reset a `published` or in-progress record. `LedgerOnly` intents are persisted with
    /// [`BrakePublicationStatus::NotRequired`] and never queued as `pending`.
    pub fn upsert_brake_publication_intent(
        &self,
        intent: &BrakePublicationIntent,
    ) -> Result<BrakePublicationRecord, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        upsert_brake_publication_intent_conn(&self.conn, intent)?;
        let record = self
            .get_brake_publication_inner(&intent.external_id)?
            .ok_or_else(|| LedgerError::BrakePublicationNotFound(intent.external_id.clone()))?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(record)
    }

    /// Atomically persist a complete set of [`BrakePublicationIntent`] rows (primary + all
    /// verified companions) in a single SQLite `BEGIN IMMEDIATE` transaction strictly before
    /// issuing any external provider publication call (`P4H` Round-15 P1-4, Spec §2.6).
    pub fn upsert_brake_publication_intents_atomic(
        &self,
        intents: &[BrakePublicationIntent],
    ) -> Result<Vec<BrakePublicationRecord>, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let mut records = Vec::with_capacity(intents.len());
        for intent in intents {
            upsert_brake_publication_intent_conn(&self.conn, intent)?;
            let record = self
                .get_brake_publication_inner(&intent.external_id)?
                .ok_or_else(|| LedgerError::BrakePublicationNotFound(intent.external_id.clone()))?;
            records.push(record);
        }
        tx.commit()?;
        self.bump_ui_change();
        Ok(records)
    }

    /// Record the result of one external Brake publication attempt for `external_id` (Spec §2.6).
    ///
    /// - `Ok(receipt)`: transitions to `published` and records receipt metadata atomically.
    /// - `Err(err_msg)`: increments `attempt_count`, records `last_error`, and transitions to
    ///   `exhausted` when `exhausted == true` (else remains `pending` for retry). Never
    ///   downgrades a record that has already reached `published`.
    pub fn record_brake_publication_attempt_result(
        &self,
        external_id: &str,
        result: Result<&PublicationReceipt, &str>,
        now_ms: i64,
        exhausted: bool,
    ) -> Result<BrakePublicationRecord, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let existing = self
            .get_brake_publication_inner(external_id)?
            .ok_or_else(|| LedgerError::BrakePublicationNotFound(external_id.to_string()))?;

        match result {
            Ok(receipt) => {
                self.conn.execute(
                    "UPDATE brake_publications
                     SET status = 'published',
                         attempt_count = attempt_count + 1,
                         external_check_id = ?2,
                         published_sha = ?3,
                         context_name = ?4,
                         published_at_ms = ?5,
                         last_error = NULL,
                         updated_at_ms = ?6
                     WHERE external_id = ?1",
                    params![
                        external_id,
                        receipt.external_check_id,
                        receipt.published_sha,
                        receipt.context_name,
                        receipt.published_at_ms,
                        now_ms,
                    ],
                )?;
            }
            Err(err_msg) => {
                let already_terminal = matches!(
                    existing.status,
                    BrakePublicationStatus::Published | BrakePublicationStatus::NotRequired
                ) || (exhausted && existing.status == BrakePublicationStatus::Exhausted);
                if !already_terminal {
                    let next_status = if exhausted { "exhausted" } else { "pending" };
                    self.conn.execute(
                        "UPDATE brake_publications
                         SET status = ?2,
                             attempt_count = attempt_count + 1,
                             last_error = ?3,
                             updated_at_ms = ?4
                         WHERE external_id = ?1",
                        params![external_id, next_status, err_msg, now_ms],
                    )?;
                }
            }
        }

        let updated = self
            .get_brake_publication_inner(external_id)?
            .ok_or_else(|| LedgerError::BrakePublicationNotFound(external_id.to_string()))?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(updated)
    }

    /// Fetch a single durable [`BrakePublicationRecord`] by deterministic `external_id`.
    pub fn get_brake_publication(
        &self,
        external_id: &str,
    ) -> Result<Option<BrakePublicationRecord>, LedgerError> {
        self.get_brake_publication_inner(external_id)
    }

    /// List all durable [`BrakePublicationRecord`] rows belonging to a given `run_id`
    /// (primary plus any companion intents), ordered deterministically.
    pub fn list_brake_publications_for_run(
        &self,
        run_id: &str,
    ) -> Result<Vec<BrakePublicationRecord>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                    head_sha, policy, conclusion, summary_title, summary_markdown,
                    status, attempt_count, external_check_id, published_sha, context_name,
                    published_at_ms, last_error, created_at_ms, updated_at_ms,
                    pr_number, verification_target
             FROM brake_publications
             WHERE run_id = ?1
             ORDER BY created_at_ms ASC, external_id ASC",
        )?;
        let rows = stmt.query_map(params![run_id], row_to_brake_publication_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// List pending [`BrakePublicationRecord`] rows eligible for retry, oldest-updated first.
    /// Excludes `ledger_only` / `not_required` intents that require zero external publication.
    pub fn list_pending_brake_publications(
        &self,
        limit: usize,
    ) -> Result<Vec<BrakePublicationRecord>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                    head_sha, policy, conclusion, summary_title, summary_markdown,
                    status, attempt_count, external_check_id, published_sha, context_name,
                    published_at_ms, last_error, created_at_ms, updated_at_ms,
                    pr_number, verification_target
             FROM brake_publications
             WHERE status = 'pending' AND policy != 'ledger_only'
             ORDER BY updated_at_ms ASC, created_at_ms ASC, external_id ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_brake_publication_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// List durable [`BrakePublicationRecord`] rows for `project_id`, newest first
    /// (backed by `idx_brake_pub_project`, Console API v2).
    pub fn list_brake_publications_for_project(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<BrakePublicationRecord>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                    head_sha, policy, conclusion, summary_title, summary_markdown,
                    status, attempt_count, external_check_id, published_sha, context_name,
                    published_at_ms, last_error, created_at_ms, updated_at_ms,
                    pr_number, verification_target
             FROM brake_publications
             WHERE project_id = ?1
             ORDER BY created_at_ms DESC, updated_at_ms DESC, external_id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![project_id, limit as i64],
            row_to_brake_publication_record,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Return the single latest `Published` `BaseBranch` `tsf/check` Brake publication
    /// for `(project_id, repository, head_sha)` on `github.com` TOGETHER WITH its persisted
    /// `(tsf_toml_sha256, covered_check_groups_json)` coverage metadata, filtering and ranking
    /// directly in SQL before `LIMIT 1` (Round 6 P1-2 + Round 7 P1-2/P2-3 + Round 14 P1-3:
    /// requires non-NULL `published_at_ms` and explicit `LOWER(context_name) = 'tsf/check'`,
    /// without pre-filtering coverage so callers can reject stale/incomplete latest rows!).
    pub fn latest_published_base_brake_for_sha(
        &self,
        project_id: &str,
        repository: &str,
        head_sha: &str,
    ) -> Result<Option<PublishedBaseBrakeWithCoverage>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                    head_sha, policy, conclusion, summary_title, summary_markdown,
                    status, attempt_count, external_check_id, published_sha, context_name,
                    published_at_ms, last_error, created_at_ms, updated_at_ms,
                    pr_number, verification_target,
                    tsf_toml_sha256, covered_check_groups_json
             FROM brake_publications
             WHERE project_id = ?1
               AND LOWER(git_host) = 'github'
               AND LOWER(repository) = LOWER(?2)
               AND status = 'published'
               AND policy = 'base_branch'
               AND LOWER(head_sha) = LOWER(?3)
               AND published_at_ms IS NOT NULL
               AND LOWER(context_name) = 'tsf/check'
             ORDER BY published_at_ms DESC,
                      created_at_ms DESC,
                      external_id ASC
             LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![project_id, repository, head_sha], |row| {
            let record = row_to_brake_publication_record(row)?;
            let tsf_toml_sha256: Option<String> = row.get(22)?;
            let covered_json: Option<String> = row.get(23)?;
            let covered_check_groups = covered_json
                .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok());
            Ok(PublishedBaseBrakeWithCoverage {
                record,
                tsf_toml_sha256,
                covered_check_groups,
            })
        })?;
        rows.next().transpose().map_err(LedgerError::from)
    }

    /// Return `true` iff ANY OTHER locally persisted non-`success` `BaseBranch` `tsf/check`
    /// Brake outcome for `(project_id, repository, head_sha)` on `github.com` is newer than or
    /// tied with `(latest_created_at_ms, latest_published_at_ms)` — REGARDLESS of publication
    /// status (`pending`, `exhausted`, `not_required`, or `published`) AND INCLUDING scheduled
    /// `PostMergeBaseCheck` runs stored under `policy = 'ledger_only'` (while excluding internal
    /// Gate-5 / climb base-comparison Brakes marked `is_base_comparison = 1`) so an unpublished,
    /// failed-to-publish, or `ledger_only` newer post-merge failure NEVER lets an older green
    /// publication pass parity (Round 7/8 P1-2 + Round 11 P1-5 + Round 12 P1-2, ADR-0020).
    pub fn has_newer_published_base_brake_failure_for_sha(
        &self,
        project_id: &str,
        repository: &str,
        head_sha: &str,
        latest_created_at_ms: i64,
        latest_published_at_ms: i64,
        latest_external_id: &str,
    ) -> Result<bool, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT 1
             FROM brake_publications
             WHERE project_id = ?1
               AND LOWER(git_host) = 'github'
               AND LOWER(repository) = LOWER(?2)
               AND (
                     policy = 'base_branch'
                  OR (
                        policy = 'ledger_only'
                    AND verification_target = 'base_branch'
                    AND is_base_comparison = 0
                  )
               )
               AND LOWER(head_sha) = LOWER(?3)
               AND LOWER(COALESCE(context_name, 'tsf/check')) = 'tsf/check'
               AND conclusion != 'success'
               AND external_id != ?6
               AND (
                     created_at_ms >= ?4
                  OR (published_at_ms IS NOT NULL AND published_at_ms >= ?5)
                  OR updated_at_ms >= ?5
               )
             LIMIT 1",
        )?;
        let mut rows = stmt.query_map(
            params![
                project_id,
                repository,
                head_sha,
                latest_created_at_ms,
                latest_published_at_ms,
                latest_external_id
            ],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(rows.next().transpose()?.is_some())
    }

    /// Mark whether a persisted `brake_publications` row is an internal base-comparison Brake
    /// (Gate 5 / climb baseline) rather than a scheduled `PostMergeBaseCheck` (Round 12 P1-2).
    pub fn mark_brake_publication_base_comparison(
        &self,
        external_id: &str,
        is_base_comparison: bool,
    ) -> Result<(), LedgerError> {
        self.conn.execute(
            "UPDATE brake_publications SET is_base_comparison = ?2 WHERE external_id = ?1",
            params![external_id, i64::from(is_base_comparison)],
        )?;
        Ok(())
    }

    /// Persist the exact `.tsf.toml` SHA-256 and sorted unique covered Check group names for a
    /// Brake publication row (`brake_publications.tsf_toml_sha256`,
    /// `brake_publications.covered_check_groups_json`, Round 11 P1-6).
    pub fn record_brake_publication_coverage(
        &self,
        external_id: &str,
        tsf_toml_sha256: Option<&str>,
        covered_check_groups: &[String],
    ) -> Result<(), LedgerError> {
        let norm_sha = tsf_toml_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let groups: std::collections::BTreeSet<String> = covered_check_groups
            .iter()
            .filter(|g| !g.is_empty())
            .cloned()
            .collect();
        let groups_vec: Vec<String> = groups.into_iter().collect();
        let groups_json = serde_json::to_string(&groups_vec)
            .map_err(|e| LedgerError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
        self.conn.execute(
            "UPDATE brake_publications
             SET tsf_toml_sha256 = COALESCE(?2, tsf_toml_sha256),
                 covered_check_groups_json = ?3
             WHERE external_id = ?1",
            params![external_id, norm_sha, groups_json],
        )?;
        Ok(())
    }

    /// Return `true` iff at least one fresh `Published` + `Success` `PullRequest`
    /// (`pr_number IS NOT NULL`) `tsf/check` Brake publication exists for
    /// `(project_id, repository)` on `github.com` at or after `min_timestamp_ms` that ALSO
    /// matches `expected_tsf_toml_sha256` AND covered EVERY Check group in
    /// `required_check_groups` (Round 6 P1-2 + Round 7 P2-3 + Round 11 P1-6: fails closed on
    /// legacy `NULL` coverage columns or partial Check-group runs!).
    pub fn has_fresh_published_pr_brake_success(
        &self,
        project_id: &str,
        repository: &str,
        min_timestamp_ms: i64,
        expected_tsf_toml_sha256: &str,
        required_check_groups: &std::collections::BTreeSet<String>,
    ) -> Result<bool, LedgerError> {
        let trimmed_sha = expected_tsf_toml_sha256.trim();
        if trimmed_sha.is_empty() {
            return Ok(false);
        }
        let mut stmt = self.conn.prepare(
            "SELECT covered_check_groups_json
             FROM brake_publications
             WHERE project_id = ?1
               AND LOWER(git_host) = 'github'
               AND LOWER(repository) = LOWER(?2)
               AND status = 'published'
               AND policy = 'pull_request'
               AND conclusion = 'success'
               AND pr_number IS NOT NULL
               AND published_at_ms IS NOT NULL
               AND created_at_ms >= ?3
               AND published_at_ms >= ?3
               AND LOWER(context_name) = 'tsf/check'
               AND tsf_toml_sha256 IS NOT NULL
               AND LOWER(tsf_toml_sha256) = LOWER(?4)
               AND covered_check_groups_json IS NOT NULL
             ORDER BY published_at_ms DESC, created_at_ms DESC",
        )?;
        let rows = stmt.query_map(
            params![project_id, repository, min_timestamp_ms, trimmed_sha],
            |row| row.get::<_, String>(0),
        )?;
        for row in rows {
            let json_str = row?;
            let Ok(covered_vec) = serde_json::from_str::<Vec<String>>(&json_str) else {
                continue;
            };
            let covered_set: std::collections::BTreeSet<String> = covered_vec
                .into_iter()
                .filter(|g| !g.is_empty())
                .collect();
            if required_check_groups.iter().all(|req| covered_set.contains(req)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// List distinct non-empty `workitem_id` values associated with a pull request across:
    /// 1. `brake_publications` rows matching `(project_id, git_host, repository, pr_number)`
    ///    (covers clean passing ticket-backed PRs even when zero failure/review-finding events exist),
    /// 2. production `{project_id}/prs` events (matching `pr_number` + repository/host), AND
    /// 3. legacy `{project_id}/pr/{pr_number}` channels, with explicit SQL `LIMIT` (Standards P1-1).
    pub fn list_workitem_ids_for_pr(
        &self,
        project_id: &str,
        git_host: &str,
        repository: &str,
        pr_number: u64,
        limit: usize,
    ) -> Result<Vec<String>, LedgerError> {
        let legacy_channel = format!("{project_id}/pr/{pr_number}");
        let prod_channel = format!("{project_id}/prs");
        let short_repo = repository
            .rsplit_once('/')
            .map(|(_, r)| r)
            .unwrap_or(repository);
        let mut stmt = self.conn.prepare(
            "SELECT workitem_id FROM (
                 SELECT DISTINCT bp.workitem_id AS workitem_id
                 FROM brake_publications bp
                 WHERE bp.project_id = ?1
                   AND LOWER(bp.git_host) = LOWER(?6)
                   AND LOWER(bp.repository) = LOWER(?4)
                   AND bp.pr_number = ?5
                   AND bp.workitem_id != ''
                 UNION
                 SELECT DISTINCT e.workitem_id AS workitem_id
                 FROM events e
                 LEFT JOIN runs r ON e.run_ulid = r.run_ulid
                 WHERE e.project_id = ?1
                   AND e.workitem_id IS NOT NULL
                   AND e.workitem_id != ''
                   AND (
                       (
                           e.channel_path = ?2
                           AND LOWER(?6) = 'github'
                           AND (r.repo IS NULL OR LOWER(r.repo) = LOWER(?4))
                       )
                       OR (
                           e.channel_path = ?3
                           AND json_valid(e.payload_json)
                           AND CAST(json_extract(e.payload_json, '$.pr_number') AS INTEGER) = ?5
                           AND json_extract(e.payload_json, '$.public_repo') IS NULL
                           AND (
                               (
                                   instr(
                                       COALESCE(
                                           NULLIF(json_extract(e.payload_json, '$.repo'), ''),
                                           NULLIF(json_extract(e.payload_json, '$.repository'), ''),
                                           ''
                                       ),
                                       '/'
                                   ) > 0
                                   AND LOWER(COALESCE(
                                       NULLIF(json_extract(e.payload_json, '$.repo'), ''),
                                       NULLIF(json_extract(e.payload_json, '$.repository'), '')
                                   )) = LOWER(?4)
                               )
                               OR (
                                   instr(
                                       COALESCE(
                                           NULLIF(json_extract(e.payload_json, '$.repo'), ''),
                                           NULLIF(json_extract(e.payload_json, '$.repository'), ''),
                                           ''
                                       ),
                                       '/'
                                   ) = 0
                                   AND (
                                       COALESCE(
                                           NULLIF(json_extract(e.payload_json, '$.repo'), ''),
                                           NULLIF(json_extract(e.payload_json, '$.repository'), ''),
                                           ''
                                       ) = ''
                                       OR LOWER(COALESCE(
                                           NULLIF(json_extract(e.payload_json, '$.repo'), ''),
                                           NULLIF(json_extract(e.payload_json, '$.repository'), '')
                                       )) = LOWER(?7)
                                   )
                                   AND (r.repo IS NULL OR r.repo = '' OR LOWER(r.repo) = LOWER(?4))
                                   AND (
                                       e.workitem_id NOT LIKE 'workitem/%'
                                       OR e.workitem_id LIKE 'workitem/v2/%'
                                       OR LOWER(e.workitem_id) LIKE 'workitem/' || LOWER(?4) || '/%'
                                   )
                               )
                           )
                           AND (
                               json_extract(e.payload_json, '$.git_host') IS NULL
                               OR LOWER(json_extract(e.payload_json, '$.git_host')) = LOWER(?6)
                           )
                       )
                   )
             )
             ORDER BY workitem_id ASC",
        )?;
        let rows = stmt.query_map(
            params![
                project_id,
                legacy_channel,
                prod_channel,
                repository,
                pr_number as i64,
                git_host,
                short_repo,
            ],
            |row| row.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for row in rows {
            if out.len() >= limit {
                break;
            }
            let wi_id = row?;
            // Standards P2-2 & P2-5: Verify structured `WorkItemIdentity` host & repository match
            // BEFORE applying `limit`, so unrelated v2 ticket IDs on another `(git_host, repo)`
            // can never match OR crowd out a matching ticket!
            if let Ok(identity) = tsf_policy::identity::WorkItemIdentity::from_workflow_id(&wi_id) {
                let id_repo = identity.repository();
                if !id_repo.repository.eq_ignore_ascii_case(repository) {
                    continue;
                }
                // Standards P2-1: Legacy `workitem/<owner>/<repo>/...` IDs parse with
                // `GitHostId::github()`, so enforce exact `git_host` match for BOTH v1 and v2 IDs!
                if !id_repo.git_host.as_str().eq_ignore_ascii_case(git_host) {
                    continue;
                }
            }
            out.push(wi_id);
        }
        Ok(out)
    }

    /// List durable [`BrakePublicationRecord`] rows for a specific pull request filtered
    /// directly by `(project_id, git_host, repository, policy = 'pull_request')` and matching
    /// `pr_number`, canonical PR workitem ID, or `linked_workitem_ids` in SQL BEFORE `LIMIT`
    /// so older PRs are never truncated by newer PRs and companion repositories sharing the same
    /// PR number never bleed across repositories (Standards P1-1, P1-2, Spec P2-2).
    pub fn list_brake_publications_for_pr(
        &self,
        project_id: &str,
        git_host: &str,
        repository: &str,
        pr_number: u64,
        linked_workitem_ids: &[String],
        limit: usize,
    ) -> Result<Vec<BrakePublicationRecord>, LedgerError> {
        use rusqlite::types::Value as SqlValue;

        let canonical_pr_wi = tsf_policy::identity::GitHostId::new(git_host)
            .ok()
            .and_then(|host| {
                let repo_ref = tsf_policy::identity::RepositoryRef::new(host, repository, None).ok()?;
                let wi = tsf_policy::identity::WorkItemIdentity::PullRequest {
                    pull_request: tsf_policy::identity::PullRequestRef {
                        repository: repo_ref,
                        pull_request_id: pr_number.to_string(),
                        display_key: format!("#{pr_number}"),
                        web_url: None,
                    },
                };
                wi.to_workflow_id().ok()
            });

        let pr_suffix = format!("%/pr/{pr_number}");
        let mut sql = String::from(
            "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                    head_sha, policy, conclusion, summary_title, summary_markdown,
                    status, attempt_count, external_check_id, published_sha, context_name,
                    published_at_ms, last_error, created_at_ms, updated_at_ms,
                    pr_number, verification_target
             FROM brake_publications
             WHERE project_id = ?
               AND LOWER(git_host) = LOWER(?)
               AND LOWER(repository) = LOWER(?)
               AND policy = 'pull_request'
               AND (
                   pr_number = ?
                   OR (pr_number IS NULL AND workitem_id LIKE ?)",
        );
        let mut bound: Vec<SqlValue> = vec![
            SqlValue::Text(project_id.to_string()),
            SqlValue::Text(git_host.to_string()),
            SqlValue::Text(repository.to_string()),
            SqlValue::Integer(pr_number as i64),
            SqlValue::Text(pr_suffix),
        ];
        if let Some(canon) = canonical_pr_wi {
            sql.push_str(" OR (pr_number IS NULL AND workitem_id = ?)");
            bound.push(SqlValue::Text(canon));
        }
        if !linked_workitem_ids.is_empty() {
            sql.push_str(" OR (pr_number IS NULL AND workitem_id IN (");
            for (idx, wi) in linked_workitem_ids.iter().enumerate() {
                if idx > 0 {
                    sql.push_str(", ");
                }
                sql.push('?');
                bound.push(SqlValue::Text(wi.clone()));
            }
            sql.push_str("))");
        }
        sql.push_str(
            ")
             ORDER BY created_at_ms DESC, updated_at_ms DESC, external_id ASC
             LIMIT ?",
        );
        bound.push(SqlValue::Integer(limit as i64));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bound),
            row_to_brake_publication_record,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Resolve the most recent delivery ticket `(workitem_id, issue_number)` associated with
    /// `(project_id, repository, pr_number)` in `brake_publications`. Used as a durable fallback
    /// when a `check_run`/`check_suite` `rerequested` webhook arrives for a prefixless branch
    /// whose GitHub payload omits `pull_request.body`.
    pub fn find_latest_delivery_workitem_for_pr(
        &self,
        project_id: &str,
        repository: &str,
        pr_number: u64,
    ) -> Result<Option<(String, u64)>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT workitem_id
             FROM brake_publications
             WHERE project_id = ?1
               AND LOWER(repository) = LOWER(?2)
               AND pr_number = ?3
               AND workitem_id LIKE '%/issue/%'
             ORDER BY created_at_ms DESC, updated_at_ms DESC
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![project_id, repository, pr_number as i64])?;
        if let Some(row) = rows.next()? {
            let workitem_id: String = row.get(0)?;
            if let Some((_, num_str)) = workitem_id.rsplit_once("/issue/")
                && let Ok(num) = num_str.parse::<u64>()
                && num > 0
            {
                return Ok(Some((workitem_id, num)));
            }
        }
        Ok(None)
    }

    fn get_brake_publication_inner(
        &self,
        external_id: &str,
    ) -> Result<Option<BrakePublicationRecord>, LedgerError> {
        self.conn
            .query_row(
                "SELECT external_id, project_id, workitem_id, run_id, git_host, repository,
                        head_sha, policy, conclusion, summary_title, summary_markdown,
                        status, attempt_count, external_check_id, published_sha, context_name,
                        published_at_ms, last_error, created_at_ms, updated_at_ms,
                        pr_number, verification_target
                 FROM brake_publications
                 WHERE external_id = ?1",
                params![external_id],
                row_to_brake_publication_record,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// List Runs whose raw disk archives have not yet reached Stage 2 (`archive_pruned_stage < 2`),
    /// ordered oldest-first so age-based and size-cap eviction operate deterministically.
    pub fn list_runs_for_archive_pruning(
        &self,
    ) -> Result<Vec<RunArchivePruneCandidate>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT run_ulid, landed_at_ms, started_at_ms, finished_at_ms, archive_pruned_stage
             FROM runs
             WHERE archive_pruned_stage < 2
             ORDER BY COALESCE(landed_at_ms, finished_at_ms, started_at_ms) ASC, run_ulid ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RunArchivePruneCandidate {
                run_ulid: row.get(0)?,
                landed_at_ms: row.get(1)?,
                started_at_ms: row.get(2)?,
                finished_at_ms: row.get(3)?,
                archive_pruned_stage: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Advance `runs.archive_pruned_stage` monotonically (`0 -> 1 -> 2`) without ever deleting
    /// the permanent SQLite `runs` or `runs_fts` audit rows (ADR-0007).
    pub fn set_archive_pruned_stage(&self, run_ulid: &str, stage: i64) -> Result<(), LedgerError> {
        self.conn.execute(
            "UPDATE runs
             SET archive_pruned_stage = ?2
             WHERE run_ulid = ?1 AND archive_pruned_stage < ?2",
            params![run_ulid, stage],
        )?;
        Ok(())
    }

    /// Fetch full details (Run metadata, bounded FTS excerpt, and associated events) for one `run_ulid`.
    pub fn get_run(&self, run_ulid: &str) -> Result<Option<RunDetail>, LedgerError> {
        let run = self
            .conn
            .query_row(
                &format!("SELECT {RUN_SELECT_COLS} FROM runs WHERE run_ulid = ?1"),
                params![run_ulid],
                row_to_run_record,
            )
            .optional()?;

        let Some(run) = run else {
            return Ok(None);
        };

        let fts = self
            .conn
            .query_row(
                "SELECT summary_text, findings_text, check_excerpt, tool_signatures
                 FROM runs_fts WHERE run_ulid = ?1",
                params![run_ulid],
                |row| {
                    Ok(RunFtsEntry {
                        summary_text: row.get(0)?,
                        findings_text: row.get(1)?,
                        check_excerpt: row.get(2)?,
                        tool_signatures: row.get(3)?,
                    })
                },
            )
            .optional()?;

        let mut evt_stmt = self.conn.prepare(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM events WHERE run_ulid = ?1 ORDER BY cursor_id ASC",
        )?;
        let evt_rows = evt_stmt.query_map(params![run_ulid], row_to_event_row)?;
        let mut events = Vec::new();
        for evt in evt_rows {
            events.push(evt?);
        }

        Ok(Some(RunDetail { run, fts, events }))
    }

    /// List Runs matching `filter`, ordered newest-first (`started_at_ms DESC, run_ulid DESC`).
    pub fn list_runs(&self, filter: &RunListFilter) -> Result<Vec<RunRecord>, LedgerError> {
        let mut sql = format!("SELECT {RUN_SELECT_COLS} FROM runs WHERE 1 = 1");
        let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(project_id) = &filter.project_id {
            sql.push_str(" AND project_id = ?");
            bind_values.push(project_id.clone().into());
        }
        if let Some(repo) = &filter.repo {
            sql.push_str(" AND repo = ?");
            bind_values.push(repo.clone().into());
        }
        if let Some(task) = &filter.task {
            sql.push_str(" AND task = ?");
            bind_values.push(task.clone().into());
        }
        if let Some(workitem_id) = &filter.workitem_id {
            sql.push_str(" AND workitem_id = ?");
            bind_values.push(workitem_id.clone().into());
        }
        if let Some(bucket) = &filter.failure_bucket {
            sql.push_str(" AND failure_bucket = ?");
            bind_values.push(bucket.clone().into());
        }
        if let Some(code) = &filter.fault_code {
            sql.push_str(" AND fault_code = ?");
            bind_values.push(code.clone().into());
        }

        let limit = filter.limit.unwrap_or(50) as i64;
        sql.push_str(" ORDER BY started_at_ms DESC, run_ulid DESC LIMIT ?");
        bind_values.push(limit.into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(bind_values), row_to_run_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Full-text search indexed Runs via `runs_fts` using BM25 ranking and snippet extraction.
    pub fn search_runs(
        &self,
        query: &str,
        filter: &RunSearchFilter,
    ) -> Result<Vec<RunSearchHit>, LedgerError> {
        let mut sql = format!(
            "SELECT {RUN_SELECT_COLS_PREFIXED}, bm25(runs_fts) AS rank,
                    snippet(runs_fts, -1, '[', ']', '...', 24) AS snip
             FROM runs_fts
             INNER JOIN runs r ON r.run_ulid = runs_fts.run_ulid
             WHERE runs_fts MATCH ?"
        );
        let mut bind_values: Vec<rusqlite::types::Value> = vec![query.to_string().into()];

        if let Some(project_id) = &filter.project_id {
            sql.push_str(" AND r.project_id = ?");
            bind_values.push(project_id.clone().into());
        }
        if let Some(repo) = &filter.repo {
            sql.push_str(" AND r.repo = ?");
            bind_values.push(repo.clone().into());
        }

        let limit = filter.limit.unwrap_or(25) as i64;
        sql.push_str(" ORDER BY rank ASC, r.started_at_ms DESC LIMIT ?");
        bind_values.push(limit.into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(bind_values), |row| {
            let run = row_to_run_record(row)?;
            let rank: f64 = row.get(26)?;
            let snippet: String = row.get(27)?;
            Ok(RunSearchHit { run, rank, snippet })
        })?;
        let mut hits = Vec::new();
        for hit in rows {
            hits.push(hit?);
        }
        Ok(hits)
    }

    pub fn insert_quota_snapshot(&self, row: &QuotaSnapshotRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO quota_snapshots
             (snapshot_id, captured_at_ms, pool, remaining_fraction, resets_at_ms, source_run_ulid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.snapshot_id,
                row.captured_at_ms,
                row.pool,
                row.remaining_fraction,
                row.resets_at_ms,
                row.source_run_ulid,
            ],
        )?;
        self.bump_ui_change();
        Ok(())
    }

    pub fn latest_quota_snapshot(
        &self,
        pool: &str,
    ) -> Result<Option<QuotaSnapshotRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT snapshot_id, captured_at_ms, pool, remaining_fraction, resets_at_ms, source_run_ulid
                 FROM quota_snapshots WHERE pool = ?1
                 ORDER BY captured_at_ms DESC LIMIT 1",
                params![pool],
                |row| {
                    Ok(QuotaSnapshotRow {
                        snapshot_id: row.get(0)?,
                        captured_at_ms: row.get(1)?,
                        pool: row.get(2)?,
                        remaining_fraction: row.get(3)?,
                        resets_at_ms: row.get(4)?,
                        source_run_ulid: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn put_base_check_cache(&self, row: &BaseCheckCacheRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO base_check_cache
             (repo, base_sha, check_config_sha, passed, failing_step, failure_sig_hash, run_ulid, recorded_at_ms, platform_fingerprint)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.repo,
                row.base_sha,
                row.check_config_sha,
                i64::from(row.passed),
                row.failing_step,
                row.failure_sig_hash,
                row.run_ulid,
                row.recorded_at_ms,
                row.platform_fingerprint,
            ],
        )?;
        Ok(())
    }

    pub fn get_base_check_cache(
        &self,
        repo: &str,
        base_sha: &str,
        check_config_sha: &str,
    ) -> Result<Option<BaseCheckCacheRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT repo, base_sha, check_config_sha, passed, failing_step, failure_sig_hash, run_ulid, recorded_at_ms, platform_fingerprint
                 FROM base_check_cache
                 WHERE repo = ?1 AND base_sha = ?2 AND check_config_sha = ?3",
                params![repo, base_sha, check_config_sha],
                |row| {
                    Ok(BaseCheckCacheRow {
                        repo: row.get(0)?,
                        base_sha: row.get(1)?,
                        check_config_sha: row.get(2)?,
                        passed: row.get::<_, i64>(3)? != 0,
                        failing_step: row.get(4)?,
                        failure_sig_hash: row.get(5)?,
                        run_ulid: row.get(6)?,
                        recorded_at_ms: row.get(7)?,
                        platform_fingerprint: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn put_executed_test_count(
        &self,
        row: &ExecutedTestCountCacheRow,
    ) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO executed_test_count_cache
             (repo, sha, checks_hash, executed_tests, run_ulid, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.repo,
                row.sha,
                row.checks_hash,
                row.executed_tests,
                row.run_ulid,
                row.recorded_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_executed_test_count(
        &self,
        repo: &str,
        sha: &str,
        checks_hash: &str,
    ) -> Result<Option<ExecutedTestCountCacheRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT repo, sha, checks_hash, executed_tests, run_ulid, recorded_at_ms
                 FROM executed_test_count_cache
                 WHERE repo = ?1 AND sha = ?2 AND checks_hash = ?3",
                params![repo, sha, checks_hash],
                |row| {
                    Ok(ExecutedTestCountCacheRow {
                        repo: row.get(0)?,
                        sha: row.get(1)?,
                        checks_hash: row.get(2)?,
                        executed_tests: row.get(3)?,
                        run_ulid: row.get(4)?,
                        recorded_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn put_climb_score_cache(&self, row: &ClimbScoreCacheRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO climb_score_cache
             (repo, sha, climb_name, check_config_sha, median_score, samples_json, unit, run_ulid, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.repo,
                row.sha,
                row.climb_name,
                row.check_config_sha,
                row.median_score,
                row.samples_json,
                row.unit,
                row.run_ulid,
                row.recorded_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_climb_score_cache(
        &self,
        repo: &str,
        sha: &str,
        climb_name: &str,
        check_config_sha: &str,
    ) -> Result<Option<ClimbScoreCacheRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT repo, sha, climb_name, check_config_sha, median_score, samples_json, unit, run_ulid, recorded_at_ms
                 FROM climb_score_cache
                 WHERE repo = ?1 AND sha = ?2 AND climb_name = ?3 AND check_config_sha = ?4",
                params![repo, sha, climb_name, check_config_sha],
                |row| {
                    Ok(ClimbScoreCacheRow {
                        repo: row.get(0)?,
                        sha: row.get(1)?,
                        climb_name: row.get(2)?,
                        check_config_sha: row.get(3)?,
                        median_score: row.get(4)?,
                        samples_json: row.get(5)?,
                        unit: row.get(6)?,
                        run_ulid: row.get(7)?,
                        recorded_at_ms: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Append a typed event block and return its monotonically increasing `cursor_id`.
    pub fn append_event(&self, event: &EventInsert) -> Result<i64, LedgerError> {
        if !tsf_policy::ui::UiBlockSchema::parse(&event.block_schema).is_known() {
            return Err(LedgerError::UnsupportedBlockSchema(
                event.block_schema.clone(),
            ));
        }
        self.conn.execute(
            "INSERT INTO events (
                project_id, channel_path, thread_id, workitem_id, run_ulid,
                block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event.project_id,
                event.channel_path,
                event.thread_id,
                event.workitem_id,
                event.run_ulid,
                event.block_schema,
                i64::from(event.actionable),
                event.prompt_rev,
                event.issue_body_sha256,
                event.payload_json,
                event.created_at_ms,
            ],
        )?;
        let cursor_id = self.conn.last_insert_rowid();
        self.bump_ui_change();
        Ok(cursor_id)
    }

    /// Return whether an event with the given `(run_ulid, block_schema)` already exists
    /// whose parsed top-level JSON object matches every `(key, expected_str)` pair (used for
    /// exact, whitespace-insensitive deduplication of `ops-fault@1` Attention Inbox events so
    /// neither unrelated faults nor nested companion fields falsely match).
    pub fn has_event_for_run_schema_matching_fields(
        &self,
        run_ulid: &str,
        block_schema: &str,
        required_fields: &[(&str, &str)],
    ) -> Result<bool, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM events WHERE run_ulid = ?1 AND block_schema = ?2",
        )?;
        let rows = stmt.query_map(params![run_ulid, block_schema], |row| {
            row.get::<_, String>(0)
        })?;
        for row in rows {
            let payload = row?;
            let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&payload)
            else {
                continue;
            };
            if required_fields
                .iter()
                .all(|(k, v)| map.get(*k).and_then(serde_json::Value::as_str) == Some(*v))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// List cursor-ordered event blocks strictly after `after_cursor`.
    pub fn list_events_after(
        &self,
        after_cursor: i64,
        limit: usize,
    ) -> Result<Vec<EventRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM events WHERE cursor_id > ?1 ORDER BY cursor_id ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_cursor, limit as i64], row_to_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_ui_inbox_state(&self, row: &UiInboxStateRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO ui_inbox_state
             (thread_id, unread_from_cursor, is_unread, snoozed_until_ms, last_reply_cursor, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.thread_id,
                row.unread_from_cursor,
                i64::from(row.is_unread),
                row.snoozed_until_ms,
                row.last_reply_cursor,
                row.updated_at_ms,
            ],
        )?;
        self.bump_ui_change();
        Ok(())
    }

    pub fn get_ui_inbox_state(
        &self,
        thread_id: &str,
    ) -> Result<Option<UiInboxStateRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT thread_id, unread_from_cursor, is_unread, snoozed_until_ms, last_reply_cursor, updated_at_ms
                 FROM ui_inbox_state WHERE thread_id = ?1",
                params![thread_id],
                |row| {
                    Ok(UiInboxStateRow {
                        thread_id: row.get(0)?,
                        unread_from_cursor: row.get(1)?,
                        is_unread: row.get::<_, i64>(2)? != 0,
                        snoozed_until_ms: row.get(3)?,
                        last_reply_cursor: row.get(4)?,
                        updated_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn upsert_discovery(&self, row: &DiscoveryRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT INTO discoveries (
                discovery_id, project_id, repo, kind, anchor_hash,
                paths_json, symbol, summary, status, source_run_ulid, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(project_id, kind, anchor_hash) DO UPDATE SET
                discovery_id = excluded.discovery_id,
                repo = excluded.repo,
                paths_json = excluded.paths_json,
                symbol = excluded.symbol,
                summary = excluded.summary,
                status = excluded.status,
                source_run_ulid = excluded.source_run_ulid,
                created_at_ms = excluded.created_at_ms,
                expires_at_ms = excluded.expires_at_ms",
            params![
                row.discovery_id,
                row.project_id,
                row.repo,
                row.kind,
                row.anchor_hash,
                row.paths_json,
                row.symbol,
                row.summary,
                row.status,
                row.source_run_ulid,
                row.created_at_ms,
                row.expires_at_ms,
            ],
        )?;
        self.bump_ui_change();
        Ok(())
    }

    pub fn list_active_discoveries(
        &self,
        project_id: &str,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<DiscoveryRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT discovery_id, project_id, repo, kind, anchor_hash, paths_json,
                    symbol, summary, status, source_run_ulid, created_at_ms, expires_at_ms
             FROM discoveries
             WHERE project_id = ?1 AND status = 'active' AND expires_at_ms > ?2
             ORDER BY created_at_ms DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, now_ms, limit as i64], |row| {
            Ok(DiscoveryRow {
                discovery_id: row.get(0)?,
                project_id: row.get(1)?,
                repo: row.get(2)?,
                kind: row.get(3)?,
                anchor_hash: row.get(4)?,
                paths_json: row.get(5)?,
                symbol: row.get(6)?,
                summary: row.get(7)?,
                status: row.get(8)?,
                source_run_ulid: row.get(9)?,
                created_at_ms: row.get(10)?,
                expires_at_ms: row.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn mark_discovery_stale(&self, discovery_id: &str) -> Result<usize, LedgerError> {
        let changed = self.conn.execute(
            "UPDATE discoveries SET status = 'stale' WHERE discovery_id = ?1",
            params![discovery_id],
        )?;
        if changed > 0 {
            self.bump_ui_change();
        }
        Ok(changed)
    }

    pub fn record_ci_health(&self, row: &CiHealthRow) -> Result<i64, LedgerError> {
        self.conn.execute(
            "INSERT INTO ci_health (
                project_id, repo, step_name, event_kind, duration_ms,
                failure_sig_hash, fault_code, run_ulid, recorded_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.project_id,
                row.repo,
                row.step_name,
                row.event_kind,
                row.duration_ms,
                row.failure_sig_hash,
                row.fault_code,
                row.run_ulid,
                row.recorded_at_ms,
            ],
        )?;
        let sighting_id = self.conn.last_insert_rowid();
        self.bump_ui_change();
        Ok(sighting_id)
    }

    pub fn list_ci_health(
        &self,
        project_id: &str,
        repo: &str,
        limit: usize,
    ) -> Result<Vec<CiHealthRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT sighting_id, project_id, repo, step_name, event_kind, duration_ms,
                    failure_sig_hash, fault_code, run_ulid, recorded_at_ms
             FROM ci_health
             WHERE project_id = ?1 AND repo = ?2
             ORDER BY recorded_at_ms DESC, sighting_id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, repo, limit as i64], |row| {
            Ok(CiHealthRow {
                sighting_id: row.get(0)?,
                project_id: row.get(1)?,
                repo: row.get(2)?,
                step_name: row.get(3)?,
                event_kind: row.get(4)?,
                duration_ms: row.get(5)?,
                failure_sig_hash: row.get(6)?,
                fault_code: row.get(7)?,
                run_ulid: row.get(8)?,
                recorded_at_ms: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_scout_cursor(&self, row: &ScoutCursorRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO scout_cursors
             (project_id, schedule_name, cursor_json, last_run_ulid, last_outcome, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.project_id,
                row.schedule_name,
                row.cursor_json,
                row.last_run_ulid,
                row.last_outcome,
                row.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_scout_cursor(
        &self,
        project_id: &str,
        schedule_name: &str,
    ) -> Result<Option<ScoutCursorRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, schedule_name, cursor_json, last_run_ulid, last_outcome, updated_at_ms
                 FROM scout_cursors WHERE project_id = ?1 AND schedule_name = ?2",
                params![project_id, schedule_name],
                |row| {
                    Ok(ScoutCursorRow {
                        project_id: row.get(0)?,
                        schedule_name: row.get(1)?,
                        cursor_json: row.get(2)?,
                        last_run_ulid: row.get(3)?,
                        last_outcome: row.get(4)?,
                        updated_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn upsert_ticket_dedupe(&self, row: &TicketDedupeRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT INTO ticket_dedupe (
                project_id, source_kind, dedupe_key, issue_number, issue_state,
                evidence_sha256, last_supplemented_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(project_id, source_kind, dedupe_key) DO UPDATE SET
                issue_number = excluded.issue_number,
                issue_state = excluded.issue_state,
                evidence_sha256 = excluded.evidence_sha256,
                last_supplemented_at_ms = excluded.last_supplemented_at_ms",
            params![
                row.project_id,
                row.source_kind,
                row.dedupe_key,
                row.issue_number,
                row.issue_state,
                row.evidence_sha256,
                row.last_supplemented_at_ms,
                row.created_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_ticket_dedupe(
        &self,
        project_id: &str,
        source_kind: &str,
        dedupe_key: &str,
    ) -> Result<Option<TicketDedupeRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, source_kind, dedupe_key, issue_number, issue_state,
                        evidence_sha256, last_supplemented_at_ms, created_at_ms
                 FROM ticket_dedupe
                 WHERE project_id = ?1 AND source_kind = ?2 AND dedupe_key = ?3",
                params![project_id, source_kind, dedupe_key],
                |row| {
                    Ok(TicketDedupeRow {
                        project_id: row.get(0)?,
                        source_kind: row.get(1)?,
                        dedupe_key: row.get(2)?,
                        issue_number: row.get(3)?,
                        issue_state: row.get(4)?,
                        evidence_sha256: row.get(5)?,
                        last_supplemented_at_ms: row.get(6)?,
                        created_at_ms: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Update `issue_state` for any `ticket_dedupe` row matching `(project_id, issue_number)`,
    /// permanently preserving tombstoned `not_planned` closes (`#45` AC 1).
    pub fn update_ticket_dedupe_issue_state_by_number(
        &self,
        project_id: &str,
        issue_number: i64,
        issue_state: &str,
    ) -> Result<usize, LedgerError> {
        let updated = self.conn.execute(
            "UPDATE ticket_dedupe
             SET issue_state = ?3
             WHERE project_id = ?1 AND issue_number = ?2 AND LOWER(issue_state) != 'not_planned'",
            params![project_id, issue_number, issue_state],
        )?;
        Ok(updated)
    }

    /// Record a webhook `delivery_guid`. Returns `Ok(true)` if newly inserted, or `Ok(false)` if already seen.
    pub fn record_webhook_delivery(&self, row: &WebhookDeliveryRow) -> Result<bool, LedgerError> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO webhook_deliveries
             (delivery_guid, owner_app, event_type, repo, received_at_ms, dispatched_workflow_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.delivery_guid,
                row.owner_app,
                row.event_type,
                row.repo,
                row.received_at_ms,
                row.dispatched_workflow_id,
            ],
        )?;
        Ok(inserted > 0)
    }

    /// Return `true` if `delivery_guid` is already recorded in `webhook_deliveries`.
    /// Load the last observed label set for a Forgejo issue so `label_updated` webhooks can
    /// compute exact added/removed trigger-label transitions (`P4H`, ADR-0020).
    pub fn get_forgejo_issue_labels(
        &self,
        provider_id: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<Option<std::collections::BTreeSet<String>>, LedgerError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT labels_json FROM forgejo_issue_labels
             WHERE provider_id = ?1 AND repo = ?2 AND issue_number = ?3",
        )?;
        let raw: Option<String> = stmt
            .query_row(
                params![provider_id, repo.to_ascii_lowercase(), issue_number as i64],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json_str) => {
                let set: std::collections::BTreeSet<String> =
                    serde_json::from_str(&json_str).unwrap_or_default();
                Ok(Some(set))
            }
            None => Ok(None),
        }
    }

    /// Persist the latest observed label set for a Forgejo issue (`P4H`, ADR-0020), guarding
    /// against out-of-order overwrites (`excluded.updated_at_ms >= forgejo_issue_labels.updated_at_ms`).
    pub fn upsert_forgejo_issue_labels(
        &self,
        provider_id: &str,
        repo: &str,
        issue_number: u64,
        labels: &std::collections::BTreeSet<String>,
        updated_at_ms: i64,
    ) -> Result<(), LedgerError> {
        let labels_json = serde_json::to_string(labels).unwrap_or_else(|_| "[]".to_string());
        self.conn.execute(
            "INSERT INTO forgejo_issue_labels (provider_id, repo, issue_number, labels_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(provider_id, repo, issue_number)
             DO UPDATE SET labels_json = excluded.labels_json, updated_at_ms = excluded.updated_at_ms
             WHERE excluded.updated_at_ms >= forgejo_issue_labels.updated_at_ms",
            params![
                provider_id,
                repo.to_ascii_lowercase(),
                issue_number as i64,
                labels_json,
                updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn has_webhook_delivery(&self, delivery_guid: &str) -> Result<bool, LedgerError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM webhook_deliveries WHERE delivery_guid = ?1",
                params![delivery_guid],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Delete a specific `delivery_guid` row (used to release a claim if workflow dispatch fails).
    pub fn delete_webhook_delivery(&self, delivery_guid: &str) -> Result<usize, LedgerError> {
        let deleted = self.conn.execute(
            "DELETE FROM webhook_deliveries WHERE delivery_guid = ?1",
            params![delivery_guid],
        )?;
        Ok(deleted)
    }

    /// Delete webhook delivery deduplication rows older than `cutoff_ms` (`7d` TTL).
    pub fn prune_webhook_deliveries(&self, cutoff_ms: i64) -> Result<usize, LedgerError> {
        let deleted = self.conn.execute(
            "DELETE FROM webhook_deliveries WHERE received_at_ms < ?1",
            params![cutoff_ms],
        )?;
        Ok(deleted)
    }

    pub fn upsert_project_rollup(&self, row: &ProjectRollupRow) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO project_rollups (
                project_id, merged_delivery_prs, retro_watermark_pr_count,
                last_post_merge_break_at_ms, last_human_revert_at_ms, rolling_outcomes_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.project_id,
                row.merged_delivery_prs,
                row.retro_watermark_pr_count,
                row.last_post_merge_break_at_ms,
                row.last_human_revert_at_ms,
                row.rolling_outcomes_json,
            ],
        )?;
        Ok(())
    }

    pub fn get_project_rollup(
        &self,
        project_id: &str,
    ) -> Result<Option<ProjectRollupRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, merged_delivery_prs, retro_watermark_pr_count,
                        last_post_merge_break_at_ms, last_human_revert_at_ms, rolling_outcomes_json
                 FROM project_rollups WHERE project_id = ?1",
                params![project_id],
                |row| {
                    Ok(ProjectRollupRow {
                        project_id: row.get(0)?,
                        merged_delivery_prs: row.get(1)?,
                        retro_watermark_pr_count: row.get(2)?,
                        last_post_merge_break_at_ms: row.get(3)?,
                        last_human_revert_at_ms: row.get(4)?,
                        rolling_outcomes_json: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    // --- Schema v2: Upstream Release Watchers (Spec §2.2, ADR-0016) ---

    /// Retrieve the persisted cursor for `(project_id, repo, schedule_name)`.
    pub fn get_upstream_watch_cursor(
        &self,
        project_id: &str,
        repo: &str,
        schedule_name: &str,
    ) -> Result<Option<UpstreamWatchCursorRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, repo, schedule_name, source_fingerprint,
                        baseline_release_id, last_seen_version, last_assessed_version,
                        etag, last_modified, last_checked_at_ms, last_success_at_ms,
                        consecutive_errors, backoff_until_ms, updated_at_ms
                 FROM upstream_watch_cursors
                 WHERE project_id = ?1 AND repo = ?2 AND schedule_name = ?3",
                params![project_id, repo, schedule_name],
                row_to_upstream_cursor,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Upsert an `upstream_watch_cursors` row directly.
    pub fn upsert_upstream_watch_cursor(
        &self,
        row: &UpstreamWatchCursorRow,
    ) -> Result<(), LedgerError> {
        upsert_upstream_cursor_conn(&self.conn, row)?;
        Ok(())
    }

    /// Atomically update `upstream_watch_cursors` and optionally insert/coalesce a pending
    /// `upstream_watch_assessments` row in the same SQLite `IMMEDIATE` transaction (Spec §2.2).
    ///
    /// Returns `true` when an assessment row was inserted or coalesced.
    pub fn record_upstream_observation_tx(
        &self,
        cursor: &UpstreamWatchCursorRow,
        assessment: Option<&UpstreamWatchAssessmentRow>,
    ) -> Result<bool, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        upsert_upstream_cursor_conn(&self.conn, cursor)?;
        let mut wrote_assessment = false;
        if let Some(asm) = assessment {
            let changed = self.conn.execute(
                "INSERT INTO upstream_watch_assessments (
                    assessment_id, project_id, repo, schedule_name, source_fingerprint,
                    release_identity, observed_version, covered_releases_json,
                    evidence_sha256, evidence_path, base_sha, status, run_ulid,
                    verdict_json, issue_number, attempts, updated_at_ms
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17
                )
                ON CONFLICT(project_id, repo, schedule_name, source_fingerprint, release_identity)
                DO UPDATE SET
                    observed_version = excluded.observed_version,
                    covered_releases_json = excluded.covered_releases_json,
                    evidence_sha256 = excluded.evidence_sha256,
                    evidence_path = COALESCE(excluded.evidence_path, upstream_watch_assessments.evidence_path),
                    updated_at_ms = excluded.updated_at_ms
                WHERE upstream_watch_assessments.status IN ('pending', 'retryable')",
                params![
                    asm.assessment_id,
                    asm.project_id,
                    asm.repo,
                    asm.schedule_name,
                    asm.source_fingerprint,
                    asm.release_identity,
                    asm.observed_version,
                    asm.covered_releases_json,
                    asm.evidence_sha256,
                    asm.evidence_path,
                    asm.base_sha,
                    asm.status,
                    asm.run_ulid,
                    asm.verdict_json,
                    asm.issue_number,
                    asm.attempts,
                    asm.updated_at_ms,
                ],
            )?;
            wrote_assessment = changed > 0;
        }
        tx.commit()?;
        Ok(wrote_assessment)
    }

    /// Retrieve one `upstream_watch_assessments` row by `assessment_id`.
    pub fn get_upstream_watch_assessment(
        &self,
        assessment_id: &str,
    ) -> Result<Option<UpstreamWatchAssessmentRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT assessment_id, project_id, repo, schedule_name, source_fingerprint,
                        release_identity, observed_version, covered_releases_json,
                        evidence_sha256, evidence_path, base_sha, status, run_ulid,
                        verdict_json, issue_number, attempts, updated_at_ms
                 FROM upstream_watch_assessments
                 WHERE assessment_id = ?1",
                params![assessment_id],
                row_to_upstream_assessment,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Query the next drainable assessment for `(project_id, repo, schedule_name)` (even on HTTP 304).
    ///
    /// Prioritizes unpublished `'assessed'` / `'publishing'` rows ahead of `'pending'` / `'retryable'`
    /// so crashed GitHub publications resume directly without running a second LLM assessment.
    pub fn find_drainable_upstream_assessment(
        &self,
        project_id: &str,
        repo: &str,
        schedule_name: &str,
    ) -> Result<Option<UpstreamWatchAssessmentRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT assessment_id, project_id, repo, schedule_name, source_fingerprint,
                        release_identity, observed_version, covered_releases_json,
                        evidence_sha256, evidence_path, base_sha, status, run_ulid,
                        verdict_json, issue_number, attempts, updated_at_ms
                 FROM upstream_watch_assessments
                 WHERE project_id = ?1 AND repo = ?2 AND schedule_name = ?3
                   AND status IN ('assessed', 'publishing', 'pending', 'retryable')
                 ORDER BY
                     CASE status
                         WHEN 'publishing' THEN 0
                         WHEN 'assessed' THEN 1
                         WHEN 'retryable' THEN 2
                         ELSE 3
                     END ASC,
                     updated_at_ms ASC
                 LIMIT 1",
                params![project_id, repo, schedule_name],
                row_to_upstream_assessment,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Transition an `upstream_watch_assessments` row's status and optional fields.
    #[allow(clippy::too_many_arguments)]
    pub fn update_upstream_assessment_status(
        &self,
        assessment_id: &str,
        status: &str,
        run_ulid: Option<&str>,
        base_sha: Option<&str>,
        verdict_json: Option<&str>,
        issue_number: Option<i64>,
        increment_attempts: bool,
        updated_at_ms: i64,
    ) -> Result<bool, LedgerError> {
        let delta: i64 = i64::from(increment_attempts);
        let changed = self.conn.execute(
            "UPDATE upstream_watch_assessments
             SET status = ?2,
                 run_ulid = COALESCE(?3, run_ulid),
                 base_sha = COALESCE(?4, base_sha),
                 verdict_json = COALESCE(?5, verdict_json),
                 issue_number = COALESCE(?6, issue_number),
                 attempts = attempts + ?7,
                 updated_at_ms = ?8
             WHERE assessment_id = ?1",
            params![
                assessment_id,
                status,
                run_ulid,
                base_sha,
                verdict_json,
                issue_number,
                delta,
                updated_at_ms,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically mark an assessment `'complete'` and advance `upstream_watch_cursors.last_assessed_version`
    /// in a single `IMMEDIATE` transaction (Spec §2.5).
    pub fn complete_upstream_assessment_tx(
        &self,
        assessment_id: &str,
        issue_number: Option<i64>,
        last_assessed_version: &str,
        updated_at_ms: i64,
    ) -> Result<bool, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let Some(existing) = self.get_upstream_watch_assessment(assessment_id)? else {
            return Ok(false);
        };
        let changed = self.conn.execute(
            "UPDATE upstream_watch_assessments
             SET status = 'complete',
                 issue_number = COALESCE(?2, issue_number),
                 updated_at_ms = ?3
             WHERE assessment_id = ?1",
            params![assessment_id, issue_number, updated_at_ms],
        )?;
        self.conn.execute(
            "UPDATE upstream_watch_cursors
             SET last_assessed_version = ?4,
                 updated_at_ms = ?5
             WHERE project_id = ?1 AND repo = ?2 AND schedule_name = ?3",
            params![
                existing.project_id,
                existing.repo,
                existing.schedule_name,
                last_assessed_version,
                updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Upsert shared upstream provider rate-limit backoff state (`upstream_provider_rate_limits`).
    pub fn upsert_upstream_provider_rate_limit(
        &self,
        row: &UpstreamProviderRateLimitRow,
    ) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT INTO upstream_provider_rate_limits (
                provider, auth_scope, blocked_until_ms, last_status, reason, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(provider, auth_scope) DO UPDATE SET
                blocked_until_ms = MAX(upstream_provider_rate_limits.blocked_until_ms, excluded.blocked_until_ms),
                last_status = excluded.last_status,
                reason = excluded.reason,
                updated_at_ms = excluded.updated_at_ms",
            params![
                row.provider,
                row.auth_scope,
                row.blocked_until_ms,
                row.last_status,
                row.reason,
                row.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Return the active rate-limit backoff row for `(provider, auth_scope)` if `blocked_until_ms > now_ms`.
    pub fn get_active_upstream_provider_rate_limit(
        &self,
        provider: &str,
        auth_scope: &str,
        now_ms: i64,
    ) -> Result<Option<UpstreamProviderRateLimitRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT provider, auth_scope, blocked_until_ms, last_status, reason, updated_at_ms
                 FROM upstream_provider_rate_limits
                 WHERE provider = ?1 AND auth_scope = ?2 AND blocked_until_ms > ?3",
                params![provider, auth_scope, now_ms],
                |row| {
                    Ok(UpstreamProviderRateLimitRow {
                        provider: row.get(0)?,
                        auth_scope: row.get(1)?,
                        blocked_until_ms: row.get(2)?,
                        last_status: row.get(3)?,
                        reason: row.get(4)?,
                        updated_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Atomically reserve 1 daily scheduled-run budget slot in `scheduled_run_reservations`
    /// inside an `IMMEDIATE` transaction (idempotent by `run_id`, Spec §2.2).
    ///
    /// Returns `Ok(true)` if reserved (or already reserved for `run_id`), `Ok(false)` if
    /// `(project_id, day_utc)` has reached `max_per_day`.
    pub fn reserve_scheduled_run_slot(
        &self,
        run_id: &str,
        project_id: &str,
        schedule_name: &str,
        day_utc: &str,
        max_per_day: u32,
        now_ms: i64,
    ) -> Result<bool, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let already: Option<String> = self
            .conn
            .query_row(
                "SELECT run_id FROM scheduled_run_reservations WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        if already.is_some() {
            tx.commit()?;
            return Ok(true);
        }
        let current: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM scheduled_run_reservations
             WHERE project_id = ?1 AND day_utc = ?2",
            params![project_id, day_utc],
            |row| row.get(0),
        )?;
        if current >= i64::from(max_per_day) {
            tx.commit()?;
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO scheduled_run_reservations (
                run_id, project_id, schedule_name, day_utc, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![run_id, project_id, schedule_name, day_utc, now_ms],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Count reserved scheduled runs for `(project_id, day_utc)`.
    pub fn count_scheduled_run_reservations(
        &self,
        project_id: &str,
        day_utc: &str,
    ) -> Result<u32, LedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM scheduled_run_reservations
             WHERE project_id = ?1 AND day_utc = ?2",
            params![project_id, day_utc],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
    }

    // --- Schema v2: Trusted Release Staging Builds & Records (Spec §4.5, ADR-0015) ---

    /// Atomically allocate `next = max(ledger_high_watermark, asc_max_build, floor) + 1`
    /// inside an `IMMEDIATE` transaction and persist with `state = 'allocated'` (Spec §4.5).
    #[allow(clippy::too_many_arguments)]
    pub fn allocate_release_build_number(
        &self,
        project_id: &str,
        asc_app_id: &str,
        marketing_version: &str,
        source_sha: &str,
        candidate_id: &str,
        asc_max_build: Option<i64>,
        floor: i64,
        now_ms: i64,
    ) -> Result<ReleaseStagingBuildRow, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let watermark: Option<i64> = self.conn.query_row(
            "SELECT MAX(build_number) FROM release_staging_builds
             WHERE project_id = ?1 AND asc_app_id = ?2 AND marketing_version = ?3",
            params![project_id, asc_app_id, marketing_version],
            |row| row.get(0),
        )?;
        let base = watermark
            .unwrap_or(0)
            .max(asc_max_build.unwrap_or(0))
            .max(floor);
        let next_build = base.saturating_add(1);
        let row = ReleaseStagingBuildRow {
            project_id: project_id.to_string(),
            asc_app_id: asc_app_id.to_string(),
            marketing_version: marketing_version.to_string(),
            build_number: next_build,
            source_sha: source_sha.to_string(),
            candidate_id: candidate_id.to_string(),
            asc_build_id: None,
            state: "allocated".into(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        self.conn.execute(
            "INSERT INTO release_staging_builds (
                project_id, asc_app_id, marketing_version, build_number,
                source_sha, candidate_id, asc_build_id, state,
                created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                row.project_id,
                row.asc_app_id,
                row.marketing_version,
                row.build_number,
                row.source_sha,
                row.candidate_id,
                row.asc_build_id,
                row.state,
                row.created_at_ms,
                row.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Retrieve one `release_staging_builds` row by primary key.
    pub fn get_release_staging_build(
        &self,
        project_id: &str,
        asc_app_id: &str,
        marketing_version: &str,
        build_number: i64,
    ) -> Result<Option<ReleaseStagingBuildRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, asc_app_id, marketing_version, build_number,
                        source_sha, candidate_id, asc_build_id, state,
                        created_at_ms, updated_at_ms
                 FROM release_staging_builds
                 WHERE project_id = ?1 AND asc_app_id = ?2
                   AND marketing_version = ?3 AND build_number = ?4",
                params![project_id, asc_app_id, marketing_version, build_number],
                row_to_release_staging_build,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Retrieve the most recent `release_staging_builds` row for `candidate_id`.
    pub fn latest_release_staging_build_for_candidate(
        &self,
        candidate_id: &str,
    ) -> Result<Option<ReleaseStagingBuildRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT project_id, asc_app_id, marketing_version, build_number,
                        source_sha, candidate_id, asc_build_id, state,
                        created_at_ms, updated_at_ms
                 FROM release_staging_builds
                 WHERE candidate_id = ?1
                 ORDER BY build_number DESC
                 LIMIT 1",
                params![candidate_id],
                row_to_release_staging_build,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Update the `state` and optional `asc_build_id` of a `release_staging_builds` row.
    #[allow(clippy::too_many_arguments)]
    pub fn update_release_staging_build_state(
        &self,
        project_id: &str,
        asc_app_id: &str,
        marketing_version: &str,
        build_number: i64,
        state: &str,
        asc_build_id: Option<&str>,
        updated_at_ms: i64,
    ) -> Result<bool, LedgerError> {
        let changed = self.conn.execute(
            "UPDATE release_staging_builds
             SET state = ?5,
                 asc_build_id = COALESCE(?6, asc_build_id),
                 updated_at_ms = ?7
             WHERE project_id = ?1 AND asc_app_id = ?2
               AND marketing_version = ?3 AND build_number = ?4",
            params![
                project_id,
                asc_app_id,
                marketing_version,
                build_number,
                state,
                asc_build_id,
                updated_at_ms,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Insert a new immutable-key `release_staging_records` row (`UNIQUE (project_id, version, generation)`).
    pub fn insert_release_staging_record(
        &self,
        row: &ReleaseStagingRecordRow,
    ) -> Result<(), LedgerError> {
        self.conn.execute(
            "INSERT INTO release_staging_records (
                candidate_id, project_id, version, generation, source_sha,
                private_pr_number, private_pr_head_sha, public_pr_number,
                public_head_sha, public_tree_sha, build_number, asc_build_id,
                state, updated_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8,
                ?9, ?10, ?11, ?12,
                ?13, ?14
             )",
            params![
                row.candidate_id,
                row.project_id,
                row.version,
                row.generation,
                row.source_sha,
                row.private_pr_number,
                row.private_pr_head_sha,
                row.public_pr_number,
                row.public_head_sha,
                row.public_tree_sha,
                row.build_number,
                row.asc_build_id,
                row.state,
                row.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Fetch a `release_staging_records` row by `candidate_id`.
    pub fn get_release_staging_record(
        &self,
        candidate_id: &str,
    ) -> Result<Option<ReleaseStagingRecordRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT candidate_id, project_id, version, generation, source_sha,
                        private_pr_number, private_pr_head_sha, public_pr_number,
                        public_head_sha, public_tree_sha, build_number, asc_build_id,
                        state, updated_at_ms
                 FROM release_staging_records
                 WHERE candidate_id = ?1",
                params![candidate_id],
                row_to_release_staging_record,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Fetch the latest generation `release_staging_records` row for `(project_id, version)`.
    pub fn latest_release_staging_record(
        &self,
        project_id: &str,
        version: &str,
    ) -> Result<Option<ReleaseStagingRecordRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT candidate_id, project_id, version, generation, source_sha,
                        private_pr_number, private_pr_head_sha, public_pr_number,
                        public_head_sha, public_tree_sha, build_number, asc_build_id,
                        state, updated_at_ms
                 FROM release_staging_records
                 WHERE project_id = ?1 AND version = ?2
                 ORDER BY generation DESC
                 LIMIT 1",
                params![project_id, version],
                row_to_release_staging_record,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Update mutable fields (`private_pr_*`, `public_*`, `build_number`, `asc_build_id`, `state`, `updated_at_ms`)
    /// on an existing `release_staging_records` row.
    pub fn update_release_staging_record(
        &self,
        row: &ReleaseStagingRecordRow,
    ) -> Result<bool, LedgerError> {
        let changed = self.conn.execute(
            "UPDATE release_staging_records
             SET private_pr_number = ?2,
                 private_pr_head_sha = ?3,
                 public_pr_number = ?4,
                 public_head_sha = ?5,
                 public_tree_sha = ?6,
                 build_number = ?7,
                 asc_build_id = ?8,
                 state = ?9,
                 updated_at_ms = ?10
             WHERE candidate_id = ?1",
            params![
                row.candidate_id,
                row.private_pr_number,
                row.private_pr_head_sha,
                row.public_pr_number,
                row.public_head_sha,
                row.public_tree_sha,
                row.build_number,
                row.asc_build_id,
                row.state,
                row.updated_at_ms,
            ],
        )?;
        Ok(changed > 0)
    }

    // --- ADR-0025 (Fix #66): Project failure-cluster quarantines & self-healing ---

    /// Persist a new active project quarantine idempotently by `(project_id, cluster_key)`.
    /// Returns `Ok(true)` if newly inserted, or `Ok(false)` if an active non-expired quarantine
    /// for the same cluster already exists (in which case affected workitems are unioned).
    pub fn upsert_active_project_quarantine(
        &self,
        row: &ProjectQuarantineRow,
    ) -> Result<bool, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let existing: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT quarantine_id, affected_workitems_json
                   FROM project_quarantines
                  WHERE project_id = ?1
                    AND cluster_key = ?2
                    AND resolved_at_ms IS NULL
                    AND expires_at_ms > ?3
                  ORDER BY quarantined_at_ms DESC
                  LIMIT 1",
                params![row.project_id, row.cluster_key, row.quarantined_at_ms],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((existing_id, existing_json)) = existing {
            let mut merged: std::collections::BTreeSet<String> =
                serde_json::from_str::<Vec<String>>(&existing_json)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
            for wi in &row.affected_workitems {
                merged.insert(wi.clone());
            }
            let merged_vec: Vec<String> = merged.into_iter().collect();
            let merged_json = serde_json::to_string(&merged_vec).unwrap_or_else(|_| "[]".into());
            self.conn.execute(
                "UPDATE project_quarantines
                    SET affected_workitems_json = ?2,
                        repair_issue_number = COALESCE(repair_issue_number, ?3),
                        expires_at_ms = MAX(expires_at_ms, ?4)
                  WHERE quarantine_id = ?1",
                params![
                    existing_id,
                    merged_json,
                    row.repair_issue_number.map(|n| n as i64),
                    row.expires_at_ms,
                ],
            )?;
            tx.commit()?;
            return Ok(false);
        }

        let affected_json =
            serde_json::to_string(&row.affected_workitems).unwrap_or_else(|_| "[]".into());
        self.conn.execute(
            "INSERT INTO project_quarantines (
                quarantine_id, project_id, cluster_key, fault_code, action_kind, summary,
                repair_issue_number, affected_workitems_json,
                quarantined_at_ms, expires_at_ms, resolved_at_ms, resolution_detail
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                row.quarantine_id,
                row.project_id,
                row.cluster_key,
                row.fault_code,
                row.action_kind,
                row.summary,
                row.repair_issue_number.map(|n| n as i64),
                affected_json,
                row.quarantined_at_ms,
                row.expires_at_ms,
                row.resolved_at_ms,
                row.resolution_detail,
            ],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(true)
    }

    /// Return the newest active (unresolved and non-expired) quarantine for `project_id`.
    pub fn active_project_quarantine(
        &self,
        project_id: &str,
        now_ms: i64,
    ) -> Result<Option<ProjectQuarantineRow>, LedgerError> {
        let row = self
            .conn
            .query_row(
                "SELECT quarantine_id, project_id, cluster_key, fault_code, action_kind, summary,
                        repair_issue_number, affected_workitems_json,
                        quarantined_at_ms, expires_at_ms, resolved_at_ms, resolution_detail
                   FROM project_quarantines
                  WHERE project_id = ?1
                    AND resolved_at_ms IS NULL
                    AND expires_at_ms > ?2
                  ORDER BY quarantined_at_ms DESC
                  LIMIT 1",
                params![project_id, now_ms],
                row_to_project_quarantine,
            )
            .optional()?;
        Ok(row)
    }

    /// Record a WorkItem ID that parked due to `quarantine_id` so resolving the quarantine wakes it.
    pub fn record_quarantine_parked_workitem(
        &self,
        quarantine_id: &str,
        workitem_id: &str,
    ) -> Result<(), LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let existing_json: Option<String> = self
            .conn
            .query_row(
                "SELECT affected_workitems_json FROM project_quarantines WHERE quarantine_id = ?1",
                params![quarantine_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(json) = existing_json {
            let mut set: std::collections::BTreeSet<String> =
                serde_json::from_str::<Vec<String>>(&json)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
            if set.insert(workitem_id.to_string()) {
                let updated: Vec<String> = set.into_iter().collect();
                let updated_json = serde_json::to_string(&updated).unwrap_or_else(|_| "[]".into());
                self.conn.execute(
                    "UPDATE project_quarantines SET affected_workitems_json = ?2 WHERE quarantine_id = ?1",
                    params![quarantine_id, updated_json],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Resolve an active quarantine tied to `repair_issue_number` (when the self-heal PR merges or
    /// its issue closes as completed) and return the resolved row (including parked workitems).
    pub fn resolve_project_quarantine_by_repair_issue(
        &self,
        project_id: &str,
        repair_issue_number: u64,
        now_ms: i64,
        detail: &str,
    ) -> Result<Option<ProjectQuarantineRow>, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let found = self
            .conn
            .query_row(
                "SELECT quarantine_id, project_id, cluster_key, fault_code, action_kind, summary,
                        repair_issue_number, affected_workitems_json,
                        quarantined_at_ms, expires_at_ms, resolved_at_ms, resolution_detail
                   FROM project_quarantines
                  WHERE project_id = ?1
                    AND repair_issue_number = ?2
                    AND resolved_at_ms IS NULL
                  ORDER BY quarantined_at_ms DESC
                  LIMIT 1",
                params![project_id, repair_issue_number as i64],
                row_to_project_quarantine,
            )
            .optional()?;
        let Some(mut row) = found else {
            tx.commit()?;
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE project_quarantines
                SET resolved_at_ms = ?2, resolution_detail = ?3
              WHERE quarantine_id = ?1",
            params![row.quarantine_id, now_ms, detail],
        )?;
        row.resolved_at_ms = Some(now_ms);
        row.resolution_detail = Some(detail.to_string());
        tx.commit()?;
        self.bump_ui_change();
        Ok(Some(row))
    }

    /// Resolve (if still unresolved) a quarantine tied to `repair_issue_number` AND atomically
    /// claim its parked `affected_workitems` list once (clearing `affected_workitems_json` to
    /// `[]`) so both `ExecuteAutonomousMerge` (immediate unpark) and `issues.closed` (Temporal
    /// wakeup) cooperate with zero race conditions and zero duplicate wakeups.
    pub fn resolve_and_take_quarantine_wakeups_by_repair_issue(
        &self,
        project_id: &str,
        repair_issue_number: u64,
        now_ms: i64,
        detail: &str,
    ) -> Result<Option<ProjectQuarantineRow>, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let found = self
            .conn
            .query_row(
                "SELECT quarantine_id, project_id, cluster_key, fault_code, action_kind, summary,
                        repair_issue_number, affected_workitems_json,
                        quarantined_at_ms, expires_at_ms, resolved_at_ms, resolution_detail
                   FROM project_quarantines
                  WHERE project_id = ?1
                    AND repair_issue_number = ?2
                    AND (resolved_at_ms IS NULL OR affected_workitems_json != '[]')
                  ORDER BY quarantined_at_ms DESC
                  LIMIT 1",
                params![project_id, repair_issue_number as i64],
                row_to_project_quarantine,
            )
            .optional()?;
        let Some(mut row) = found else {
            tx.commit()?;
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE project_quarantines
                SET resolved_at_ms = COALESCE(resolved_at_ms, ?2),
                    resolution_detail = COALESCE(resolution_detail, ?3),
                    affected_workitems_json = '[]'
              WHERE quarantine_id = ?1",
            params![row.quarantine_id, now_ms, detail],
        )?;
        if row.resolved_at_ms.is_none() {
            row.resolved_at_ms = Some(now_ms);
            row.resolution_detail = Some(detail.to_string());
        }
        tx.commit()?;
        self.bump_ui_change();
        Ok(Some(row))
    }

    /// Resolve all active quarantines for `project_id` (e.g. after deterministic host recovery).
    pub fn resolve_active_project_quarantines(
        &self,
        project_id: &str,
        now_ms: i64,
        detail: &str,
    ) -> Result<Vec<ProjectQuarantineRow>, LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let mut stmt = self.conn.prepare(
            "SELECT quarantine_id, project_id, cluster_key, fault_code, action_kind, summary,
                    repair_issue_number, affected_workitems_json,
                    quarantined_at_ms, expires_at_ms, resolved_at_ms, resolution_detail
               FROM project_quarantines
              WHERE project_id = ?1 AND resolved_at_ms IS NULL",
        )?;
        let mut rows: Vec<ProjectQuarantineRow> = stmt
            .query_map(params![project_id], row_to_project_quarantine)?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for row in &mut rows {
            self.conn.execute(
                "UPDATE project_quarantines
                    SET resolved_at_ms = ?2, resolution_detail = ?3
                  WHERE quarantine_id = ?1",
                params![row.quarantine_id, now_ms, detail],
            )?;
            row.resolved_at_ms = Some(now_ms);
            row.resolution_detail = Some(detail.to_string());
        }
        tx.commit()?;
        if !rows.is_empty() {
            self.bump_ui_change();
        }
        Ok(rows)
    }

    /// Query recent failed runs for `project_id` since `since_ms` for failure-cluster evaluation.
    pub fn query_recent_project_failures(
        &self,
        project_id: &str,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<tsf_policy::self_healing::RecentProjectFailure>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT r.workitem_id, r.run_ulid, r.fault_code, r.failure_sig_hash,
                    COALESCE(f.summary_text, ''), COALESCE(r.finished_at_ms, r.started_at_ms)
               FROM runs r
               LEFT JOIN runs_fts f ON f.run_ulid = r.run_ulid
              WHERE r.project_id = ?1
                AND r.fault_code IS NOT NULL
                AND COALESCE(r.finished_at_ms, r.started_at_ms) >= ?2
              ORDER BY COALESCE(r.finished_at_ms, r.started_at_ms) DESC
              LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![project_id, since_ms, limit as i64], |r| {
                let workitem_id: String = r.get(0)?;
                let run_ulid: String = r.get(1)?;
                let raw_fault: String = r.get(2)?;
                let sig: Option<String> = r.get(3)?;
                let summary: String = r.get(4)?;
                let finished_at_ms: i64 = r.get(5)?;
                Ok((workitem_id, run_ulid, raw_fault, sig, summary, finished_at_ms))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (workitem_id, run_ulid, raw_fault, failure_sig_hash, summary, finished_at_ms) in rows {
            if let Ok(fault_code) = raw_fault.parse::<tsf_policy::fault::FaultCode>() {
                out.push(tsf_policy::self_healing::RecentProjectFailure {
                    workitem_id,
                    run_ulid,
                    fault_code,
                    failure_sig_hash,
                    failing_step: None,
                    summary,
                    finished_at_ms,
                });
            }
        }
        Ok(out)
    }

    // --- ADR-0026 (Fix #67): Generic library/SDK releases audit trail ---

    pub fn upsert_library_release(&self, row: &LibraryReleaseRow) -> Result<(), LedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let artifacts_json =
            serde_json::to_string(&row.artifacts).unwrap_or_else(|_| "[]".into());
        self.conn.execute(
            "INSERT INTO library_releases (
                release_id, project_id, repo, tag_name, version, target_sha, status,
                release_url, artifacts_json, rationale, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(release_id) DO UPDATE SET
                status = excluded.status,
                release_url = COALESCE(excluded.release_url, release_url),
                artifacts_json = excluded.artifacts_json,
                rationale = excluded.rationale,
                updated_at_ms = excluded.updated_at_ms",
            params![
                row.release_id,
                row.project_id,
                row.repo,
                row.tag_name,
                row.version,
                row.target_sha,
                row.status,
                row.release_url,
                artifacts_json,
                row.rationale,
                row.created_at_ms,
                row.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(())
    }

    pub fn list_library_releases(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<LibraryReleaseRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT release_id, project_id, repo, tag_name, version, target_sha, status,
                    release_url, artifacts_json, rationale, created_at_ms, updated_at_ms
               FROM library_releases
              WHERE project_id = ?1
              ORDER BY created_at_ms DESC
              LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![project_id, limit as i64], |r| {
                let artifacts_json: String = r.get(8)?;
                let artifacts: Vec<String> =
                    serde_json::from_str(&artifacts_json).unwrap_or_default();
                Ok(LibraryReleaseRow {
                    release_id: r.get(0)?,
                    project_id: r.get(1)?,
                    repo: r.get(2)?,
                    tag_name: r.get(3)?,
                    version: r.get(4)?,
                    target_sha: r.get(5)?,
                    status: r.get(6)?,
                    release_url: r.get(7)?,
                    artifacts,
                    rationale: r.get(9)?,
                    created_at_ms: r.get(10)?,
                    updated_at_ms: r.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Durable library/SDK release execution record in `runs-ledger.db` (ADR-0026).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryReleaseRow {
    pub release_id: String,
    pub project_id: String,
    pub repo: String,
    pub tag_name: String,
    pub version: String,
    pub target_sha: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    pub rationale: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Durable project failure-cluster quarantine record persisted in `runs-ledger.db` (ADR-0025).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectQuarantineRow {
    pub quarantine_id: String,
    pub project_id: String,
    pub cluster_key: String,
    pub fault_code: String,
    pub action_kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_issue_number: Option<u64>,
    #[serde(default)]
    pub affected_workitems: Vec<String>,
    pub quarantined_at_ms: i64,
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_detail: Option<String>,
}

fn row_to_project_quarantine(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ProjectQuarantineRow> {
    let repair_num: Option<i64> = row.get(6)?;
    let affected_json: String = row.get(7)?;
    let affected_workitems: Vec<String> =
        serde_json::from_str(&affected_json).unwrap_or_default();
    Ok(ProjectQuarantineRow {
        quarantine_id: row.get(0)?,
        project_id: row.get(1)?,
        cluster_key: row.get(2)?,
        fault_code: row.get(3)?,
        action_kind: row.get(4)?,
        summary: row.get(5)?,
        repair_issue_number: repair_num.and_then(|n| u64::try_from(n).ok()),
        affected_workitems,
        quarantined_at_ms: row.get(8)?,
        expires_at_ms: row.get(9)?,
        resolved_at_ms: row.get(10)?,
        resolution_detail: row.get(11)?,
    })
}

pub(crate) struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    pub(crate) fn begin(conn: &'a Connection) -> Result<Self, LedgerError> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    pub(crate) fn commit(mut self) -> Result<(), LedgerError> {
        self.conn.execute_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

fn upsert_upstream_cursor_conn(
    conn: &Connection,
    row: &UpstreamWatchCursorRow,
) -> Result<(), LedgerError> {
    conn.execute(
        "INSERT INTO upstream_watch_cursors (
            project_id, repo, schedule_name, source_fingerprint,
            baseline_release_id, last_seen_version, last_assessed_version,
            etag, last_modified, last_checked_at_ms, last_success_at_ms,
            consecutive_errors, backoff_until_ms, updated_at_ms
         ) VALUES (
            ?1, ?2, ?3, ?4,
            ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14
         )
         ON CONFLICT(project_id, repo, schedule_name) DO UPDATE SET
            source_fingerprint = excluded.source_fingerprint,
            baseline_release_id = excluded.baseline_release_id,
            last_seen_version = excluded.last_seen_version,
            last_assessed_version = excluded.last_assessed_version,
            etag = excluded.etag,
            last_modified = excluded.last_modified,
            last_checked_at_ms = excluded.last_checked_at_ms,
            last_success_at_ms = excluded.last_success_at_ms,
            consecutive_errors = excluded.consecutive_errors,
            backoff_until_ms = excluded.backoff_until_ms,
            updated_at_ms = excluded.updated_at_ms",
        params![
            row.project_id,
            row.repo,
            row.schedule_name,
            row.source_fingerprint,
            row.baseline_release_id,
            row.last_seen_version,
            row.last_assessed_version,
            row.etag,
            row.last_modified,
            row.last_checked_at_ms,
            row.last_success_at_ms,
            row.consecutive_errors,
            row.backoff_until_ms,
            row.updated_at_ms,
        ],
    )?;
    Ok(())
}

fn row_to_upstream_cursor(row: &rusqlite::Row<'_>) -> rusqlite::Result<UpstreamWatchCursorRow> {
    Ok(UpstreamWatchCursorRow {
        project_id: row.get(0)?,
        repo: row.get(1)?,
        schedule_name: row.get(2)?,
        source_fingerprint: row.get(3)?,
        baseline_release_id: row.get(4)?,
        last_seen_version: row.get(5)?,
        last_assessed_version: row.get(6)?,
        etag: row.get(7)?,
        last_modified: row.get(8)?,
        last_checked_at_ms: row.get(9)?,
        last_success_at_ms: row.get(10)?,
        consecutive_errors: row.get(11)?,
        backoff_until_ms: row.get(12)?,
        updated_at_ms: row.get(13)?,
    })
}

fn row_to_upstream_assessment(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<UpstreamWatchAssessmentRow> {
    Ok(UpstreamWatchAssessmentRow {
        assessment_id: row.get(0)?,
        project_id: row.get(1)?,
        repo: row.get(2)?,
        schedule_name: row.get(3)?,
        source_fingerprint: row.get(4)?,
        release_identity: row.get(5)?,
        observed_version: row.get(6)?,
        covered_releases_json: row.get(7)?,
        evidence_sha256: row.get(8)?,
        evidence_path: row.get(9)?,
        base_sha: row.get(10)?,
        status: row.get(11)?,
        run_ulid: row.get(12)?,
        verdict_json: row.get(13)?,
        issue_number: row.get(14)?,
        attempts: row.get(15)?,
        updated_at_ms: row.get(16)?,
    })
}

fn row_to_release_staging_build(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ReleaseStagingBuildRow> {
    Ok(ReleaseStagingBuildRow {
        project_id: row.get(0)?,
        asc_app_id: row.get(1)?,
        marketing_version: row.get(2)?,
        build_number: row.get(3)?,
        source_sha: row.get(4)?,
        candidate_id: row.get(5)?,
        asc_build_id: row.get(6)?,
        state: row.get(7)?,
        created_at_ms: row.get(8)?,
        updated_at_ms: row.get(9)?,
    })
}

fn row_to_release_staging_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ReleaseStagingRecordRow> {
    Ok(ReleaseStagingRecordRow {
        candidate_id: row.get(0)?,
        project_id: row.get(1)?,
        version: row.get(2)?,
        generation: row.get(3)?,
        source_sha: row.get(4)?,
        private_pr_number: row.get(5)?,
        private_pr_head_sha: row.get(6)?,
        public_pr_number: row.get(7)?,
        public_head_sha: row.get(8)?,
        public_tree_sha: row.get(9)?,
        build_number: row.get(10)?,
        asc_build_id: row.get(11)?,
        state: row.get(12)?,
        updated_at_ms: row.get(13)?,
    })
}

/// Truncate an FTS entry cleanly on UTF-8 boundaries so the sum of its text columns
/// never exceeds `max_bytes` (`64 KiB`).
fn cap_fts_entry(entry: &RunFtsEntry, max_bytes: usize) -> RunFtsEntry {
    let mut remaining = max_bytes;
    let mut take = |s: &str, limit: usize| -> String {
        let cap = limit.min(remaining);
        let end = s.floor_char_boundary(cap.min(s.len()));
        remaining = remaining.saturating_sub(end);
        s[..end].to_string()
    };

    // Prioritize summary, findings, and tool signatures before filling remaining budget with check_excerpt.
    let summary_text = take(&entry.summary_text, max_bytes / 4);
    let findings_text = take(&entry.findings_text, max_bytes / 4);
    let tool_signatures = take(&entry.tool_signatures, max_bytes / 8);
    let check_excerpt = take(&entry.check_excerpt, max_bytes);

    RunFtsEntry {
        summary_text,
        findings_text,
        check_excerpt,
        tool_signatures,
    }
}

const RUN_SELECT_COLS: &str = "
    run_ulid, workitem_id, project_id, repo, task, tier, runner_pool,
    harness, model, effort, epoch_id, base_sha, head_sha,
    failure_bucket, fault_code, failure_sig_hash, duration_ms, turns,
    input_tokens, output_tokens, cache_read_tokens, thinking_tokens,
    landed_at_ms, archive_pruned_stage, started_at_ms, finished_at_ms
";

const RUN_SELECT_COLS_PREFIXED: &str = "
    r.run_ulid, r.workitem_id, r.project_id, r.repo, r.task, r.tier, r.runner_pool,
    r.harness, r.model, r.effort, r.epoch_id, r.base_sha, r.head_sha,
    r.failure_bucket, r.fault_code, r.failure_sig_hash, r.duration_ms, r.turns,
    r.input_tokens, r.output_tokens, r.cache_read_tokens, r.thinking_tokens,
    r.landed_at_ms, r.archive_pruned_stage, r.started_at_ms, r.finished_at_ms
";

fn row_to_run_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    Ok(RunRecord {
        run_ulid: row.get(0)?,
        workitem_id: row.get(1)?,
        project_id: row.get(2)?,
        repo: row.get(3)?,
        task: row.get(4)?,
        tier: row.get(5)?,
        runner_pool: row.get(6)?,
        harness: row.get(7)?,
        model: row.get(8)?,
        effort: row.get(9)?,
        epoch_id: row.get(10)?,
        base_sha: row.get(11)?,
        head_sha: row.get(12)?,
        failure_bucket: row.get(13)?,
        fault_code: row.get(14)?,
        failure_sig_hash: row.get(15)?,
        duration_ms: row.get(16)?,
        turns: row.get(17)?,
        input_tokens: row.get(18)?,
        output_tokens: row.get(19)?,
        cache_read_tokens: row.get(20)?,
        thinking_tokens: row.get(21)?,
        landed_at_ms: row.get(22)?,
        archive_pruned_stage: row.get(23)?,
        started_at_ms: row.get(24)?,
        finished_at_ms: row.get(25)?,
    })
}

pub(crate) fn row_to_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        cursor_id: row.get(0)?,
        project_id: row.get(1)?,
        channel_path: row.get(2)?,
        thread_id: row.get(3)?,
        workitem_id: row.get(4)?,
        run_ulid: row.get(5)?,
        block_schema: row.get(6)?,
        actionable: row.get::<_, i64>(7)? != 0,
        prompt_rev: row.get(8)?,
        issue_body_sha256: row.get(9)?,
        payload_json: row.get(10)?,
        created_at_ms: row.get(11)?,
    })
}

const SCHEMA_V1_SQL: &str = "
CREATE TABLE IF NOT EXISTS runs (
    run_ulid TEXT PRIMARY KEY,
    workitem_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    task TEXT NOT NULL,
    tier TEXT NOT NULL,
    runner_pool TEXT NOT NULL,
    harness TEXT,
    model TEXT,
    effort TEXT,
    epoch_id INTEGER NOT NULL DEFAULT 1,
    base_sha TEXT,
    head_sha TEXT,
    failure_bucket TEXT,
    fault_code TEXT,
    failure_sig_hash TEXT,
    duration_ms INTEGER,
    turns INTEGER,
    input_tokens INTEGER,
    output_tokens INTEGER,
    cache_read_tokens INTEGER,
    thinking_tokens INTEGER,
    landed_at_ms INTEGER,
    archive_pruned_stage INTEGER NOT NULL DEFAULT 0,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_runs_project_started ON runs(project_id, started_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_runs_workitem_started ON runs(workitem_id, started_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_runs_fault_code ON runs(fault_code);

CREATE VIRTUAL TABLE IF NOT EXISTS runs_fts USING fts5(
    run_ulid UNINDEXED,
    project_id,
    repo,
    task,
    summary_text,
    findings_text,
    check_excerpt,
    tool_signatures
);

CREATE TABLE IF NOT EXISTS quota_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    captured_at_ms INTEGER NOT NULL,
    pool TEXT NOT NULL,
    remaining_fraction REAL NOT NULL,
    resets_at_ms INTEGER,
    source_run_ulid TEXT
);
CREATE INDEX IF NOT EXISTS idx_quota_snapshots_pool_time ON quota_snapshots(pool, captured_at_ms DESC);

CREATE TABLE IF NOT EXISTS base_check_cache (
    repo TEXT NOT NULL,
    base_sha TEXT NOT NULL,
    check_config_sha TEXT NOT NULL,
    passed INTEGER NOT NULL,
    failing_step TEXT,
    failure_sig_hash TEXT,
    run_ulid TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    platform_fingerprint TEXT,
    PRIMARY KEY (repo, base_sha, check_config_sha)
);

CREATE TABLE IF NOT EXISTS executed_test_count_cache (
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    checks_hash TEXT NOT NULL,
    executed_tests INTEGER NOT NULL,
    run_ulid TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo, sha, checks_hash)
);

CREATE TABLE IF NOT EXISTS climb_score_cache (
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    climb_name TEXT NOT NULL,
    check_config_sha TEXT NOT NULL,
    median_score REAL NOT NULL,
    samples_json TEXT NOT NULL,
    unit TEXT NOT NULL,
    run_ulid TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo, sha, climb_name, check_config_sha)
);

CREATE TABLE IF NOT EXISTS events (
    cursor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    channel_path TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    workitem_id TEXT,
    run_ulid TEXT,
    block_schema TEXT NOT NULL,
    actionable INTEGER NOT NULL DEFAULT 0,
    prompt_rev INTEGER,
    issue_body_sha256 TEXT,
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_project_cursor ON events(project_id, cursor_id);
CREATE INDEX IF NOT EXISTS idx_events_thread_cursor ON events(thread_id, cursor_id);
CREATE INDEX IF NOT EXISTS idx_events_run_ulid ON events(run_ulid);

CREATE TABLE IF NOT EXISTS ui_inbox_state (
    thread_id TEXT PRIMARY KEY,
    unread_from_cursor INTEGER NOT NULL,
    is_unread INTEGER NOT NULL,
    snoozed_until_ms INTEGER,
    last_reply_cursor INTEGER,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS discoveries (
    discovery_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    kind TEXT NOT NULL,
    anchor_hash TEXT NOT NULL,
    paths_json TEXT NOT NULL,
    symbol TEXT,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    source_run_ulid TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    UNIQUE (project_id, kind, anchor_hash)
);
CREATE INDEX IF NOT EXISTS idx_discoveries_active ON discoveries(project_id, status, expires_at_ms);

CREATE TABLE IF NOT EXISTS ci_health (
    sighting_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    step_name TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    failure_sig_hash TEXT,
    fault_code TEXT,
    run_ulid TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ci_health_project_repo ON ci_health(project_id, repo, recorded_at_ms DESC);

CREATE TABLE IF NOT EXISTS scout_cursors (
    project_id TEXT NOT NULL,
    schedule_name TEXT NOT NULL,
    cursor_json TEXT NOT NULL,
    last_run_ulid TEXT,
    last_outcome TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (project_id, schedule_name)
);

CREATE TABLE IF NOT EXISTS ticket_dedupe (
    project_id TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    issue_number INTEGER NOT NULL,
    issue_state TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    last_supplemented_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (project_id, source_kind, dedupe_key)
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    delivery_guid TEXT PRIMARY KEY,
    owner_app TEXT NOT NULL,
    event_type TEXT NOT NULL,
    repo TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    dispatched_workflow_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_received ON webhook_deliveries(received_at_ms);

CREATE TABLE IF NOT EXISTS project_rollups (
    project_id TEXT PRIMARY KEY,
    merged_delivery_prs INTEGER NOT NULL DEFAULT 0,
    retro_watermark_pr_count INTEGER NOT NULL DEFAULT 0,
    last_post_merge_break_at_ms INTEGER,
    last_human_revert_at_ms INTEGER,
    rolling_outcomes_json TEXT NOT NULL DEFAULT '[]'
);
";

const SCHEMA_V2_SQL: &str = "
CREATE TABLE IF NOT EXISTS upstream_watch_cursors (
    project_id           TEXT NOT NULL,
    repo                 TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    source_fingerprint   TEXT NOT NULL,
    baseline_release_id  TEXT,
    last_seen_version    TEXT,
    last_assessed_version TEXT,
    etag                 TEXT,
    last_modified        TEXT,
    last_checked_at_ms   INTEGER,
    last_success_at_ms   INTEGER,
    consecutive_errors   INTEGER NOT NULL DEFAULT 0,
    backoff_until_ms     INTEGER,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (project_id, repo, schedule_name)
);

CREATE TABLE IF NOT EXISTS upstream_watch_assessments (
    assessment_id        TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    repo                 TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    source_fingerprint   TEXT NOT NULL,
    release_identity     TEXT NOT NULL,
    observed_version     TEXT NOT NULL,
    covered_releases_json TEXT NOT NULL,
    evidence_sha256      TEXT NOT NULL,
    evidence_path        TEXT,
    base_sha             TEXT,
    status               TEXT NOT NULL CHECK (status IN (
                             'pending','assessing','retryable',
                             'assessed','publishing','complete','failed'
                         )),
    run_ulid             TEXT,
    verdict_json         TEXT,
    issue_number         INTEGER,
    attempts             INTEGER NOT NULL DEFAULT 0,
    updated_at_ms        INTEGER NOT NULL,
    UNIQUE (project_id, repo, schedule_name, source_fingerprint, release_identity)
);

CREATE INDEX IF NOT EXISTS idx_upstream_assessments_drain
    ON upstream_watch_assessments (project_id, repo, schedule_name, status, updated_at_ms);

CREATE TABLE IF NOT EXISTS upstream_provider_rate_limits (
    provider             TEXT NOT NULL,
    auth_scope           TEXT NOT NULL,
    blocked_until_ms     INTEGER NOT NULL,
    last_status          INTEGER,
    reason               TEXT,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (provider, auth_scope)
);

CREATE TABLE IF NOT EXISTS scheduled_run_reservations (
    run_id               TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    day_utc              TEXT NOT NULL,
    created_at_ms        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scheduled_reservations_day
    ON scheduled_run_reservations (project_id, day_utc);

CREATE TABLE IF NOT EXISTS release_staging_builds (
    project_id           TEXT NOT NULL,
    asc_app_id           TEXT NOT NULL,
    marketing_version    TEXT NOT NULL,
    build_number         INTEGER NOT NULL,
    source_sha           TEXT NOT NULL,
    candidate_id         TEXT NOT NULL,
    asc_build_id         TEXT,
    state                TEXT NOT NULL CHECK (state IN (
                             'allocated','archiving','uploading','upload_unknown',
                             'processing','valid','failed','invalid','superseded'
                         )),
    created_at_ms        INTEGER NOT NULL,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (project_id, asc_app_id, marketing_version, build_number)
);

CREATE TABLE IF NOT EXISTS release_staging_records (
    candidate_id         TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    version              TEXT NOT NULL,
    generation           INTEGER NOT NULL,
    source_sha           TEXT NOT NULL,
    private_pr_number    INTEGER,
    private_pr_head_sha  TEXT,
    public_pr_number     INTEGER,
    public_head_sha      TEXT,
    public_tree_sha      TEXT,
    build_number         INTEGER,
    asc_build_id         TEXT,
    state                TEXT NOT NULL CHECK (state IN (
                             'staging','staged','stale',
                             'premature_public_merge','finalized','failed','cancelled'
                         )),
    updated_at_ms        INTEGER NOT NULL,
    UNIQUE (project_id, version, generation)
);
";

const SCHEMA_V3_SQL: &str = "
CREATE TABLE IF NOT EXISTS interactive_sessions (
    session_id            TEXT PRIMARY KEY,
    profile               TEXT NOT NULL CHECK (profile IN (
                              'host_onboarding','repo_onboarding',
                              'project_assist','pipeline_authoring'
                          )),
    state                 TEXT NOT NULL CHECK (state IN (
                              'idle','queued','running',
                              'waiting_approval','waiting_input','closed','failed'
                          )),
    project_id            TEXT,
    repo                  TEXT,
    workitem_id           TEXT,
    pinned_sha            TEXT,
    harness               TEXT CHECK (harness IS NULL OR harness IN ('claude','codex','agy')),
    adapter_mode          TEXT NOT NULL,
    cli_session_ref       TEXT,
    continuation_sha256   TEXT,
    execution_mode        TEXT NOT NULL CHECK (execution_mode IN (
                              'deterministic_local','bootstrap_container','disposable_runner'
                          )),
    title                 TEXT NOT NULL,
    writer_device_id      TEXT,
    writer_revision       INTEGER NOT NULL DEFAULT 0,
    writer_lease_exp_ms   INTEGER,
    earliest_retained_seq INTEGER NOT NULL DEFAULT 1,
    last_seq              INTEGER NOT NULL DEFAULT 0,
    created_by_device     TEXT NOT NULL,
    idempotency_key       TEXT UNIQUE,
    created_at_ms         INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    closed_at_ms          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_isess_project_state ON interactive_sessions(project_id, state, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS interactive_turns (
    turn_id              TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    turn_index           INTEGER NOT NULL,
    workflow_id          TEXT,
    idempotency_key      TEXT NOT NULL,
    prompt_redacted      TEXT NOT NULL,
    harness              TEXT NOT NULL,
    model                TEXT,
    state                TEXT NOT NULL CHECK (state IN ('queued','running','completed','interrupted','failed')),
    resumed_from_summary INTEGER NOT NULL DEFAULT 0,
    failure_bucket       TEXT,
    fault_code           TEXT,
    input_tokens         INTEGER,
    output_tokens        INTEGER,
    cached_tokens        INTEGER,
    started_at_ms        INTEGER,
    finished_at_ms       INTEGER,
    created_at_ms        INTEGER NOT NULL,
    UNIQUE (session_id, turn_index),
    UNIQUE (session_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS interactive_events (
    session_id          TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    schema_version      INTEGER NOT NULL DEFAULT 1,
    event_id            TEXT NOT NULL UNIQUE,
    turn_id             TEXT,
    kind                TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_ievents_created ON interactive_events(created_at_ms);

CREATE TABLE IF NOT EXISTS interactive_proposals (
    proposal_id                TEXT PRIMARY KEY,
    session_id                 TEXT REFERENCES interactive_sessions(session_id) ON DELETE SET NULL,
    session_id_audit           TEXT NOT NULL,
    turn_id                    TEXT REFERENCES interactive_turns(turn_id) ON DELETE SET NULL,
    origin                     TEXT NOT NULL CHECK (origin IN ('agent_turn','deterministic_wizard')),
    proposal_kind              TEXT NOT NULL CHECK (proposal_kind IN ('config_change','host_operation','feature_checkpoint')),
    operation                  TEXT NOT NULL,
    target                     TEXT NOT NULL,
    base_sha                   TEXT,
    diff_sha256                TEXT NOT NULL,
    payload_sha256             TEXT NOT NULL,
    validation_evidence_sha256 TEXT,
    registry_revision          TEXT,
    policy_revision            TEXT,
    summary                    TEXT NOT NULL,
    canonical_payload          TEXT NOT NULL,
    diff_text                  TEXT,
    created_at_ms              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iprop_session_audit ON interactive_proposals(session_id_audit, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS interactive_approvals (
    approval_id                TEXT PRIMARY KEY,
    nonce                      TEXT NOT NULL UNIQUE,
    authorized_principal       TEXT NOT NULL,
    session_id                 TEXT NOT NULL,
    proposal_id                TEXT NOT NULL REFERENCES interactive_proposals(proposal_id) ON DELETE RESTRICT,
    operation                  TEXT NOT NULL,
    target                     TEXT NOT NULL,
    base_sha                   TEXT,
    diff_sha256                TEXT NOT NULL,
    payload_sha256             TEXT NOT NULL,
    validation_evidence_sha256 TEXT,
    registry_revision          TEXT,
    policy_revision            TEXT,
    required_authority         TEXT NOT NULL CHECK (required_authority IN ('local_uds','any_paired')),
    operation_id               TEXT UNIQUE,
    status                     TEXT NOT NULL CHECK (status IN (
                                   'pending','approved_executing','executed',
                                   'denied','expired','failed','uncertain_reconciling'
                               )),
    decided_by_device          TEXT,
    decision_idemp_key         TEXT UNIQUE,
    execution_result           TEXT,
    expires_at_ms              INTEGER NOT NULL,
    created_at_ms              INTEGER NOT NULL,
    resolved_at_ms             INTEGER,
    execution_github_hostname  TEXT
);
CREATE INDEX IF NOT EXISTS idx_iapprovals_status ON interactive_approvals(status, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_iapprovals_created ON interactive_approvals(created_at_ms);

CREATE TABLE IF NOT EXISTS interactive_attachments (
    attachment_id       TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    device_id           TEXT NOT NULL,
    mode                TEXT NOT NULL CHECK (mode IN ('writer','observer')),
    writer_revision     INTEGER NOT NULL DEFAULT 0,
    lease_expires_at_ms INTEGER,
    connected_at_ms     INTEGER NOT NULL,
    last_seen_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iattach_session_device ON interactive_attachments(session_id, device_id);

CREATE TABLE IF NOT EXISTS console_devices (
    device_id           TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    platform            TEXT NOT NULL CHECK (platform IN ('macos_local','macos_lan','ios','ipados')),
    authority_tier      TEXT NOT NULL CHECK (authority_tier IN ('local_uds','remote_paired')),
    token_sha256        TEXT NOT NULL UNIQUE,
    spki_pin_sha256     TEXT,
    created_at_ms       INTEGER NOT NULL,
    last_seen_at_ms     INTEGER,
    revoked_at_ms       INTEGER,
    revoked_reason      TEXT
);

CREATE TABLE IF NOT EXISTS bootstrap_steps (
    step_id             TEXT PRIMARY KEY,
    stage               TEXT NOT NULL CHECK (stage IN ('B0','B1','B2','B3','B4','B5')),
    op_kind             TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN (
                            'pending','in_progress','waiting_human','verified','skipped','failed'
                        )),
    mode                TEXT NOT NULL CHECK (mode IN ('deterministic','agent_assisted')),
    session_id          TEXT,
    last_approval_id    TEXT,
    plan_json           TEXT,
    verify_json         TEXT,
    error_message       TEXT,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_requests (
    feature_id               TEXT PRIMARY KEY,
    project_id               TEXT NOT NULL,
    repo                     TEXT NOT NULL,
    parent_issue_number      INTEGER NOT NULL,
    workitem_id              TEXT NOT NULL UNIQUE,
    involvement              TEXT NOT NULL CHECK (involvement IN ('hands_on','checkpoint','autonomous')),
    request_body_sha256      TEXT NOT NULL,
    planning_revision        INTEGER NOT NULL DEFAULT 1,
    policy_revision          TEXT NOT NULL,
    plan_authorization_state TEXT NOT NULL CHECK (plan_authorization_state IN (
                                 'awaiting_operator','operator_approved','policy_authorized'
                             )),
    authorized_plan_sha256   TEXT,
    limits_json              TEXT NOT NULL,
    created_by_principal     TEXT NOT NULL,
    created_at_ms            INTEGER NOT NULL,
    updated_at_ms            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_features_project ON feature_requests(project_id, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS human_only_blockers (
    blocker_id            TEXT PRIMARY KEY,
    feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
    workitem_id           TEXT NOT NULL,
    kind                  TEXT NOT NULL CHECK (kind IN (
                              'missing_credential','interactive_authentication',
                              'privileged_host_operation','keychain_authorization',
                              'external_dashboard_setup','billing_authorization',
                              'physical_hardware_required','decision_round_cap_exceeded',
                              'planning_turn_cap_exceeded','ticket_cap_exceeded','replan_cap_exceeded'
                          )),
    summary               TEXT NOT NULL,
    required_action       TEXT NOT NULL,
    verification_json     TEXT NOT NULL,
    planning_revision     INTEGER NOT NULL,
    status                        TEXT NOT NULL CHECK (status IN ('open','verifying','resolved','cancelled')),
    resolved_by_principal         TEXT,
    created_at_ms                 INTEGER NOT NULL,
    resolved_at_ms                INTEGER,
    triggered_checkpoint_claim_id TEXT,
    checkpoint_restored           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_blockers_status ON human_only_blockers(status, created_at_ms DESC);
";

const SCHEMA_FORGEJO_ISSUE_LABELS_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS forgejo_issue_labels (
    provider_id   TEXT NOT NULL,
    repo          TEXT NOT NULL,
    issue_number  INTEGER NOT NULL,
    labels_json   TEXT NOT NULL DEFAULT '[]',
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (provider_id, repo, issue_number)
);
"#;

const SCHEMA_BRAKE_PUBLICATIONS_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS brake_publications (
    external_id         TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL,
    workitem_id         TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    git_host            TEXT NOT NULL,
    repository          TEXT NOT NULL,
    head_sha            TEXT NOT NULL,
    policy              TEXT NOT NULL CHECK (policy IN ('ledger_only','pull_request','base_branch')),
    conclusion          TEXT NOT NULL CHECK (conclusion IN ('success','failure','action_required','neutral')),
    summary_title       TEXT NOT NULL,
    summary_markdown    TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('pending','published','exhausted','not_required')),
    attempt_count       INTEGER NOT NULL DEFAULT 0,
    external_check_id   TEXT,
    published_sha       TEXT,
    context_name        TEXT,
    published_at_ms     INTEGER,
    last_error          TEXT,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    pr_number           INTEGER,
    verification_target TEXT,
    tsf_toml_sha256     TEXT,
    covered_check_groups_json TEXT,
    is_base_comparison  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_brake_pub_status ON brake_publications(status, updated_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_brake_pub_project ON brake_publications(project_id, created_at_ms DESC);
"#;

const SCHEMA_RUNNER_VM_OWNERSHIP_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS runner_vm_ownership (
    vm_name           TEXT PRIMARY KEY,
    run_ulid          TEXT NOT NULL,
    platform_id       TEXT NOT NULL,
    adapter_kind      TEXT NOT NULL,
    owner_workflow_id TEXT,
    workitem_id       TEXT,
    created_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runner_vm_ownership_run_ulid ON runner_vm_ownership(run_ulid);
"#;

const SCHEMA_PROJECT_QUARANTINES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS project_quarantines (
    quarantine_id           TEXT PRIMARY KEY,
    project_id              TEXT NOT NULL,
    cluster_key             TEXT NOT NULL,
    fault_code              TEXT NOT NULL,
    action_kind             TEXT NOT NULL,
    summary                 TEXT NOT NULL,
    repair_issue_number     INTEGER,
    affected_workitems_json TEXT NOT NULL,
    quarantined_at_ms       INTEGER NOT NULL,
    expires_at_ms           INTEGER NOT NULL,
    resolved_at_ms          INTEGER,
    resolution_detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_project_quarantines_active
    ON project_quarantines(project_id, resolved_at_ms, expires_at_ms DESC);
"#;

const SCHEMA_LIBRARY_RELEASES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS library_releases (
    release_id      TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL,
    repo            TEXT NOT NULL,
    tag_name        TEXT NOT NULL,
    version         TEXT NOT NULL,
    target_sha      TEXT NOT NULL,
    status          TEXT NOT NULL,
    release_url     TEXT,
    artifacts_json  TEXT NOT NULL,
    rationale       TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_library_releases_project
    ON library_releases(project_id, created_at_ms DESC);
"#;

fn upsert_run_conn(
    conn: &Connection,
    record: &RunRecord,
    fts: Option<&RunFtsEntry>,
) -> Result<(), LedgerError> {
    conn.execute(
        "INSERT INTO runs (
            run_ulid, workitem_id, project_id, repo, task, tier, runner_pool,
            harness, model, effort, epoch_id, base_sha, head_sha,
            failure_bucket, fault_code, failure_sig_hash, duration_ms, turns,
            input_tokens, output_tokens, cache_read_tokens, thinking_tokens,
            landed_at_ms, archive_pruned_stage, started_at_ms, finished_at_ms
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22,
            ?23, ?24, ?25, ?26
        )
        ON CONFLICT(run_ulid) DO UPDATE SET
            workitem_id = excluded.workitem_id,
            project_id = excluded.project_id,
            repo = excluded.repo,
            task = excluded.task,
            tier = excluded.tier,
            runner_pool = excluded.runner_pool,
            harness = COALESCE(excluded.harness, runs.harness),
            model = COALESCE(excluded.model, runs.model),
            effort = COALESCE(excluded.effort, runs.effort),
            epoch_id = excluded.epoch_id,
            base_sha = COALESCE(excluded.base_sha, runs.base_sha),
            head_sha = COALESCE(excluded.head_sha, runs.head_sha),
            failure_bucket = excluded.failure_bucket,
            fault_code = excluded.fault_code,
            failure_sig_hash = excluded.failure_sig_hash,
            duration_ms = COALESCE(excluded.duration_ms, runs.duration_ms),
            turns = COALESCE(excluded.turns, runs.turns),
            input_tokens = COALESCE(excluded.input_tokens, runs.input_tokens),
            output_tokens = COALESCE(excluded.output_tokens, runs.output_tokens),
            cache_read_tokens = COALESCE(excluded.cache_read_tokens, runs.cache_read_tokens),
            thinking_tokens = COALESCE(excluded.thinking_tokens, runs.thinking_tokens),
            landed_at_ms = COALESCE(excluded.landed_at_ms, runs.landed_at_ms),
            archive_pruned_stage = MAX(runs.archive_pruned_stage, excluded.archive_pruned_stage),
            started_at_ms = excluded.started_at_ms,
            finished_at_ms = COALESCE(excluded.finished_at_ms, runs.finished_at_ms)",
        params![
            record.run_ulid,
            record.workitem_id,
            record.project_id,
            record.repo,
            record.task,
            record.tier,
            record.runner_pool,
            record.harness,
            record.model,
            record.effort,
            record.epoch_id,
            record.base_sha,
            record.head_sha,
            record.failure_bucket,
            record.fault_code,
            record.failure_sig_hash,
            record.duration_ms,
            record.turns,
            record.input_tokens,
            record.output_tokens,
            record.cache_read_tokens,
            record.thinking_tokens,
            record.landed_at_ms,
            record.archive_pruned_stage,
            record.started_at_ms,
            record.finished_at_ms,
        ],
    )?;

    if let Some(entry) = fts {
        let capped = cap_fts_entry(entry, MAX_RUN_FTS_BYTES);
        conn.execute(
            "DELETE FROM runs_fts WHERE run_ulid = ?1",
            params![record.run_ulid],
        )?;
        conn.execute(
            "INSERT INTO runs_fts (
                run_ulid, project_id, repo, task,
                summary_text, findings_text, check_excerpt, tool_signatures
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                record.run_ulid,
                record.project_id,
                record.repo,
                record.task,
                capped.summary_text,
                capped.findings_text,
                capped.check_excerpt,
                capped.tool_signatures,
            ],
        )?;
    }

    Ok(())
}

fn upsert_brake_publication_intent_conn(
    conn: &Connection,
    intent: &BrakePublicationIntent,
) -> Result<(), LedgerError> {
    let policy_str = brake_policy_as_str(intent.policy);
    let conclusion_str = intent.conclusion.as_str();
    let initial_status = if intent.policy == BrakePublicationPolicy::LedgerOnly {
        BrakePublicationStatus::NotRequired.as_str()
    } else {
        BrakePublicationStatus::Pending.as_str()
    };
    let verification_target_str = intent.verification_target.map(verification_target_as_str);
    let pr_number_i64 = intent.pr_number.and_then(|n| i64::try_from(n).ok());
    let normalized_ctx = intent
        .context_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let inserted = conn.execute(
        "INSERT INTO brake_publications (
            external_id, project_id, workitem_id, run_id, git_host, repository,
            head_sha, policy, conclusion, summary_title, summary_markdown,
            status, attempt_count, context_name, created_at_ms, updated_at_ms,
            pr_number, verification_target
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11,
            ?12, 0, ?13, ?14, ?14,
            ?15, ?16
         )
         ON CONFLICT(external_id) DO NOTHING",
        params![
            intent.external_id,
            intent.project_id,
            intent.workitem_id,
            intent.run_id,
            intent.repository.git_host.as_str(),
            intent.repository.repository,
            intent.head_sha,
            policy_str,
            conclusion_str,
            intent.summary_title,
            intent.summary_markdown,
            initial_status,
            normalized_ctx,
            intent.created_at_ms,
            pr_number_i64,
            verification_target_str,
        ],
    )?;
    if inserted == 0 {
        // Key already existed — verify persisted intent identity matches exactly so
        // conflicting re-persistence fails closed and rolls back the transaction rather
        // than silently retaining a stale SHA/verdict/host/policy/PR/target/context record
        // (Spec §2.6, Standards P2).
        type ExistingBrakeIntentRow = (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<i64>,
            Option<String>,
            Option<String>,
        );
        let existing: ExistingBrakeIntentRow = conn.query_row(
            "SELECT project_id, workitem_id, run_id, git_host, repository, head_sha, policy,
                    conclusion, status, pr_number, verification_target, context_name
             FROM brake_publications WHERE external_id = ?1",
            params![intent.external_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                ))
            },
        )?;
        let (
            ex_proj,
            ex_wi,
            ex_run,
            ex_host,
            ex_repo,
            ex_sha,
            ex_policy,
            ex_conclusion,
            _ex_status,
            ex_pr_number,
            ex_target,
            ex_ctx,
        ) = existing;
        let mut mismatches = Vec::new();
        if ex_proj != intent.project_id {
            mismatches.push(format!(
                "project_id persisted='{ex_proj}' vs requested='{}'",
                intent.project_id
            ));
        }
        if ex_wi != intent.workitem_id {
            mismatches.push(format!(
                "workitem_id persisted='{ex_wi}' vs requested='{}'",
                intent.workitem_id
            ));
        }
        if ex_run != intent.run_id {
            mismatches.push(format!(
                "run_id persisted='{ex_run}' vs requested='{}'",
                intent.run_id
            ));
        }
        if ex_host != intent.repository.git_host.as_str() {
            mismatches.push(format!(
                "git_host persisted='{ex_host}' vs requested='{}'",
                intent.repository.git_host.as_str()
            ));
        }
        if ex_repo != intent.repository.repository {
            mismatches.push(format!(
                "repository persisted='{ex_repo}' vs requested='{}'",
                intent.repository.repository
            ));
        }
        if ex_sha != intent.head_sha {
            mismatches.push(format!(
                "head_sha persisted='{ex_sha}' vs requested='{}'",
                intent.head_sha
            ));
        }
        if ex_policy != policy_str {
            mismatches.push(format!(
                "policy persisted='{ex_policy}' vs requested='{policy_str}'"
            ));
        }
        if ex_conclusion != conclusion_str {
            mismatches.push(format!(
                "conclusion persisted='{ex_conclusion}' vs requested='{conclusion_str}'"
            ));
        }
        // Nullable metadata columns added in Phase 4F (`pr_number`, `verification_target`,
        // `context_name`): reject conflicting non-NULL values, while allowing migrated legacy
        // `NULL` columns to be reconciled (backfilled) idempotently on retry (Standards P1-1).
        if let (Some(ex), Some(req)) = (ex_pr_number, pr_number_i64)
            && ex != req
        {
            mismatches.push(format!("pr_number persisted='{ex}' vs requested='{req}'"));
        }
        if let (Some(ex), Some(req)) = (ex_target.as_deref(), verification_target_str)
            && ex != req
        {
            mismatches.push(format!(
                "verification_target persisted='{ex}' vs requested='{req}'"
            ));
        }
        if let (Some(ex), Some(req)) = (ex_ctx.as_deref(), normalized_ctx)
            && ex != req
        {
            mismatches.push(format!("context_name persisted='{ex}' vs requested='{req}'"));
        }
        if !mismatches.is_empty() {
            return Err(LedgerError::BrakePublicationIntentConflict {
                external_id: intent.external_id.clone(),
                detail: mismatches.join("; "),
            });
        }
        let needs_backfill = (ex_pr_number.is_none() && pr_number_i64.is_some())
            || (ex_target.is_none() && verification_target_str.is_some())
            || (ex_ctx.is_none() && normalized_ctx.is_some());
        if needs_backfill {
            conn.execute(
                "UPDATE brake_publications
                 SET pr_number = COALESCE(pr_number, ?2),
                     verification_target = COALESCE(verification_target, ?3),
                     context_name = COALESCE(context_name, ?4)
                 WHERE external_id = ?1",
                params![
                    intent.external_id,
                    pr_number_i64,
                    verification_target_str,
                    normalized_ctx,
                ],
            )?;
        }
    }
    Ok(())
}

fn migrate_base_check_cache_table_if_needed(conn: &Connection) -> Result<(), LedgerError> {
    let table_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'base_check_cache'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(sql) = table_sql
        && !sql.contains("platform_fingerprint")
    {
        conn.execute_batch(
            "ALTER TABLE base_check_cache ADD COLUMN platform_fingerprint TEXT;",
        )?;
    }
    Ok(())
}

fn migrate_brake_publications_status_constraint_if_needed(
    conn: &Connection,
) -> Result<(), LedgerError> {
    let table_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'brake_publications'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sql) = table_sql else {
        return Ok(());
    };
    if !sql.contains("not_required") {
        conn.execute_batch(
            "ALTER TABLE brake_publications RENAME TO brake_publications_old;
             CREATE TABLE brake_publications (
                 external_id         TEXT PRIMARY KEY,
                 project_id          TEXT NOT NULL,
                 workitem_id         TEXT NOT NULL,
                 run_id              TEXT NOT NULL,
                 git_host            TEXT NOT NULL,
                 repository          TEXT NOT NULL,
                 head_sha            TEXT NOT NULL,
                 policy              TEXT NOT NULL CHECK (policy IN ('ledger_only','pull_request','base_branch')),
                 conclusion          TEXT NOT NULL CHECK (conclusion IN ('success','failure','action_required','neutral')),
                 summary_title       TEXT NOT NULL,
                 summary_markdown    TEXT NOT NULL,
                 status              TEXT NOT NULL CHECK (status IN ('pending','published','exhausted','not_required')),
                 attempt_count       INTEGER NOT NULL DEFAULT 0,
                 external_check_id   TEXT,
                 published_sha       TEXT,
                 context_name        TEXT,
                 published_at_ms     INTEGER,
                 last_error          TEXT,
                 created_at_ms       INTEGER NOT NULL,
                 updated_at_ms       INTEGER NOT NULL,
                 pr_number           INTEGER,
                 verification_target TEXT,
                 tsf_toml_sha256     TEXT,
                 covered_check_groups_json TEXT,
                 is_base_comparison  INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO brake_publications (
                 external_id, project_id, workitem_id, run_id, git_host, repository,
                 head_sha, policy, conclusion, summary_title, summary_markdown,
                 status, attempt_count, external_check_id, published_sha, context_name,
                 published_at_ms, last_error, created_at_ms, updated_at_ms
             )
             SELECT
                 external_id, project_id, workitem_id, run_id, git_host, repository,
                 head_sha, policy, conclusion, summary_title, summary_markdown,
                 CASE WHEN policy = 'ledger_only' AND status = 'pending' THEN 'not_required' ELSE status END,
                 attempt_count, external_check_id, published_sha, context_name,
                 published_at_ms, last_error, created_at_ms, updated_at_ms
             FROM brake_publications_old;
             DROP TABLE brake_publications_old;
             CREATE INDEX IF NOT EXISTS idx_brake_pub_status ON brake_publications(status, updated_at_ms ASC);
             CREATE INDEX IF NOT EXISTS idx_brake_pub_project ON brake_publications(project_id, created_at_ms DESC);",
        )?;
    } else {
        if !sql.contains("context_name") {
            conn.execute_batch("ALTER TABLE brake_publications ADD COLUMN context_name TEXT;")?;
        }
        if !sql.contains("pr_number") {
            conn.execute_batch("ALTER TABLE brake_publications ADD COLUMN pr_number INTEGER;")?;
        }
        if !sql.contains("verification_target") {
            conn.execute_batch(
                "ALTER TABLE brake_publications ADD COLUMN verification_target TEXT;",
            )?;
        }
        if !sql.contains("tsf_toml_sha256") {
            conn.execute_batch("ALTER TABLE brake_publications ADD COLUMN tsf_toml_sha256 TEXT;")?;
        }
        if !sql.contains("covered_check_groups_json") {
            conn.execute_batch(
                "ALTER TABLE brake_publications ADD COLUMN covered_check_groups_json TEXT;",
            )?;
        }
        if !sql.contains("is_base_comparison") {
            conn.execute_batch(
                "ALTER TABLE brake_publications ADD COLUMN is_base_comparison INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
    }
    // Create the PR-scoped index ONLY AFTER column migrations have ensured `pr_number` exists
    // on both fresh and pre-Phase-4F SQLite databases (Standards P1-1).
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_brake_pub_pr ON brake_publications(project_id, git_host, repository, pr_number, created_at_ms DESC);",
    )?;
    // Idempotently add server-controlled `execution_github_hostname` column to
    // `interactive_approvals` on existing databases so v2 approval resolution durably pins
    // crash recovery to `github.com` without mutating `canonical_payload` / `payload_sha256`.
    let approvals_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'interactive_approvals'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(tbl_sql) = approvals_sql
        && !tbl_sql.contains("execution_github_hostname")
    {
        conn.execute_batch(
            "ALTER TABLE interactive_approvals ADD COLUMN execution_github_hostname TEXT;",
        )?;
    }
    Ok(())
}

fn verification_target_as_str(target: tsf_policy::identity::VerificationTarget) -> &'static str {
    match target {
        tsf_policy::identity::VerificationTarget::PullRequestHead => "pull_request_head",
        tsf_policy::identity::VerificationTarget::ProposedMerge => "proposed_merge",
        tsf_policy::identity::VerificationTarget::BaseBranch => "base_branch",
    }
}

fn parse_verification_target(raw: &str) -> Option<tsf_policy::identity::VerificationTarget> {
    match raw {
        "pull_request_head" => Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
        "proposed_merge" => Some(tsf_policy::identity::VerificationTarget::ProposedMerge),
        "base_branch" => Some(tsf_policy::identity::VerificationTarget::BaseBranch),
        _ => None,
    }
}

fn brake_policy_as_str(policy: BrakePublicationPolicy) -> &'static str {
    match policy {
        BrakePublicationPolicy::LedgerOnly => "ledger_only",
        BrakePublicationPolicy::PullRequest => "pull_request",
        BrakePublicationPolicy::BaseBranch => "base_branch",
    }
}

fn parse_brake_policy(raw: &str) -> BrakePublicationPolicy {
    match raw {
        "pull_request" => BrakePublicationPolicy::PullRequest,
        "base_branch" => BrakePublicationPolicy::BaseBranch,
        _ => BrakePublicationPolicy::LedgerOnly,
    }
}

fn parse_check_conclusion(raw: &str) -> CheckRunConclusion {
    match raw {
        "success" => CheckRunConclusion::Success,
        "failure" => CheckRunConclusion::Failure,
        "action_required" => CheckRunConclusion::ActionRequired,
        _ => CheckRunConclusion::Neutral,
    }
}

fn row_to_brake_publication_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrakePublicationRecord> {
    let external_id: String = row.get(0)?;
    let git_host_raw: String = row.get(4)?;
    let repository_raw: String = row.get(5)?;
    let policy_raw: String = row.get(7)?;
    let conclusion_raw: String = row.get(8)?;
    let status_raw: String = row.get(11)?;
    let attempt_count: i64 = row.get(12)?;
    let external_check_id: Option<String> = row.get(13)?;
    let published_sha: Option<String> = row.get(14)?;
    let context_name: Option<String> = row.get(15)?;
    let published_at_ms: Option<i64> = row.get(16)?;

    let receipt = match (published_sha, context_name.clone(), published_at_ms) {
        (Some(sha), Some(ctx), Some(ts)) => Some(PublicationReceipt {
            external_id: external_id.clone(),
            external_check_id,
            published_sha: sha,
            context_name: ctx,
            published_at_ms: ts,
        }),
        _ => None,
    };

    Ok(BrakePublicationRecord {
        external_id,
        project_id: row.get(1)?,
        workitem_id: row.get(2)?,
        run_id: row.get(3)?,
        repository: RepositoryRef {
            git_host: GitHostId(git_host_raw),
            repository: repository_raw,
            web_url: None,
        },
        head_sha: row.get(6)?,
        policy: parse_brake_policy(&policy_raw),
        conclusion: parse_check_conclusion(&conclusion_raw),
        summary_title: row.get(9)?,
        summary_markdown: row.get(10)?,
        status: BrakePublicationStatus::parse(&status_raw)
            .unwrap_or(BrakePublicationStatus::Pending),
        attempt_count: attempt_count.max(0) as u32,
        receipt,
        last_error: row.get(17)?,
        created_at_ms: row.get(18)?,
        updated_at_ms: row.get(19)?,
        pr_number: row
            .get::<_, Option<i64>>(20)?
            .and_then(|n| u64::try_from(n).ok()),
        verification_target: row
            .get::<_, Option<String>>(21)?
            .as_deref()
            .and_then(parse_verification_target),
        context_name,
    })
}

#[cfg(test)]
mod wal_read_only_tests {
    use super::*;

    #[test]
    fn codex_r3_p2_4_open_read_only_replays_wal_without_shm_leaving_zero_shm_in_state_dir() {
        let src_dir = tempfile::TempDir::new().unwrap();
        let src_db = src_dir.path().join("runs-ledger.db");
        let src_wal = src_dir.path().join("runs-ledger.db-wal");

        // Keep an active WAL writer open with `wal_autocheckpoint = 0` so the inserted row lives
        // exclusively in `-wal` and NOT yet in the main `.db` file.
        let writer = RunsLedger::open(&src_db).unwrap();
        writer
            .conn
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        writer
            .record_merged_delivery_pr(
                "wal-only-proj",
                "workitem/mikeacjones/wal-only/issue/1",
                101,
                true,
                1_780_000_000_000,
            )
            .unwrap();
        let wal_len = std::fs::metadata(&src_wal).unwrap().len();
        assert!(
            wal_len > 0,
            "precondition: uncheckpointed WAL file must be non-empty"
        );

        // Snapshot ONLY `<db>` and `<db>-wal` (WITHOUT `<db>-shm`) into a clean state_dir and
        // mark both read-only (`0444`) to prove live files are never mutated or given a `-shm`.
        let live_dir = tempfile::TempDir::new().unwrap();
        let live_db = live_dir.path().join("runs-ledger.db");
        let live_wal = live_dir.path().join("runs-ledger.db-wal");
        let live_shm = live_dir.path().join("runs-ledger.db-shm");
        std::fs::copy(&src_db, &live_db).unwrap();
        std::fs::copy(&src_wal, &live_wal).unwrap();
        drop(writer);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&live_db, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&live_wal, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        assert!(live_db.exists() && live_wal.exists() && !live_shm.exists());

        let ro = RunsLedger::open_read_only(&live_db)
            .expect("P2 #4: open_read_only must replay -wal into private TempDir when -shm is absent");
        let metrics = ro
            .query_project_readiness_metrics("wal-only-proj", true, true, true)
            .unwrap();
        assert_eq!(
            metrics.merged_delivery_prs, 1,
            "P2 #4: open_read_only MUST observe uncheckpointed rows stored only in -wal!"
        );
        assert!(
            !live_shm.exists(),
            "P2 #4: open_read_only MUST NOT create runs-ledger.db-shm next to the live database!"
        );
        // Connection must still enforce PRAGMA query_only = ON.
        assert!(
            ro.record_merged_delivery_pr(
                "wal-only-proj",
                "workitem/mikeacjones/wal-only/issue/2",
                102,
                true,
                1_780_000_000_001,
            )
            .is_err(),
            "P2 #4: read-only WAL snapshot connection must reject writes"
        );
        let temp_dir_path = ro
            ._temp_snapshot_dir
            .as_ref()
            .expect("expected private temp snapshot dir")
            .path()
            .to_path_buf();
        assert!(temp_dir_path.exists());
        drop(ro);
        assert!(
            !temp_dir_path.exists(),
            "P2 #4: private temp snapshot dir must be removed on RunsLedger drop"
        );
        assert!(!live_shm.exists());

        // Also verify 0-byte `-wal` without `-shm` opens via private TempDir and creates zero `-shm`.
        let zero_wal_dir = tempfile::TempDir::new().unwrap();
        let zero_db = zero_wal_dir.path().join("runs-ledger.db");
        {
            let _l = RunsLedger::open(&zero_db).unwrap();
        }
        std::fs::write(zero_wal_dir.path().join("runs-ledger.db-wal"), b"").unwrap();
        let ro_zero = RunsLedger::open_read_only(&zero_db).unwrap();
        assert!(ro_zero._temp_snapshot_dir.is_some());
        assert!(ro_zero.get_project_rollup("wal-only-proj").unwrap().is_none());
        assert!(
            !zero_wal_dir.path().join("runs-ledger.db-shm").exists(),
            "P2 #4: 0-byte -wal without -shm must not create -shm in state_dir"
        );
    }

    #[test]
    fn codex_r4_p2_5_open_read_only_sees_commits_when_active_wal_is_zero_bytes_with_shm() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("runs-ledger.db");
        let wal_path = dir.path().join("runs-ledger.db-wal");
        let shm_path = dir.path().join("runs-ledger.db-shm");

        // Open an active WAL writer and truncate-checkpoint so `-wal` exists with 0 bytes
        // while `-shm` ALSO exists (active WAL session).
        let writer = RunsLedger::open(&db_path).unwrap();
        writer
            .conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        assert!(wal_path.exists(), "precondition: -wal must exist");
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "precondition: active -wal must currently be 0 bytes"
        );
        assert!(shm_path.exists(), "precondition: -shm must exist");

        // Active writer commits a row (uncheckpointed in `-wal`, starting from 0-byte `-wal` + `-shm`).
        writer
            .conn
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        writer
            .record_merged_delivery_pr(
                "active-zero-wal",
                "workitem/mikeacjones/active-zero-wal/issue/1",
                42,
                true,
                1_780_000_000_000,
            )
            .unwrap();

        let dir_entries_before: std::collections::BTreeSet<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();

        // `open_read_only()` MUST observe the committed row via private TempDir snapshot AND
        // create ZERO new sidecars in `state_dir`.
        let reader = RunsLedger::open_read_only(&db_path).unwrap();
        assert!(reader._temp_snapshot_dir.is_some());
        let after = reader
            .query_project_readiness_metrics("active-zero-wal", true, true, true)
            .unwrap();
        assert_eq!(
            after.merged_delivery_prs, 1,
            "P2 #1/#5: open_read_only MUST observe row committed by active writer!"
        );

        let dir_entries_after: std::collections::BTreeSet<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            dir_entries_before, dir_entries_after,
            "P2 #1: open_read_only MUST NOT create any new sidecar files in state_dir!"
        );
    }

    #[test]
    fn codex_r5_p2_1_open_read_only_never_recreates_wal_shm_when_last_writer_closes_before_first_query()
    {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("runs-ledger.db");
        let wal_path = dir.path().join("runs-ledger.db-wal");
        let shm_path = dir.path().join("runs-ledger.db-shm");

        // 1. Active writer commits a row and truncate-checkpoints so `-wal` is 0 bytes and `-shm`
        //    exists in `state_dir`.
        let writer = RunsLedger::open(&db_path).unwrap();
        writer
            .record_merged_delivery_pr(
                "close-race-proj",
                "workitem/mikeacjones/close-race/issue/1",
                77,
                true,
                1_780_000_000_000,
            )
            .unwrap();
        writer
            .conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        assert!(wal_path.exists(), "precondition: -wal must exist");
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "precondition: checkpointed -wal must be 0 bytes"
        );
        assert!(shm_path.exists(), "precondition: -shm must exist");

        // 2. Call `open_read_only()` while active writer holds the DB open, BEFORE running any query!
        let reader = RunsLedger::open_read_only(&db_path).unwrap();
        assert!(
            reader._temp_snapshot_dir.is_some(),
            "P2 #1: open_read_only must snapshot into private TempDir whenever -wal or -shm exists"
        );

        // 3. Last writer closes cleanly BEFORE reader runs its first query -> SQLite removes
        //    `-wal` and `-shm` from `state_dir`.
        drop(writer);
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "precondition: closing last writer cleanly must remove -wal and -shm from state_dir"
        );

        // 4. First query on `reader` MUST succeed, observe the committed row, AND MUST NOT
        //    recreate `-wal` or `-shm` in `state_dir` during OR after dropping `reader`!
        let metrics = reader
            .query_project_readiness_metrics("close-race-proj", true, true, true)
            .expect("P2 #1: query after last writer closes must succeed");
        assert_eq!(
            metrics.merged_delivery_prs, 1,
            "P2 #1: reader must observe rows committed before open_read_only()"
        );
        assert!(
            !wal_path.exists(),
            "P2 #1: first query on open_read_only() MUST NOT recreate runs-ledger.db-wal in state_dir!"
        );
        assert!(
            !shm_path.exists(),
            "P2 #1: first query on open_read_only() MUST NOT recreate runs-ledger.db-shm in state_dir!"
        );

        drop(reader);
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "P2 #1: dropping reader MUST leave zero -wal/-shm sidecars in state_dir!"
        );
    }

    #[test]
    fn codex_r6_p2_2_open_read_only_retries_snapshot_on_concurrent_wal_checkpoint_truncate() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("runs-ledger.db");
        let wal_path = dir.path().join("runs-ledger.db-wal");
        let shm_path = dir.path().join("runs-ledger.db-shm");

        // 1. Open writer with autocheckpoint disabled so committed readiness rows live exclusively
        //    in `-wal` (not yet written into `<db>`) before our concurrent `wal_checkpoint(TRUNCATE)`.
        let writer = RunsLedger::open(&db_path).unwrap();
        writer
            .conn
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        for pr_num in 1u64..=3 {
            writer
                .record_merged_delivery_pr(
                    "checkpoint-race-proj",
                    &format!("workitem/mikeacjones/checkpoint-race/issue/{pr_num}"),
                    pr_num,
                    true,
                    1_790_000_000_000 + pr_num as i64,
                )
                .unwrap();
        }
        assert!(
            std::fs::metadata(&wal_path).unwrap().len() > 0,
            "precondition: committed rows must reside in non-empty -wal before checkpoint"
        );

        // 2. Simulate a concurrent `PRAGMA wal_checkpoint(TRUNCATE)` firing right AFTER `<db>`
        //    was copied and BEFORE `-wal` is copied (attempt 0). Without re-statting `<db>` and
        //    `-wal`, attempt 0 would pair stale `<db>` with truncated 0-byte `-wal` and silently
        //    omit all 3 readiness records!
        let mut attempts = 0usize;
        let reader = RunsLedger::open_read_only_with_snapshot_hook(&db_path, |attempt| {
            attempts = attempt + 1;
            if attempt == 0 {
                writer
                    .conn
                    .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                    .unwrap();
            }
        })
        .expect("P2 #2: open_read_only must retry and succeed across concurrent wal_checkpoint(TRUNCATE)");
        assert!(
            attempts >= 2,
            "P2 #2: snapshot loop must detect mid-copy wal_checkpoint(TRUNCATE) and retry (attempts={attempts})"
        );
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "precondition: checkpoint truncated -wal to 0 bytes"
        );

        // 3. Close the writer so `-wal`/`-shm` are removed from `state_dir`, then verify `reader`
        //    sees ALL 3 committed readiness records and leaves ZERO `-wal`/`-shm` sidecars.
        drop(writer);
        assert!(!wal_path.exists() && !shm_path.exists());

        let metrics = reader
            .query_project_readiness_metrics("checkpoint-race-proj", true, true, true)
            .expect("P2 #2: query on snapshot reader must succeed");
        assert_eq!(
            metrics.merged_delivery_prs, 3,
            "P2 #2: open_read_only MUST observe all 3 committed readiness records despite mid-copy wal_checkpoint(TRUNCATE)"
        );
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "P2 #2: querying snapshot reader MUST leave zero -wal/-shm sidecars in state_dir"
        );

        drop(reader);
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "P2 #2: dropping snapshot reader MUST leave zero -wal/-shm sidecars in state_dir"
        );
    }
}
