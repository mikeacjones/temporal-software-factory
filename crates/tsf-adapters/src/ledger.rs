//! Schema-owned host SQLite WAL + FTS5 Run ledger (`runs-ledger.db`, Spec §1.6, ADR-0007).
//!
//! Uses `rusqlite` with `bundled` SQLite + `FTS5`, enforcing a hard `<= 64 KiB` per-Run
//! search index cap on `runs_fts` for sub-10ms `tsf ctl runs search` queries.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum total UTF-8 byte budget per Run stored in `runs_fts` (`64 KiB`, Spec §1.6).
pub const MAX_RUN_FTS_BYTES: usize = 64 * 1024;

/// Current SQLite schema version recorded via `PRAGMA user_version`.
pub const LEDGER_SCHEMA_VERSION: i32 = 1;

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
}

/// One row of the `runs` table (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_ulid: String,
    pub workitem_id: String,
    pub project_id: String,
    pub repo: String,
    pub task: String,
    pub tier: String,
    pub runner_pool: String,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub epoch_id: i64,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub failure_sig_hash: Option<String>,
    pub duration_ms: Option<i64>,
    pub turns: Option<i64>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub thinking_tokens: Option<i64>,
    pub landed_at_ms: Option<i64>,
    pub archive_pruned_stage: i64,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

/// Bounded (`<= 64 KiB`) FTS5 search excerpt indexed for a single Run (`runs_fts`, Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunFtsEntry {
    pub summary_text: String,
    pub findings_text: String,
    pub check_excerpt: String,
    pub tool_signatures: String,
}

/// Detailed view of a persisted Run (`tsf ctl runs show`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetail {
    pub run: RunRecord,
    pub fts: Option<RunFtsEntry>,
    pub events: Vec<EventRow>,
}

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

/// Ranked FTS5 search match returned by [`RunsLedger::search_runs`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSearchHit {
    pub run: RunRecord,
    pub rank: f64,
    pub snippet: String,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRow {
    pub cursor_id: i64,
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

/// One row of `ui_inbox_state` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiInboxStateRow {
    pub thread_id: String,
    pub unread_from_cursor: i64,
    pub is_unread: bool,
    pub snoozed_until_ms: Option<i64>,
    pub last_reply_cursor: Option<i64>,
    pub updated_at_ms: i64,
}

/// One row of the `discoveries` Evidence blackboard table (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryRow {
    pub discovery_id: String,
    pub project_id: String,
    pub repo: String,
    pub kind: String,
    pub anchor_hash: String,
    pub paths_json: String,
    pub symbol: Option<String>,
    pub summary: String,
    pub status: String,
    pub source_run_ulid: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// One row of `ci_health` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiHealthRow {
    pub sighting_id: i64,
    pub project_id: String,
    pub repo: String,
    pub step_name: String,
    pub event_kind: String,
    pub duration_ms: i64,
    pub failure_sig_hash: Option<String>,
    pub fault_code: Option<String>,
    pub run_ulid: String,
    pub recorded_at_ms: i64,
}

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

/// One row of `project_rollups` (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRollupRow {
    pub project_id: String,
    pub merged_delivery_prs: i64,
    pub retro_watermark_pr_count: i64,
    pub last_post_merge_break_at_ms: Option<i64>,
    pub last_human_revert_at_ms: Option<i64>,
    pub rolling_outcomes_json: String,
}

/// Schema-owned SQLite WAL + FTS5 handle for `runs-ledger.db`.
pub struct RunsLedger {
    pub(crate) conn: Connection,
    pub(crate) ui_notify: std::sync::Arc<tokio::sync::Notify>,
    pub(crate) ui_in_proc_gen: std::sync::Arc<std::sync::atomic::AtomicU64>,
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
        };
        ledger.migrate()?;
        Ok(ledger)
    }

    fn migrate(&self) -> Result<(), LedgerError> {
        self.conn.execute_batch(SCHEMA_V1_SQL)?;
        self.conn
            .execute_batch(&format!("PRAGMA user_version = {LEDGER_SCHEMA_VERSION};"))?;
        Ok(())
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

    /// Insert or update a Run record and (optionally) its `<= 64 KiB` FTS5 search index row.
    pub fn upsert_run(
        &self,
        record: &RunRecord,
        fts: Option<&RunFtsEntry>,
    ) -> Result<(), LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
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
                harness = excluded.harness,
                model = excluded.model,
                effort = excluded.effort,
                epoch_id = excluded.epoch_id,
                base_sha = excluded.base_sha,
                head_sha = excluded.head_sha,
                failure_bucket = excluded.failure_bucket,
                fault_code = excluded.fault_code,
                failure_sig_hash = excluded.failure_sig_hash,
                duration_ms = excluded.duration_ms,
                turns = excluded.turns,
                input_tokens = excluded.input_tokens,
                output_tokens = excluded.output_tokens,
                cache_read_tokens = excluded.cache_read_tokens,
                thinking_tokens = excluded.thinking_tokens,
                landed_at_ms = excluded.landed_at_ms,
                archive_pruned_stage = excluded.archive_pruned_stage,
                started_at_ms = excluded.started_at_ms,
                finished_at_ms = excluded.finished_at_ms",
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
            tx.execute(
                "DELETE FROM runs_fts WHERE run_ulid = ?1",
                params![record.run_ulid],
            )?;
            tx.execute(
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

        tx.commit()?;
        self.bump_ui_change();
        Ok(())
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
             (repo, base_sha, check_config_sha, passed, failing_step, failure_sig_hash, run_ulid, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.repo,
                row.base_sha,
                row.check_config_sha,
                i64::from(row.passed),
                row.failing_step,
                row.failure_sig_hash,
                row.run_ulid,
                row.recorded_at_ms,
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
                "SELECT repo, base_sha, check_config_sha, passed, failing_step, failure_sig_hash, run_ulid, recorded_at_ms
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
