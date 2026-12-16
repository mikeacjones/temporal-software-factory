//! Read-only & Attention Inbox SQLite WAL queries backing `:7334` **`tsf ui`**
//! (`#43`, `#44`, Spec §1.2, §1.6, ADR-0012).
//!
//! Queries execute directly against `runs-ledger.db` (zero RPCs to `tsf worker`) so the
//! operator Board console stays sub-second responsive across `40m` worker deploy drains.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::evidence::{CI_HEALTH_ROLLING_WINDOW_MS, CiHealthStepSummary};
use tsf_policy::harness::{QuotaPool, QuotaReserves};
use tsf_policy::ui::{
    PromptConcurrencyToken, UiBlockSchema, UiChannelMetric, UiCompactedChannelTree,
    build_compacted_channel_tree, canonical_ui_channel_path,
};

use crate::ledger::{
    CiHealthRow, DiscoveryRow, EventRow, LedgerError, QuotaSnapshotRow, RunsLedger,
    UiInboxStateRow, row_to_event_row,
};

/// Default cap on recent events included in `/ui/api/snapshot`.
pub const DEFAULT_UI_SNAPSHOT_EVENTS_LIMIT: usize = 100;
/// Default cap on Attention Inbox items included in `/ui/api/snapshot`.
pub const DEFAULT_UI_INBOX_LIMIT: usize = 50;
/// Default cap on Work item status snapshots included in `/ui/api/snapshot`.
pub const DEFAULT_UI_WORKITEMS_LIMIT: usize = 50;
/// Default cap on recent CI sightings included per Project blackboard view.
pub const DEFAULT_UI_CI_SIGHTINGS_LIMIT: usize = 25;

/// Composite ledger version combining monotonic `events.cursor_id`, in-process mutation
/// counter, and SQLite WAL `PRAGMA data_version` (incremented automatically when external
/// processes such as `tsf worker` commit to `runs-ledger.db`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLedgerVersion {
    pub latest_cursor: i64,
    pub in_proc_gen: u64,
    pub sqlite_data_version: i64,
}

/// Pre-parsed event block DTO served to `tsf ui`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiEventBlock {
    pub cursor_id: i64,
    pub project_id: String,
    pub channel_path: String,
    pub canonical_channel: String,
    pub thread_id: String,
    pub workitem_id: Option<String>,
    pub run_ulid: Option<String>,
    pub block_schema: String,
    pub schema_title: String,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub payload: Value,
    pub created_at_ms: i64,
}

impl From<EventRow> for UiEventBlock {
    fn from(row: EventRow) -> Self {
        let parsed_schema = UiBlockSchema::parse(&row.block_schema);
        let schema_title = parsed_schema.display_title().to_string();
        let canonical_channel = canonical_ui_channel_path(&row.channel_path);
        let payload = serde_json::from_str::<Value>(&row.payload_json)
            .unwrap_or_else(|_| json!({ "raw": row.payload_json }));
        Self {
            cursor_id: row.cursor_id,
            project_id: row.project_id,
            channel_path: row.channel_path,
            canonical_channel,
            thread_id: row.thread_id,
            workitem_id: row.workitem_id,
            run_ulid: row.run_ulid,
            block_schema: row.block_schema,
            schema_title,
            actionable: row.actionable,
            prompt_rev: row.prompt_rev,
            issue_body_sha256: row.issue_body_sha256,
            payload,
            created_at_ms: row.created_at_ms,
        }
    }
}

/// One actionable thread item in the `tsf ui` Attention Inbox (`Spec §1.6`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiAttentionItem {
    pub thread_id: String,
    pub project_id: String,
    pub channel_path: String,
    pub workitem_id: Option<String>,
    pub actionable_event_count: u64,
    pub is_unread: bool,
    pub unread_from_cursor: i64,
    pub snoozed_until_ms: Option<i64>,
    #[serde(default)]
    pub is_snoozed: bool,
    pub early_woken_from_snooze: bool,
    #[serde(default)]
    pub last_reply_cursor: Option<i64>,
    pub latest_event: UiEventBlock,
}

/// Live ledger-derived status snapshot for one tracked **Work item**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiWorkItemSnapshot {
    pub workitem_id: String,
    pub project_id: String,
    pub repo: String,
    pub status: String,
    pub latest_run_ulid: Option<String>,
    pub latest_task: Option<String>,
    pub runner_pool: Option<String>,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub epoch_id: Option<i64>,
    pub head_sha: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub total_runs: u64,
    pub latest_cursor_id: Option<i64>,
    pub latest_block_schema: Option<String>,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub updated_at_ms: i64,
}

/// Subscription CLI quota gauge displayed in the `tsf ui` top header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiQuotaGauge {
    pub pool: String,
    pub label: String,
    pub remaining_fraction: Option<f64>,
    pub reserve_fraction: f64,
    pub available_above_reserve: Option<bool>,
    pub resets_at_ms: Option<i64>,
    pub captured_at_ms: Option<i64>,
    pub source_run_ulid: Option<String>,
}

/// Two-stream **Evidence blackboard** view for one **Project** (`<project>/discoveries` + `<project>/ci-health`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiProjectBlackboardView {
    pub project_id: String,
    pub active_discoveries: Vec<DiscoveryRow>,
    pub stale_discoveries: Vec<DiscoveryRow>,
    pub ci_health_rollups: Vec<CiHealthStepSummary>,
    pub recent_ci_sightings: Vec<CiHealthRow>,
}

/// Full read-only `tsf ui` snapshot returned by `GET /ui/api/snapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiConsoleSnapshot {
    pub cursor: i64,
    pub server_time_ms: i64,
    pub channel_tree: UiCompactedChannelTree,
    pub attention_inbox: Vec<UiAttentionItem>,
    pub recent_events: Vec<UiEventBlock>,
    pub workitems: Vec<UiWorkItemSnapshot>,
    pub quota_gauges: Vec<UiQuotaGauge>,
    pub blackboards: BTreeMap<String, UiProjectBlackboardView>,
}

impl RunsLedger {
    pub(crate) fn bump_ui_change(&self) {
        self.ui_in_proc_gen.fetch_add(1, Ordering::Release);
        self.ui_notify.notify_waiters();
    }

    /// Notify in-process UI long-pollers that non-SQLite UI-visible state (such as `projects.toml`) changed.
    pub fn notify_ui_state_changed(&self) {
        self.bump_ui_change();
    }

    /// Return a clone of the in-process wakeup notifier triggered whenever this `RunsLedger`
    /// commits a UI-visible mutation.
    pub fn ui_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.ui_notify)
    }

    /// Return the current monotonic event cursor (`0` when `events` is empty).
    pub fn latest_event_cursor(&self) -> Result<i64, LedgerError> {
        self.conn
            .query_row("SELECT COALESCE(MAX(cursor_id), 0) FROM events", [], |r| {
                r.get(0)
            })
            .map_err(LedgerError::from)
    }

    /// Read the composite `(latest_cursor, in_proc_gen, sqlite_data_version)` version marker
    /// used by `GET /ui/api/events?after=<cursor>` long-polling.
    pub fn ui_ledger_version(&self) -> Result<UiLedgerVersion, LedgerError> {
        let latest_cursor = self.latest_event_cursor()?;
        let sqlite_data_version: i64 = self
            .conn
            .query_row("PRAGMA data_version;", [], |r| r.get(0))?;
        let in_proc_gen = self.ui_in_proc_gen.load(Ordering::Acquire);
        Ok(UiLedgerVersion {
            latest_cursor,
            in_proc_gen,
            sqlite_data_version,
        })
    }

    /// Stream typed `UiEventBlock`s strictly after `after_cursor` in monotonic `cursor_id ASC` order.
    pub fn list_ui_events_after(
        &self,
        after_cursor: i64,
        limit: usize,
    ) -> Result<Vec<UiEventBlock>, LedgerError> {
        let rows = self.list_events_after(after_cursor, limit)?;
        Ok(rows.into_iter().map(UiEventBlock::from).collect())
    }

    /// Fetch the most recent `limit` event blocks across all channels in ascending `cursor_id` order.
    pub fn list_recent_ui_events(&self, limit: usize) -> Result<Vec<UiEventBlock>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM (
                SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                       block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
                FROM events
                ORDER BY cursor_id DESC
                LIMIT ?1
             )
             ORDER BY cursor_id ASC",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(UiEventBlock::from(row?));
        }
        Ok(out)
    }

    /// List the latest `limit` event blocks for a canonical channel path in `cursor_id ASC` order.
    pub fn list_ui_channel_events(
        &self,
        channel_path: &str,
        limit: usize,
    ) -> Result<Vec<UiEventBlock>, LedgerError> {
        let target = canonical_ui_channel_path(channel_path);
        let alt = target.trim_end_matches('/').to_string();
        let mut stmt = self.conn.prepare(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM (
                SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                       block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
                FROM events
                WHERE channel_path = ?1 OR channel_path = ?2 OR channel_path = (?2 || '/')
                ORDER BY cursor_id DESC
                LIMIT ?3
             )
             ORDER BY cursor_id ASC",
        )?;
        let rows = stmt.query_map(params![target, alt, limit as i64], row_to_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(UiEventBlock::from(row?));
        }
        Ok(out)
    }

    /// List event blocks belonging to a single `thread_id` in chronological `cursor_id ASC` order.
    pub fn list_ui_thread_events(
        &self,
        thread_id: &str,
        limit: usize,
    ) -> Result<Vec<UiEventBlock>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM events
             WHERE thread_id = ?1
             ORDER BY cursor_id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![thread_id, limit as i64], row_to_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(UiEventBlock::from(row?));
        }
        Ok(out)
    }

    /// Query active Attention Inbox items ordered newest-actionable-first (`latest_event.cursor_id DESC`),
    /// respecting `ui_inbox_state` read/reply watermarks and early-waking active snoozes whenever a
    /// newer actionable `cursor_id` arrives on the thread (`Spec §1.6`).
    pub fn list_attention_inbox_items(
        &self,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<UiAttentionItem>, LedgerError> {
        self.list_attention_inbox_items_filtered(now_ms, false, limit)
    }

    /// Query Attention Inbox items, optionally including read and currently snoozed threads
    /// (`include_read_and_snoozed = true`) for operator history/triage inspection (`#44`).
    pub fn list_attention_inbox_items_filtered(
        &self,
        now_ms: i64,
        include_read_and_snoozed: bool,
        limit: usize,
    ) -> Result<Vec<UiAttentionItem>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "WITH actionable_threads AS (
                SELECT thread_id,
                       MIN(cursor_id) AS first_actionable_cursor,
                       MAX(cursor_id) AS latest_actionable_cursor,
                       COUNT(*) AS actionable_cnt
                FROM events
                WHERE actionable = 1
                GROUP BY thread_id
             )
             SELECT e.cursor_id, e.project_id, e.channel_path, e.thread_id, e.workitem_id, e.run_ulid,
                    e.block_schema, e.actionable, e.prompt_rev, e.issue_body_sha256, e.payload_json, e.created_at_ms,
                    at.first_actionable_cursor,
                    at.actionable_cnt,
                    s.unread_from_cursor,
                    s.is_unread,
                    s.snoozed_until_ms,
                    s.last_reply_cursor
             FROM actionable_threads at
             INNER JOIN events e ON e.cursor_id = at.latest_actionable_cursor
             LEFT JOIN ui_inbox_state s ON s.thread_id = at.thread_id
             ORDER BY e.cursor_id DESC",
        )?;

        let rows = stmt.query_map([], |row| {
            let evt = row_to_event_row(row)?;
            let first_cursor: i64 = row.get(12)?;
            let actionable_cnt: i64 = row.get(13)?;
            let st_unread_from: Option<i64> = row.get(14)?;
            let st_is_unread: Option<i64> = row.get(15)?;
            let st_snoozed_until: Option<i64> = row.get(16)?;
            let st_last_reply: Option<i64> = row.get(17)?;
            Ok((
                evt,
                first_cursor,
                actionable_cnt.max(0) as u64,
                st_unread_from,
                st_is_unread,
                st_snoozed_until,
                st_last_reply,
            ))
        })?;

        let mut items = Vec::new();
        for r in rows {
            let (
                evt,
                first_cursor,
                actionable_event_count,
                st_unread_from,
                st_is_unread,
                st_snoozed_until,
                st_last_reply,
            ) = r?;

            let baseline_cursor = st_last_reply
                .unwrap_or(0)
                .max(st_unread_from.unwrap_or(0));
            let has_newer_event = evt.cursor_id > baseline_cursor;

            // If operator already marked read/resolved at or after latest actionable cursor, omit from active inbox.
            if st_is_unread == Some(0) && !has_newer_event && !include_read_and_snoozed {
                continue;
            }

            let mut early_woken_from_snooze = false;
            let mut is_snoozed = false;
            if let Some(snoozed_until) = st_snoozed_until
                && snoozed_until > now_ms
            {
                if has_newer_event {
                    early_woken_from_snooze = true;
                } else {
                    is_snoozed = true;
                    if !include_read_and_snoozed {
                        continue;
                    }
                }
            }

            let is_unread = match st_is_unread {
                Some(flag) => flag != 0 || has_newer_event,
                None => true,
            };
            let unread_from_cursor = if st_is_unread == Some(0) && has_newer_event {
                self.first_actionable_cursor_after(&evt.thread_id, baseline_cursor)?
                    .unwrap_or(evt.cursor_id)
            } else {
                st_unread_from.unwrap_or(first_cursor)
            };
            let latest_event = UiEventBlock::from(evt);

            items.push(UiAttentionItem {
                thread_id: latest_event.thread_id.clone(),
                project_id: latest_event.project_id.clone(),
                channel_path: latest_event.canonical_channel.clone(),
                workitem_id: latest_event.workitem_id.clone(),
                actionable_event_count,
                is_unread,
                unread_from_cursor,
                snoozed_until_ms: st_snoozed_until,
                is_snoozed,
                early_woken_from_snooze,
                last_reply_cursor: st_last_reply,
                latest_event,
            });
            if items.len() >= limit {
                break;
            }
        }

        Ok(items)
    }

    fn first_actionable_cursor_after(
        &self,
        thread_id: &str,
        after_cursor: i64,
    ) -> Result<Option<i64>, LedgerError> {
        self.conn
            .query_row(
                "SELECT MIN(cursor_id)
                 FROM events
                 WHERE thread_id = ?1 AND actionable = 1 AND cursor_id > ?2",
                params![thread_id, after_cursor],
                |r| r.get::<_, Option<i64>>(0),
            )
            .map_err(LedgerError::from)
    }

    fn latest_thread_cursor(&self, thread_id: &str) -> Result<i64, LedgerError> {
        let cur: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(cursor_id), 0) FROM events WHERE thread_id = ?1",
            params![thread_id],
            |r| r.get(0),
        )?;
        if cur > 0 {
            Ok(cur)
        } else {
            self.latest_event_cursor()
        }
    }

    fn first_thread_actionable_cursor(&self, thread_id: &str) -> Result<i64, LedgerError> {
        let cur: i64 = self.conn.query_row(
            "SELECT COALESCE(MIN(cursor_id), 0) FROM events WHERE thread_id = ?1 AND actionable = 1",
            params![thread_id],
            |r| r.get(0),
        )?;
        if cur > 0 {
            Ok(cur)
        } else {
            self.latest_thread_cursor(thread_id)
        }
    }

    /// Mark an Attention Inbox thread read up to `cursor_id` (defaulting to the thread's latest cursor),
    /// clearing any active snooze and waking connected `:7334` long-pollers (`#44` AC 1).
    pub fn mark_ui_inbox_thread_read(
        &self,
        thread_id: &str,
        cursor_id: Option<i64>,
        now_ms: i64,
    ) -> Result<UiInboxStateRow, LedgerError> {
        let existing = self.get_ui_inbox_state(thread_id)?;
        let resolved_cursor = match cursor_id {
            Some(c) if c > 0 => c,
            _ => self.latest_thread_cursor(thread_id)?,
        };
        let row = UiInboxStateRow {
            thread_id: thread_id.to_string(),
            unread_from_cursor: resolved_cursor,
            is_unread: false,
            snoozed_until_ms: None,
            last_reply_cursor: existing.and_then(|s| s.last_reply_cursor),
            updated_at_ms: now_ms,
        };
        self.upsert_ui_inbox_state(&row)?;
        Ok(row)
    }

    /// Mark an Attention Inbox thread unread starting from `unread_from_cursor` (defaulting to the
    /// thread's earliest actionable cursor), clearing any active snooze (`#44` AC 1).
    pub fn mark_ui_inbox_thread_unread(
        &self,
        thread_id: &str,
        unread_from_cursor: Option<i64>,
        now_ms: i64,
    ) -> Result<UiInboxStateRow, LedgerError> {
        let existing = self.get_ui_inbox_state(thread_id)?;
        let resolved_cursor = match unread_from_cursor {
            Some(c) if c > 0 => c,
            _ => self.first_thread_actionable_cursor(thread_id)?,
        };
        let row = UiInboxStateRow {
            thread_id: thread_id.to_string(),
            unread_from_cursor: resolved_cursor,
            is_unread: true,
            snoozed_until_ms: None,
            last_reply_cursor: existing.and_then(|s| s.last_reply_cursor),
            updated_at_ms: now_ms,
        };
        self.upsert_ui_inbox_state(&row)?;
        Ok(row)
    }

    /// Snooze an Attention Inbox thread until `snoozed_until_ms`, anchoring `unread_from_cursor`
    /// to `cursor_id` (or the thread's current latest cursor) so the thread stays snoozed across
    /// multi-event histories while waking early if a newer actionable `cursor_id` arrives (`#44` AC 1).
    pub fn snooze_ui_inbox_thread(
        &self,
        thread_id: &str,
        snoozed_until_ms: i64,
        cursor_id: Option<i64>,
        now_ms: i64,
    ) -> Result<UiInboxStateRow, LedgerError> {
        let existing = self.get_ui_inbox_state(thread_id)?;
        let latest = self.latest_thread_cursor(thread_id)?;
        let anchor_cursor = match cursor_id {
            Some(c) if c > 0 => c.max(latest),
            _ => latest,
        };
        let row = UiInboxStateRow {
            thread_id: thread_id.to_string(),
            unread_from_cursor: anchor_cursor,
            is_unread: true,
            snoozed_until_ms: Some(snoozed_until_ms),
            last_reply_cursor: existing.and_then(|s| s.last_reply_cursor),
            updated_at_ms: now_ms,
        };
        self.upsert_ui_inbox_state(&row)?;
        Ok(row)
    }

    /// Clear any active snooze timer on `thread_id` while keeping its read/unread state intact.
    pub fn unsnooze_ui_inbox_thread(
        &self,
        thread_id: &str,
        now_ms: i64,
    ) -> Result<UiInboxStateRow, LedgerError> {
        let existing = self.get_ui_inbox_state(thread_id)?;
        let fallback_cursor = self.first_thread_actionable_cursor(thread_id)?;
        let row = match existing {
            Some(mut st) => {
                st.snoozed_until_ms = None;
                st.updated_at_ms = now_ms;
                st
            }
            None => UiInboxStateRow {
                thread_id: thread_id.to_string(),
                unread_from_cursor: fallback_cursor,
                is_unread: true,
                snoozed_until_ms: None,
                last_reply_cursor: None,
                updated_at_ms: now_ms,
            },
        };
        self.upsert_ui_inbox_state(&row)?;
        Ok(row)
    }

    /// Record an operator HITL write-through mutation on `thread_id`, updating `last_reply_cursor`,
    /// clearing `is_unread` and `snoozed_until_ms`, and waking connected `:7334` sessions (`#44` AC 1 & 3).
    pub fn record_ui_inbox_thread_reply(
        &self,
        thread_id: &str,
        reply_cursor: Option<i64>,
        now_ms: i64,
    ) -> Result<UiInboxStateRow, LedgerError> {
        let existing = self.get_ui_inbox_state(thread_id)?;
        let latest = self.latest_thread_cursor(thread_id)?;
        let resolved_reply = match reply_cursor {
            Some(c) if c > 0 => c.max(latest),
            _ => latest,
        };
        let prev_reply = existing.and_then(|s| s.last_reply_cursor).unwrap_or(0);
        let final_reply = resolved_reply.max(prev_reply);
        let row = UiInboxStateRow {
            thread_id: thread_id.to_string(),
            unread_from_cursor: final_reply,
            is_unread: false,
            snoozed_until_ms: None,
            last_reply_cursor: Some(final_reply),
            updated_at_ms: now_ms,
        };
        self.upsert_ui_inbox_state(&row)?;
        Ok(row)
    }

    /// Look up the latest `(prompt_rev, issue_body_sha256)` concurrency token recorded in `events`
    /// for `workitem_id` (or `thread_id`).
    pub fn latest_ui_prompt_concurrency_token(
        &self,
        workitem_or_thread_id: &str,
    ) -> Result<Option<PromptConcurrencyToken>, LedgerError> {
        self.conn
            .query_row(
                "SELECT prompt_rev, issue_body_sha256
                 FROM events
                 WHERE (workitem_id = ?1 OR thread_id = ?1)
                   AND prompt_rev IS NOT NULL
                   AND issue_body_sha256 IS NOT NULL
                 ORDER BY cursor_id DESC
                 LIMIT 1",
                params![workitem_or_thread_id],
                |r| {
                    Ok(PromptConcurrencyToken {
                        prompt_rev: r.get(0)?,
                        issue_body_sha256: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// Aggregate per-channel event metrics (normalized to canonical channel paths) and collect
    /// distinct `project_id`s seen across `events`, `runs`, `discoveries`, and `ci_health`.
    pub fn query_ui_channel_metrics(
        &self,
    ) -> Result<(BTreeMap<String, UiChannelMetric>, BTreeSet<String>), LedgerError> {
        let mut metrics: BTreeMap<String, UiChannelMetric> = BTreeMap::new();
        let mut extra_projects = BTreeSet::new();

        {
            let mut stmt = self.conn.prepare(
                "SELECT project_id,
                        channel_path,
                        COUNT(*) AS evt_cnt,
                        SUM(CASE WHEN actionable = 1 THEN 1 ELSE 0 END) AS act_cnt,
                        MAX(cursor_id) AS max_cur,
                        MAX(created_at_ms) AS max_ts
                 FROM events
                 GROUP BY project_id, channel_path",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?.max(0) as u64,
                    row.get::<_, i64>(3)?.max(0) as u64,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })?;
            for r in rows {
                let (proj, raw_channel, evt_cnt, act_cnt, max_cur, max_ts) = r?;
                if !proj.trim().is_empty() {
                    extra_projects.insert(proj);
                }
                let canonical = canonical_ui_channel_path(&raw_channel);
                let entry = metrics.entry(canonical).or_default();
                entry.event_count = entry.event_count.saturating_add(evt_cnt);
                entry.actionable_count = entry.actionable_count.saturating_add(act_cnt);
                if max_cur > entry.latest_cursor_id {
                    entry.latest_cursor_id = max_cur;
                }
                entry.latest_created_at_ms = match (entry.latest_created_at_ms, max_ts) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
            }
        }

        for sql in [
            "SELECT DISTINCT project_id FROM runs",
            "SELECT DISTINCT project_id FROM discoveries",
            "SELECT DISTINCT project_id FROM ci_health",
        ] {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                let p = r?;
                if !p.trim().is_empty() {
                    extra_projects.insert(p);
                }
            }
        }

        Ok((metrics, extra_projects))
    }

    /// Derive live **Work item** status snapshots directly from `runs` and `events` in `runs-ledger.db`.
    pub fn list_workitem_status_snapshots(
        &self,
        project_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UiWorkItemSnapshot>, LedgerError> {
        let mut workitem_ids: Vec<(String, i64)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "WITH wi_union AS (
                    SELECT workitem_id, project_id, COALESCE(finished_at_ms, started_at_ms) AS ts
                    FROM runs
                    WHERE workitem_id != ''
                    UNION ALL
                    SELECT workitem_id, project_id, created_at_ms AS ts
                    FROM events
                    WHERE workitem_id IS NOT NULL AND workitem_id != ''
                 )
                 SELECT workitem_id, MAX(ts) AS latest_ts
                 FROM wi_union
                 WHERE (?1 IS NULL OR project_id = ?1)
                 GROUP BY workitem_id
                 ORDER BY latest_ts DESC, workitem_id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![project_filter, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for r in rows {
                workitem_ids.push(r?);
            }
        }

        let mut snapshots = Vec::with_capacity(workitem_ids.len());
        for (workitem_id, latest_ts) in workitem_ids {
            let run_summary = self
                .conn
                .query_row(
                    "SELECT project_id, repo, run_ulid, task, runner_pool, harness, model,
                            epoch_id, head_sha, failure_bucket, fault_code, finished_at_ms,
                            (SELECT COUNT(*) FROM runs WHERE workitem_id = ?1) AS total_runs
                     FROM runs
                     WHERE workitem_id = ?1
                     ORDER BY started_at_ms DESC, run_ulid DESC
                     LIMIT 1",
                    params![workitem_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<i64>>(11)?,
                            r.get::<_, i64>(12)?.max(0) as u64,
                        ))
                    },
                )
                .optional()?;

            let evt_summary = self
                .conn
                .query_row(
                    "SELECT cursor_id, project_id, block_schema
                     FROM events
                     WHERE workitem_id = ?1
                     ORDER BY cursor_id DESC
                     LIMIT 1",
                    params![workitem_id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?;

            let actionable_evt = self
                .conn
                .query_row(
                    "SELECT e.cursor_id, e.prompt_rev, e.issue_body_sha256,
                            s.unread_from_cursor, s.is_unread, s.last_reply_cursor
                     FROM events e
                     LEFT JOIN ui_inbox_state s ON s.thread_id = e.thread_id
                     WHERE e.workitem_id = ?1 AND e.actionable = 1
                     ORDER BY e.cursor_id DESC
                     LIMIT 1",
                    params![workitem_id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                            r.get::<_, Option<i64>>(4)?,
                            r.get::<_, Option<i64>>(5)?,
                        ))
                    },
                )
                .optional()?;

            let unresolved_actionable = actionable_evt.as_ref().and_then(
                |(cur, rev, sha, unread_from, is_unread, last_reply)| {
                    let baseline = last_reply.unwrap_or(0).max(unread_from.unwrap_or(0));
                    let resolved = *is_unread == Some(0) && *cur <= baseline;
                    if resolved {
                        None
                    } else {
                        Some((rev.as_ref().copied(), sha.clone()))
                    }
                },
            );

            let project_id = run_summary
                .as_ref()
                .map(|r| r.0.clone())
                .or_else(|| evt_summary.as_ref().map(|e| e.1.clone()))
                .unwrap_or_default();
            let repo = run_summary
                .as_ref()
                .map(|r| r.1.clone())
                .unwrap_or_else(|| infer_repo_from_workitem_id(&workitem_id));
            let actionable = unresolved_actionable.is_some();
            let (prompt_rev, issue_body_sha256) = unresolved_actionable.unwrap_or((None, None));

            let status = match &run_summary {
                Some(r) if r.11.is_none() => "running".to_string(),
                _ if actionable => "action_required".to_string(),
                Some(r) if r.9.is_some() || r.10.is_some() => "failed".to_string(),
                Some(_) => "succeeded".to_string(),
                None => "pending".to_string(),
            };

            snapshots.push(UiWorkItemSnapshot {
                workitem_id,
                project_id,
                repo,
                status,
                latest_run_ulid: run_summary.as_ref().map(|r| r.2.clone()),
                latest_task: run_summary.as_ref().map(|r| r.3.clone()),
                runner_pool: run_summary.as_ref().map(|r| r.4.clone()),
                harness: run_summary.as_ref().and_then(|r| r.5.clone()),
                model: run_summary.as_ref().and_then(|r| r.6.clone()),
                epoch_id: run_summary.as_ref().map(|r| r.7),
                head_sha: run_summary.as_ref().and_then(|r| r.8.clone()),
                failure_bucket: run_summary.as_ref().and_then(|r| r.9.clone()),
                fault_code: run_summary.as_ref().and_then(|r| r.10.clone()),
                total_runs: run_summary.as_ref().map_or(0, |r| r.12),
                latest_cursor_id: evt_summary.as_ref().map(|e| e.0),
                latest_block_schema: evt_summary.as_ref().map(|e| e.2.clone()),
                actionable,
                prompt_rev,
                issue_body_sha256,
                updated_at_ms: latest_ts,
            });
        }

        Ok(snapshots)
    }

    /// Query the latest subscription quota pool gauges across all 3 canonical pools
    /// (`agy:gemini`, `claude:max`, `agy:3p`) plus any granular window pools stored in `quota_snapshots`.
    pub fn list_latest_quota_gauges(
        &self,
        reserves: &QuotaReserves,
    ) -> Result<Vec<UiQuotaGauge>, LedgerError> {
        let canonical = [
            (
                QuotaPool::AgyGemini.as_str(),
                "Gemini (agy)",
                f64::from(reserves.agy_gemini_pct) / 100.0,
            ),
            (
                QuotaPool::ClaudeMax.as_str(),
                "Claude Max",
                f64::from(reserves.claude_max_pct) / 100.0,
            ),
            (
                QuotaPool::Agy3p.as_str(),
                "3P Fallback (agy)",
                f64::from(reserves.agy_3p_pct) / 100.0,
            ),
            (
                QuotaPool::CodexChatgpt.as_str(),
                "Codex (ChatGPT)",
                f64::from(reserves.codex_chatgpt_pct) / 100.0,
            ),
        ];

        let mut gauges = Vec::new();
        let mut seen = BTreeSet::new();

        for (pool, label, reserve_fraction) in canonical {
            seen.insert(pool.to_string());
            let snap = self.latest_quota_snapshot(pool)?;
            gauges.push(build_quota_gauge(pool, label, reserve_fraction, snap));
        }

        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT pool FROM quota_snapshots ORDER BY pool ASC")?;
        let extra_pools = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for pool_res in extra_pools {
            let pool = pool_res?;
            if seen.insert(pool.clone()) {
                let reserve_fraction = if pool.starts_with("agy:gemini") {
                    f64::from(reserves.agy_gemini_pct) / 100.0
                } else if pool.starts_with("claude:") {
                    f64::from(reserves.claude_max_pct) / 100.0
                } else if pool.starts_with("codex:") {
                    f64::from(reserves.codex_chatgpt_pct) / 100.0
                } else {
                    f64::from(reserves.agy_3p_pct) / 100.0
                };
                let snap = self.latest_quota_snapshot(&pool)?;
                gauges.push(build_quota_gauge(&pool, &pool, reserve_fraction, snap));
            }
        }

        Ok(gauges)
    }

    /// Assemble the two-stream **Evidence blackboard** view (`discoveries` + rolling `30d` `ci-health`)
    /// for `project_id` at `now_ms`.
    pub fn build_project_blackboard_view(
        &self,
        project_id: &str,
        now_ms: i64,
    ) -> Result<UiProjectBlackboardView, LedgerError> {
        let all_discoveries = self.list_discoveries_for_audit(project_id)?;
        let mut active_discoveries = Vec::new();
        let mut stale_discoveries = Vec::new();
        for disc in all_discoveries {
            if disc.status == "active" && disc.expires_at_ms > now_ms {
                active_discoveries.push(disc);
            } else {
                stale_discoveries.push(disc);
            }
        }

        let ci_health_rollups = self.summarize_rolling_ci_health(project_id, None, now_ms)?;
        let recent_ci_sightings =
            self.list_rolling_ci_health(project_id, None, now_ms, DEFAULT_UI_CI_SIGHTINGS_LIMIT)?;

        Ok(UiProjectBlackboardView {
            project_id: project_id.to_string(),
            active_discoveries,
            stale_discoveries,
            ci_health_rollups,
            recent_ci_sightings,
        })
    }

    /// Assemble a complete atomic `UiConsoleSnapshot` directly from `runs-ledger.db` and `projects_cfg`.
    pub fn build_ui_console_snapshot(
        &self,
        projects_cfg: &ProjectsConfig,
        reserves: &QuotaReserves,
        now_ms: i64,
    ) -> Result<UiConsoleSnapshot, LedgerError> {
        let cursor = self.latest_event_cursor()?;
        let (metrics_by_channel, extra_projects) = self.query_ui_channel_metrics()?;

        let mut all_project_ids = BTreeSet::new();
        for entry in &projects_cfg.projects {
            all_project_ids.insert(entry.project_id.clone());
        }
        for extra in &extra_projects {
            let clean = extra.trim();
            if !clean.is_empty() && clean != "_factory" && clean != "inception" && clean != "ops" {
                all_project_ids.insert(clean.to_string());
            }
        }

        let mut blackboards = BTreeMap::new();
        let mut blackboard_counts = BTreeMap::new();
        for pid in &all_project_ids {
            let bb = self.build_project_blackboard_view(pid, now_ms)?;
            blackboard_counts.insert(
                pid.clone(),
                (
                    bb.active_discoveries.len() as u64,
                    bb.ci_health_rollups.len() as u64,
                ),
            );
            blackboards.insert(pid.clone(), bb);
        }

        // Also count any older (< 30d window check already handled in summarize_rolling_ci_health)
        let _ = CI_HEALTH_ROLLING_WINDOW_MS;

        let channel_tree = build_compacted_channel_tree(
            projects_cfg,
            &extra_projects,
            &metrics_by_channel,
            &blackboard_counts,
        );
        let attention_inbox = self.list_attention_inbox_items(now_ms, DEFAULT_UI_INBOX_LIMIT)?;
        let recent_events = self.list_recent_ui_events(DEFAULT_UI_SNAPSHOT_EVENTS_LIMIT)?;
        let workitems = self.list_workitem_status_snapshots(None, DEFAULT_UI_WORKITEMS_LIMIT)?;
        let quota_gauges = self.list_latest_quota_gauges(reserves)?;

        Ok(UiConsoleSnapshot {
            cursor,
            server_time_ms: now_ms,
            channel_tree,
            attention_inbox,
            recent_events,
            workitems,
            quota_gauges,
            blackboards,
        })
    }
}

fn build_quota_gauge(
    pool: &str,
    label: &str,
    reserve_fraction: f64,
    snap: Option<QuotaSnapshotRow>,
) -> UiQuotaGauge {
    match snap {
        Some(row) => {
            let available =
                row.remaining_fraction.is_finite() && row.remaining_fraction > 0.0 && (row.remaining_fraction + 1e-9 >= reserve_fraction);
            UiQuotaGauge {
                pool: pool.to_string(),
                label: label.to_string(),
                remaining_fraction: Some(row.remaining_fraction),
                reserve_fraction,
                available_above_reserve: Some(available),
                resets_at_ms: row.resets_at_ms,
                captured_at_ms: Some(row.captured_at_ms),
                source_run_ulid: row.source_run_ulid,
            }
        }
        None => UiQuotaGauge {
            pool: pool.to_string(),
            label: label.to_string(),
            remaining_fraction: None,
            reserve_fraction,
            available_above_reserve: None,
            resets_at_ms: None,
            captured_at_ms: None,
            source_run_ulid: None,
        },
    }
}

fn infer_repo_from_workitem_id(workitem_id: &str) -> String {
    let parts: Vec<&str> = workitem_id.split('/').collect();
    if parts.len() >= 4 && parts[0] == "workitem" && parts[1] != "inception" {
        format!("{}/{}", parts[1], parts[2])
    } else {
        String::new()
    }
}
