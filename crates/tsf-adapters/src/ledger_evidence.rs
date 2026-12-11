//! Evidence blackboard SQLite WAL queries on [`RunsLedger`] (`#42`, Spec §1.5, §1.6, ADR-0012):
//! - atomic `discoveries` upsert (`UNIQUE(project_id, kind, anchor_hash)`) + `discovery@1` event,
//! - non-destructive base-branch path-staleness sweeping (`status = 'stale'`), and
//! - rolling `30d` `<project>/ci-health` and `flake-sighting@1` queries by Project and check step.

use rusqlite::{OptionalExtension, params, params_from_iter};
use serde_json::json;
use tsf_policy::evidence::{
    CI_HEALTH_ROLLING_WINDOW_MS, CiHealthStepSummary, DISCOVERY_BLOCK_SCHEMA,
    FLAKE_SIGHTING_BLOCK_SCHEMA, is_discovery_staled_by_push,
};

use crate::ledger::{
    CiHealthRow, DiscoveryRow, EventRow, LedgerError, RunsLedger, row_to_event_row,
};

impl RunsLedger {
    /// Atomically upsert a `DiscoveryRow` (deduplicated on `(project_id, kind, anchor_hash)`)
    /// and append a `discovery@1` event block on `<project_id>/blackboard` inside one WAL fsynced
    /// SQLite transaction (`PRAGMA synchronous = FULL`, Spec §1.5, §1.6).
    pub fn record_discovery_with_event(
        &self,
        row: &DiscoveryRow,
        workitem_id: Option<&str>,
    ) -> Result<i64, LedgerError> {
        let paths: Vec<String> = serde_json::from_str(&row.paths_json).unwrap_or_default();
        let payload_json = json!({
            "discovery_id": row.discovery_id,
            "project_id": row.project_id,
            "repo": row.repo,
            "kind": row.kind,
            "anchor_hash": row.anchor_hash,
            "paths": paths,
            "symbol": row.symbol,
            "summary": row.summary,
            "status": row.status,
            "source_run_ulid": row.source_run_ulid,
            "created_at_ms": row.created_at_ms,
            "expires_at_ms": row.expires_at_ms,
        })
        .to_string();
        let channel_path = format!("{}/blackboard", row.project_id);
        let thread_id = format!("{}/discoveries/{}", row.project_id, row.discovery_id);

        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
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

        tx.execute(
            "INSERT INTO events (
                project_id, channel_path, thread_id, workitem_id, run_ulid,
                block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, NULL, ?7, ?8)",
            params![
                row.project_id,
                channel_path,
                thread_id,
                workitem_id,
                row.source_run_ulid,
                DISCOVERY_BLOCK_SCHEMA,
                payload_json,
                row.created_at_ms,
            ],
        )?;
        let cursor_id = tx.last_insert_rowid();
        tx.commit()?;
        self.bump_ui_change();
        Ok(cursor_id)
    }

    /// Fetch a single discovery row by `discovery_id` regardless of `status` or TTL (audit view).
    pub fn get_discovery(&self, discovery_id: &str) -> Result<Option<DiscoveryRow>, LedgerError> {
        self.conn
            .query_row(
                "SELECT discovery_id, project_id, repo, kind, anchor_hash, paths_json,
                        symbol, summary, status, source_run_ulid, created_at_ms, expires_at_ms
                 FROM discoveries WHERE discovery_id = ?1",
                params![discovery_id],
                row_to_discovery_row,
            )
            .optional()
            .map_err(LedgerError::from)
    }

    /// List all discovery audit rows (`active`, `stale`, and expired) for `project_id`.
    pub fn list_discoveries_for_audit(
        &self,
        project_id: &str,
    ) -> Result<Vec<DiscoveryRow>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT discovery_id, project_id, repo, kind, anchor_hash, paths_json,
                    symbol, summary, status, source_run_ulid, created_at_ms, expires_at_ms
             FROM discoveries
             WHERE project_id = ?1
             ORDER BY created_at_ms DESC, discovery_id ASC",
        )?;
        let rows = stmt.query_map(params![project_id], row_to_discovery_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Inspect all active discoveries on `project_id` against `modified_paths` from a `base_branch`
    /// push on `(pushed_owner, pushed_repo_name)`, transitioning touched rows deterministically
    /// to `status = 'stale'` without deleting historical audit rows.
    pub fn sweep_stale_discoveries_for_push(
        &self,
        project_id: &str,
        pushed_owner: &str,
        pushed_repo_name: &str,
        modified_paths: &[String],
    ) -> Result<Vec<String>, LedgerError> {
        if modified_paths.is_empty() {
            return Ok(Vec::new());
        }

        let candidates: Vec<(String, String, String)> = {
            let mut stmt = self.conn.prepare(
                "SELECT discovery_id, repo, paths_json
                 FROM discoveries
                 WHERE project_id = ?1 AND status = 'active'
                 ORDER BY discovery_id ASC",
            )?;
            let rows = stmt.query_map(params![project_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };

        let mut staled_ids = Vec::new();
        for (discovery_id, disc_repo, paths_json) in candidates {
            let disc_paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
            if is_discovery_staled_by_push(
                &disc_repo,
                &disc_paths,
                pushed_owner,
                pushed_repo_name,
                modified_paths,
            ) {
                staled_ids.push(discovery_id);
            }
        }

        if !staled_ids.is_empty() {
            let tx = self.conn.unchecked_transaction()?;
            for disc_id in &staled_ids {
                tx.execute(
                    "UPDATE discoveries SET status = 'stale' WHERE discovery_id = ?1 AND status = 'active'",
                    params![disc_id],
                )?;
            }
            tx.commit()?;
            self.bump_ui_change();
        }

        Ok(staled_ids)
    }

    /// Query rolling `30d` `<project>/ci-health` rows (`recorded_at_ms >= now_ms - 30d`),
    /// optionally filtered by `step_name`, ordered newest-first.
    pub fn list_rolling_ci_health(
        &self,
        project_id: &str,
        step_name: Option<&str>,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<CiHealthRow>, LedgerError> {
        let cutoff_ms = now_ms.saturating_sub(CI_HEALTH_ROLLING_WINDOW_MS);
        let mut sql = String::from(
            "SELECT sighting_id, project_id, repo, step_name, event_kind, duration_ms,
                    failure_sig_hash, fault_code, run_ulid, recorded_at_ms
             FROM ci_health
             WHERE project_id = ? AND recorded_at_ms >= ?",
        );
        let mut binds: Vec<rusqlite::types::Value> =
            vec![project_id.to_string().into(), cutoff_ms.into()];
        if let Some(step) = step_name {
            sql.push_str(" AND step_name = ?");
            binds.push(step.to_string().into());
        }
        sql.push_str(" ORDER BY recorded_at_ms DESC, sighting_id DESC LIMIT ?");
        binds.push((limit as i64).into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), row_to_ci_health_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Aggregate rolling `30d` `<project>/ci-health` counts (`pass`, `flake`, `fail`, `refused`)
    /// grouped by `(repo, step_name)`, optionally filtered by `step_name`.
    pub fn summarize_rolling_ci_health(
        &self,
        project_id: &str,
        step_name: Option<&str>,
        now_ms: i64,
    ) -> Result<Vec<CiHealthStepSummary>, LedgerError> {
        let cutoff_ms = now_ms.saturating_sub(CI_HEALTH_ROLLING_WINDOW_MS);
        let mut sql = String::from(
            "SELECT repo,
                    step_name,
                    SUM(CASE WHEN event_kind = 'pass' THEN 1 ELSE 0 END) AS pass_cnt,
                    SUM(CASE WHEN event_kind = 'flake' THEN 1 ELSE 0 END) AS flake_cnt,
                    SUM(CASE WHEN event_kind = 'fail' THEN 1 ELSE 0 END) AS fail_cnt,
                    SUM(CASE WHEN event_kind = 'refused' THEN 1 ELSE 0 END) AS refused_cnt,
                    MAX(recorded_at_ms) AS latest_ms
             FROM ci_health
             WHERE project_id = ? AND recorded_at_ms >= ?",
        );
        let mut binds: Vec<rusqlite::types::Value> =
            vec![project_id.to_string().into(), cutoff_ms.into()];
        if let Some(step) = step_name {
            sql.push_str(" AND step_name = ?");
            binds.push(step.to_string().into());
        }
        sql.push_str(
            " GROUP BY repo, step_name
              ORDER BY (flake_cnt + fail_cnt + refused_cnt) DESC, repo ASC, step_name ASC",
        );

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), |row| {
            Ok(CiHealthStepSummary {
                repo: row.get(0)?,
                step_name: row.get(1)?,
                pass_count: row.get::<_, i64>(2)?.max(0) as u64,
                flake_count: row.get::<_, i64>(3)?.max(0) as u64,
                fail_count: row.get::<_, i64>(4)?.max(0) as u64,
                refused_count: row.get::<_, i64>(5)?.max(0) as u64,
                latest_recorded_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Query rolling `30d` `flake-sighting@1` event blocks by `project_id` and optional check step.
    pub fn list_flake_sighting_events(
        &self,
        project_id: &str,
        step_name: Option<&str>,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<EventRow>, LedgerError> {
        let cutoff_ms = now_ms.saturating_sub(CI_HEALTH_ROLLING_WINDOW_MS);
        let mut sql = String::from(
            "SELECT cursor_id, project_id, channel_path, thread_id, workitem_id, run_ulid,
                    block_schema, actionable, prompt_rev, issue_body_sha256, payload_json, created_at_ms
             FROM events
             WHERE project_id = ? AND block_schema = ? AND created_at_ms >= ?",
        );
        let mut binds: Vec<rusqlite::types::Value> = vec![
            project_id.to_string().into(),
            FLAKE_SIGHTING_BLOCK_SCHEMA.to_string().into(),
            cutoff_ms.into(),
        ];
        if let Some(step) = step_name {
            sql.push_str(
                " AND (json_extract(payload_json, '$.step_name') = ? OR json_extract(payload_json, '$.failing_step') = ?)",
            );
            binds.push(step.to_string().into());
            binds.push(step.to_string().into());
        }
        sql.push_str(" ORDER BY cursor_id DESC LIMIT ?");
        binds.push((limit as i64).into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), row_to_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn row_to_discovery_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiscoveryRow> {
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
}

fn row_to_ci_health_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CiHealthRow> {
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
}
